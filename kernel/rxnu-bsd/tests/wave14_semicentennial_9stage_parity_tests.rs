//! Wave 14 (`Phase L`, `M246 -> M250`, `v49.0.0` Semicentennial GA) External Integration Tests:
//! - `rootfs_26/overlay.json` manifest invariants (`Install macOS Tahoe.app` & `Startup Disk.app`
//!   daemons, `iconservicesagent` ONLY in `LaunchAgents`, UTF-8 XML `com.apple.RecoveryBrowser.plist`).
//! - `IODeviceTree:/options` (`FirmwareFeatures == 0xFDDF_F576`, `AppleSecureBootPolicy`) &
//!   `IOStorageFamily` (`disk0s2` `Apple_HFS`/HFS+, `disk3s1` `AppleAPFSVolume` `VolGroupUUID`/`Role`/`IOLocation`).
//! - `PTE_BORROWED_RO` cross-process zero-copy sharing + 1-page CoW split across `2 MiB` PT boundary (`510..516`).
//! - `VerifiedCodePageSource` unified page-cache read consistency + tampered byte `EACCES` rejection.
//! - `dylib_cache` immutable path matching (`/Install macOS Sequoia.app/...`, `Startup Disk.app/...`) & `sysctl.proc_translated`.

#![forbid(unsafe_code)]

extern crate alloc;

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};
use std::path::Path;

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_bsd::codesign::{build_macho_cs_superblob, MachOCodeSignature, CS_ADHOC, LC_CODE_SIGNATURE};
use rxnu_bsd::dylib_cache::{
    cached_streaming_read_at, insert_cached_hfs_negative_path, insert_cached_hfs_stat,
    invalidate_cached_hfs_path, is_cacheable_immutable_hfs_path, is_cached_hfs_negative_path,
    lookup_cached_hfs_stat,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::nvram::register_iodtnvram_service;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_CLOSE, SYS_OPEN, SYS_SYSCTL, SYS_SYSCTLBYNAME, SYS_WRITE};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_consts::UUID_STR_HFS_PLUS;
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy;
use rxnu_bsd::vfs::{RamFs, VfsStatInfo};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::mm::{
    alloc_frame, allocated_frame_count, dealloc_frame, dealloc_frames_batch, with_host_frame_arena,
    PagePerms, PhysFrame, UserPmap, PAGE_SIZE, PTE_BORROWED_RO,
};
use rxnu_hal::HalError;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, warm_file_page_cache_range,
    FilePageSource, MachTaskContext, TaskVmSpace, VmProt,
};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

const DARWIN_O_CREAT_RDWR_TRUNC: u64 = 0x0002 | 0x0200 | 0x0400;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}
fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    let SyscallAction::ReturnToUser(v) = r.dispatch(p, &f, st) else { panic!("expected ReturnToUser") };
    v
}
fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    let SyscallAction::ReturnBsdError(c) = r.dispatch(p, &f, st) else { panic!("expected ReturnBsdError") };
    c
}
type TestEnv = (Arc<IoRegistry>, Arc<IokitMigServer>, Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>);
fn new_test_env(pid: u32) -> TestEnv {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(true);
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    (reg, mig, vfs, router, proc)
}
fn vm_alloc(proc: &BsdProcess, size: usize) -> u64 {
    proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, size, 0, VmProt::RW).unwrap()
}
fn vm_write(proc: &BsdProcess, va: u64, data: &[u8]) { proc.task.vm.lock().write_user_bytes(va, data).unwrap(); }
fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> { proc.task.vm.lock().read_user_bytes(va, len).unwrap() }
fn write_user_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    vm_write(proc, va, &b);
}
fn push_mig_cstring(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&((s.len() + 1) as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    while (buf.len() & 3) != 0 { buf.push(0); }
}
fn mig_call(mig: &IokitMigServer, task: &Arc<MachTaskContext>, remote: PortName, id: i32, payload: &[u8]) -> Vec<u8> {
    let reply_pn = task.ipc.lock().allocate_receive_port();
    let mut pkt = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0, msgh_remote_port: remote, msgh_local_port: reply_pn, msgh_voucher_port: 0, msgh_id: id,
    }.encode(&mut pkt);
    pkt.extend_from_slice(&NDR_RECORD_X86_64);
    pkt.extend_from_slice(payload);
    finalize_mach_msg_size(&mut pkt);
    mig.handle_request_packet(task, &pkt)
}
fn mig_2809_entry_from_path(reg: &IoRegistry, mig: &IokitMigServer, task: &Arc<MachTaskContext>, path: &str) -> PortName {
    let main_pn = task.ipc.lock().insert_send_right(reg.root().into_service_port()).unwrap();
    let mut arg = Vec::new();
    push_mig_cstring(&mut arg, path);
    let reply = mig_call(mig, task, main_pn, 2809, &arg);
    let hdr = MachMsgHeaderWire::decode(&reply).expect("MIG 2909 header");
    assert!(hdr.msgh_id == 2909 && hdr.is_complex());
    MachPortDescriptorWire::decode(&reply[28..40]).expect("MIG 2909 port").name
}
fn mig_2879_get_property_bin(mig: &IokitMigServer, task: &Arc<MachTaskContext>, entry_pn: PortName, plane: &str, prop: &str) -> OsValue {
    let mut arg = Vec::new();
    push_mig_cstring(&mut arg, plane);
    push_mig_cstring(&mut arg, prop);
    arg.extend_from_slice(&0u32.to_le_bytes());
    let reply = mig_call(mig, task, entry_pn, 2879, &arg);
    let hdr = MachMsgHeaderWire::decode(&reply).unwrap();
    assert!(hdr.msgh_id == 2979 && hdr.is_complex());
    let ool = MachOolDescriptor64Wire::decode(&reply[28..44]).unwrap();
    decode_auto(&task.vm.lock().read_user_bytes(ool.address, ool.size as usize).unwrap()).unwrap()
}
fn entry_from_port(task: &Arc<MachTaskContext>, pn: PortName) -> Arc<RegistryEntry> {
    let port = task.ipc.lock().lookup_send(pn).expect("lookup send right");
    let KernelObject::IoService(ref k_svc) = *port.kobject() else { panic!("expected IoService") };
    k_svc.as_any().downcast_ref::<RegistryEntry>().unwrap().upgrade_self().unwrap()
}
fn os_val_to_u64_le(v: &OsValue) -> u64 {
    match v {
        OsValue::Number { value, .. } => *value,
        OsValue::Data(b) if b.len() >= 8 => u64::from_le_bytes(b[..8].try_into().unwrap()),
        OsValue::Data(b) if b.len() >= 4 => u32::from_le_bytes(b[..4].try_into().unwrap()) as u64,
        other => panic!("expected numeric/LE Data OsValue, got {other:?}"),
    }
}
fn skip_ws(s: &[u8], mut i: usize) -> usize { while i < s.len() && s[i].is_ascii_whitespace() { i += 1; } i }

fn parse_json_str(s: &[u8], start: usize) -> (String, usize) {
    let (mut i, mut out) = (skip_ws(s, start) + 1, Vec::new());
    while i < s.len() {
        if s[i] == b'\\' { out.push(s[i + 1]); i += 2; }
        else if s[i] == b'"' { return (String::from_utf8(out).unwrap(), i + 1); }
        else { out.push(s[i]); i += 1; }
    }
    panic!("unterminated JSON string");
}
fn skip_json_val(s: &[u8], start: usize) -> usize {
    let mut i = skip_ws(s, start);
    if s[i] == b'"' { return parse_json_str(s, i).1; }
    if matches!(s[i], b'{' | b'[') {
        let (open, close, mut depth) = (s[i], if s[i] == b'{' { b'}' } else { b']' }, 1usize);
        i += 1;
        while i < s.len() && depth > 0 {
            if s[i] == b'"' { i = parse_json_str(s, i).1; }
            else { if s[i] == open { depth += 1; } else if s[i] == close { depth -= 1; } i += 1; }
        }
        return i;
    }
    while i < s.len() && !s[i].is_ascii_whitespace() && !matches!(s[i], b',' | b'}' | b']') { i += 1; }
    i
}
fn find_json_obj_field(s: &[u8], obj_start: usize, target_key: &str) -> Option<usize> {
    let mut i = skip_ws(s, skip_ws(s, obj_start) + 1);
    while i < s.len() && s[i] != b'}' {
        let (k, after_k) = parse_json_str(s, i);
        let val_pos = skip_ws(s, skip_ws(s, after_k) + 1);
        if k == target_key { return Some(val_pos); }
        i = skip_ws(s, skip_json_val(s, val_pos));
        if i < s.len() && s[i] == b',' { i = skip_ws(s, i + 1); }
    }
    None
}
fn extract_overlay_prune_list(json: &str, profile: &str, dir_key: &str) -> Vec<String> {
    let b = json.as_bytes();
    let prof = find_json_obj_field(b, find_json_obj_field(b, 0, "prune_dirs").unwrap(), profile).unwrap();
    let (mut i, mut items) = (skip_ws(b, skip_ws(b, find_json_obj_field(b, prof, dir_key).unwrap()) + 1), Vec::new());
    while i < b.len() && b[i] != b']' {
        let (item, next_i) = parse_json_str(b, i);
        items.push(item);
        i = skip_ws(b, next_i);
        if i < b.len() && b[i] == b',' { i = skip_ws(b, i + 1); }
    }
    items
}
struct CountingImmutableSource { cid: u64, bytes: Vec<u8>, reads: AtomicU64 }
impl CountingImmutableSource {
    fn from_bytes(bytes: Vec<u8>) -> Arc<Self> { Arc::new(Self { cid: alloc_file_page_cache_id(), bytes, reads: AtomicU64::new(0) }) }
    fn new_patterned(total_pages: usize) -> Arc<Self> {
        let mut bytes = vec![0u8; total_pages * PAGE_SIZE];
        for p in 0..total_pages {
            let tag = format!("W14_P{:03}_SHARED!", p);
            bytes[p * PAGE_SIZE..p * PAGE_SIZE + tag.len()].copy_from_slice(tag.as_bytes());
        }
        Self::from_bytes(bytes)
    }
}
impl FilePageSource for CountingImmutableSource {
    fn cache_id(&self) -> u64 { self.cid }
    fn file_len(&self) -> u64 { self.bytes.len() as u64 }
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let off = file_offset as usize;
        if off >= self.bytes.len() || dst.is_empty() { return Ok(0); }
        let n = (self.bytes.len() - off).min(dst.len());
        dst[..n].copy_from_slice(&self.bytes[off..off + n]);
        Ok(n)
    }
}
fn build_signed_test_macho(code_pages: usize, ident: &str) -> Vec<u8> {
    let text_bytes = code_pages * PAGE_SIZE;
    let mut img = vec![0u8; text_bytes];
    for (off, val) in [(0, 0xFEED_FACFu32), (4, 0x0100_0007), (8, 3), (12, 2), (16, 3), (20, 112), (32, 0x19), (36, 72), (88, 5), (92, 5), (104, 0x8000_0028), (108, 24)] {
        img[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
    img[40..46].copy_from_slice(b"__TEXT");
    img[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    img[64..72].copy_from_slice(&(text_bytes as u64).to_le_bytes());
    img[80..88].copy_from_slice(&(text_bytes as u64).to_le_bytes());
    img[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    for p in 1..code_pages { img[p * PAGE_SIZE] = 0x90; img[p * PAGE_SIZE + 1] = (p as u8) ^ 0xA5; img[p * PAGE_SIZE + 16] = 0xC3; }
    img[128..132].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img[132..136].copy_from_slice(&16u32.to_le_bytes());
    img[136..140].copy_from_slice(&(text_bytes as u32).to_le_bytes());
    let prov = build_macho_cs_superblob(&img, ident, 12, CS_ADHOC, None, None);
    img[140..144].copy_from_slice(&(prov.len() as u32).to_le_bytes());
    img.extend_from_slice(&build_macho_cs_superblob(&img, ident, 12, CS_ADHOC, None, None));
    img
}

#[test]
fn test_m246_overlay_json_gui_launchdaemons_install_and_startup_disk_plists() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(repo_root.join("scripts/verify_macos26_gui.py").is_file());
    let overlay_json = std::fs::read_to_string(repo_root.join("rootfs_26/overlay.json")).unwrap();
    let gui_daemons = extract_overlay_prune_list(&overlay_json, "gui", "/System/Library/LaunchDaemons");
    for required in [
        "com.apple.xpc.smd.plist", "com.apple.system_installd.plist", "com.apple.installd.plist",
        "com.apple.SCHelper.plist", "com.apple.startupdiskhelper.plist", "com.apple.bootinstalld.plist",
    ] {
        assert!(gui_daemons.iter().any(|d| d == required), "missing {required} in rootfs_26 gui LaunchDaemons");
    }
}

#[test]
fn test_m246_overlay_json_iconservicesagent_only_in_launchagents_not_launchdaemons() {
    let overlay_json = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rootfs_26/overlay.json")).unwrap();
    let gui_daemons = extract_overlay_prune_list(&overlay_json, "gui", "/System/Library/LaunchDaemons");
    let gui_agents = extract_overlay_prune_list(&overlay_json, "gui", "/System/Library/LaunchAgents");
    let cli_daemons = extract_overlay_prune_list(&overlay_json, "cli", "/System/Library/LaunchDaemons");
    let agent_plist = "com.apple.iconservices.iconservicesagent.plist";

    assert_eq!(gui_agents.iter().filter(|p| p.as_str() == agent_plist).count(), 1);
    assert!(!gui_daemons.iter().any(|p| p == agent_plist) && !cli_daemons.iter().any(|p| p == agent_plist));
    assert!(gui_daemons.iter().any(|p| p == "com.apple.iconservices.iconservicesd.plist"));
}

#[test]
fn test_m246_declarative_safari_plist_valid_utf8_xml_recovery_information_intel() {
    let browser_xml = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rootfs_26/profiles/gui/Library/Preferences/com.apple.RecoveryBrowser.plist"),
    ).expect("read com.apple.RecoveryBrowser.plist as valid UTF-8");
    let trimmed = browser_xml.trim();
    assert!(trimmed.starts_with("<?xml") && trimmed.ends_with("</plist>"));
    assert!(browser_xml.contains("<plist") && browser_xml.contains("<dict>") && browser_xml.contains("RecoveryInformationIntel.html"));
}

#[test]
fn test_m247_iodtnvram_options_firmware_features_0xfddff576_and_secure_boot_policy() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1401);
    let nvram_entry = register_iodtnvram_service(&reg, None);
    assert!(nvram_entry.conforms_to("IODTNVRAM") && nvram_entry.conforms_to("IONVRAMController"));

    let opt_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/options");
    let fw_key = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:FirmwareFeatures";
    let fw_val = nvram_entry.lookup_service_property("4d1ede05-38c7-4a6a-9cc6-4bcca8b38c14:FirmwareFeatures").unwrap();
    let wire_fw = mig_2879_get_property_bin(&mig, &proc.task, opt_pn, "IODeviceTree", fw_key);
    assert_eq!(os_val_to_u64_le(&fw_val) as u32, 0xFDDF_F576);
    assert_eq!(os_val_to_u64_le(&wire_fw) as u32, 0xFDDF_F576);
    assert_eq!(os_val_to_u64_le(&nvram_entry.lookup_service_property("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:FirmwareFeaturesMask").unwrap()) as u32, 0xFFFF_FFF3);
    assert_eq!(os_val_to_u64_le(&nvram_entry.lookup_service_property("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ExtendedFirmwareFeatures").unwrap()), 0x0000_0000_FDDF_F576);

    match mig_2879_get_property_bin(&mig, &proc.task, opt_pn, "IODeviceTree", "94B73556-2197-4702-82A8-3E1337DAFBFB:AppleSecureBootPolicy") {
        OsValue::Data(ref b) => assert!(!b.is_empty()),
        other => panic!("expected OsValue::Data for AppleSecureBootPolicy, got {other:?}"),
    }
}

#[test]
fn test_m247_iodevicetree_platform_expert_rom_and_efi_for_install_assistant() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1402);
    let root_ent = entry_from_port(&proc.task, mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/"));
    assert!(root_ent.conforms_to("IOPlatformExpertDevice"));
    let root_props = root_ent.snapshot_properties();
    for key in ["model", "board-id", "compatible"] { assert!(root_props.get(key).is_some(), "missing {key}"); }
    let rom_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/rom@0");
    match mig_2879_get_property_bin(&mig, &proc.task, rom_pn, "IODeviceTree", "firmware-features") {
        OsValue::Number { value, bit_width } => assert!(bit_width == 64 && (value & 0xFFFF_FFFF) == 0xFDDF_F576),
        other => panic!("expected 64-bit CFNumber firmware-features, got {other:?}"),
    }
    let efi_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/efi");
    assert_eq!(entry_from_port(&proc.task, efi_pn).snapshot_properties().get("firmware-vendor"), Some(&OsValue::Data(b"A\0p\0p\0l\0e\0\0\0".to_vec())));
}

#[test]
fn test_m247_iostorage_disk0s2_apple_hfs_and_disk3s1_apfs_volume_properties() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1403);
    register_iostorage_hierarchy(&reg, 2_147_483_648);

    let mut media_match = PropMap::new();
    media_match.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let iter = reg.find_matching_services(&media_match.into_os_value());
    let (mut disk0s2_opt, mut disk3s1_opt) = (None, None);
    while let Some(ent) = iter.next() {
        match ent.snapshot_properties().get("BSD Name").and_then(|v| v.as_str()) {
            Some("disk0s2") => disk0s2_opt = Some(ent),
            Some("disk3s1") => disk3s1_opt = Some(ent),
            _ => {}
        }
    }

    let d0_props = disk0s2_opt.expect("disk0s2 IOMedia").snapshot_properties();
    let d0_content = d0_props.get("Content").and_then(|v| v.as_str()).unwrap_or("");
    assert!(matches!(d0_content, UUID_STR_HFS_PLUS | "Apple_HFS"), "unexpected disk0s2 Content={d0_content:?}");
    assert_eq!((d0_props.get("Leaf"), d0_props.get("Whole")), (Some(&OsValue::Bool(true)), Some(&OsValue::Bool(false))));

    let disk3s1 = disk3s1_opt.expect("disk3s1 AppleAPFSVolume");
    assert!(disk3s1.conforms_to("AppleAPFSVolume") && disk3s1.conforms_to("IOMedia"));
    let d3_props = disk3s1.snapshot_properties();
    assert_eq!(d3_props.get("VolGroupUUID").and_then(|v| v.as_str()).map(str::len), Some(36));
    assert_eq!(d3_props.get("Role"), Some(&OsValue::Array(vec![OsValue::string("Data")])));
    assert_eq!(d3_props.get("IOLocation"), Some(&OsValue::string("1")));

    let d3_pn = proc.task.ipc.lock().insert_send_right(disk3s1.into_service_port()).unwrap();
    let mut loc_arg = Vec::new();
    push_mig_cstring(&mut loc_arg, "IOService");
    let reply = mig_call(&mig, &proc.task, d3_pn, 2854, &loc_arg);
    assert!(i32::from_le_bytes(reply[32..36].try_into().unwrap()) == 0 && &reply[44..46] == b"1\0");
}

#[test]
fn test_m248_pte_borrowed_ro_cross_process_zero_copy_sharing_across_2mib_boundary() {
    let total_pages = 530usize; // > 512 pages: indices 510..516 cross 2 MiB boundary at index 512!
    let raw_src = CountingImmutableSource::new_patterned(total_pages);
    let src: Arc<dyn FilePageSource> = raw_src.clone();
    let (map_len, b1, b2) = (total_pages * PAGE_SIZE, 0x0000_0003_0000_0000u64, 0x0000_0003_4000_0000u64);

    let (mut vm1, mut vm2) = (TaskVmSpace::new(false), TaskVmSpace::new(false));
    vm1.set_eager_cached_prefault(true);
    vm2.set_eager_cached_prefault(true);
    assert_eq!(vm1.map_mmap_file_lazy(b1, true, map_len, VmProt::RX, Arc::clone(&src), 0, map_len as u64).unwrap(), b1);
    assert_eq!(vm2.map_mmap_file_lazy(b2, true, map_len, VmProt::RO, Arc::clone(&src), 0, map_len as u64).unwrap(), b2);

    assert_eq!(&vm1.read_user_bytes(b1 + 510 * (PAGE_SIZE as u64), 16).unwrap(), b"W14_P510_SHARED!");
    assert_eq!(&vm2.read_user_bytes(b2 + 510 * (PAGE_SIZE as u64), 16).unwrap(), b"W14_P510_SHARED!");
    assert_eq!(raw_src.reads.load(Ordering::SeqCst), 1);
    assert_eq!((vm1.resident_btree_entry_count(), vm2.resident_btree_entry_count()), (0, 0));

    for idx in 510..516usize {
        let (off, tag) = ((idx * PAGE_SIZE) as u64, format!("W14_P{:03}_SHARED!", idx));
        assert_eq!(vm1.read_user_bytes(b1 + off, 16).unwrap(), tag.as_bytes());
        assert_eq!(vm2.read_user_bytes(b2 + off, 16).unwrap(), tag.as_bytes());
        assert_eq!(vm1.translate_borrowed_ro_vaddr(b1 + off).unwrap(), vm2.translate_borrowed_ro_vaddr(b2 + off).unwrap());
    }
    invalidate_global_page_cache_file(raw_src.cid);
}

#[test]
fn test_m248_pte_borrowed_ro_4level_pmap_and_cow_split_across_2mib_boundary_510_to_516() {
    assert_eq!(PTE_BORROWED_RO, 0x200);
    with_host_frame_arena(128, || {
        let mut shared_frames: Vec<PhysFrame> = (0..6).map(|_| alloc_frame().unwrap()).collect();
        let pas: Vec<u64> = shared_frames.iter().map(|f| f.phys_addr()).collect();
        let cow_priv = alloc_frame().unwrap();
        let (base_2m, span_va) = (0x0000_0001_0000_0000u64, 0x0000_0001_0000_0000u64 + 510 * (PAGE_SIZE as u64));
        {
            let (pmap1, pmap2) = (UserPmap::new().unwrap(), UserPmap::new().unwrap());
            assert_eq!(pmap1.map_4k_borrowed_ro_slice(span_va, &pas, PagePerms::USER_RX).unwrap(), 6);
            assert_eq!(pmap2.map_4k_borrowed_ro_slice(span_va, &pas, PagePerms::USER_RO).unwrap(), 6);
            assert_eq!(pmap2.pt_frame_count(), 4);
            let boundary_va = base_2m + 512 * (PAGE_SIZE as u64);
            assert_eq!(pmap2.set_perms_4k(boundary_va, PagePerms::USER_RW), Err(HalError::WxViolation));

            pmap2.map_4k(boundary_va, cow_priv.phys_addr(), PagePerms::USER_RW).unwrap();
            assert_eq!((pmap2.translate_borrowed_ro_4k(boundary_va), pmap2.translate(boundary_va)), (None, Some(cow_priv.phys_addr())));
            assert_eq!(pmap1.translate_borrowed_ro_4k(boundary_va), Some(pas[2]));
            for (slot, idx) in [(0, 510usize), (1, 511), (3, 513), (4, 514), (5, 515)] {
                assert_eq!(pmap2.translate_borrowed_ro_4k(base_2m + (idx * PAGE_SIZE) as u64), Some(pas[slot]));
            }
        }
        dealloc_frame(cow_priv);
        dealloc_frames_batch(&mut shared_frames);
        assert_eq!(allocated_frame_count(), 0);
    });

    let total_pages = 530usize;
    let raw_src = CountingImmutableSource::new_patterned(total_pages);
    let src: Arc<dyn FilePageSource> = raw_src.clone();
    let (map_len, b1, b2) = (total_pages * PAGE_SIZE, 0x0000_0003_8000_0000u64, 0x0000_0003_C000_0000u64);

    let (mut vm1, mut vm2) = (TaskVmSpace::new(false), TaskVmSpace::new(false));
    vm1.set_eager_cached_prefault(true);
    vm2.set_eager_cached_prefault(true);
    vm1.map_mmap_file_lazy(b1, true, map_len, VmProt::RO, Arc::clone(&src), 0, map_len as u64).unwrap();
    vm2.map_mmap_file_lazy(b2, true, map_len, VmProt::RO, Arc::clone(&src), 0, map_len as u64).unwrap();
    let _ = vm1.read_user_bytes(b1 + 510 * (PAGE_SIZE as u64), 16).unwrap();
    let _ = vm2.read_user_bytes(b2 + 510 * (PAGE_SIZE as u64), 16).unwrap();
    let borrowed_before = vm2.borrowed_ro_page_count();

    vm2.mprotect_region(b2 + 510 * (PAGE_SIZE as u64), 6 * PAGE_SIZE, VmProt::RW).unwrap();
    assert_eq!(vm2.resident_btree_entry_count(), 0);
    let cow_va = b2 + 512 * (PAGE_SIZE as u64);
    vm2.write_user_bytes(cow_va, b"W14_P512_COW_RW!").unwrap();
    assert_eq!((vm2.cow_faults_resolved, vm2.resident_btree_entry_count(), vm2.borrowed_ro_page_count()), (1, 1, borrowed_before - 1));
    assert!(vm2.translate_borrowed_ro_vaddr(cow_va).is_none());
    for idx in [510usize, 511, 513, 514, 515] {
        let off = (idx * PAGE_SIZE) as u64;
        assert_eq!(vm1.translate_borrowed_ro_vaddr(b1 + off), vm2.translate_borrowed_ro_vaddr(b2 + off));
    }
    assert_eq!(&vm2.read_user_bytes(cow_va, 16).unwrap(), b"W14_P512_COW_RW!");
    assert_eq!(&vm1.read_user_bytes(b1 + 512 * (PAGE_SIZE as u64), 16).unwrap(), b"W14_P512_SHARED!");
    invalidate_global_page_cache_file(raw_src.cid);
}

#[test]
fn test_m249_verified_code_page_source_unified_page_cache_read_consistency() {
    let macho = build_signed_test_macho(3, "com.apple.InstallAssistant.w14.unified");
    let count_src = CountingImmutableSource::from_bytes(macho.clone());
    let raw_src: Arc<dyn FilePageSource> = count_src.clone();

    let mut warm_pread = vec![0u8; macho.len()];
    assert_eq!(cached_streaming_read_at(&raw_src, 0, &mut warm_pread).unwrap(), macho.len());
    assert_eq!(warm_file_page_cache_range(&raw_src, 0, 3, false), 3);

    let cs = MachOCodeSignature::verify_page0_and_extract(&raw_src, true).expect("valid Page 0 CS");
    let reads_before_full_verify = count_src.reads.load(Ordering::SeqCst);
    assert_eq!(cs.verify_all_source_pages(&raw_src).unwrap(), 3);
    assert_eq!(count_src.reads.load(Ordering::SeqCst), reads_before_full_verify, "verify_all_source_pages must reuse cache");

    let verified_src = MachOCodeSignature::wrap_verified_source(Arc::clone(&raw_src), &cs);
    assert_eq!(verified_src.cache_id(), raw_src.cache_id());

    let (mut vm_ver, mut vm_raw) = (TaskVmSpace::new(false), TaskVmSpace::new(false));
    vm_ver.set_eager_cached_prefault(true);
    vm_raw.set_eager_cached_prefault(true);
    let va_ver = vm_ver.map_mmap_file_lazy(0, false, 3 * PAGE_SIZE, VmProt::RX, Arc::clone(&verified_src), 0, (3 * PAGE_SIZE) as u64).unwrap();
    let va_raw = vm_raw.map_mmap_file_lazy(0, false, 3 * PAGE_SIZE, VmProt::RO, Arc::clone(&raw_src), 0, (3 * PAGE_SIZE) as u64).unwrap();

    for p in 0..3usize {
        let (off, mut pread_buf) = (p * PAGE_SIZE, vec![0u8; PAGE_SIZE]);
        assert_eq!(cached_streaming_read_at(&verified_src, off as u64, &mut pread_buf).unwrap(), PAGE_SIZE);
        assert_eq!(&pread_buf[..], &macho[off..off + PAGE_SIZE]);
        assert_eq!(vm_ver.read_user_bytes(va_ver + off as u64, PAGE_SIZE).unwrap(), pread_buf);
        assert_eq!(vm_raw.read_user_bytes(va_raw + off as u64, PAGE_SIZE).unwrap(), pread_buf);
        assert_eq!(vm_ver.translate_borrowed_ro_vaddr(va_ver + off as u64), vm_raw.translate_borrowed_ro_vaddr(va_raw + off as u64));
    }
    assert_eq!(count_src.reads.load(Ordering::SeqCst), reads_before_full_verify);
    invalidate_global_page_cache_file(raw_src.cache_id());
}

#[test]
fn test_m249_verified_code_page_source_tampered_byte_eacces_rejection() {
    let mut tampered = build_signed_test_macho(2, "com.apple.StartupDisk.w14.tamper");
    tampered[PAGE_SIZE + 0x10] ^= 0xFF;

    let (_reg, _mig, vfs, router, proc) = new_test_env(1410);
    let bad_path = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk";
    vfs.insert_file_with_mode(bad_path, 0o100755, tampered).unwrap();
    let raw_src = vfs.open_file_page_source(bad_path).unwrap();

    assert_eq!(warm_file_page_cache_range(&raw_src, 0, 2, false), 2);
    let cs = MachOCodeSignature::verify_page0_and_extract(&raw_src, true).expect("Page 0 intact");
    let verified_src = MachOCodeSignature::wrap_verified_source(Arc::clone(&raw_src), &cs);
    assert_ne!(verified_src.cache_id(), raw_src.cache_id());

    let mut probe = [0u8; PAGE_SIZE];
    assert_eq!(verified_src.read_at(0, &mut probe).unwrap(), PAGE_SIZE);
    assert_eq!(verified_src.read_at(PAGE_SIZE as u64, &mut probe), Err(KernReturn::ProtectionFailure));
    assert_eq!(Errno::from_kern_return(KernReturn::ProtectionFailure), Errno::Eacces);

    let mapped_va = proc.task.vm.lock()
        .map_mmap_file_lazy(0, false, 2 * PAGE_SIZE, VmProt::RO, Arc::clone(&verified_src), 0, (2 * PAGE_SIZE) as u64)
        .unwrap();

    let mut st = SyscallStats::default();
    let scratch_va = vm_alloc(&proc, 4096);
    write_user_cstr(&proc, scratch_va, "/private/var/root/w14_cs_sink.bin");
    let sink_fd = call_ok(&router, &proc, bsd(SYS_OPEN, scratch_va, DARWIN_O_CREAT_RDWR_TRUNC, 0o600, 0, 0, 0), &mut st) as u64;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, sink_fd, mapped_va, 64, 0, 0, 0), &mut st), 64);
    assert_eq!(call_err(&router, &proc, bsd(SYS_WRITE, sink_fd, mapped_va + (PAGE_SIZE as u64), 64, 0, 0, 0), &mut st), Errno::Eacces.code());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, sink_fd, 0, 0, 0, 0, 0), &mut st), 0);
    invalidate_global_page_cache_file(raw_src.cache_id());
}

#[test]
fn test_m250_dylib_cache_immutable_paths_and_sysctl_proc_translated_parity() {
    let install_assistant = "/Install macOS Sequoia.app/Contents/MacOS/InstallAssistant";
    let install_fw = "/Install macOS Sequoia.app/Contents/Frameworks/OSInstallerSetup.framework/Versions/A/OSInstallerSetup";
    let startup_disk = "/System/Applications/Utilities/Startup Disk.app/Contents/MacOS/Startup Disk";
    for path in [install_assistant, install_fw, startup_disk] { assert!(is_cacheable_immutable_hfs_path(path)); }
    for mutable_path in ["/System/Volumes/Data/private/var/db/install.log", "/private/var/root/mutable.plist"] {
        assert!(!is_cacheable_immutable_hfs_path(mutable_path));
    }

    let vol_key = 0x5731_345F_4846_53usize;
    insert_cached_hfs_stat(vol_key, install_assistant, VfsStatInfo { mode: 0o100755, ino: 0x14_0250, size: 196_608, mtime_sec: 1_735_000_000, mtime_nsec: 0 });
    assert_eq!(lookup_cached_hfs_stat(vol_key, install_assistant).map(|s| s.ino), Some(0x14_0250));
    let missing_plug = "/Install macOS Sequoia.app/Contents/PlugIns/NonExistent.bundle";
    insert_cached_hfs_negative_path(vol_key, missing_plug);
    assert!(is_cached_hfs_negative_path(vol_key, missing_plug));
    invalidate_cached_hfs_path(install_assistant);
    invalidate_cached_hfs_path(missing_plug);
    assert!(lookup_cached_hfs_stat(vol_key, install_assistant).is_none() && !is_cached_hfs_negative_path(vol_key, missing_plug));

    let (_reg, _mig, _vfs, router, proc) = new_test_env(1411);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 4096);
    let key = "sysctl.proc_translated";
    write_user_cstr(&proc, sc, key);
    vm_write(&proc, sc + 0x100, &4u64.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTLBYNAME, sc, key.len() as u64, sc + 0x140, sc + 0x100, 0, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(vm_read(&proc, sc + 0x140, 4).try_into().unwrap()), 0);

    let mut n2o = [0u8; 8];
    n2o[4..8].copy_from_slice(&3i32.to_le_bytes());
    vm_write(&proc, sc + 0x200, &n2o);
    vm_write(&proc, sc + 0x240, &64u64.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTL, sc + 0x200, 2, sc + 0x280, sc + 0x240, sc, key.len() as u64), &mut st), 0);
    assert_eq!(u64::from_le_bytes(vm_read(&proc, sc + 0x240, 8).try_into().unwrap()), 8);
}
