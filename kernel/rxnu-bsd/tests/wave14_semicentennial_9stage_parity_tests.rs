#![forbid(unsafe_code)]

//! Wave 14 (`Phase L`, `M246 -> M250`, `v49.0.0` Semicentennial GA) External Integration Tests
//! (Part 1: `rootfs_26/overlay.json`, `IODeviceTree:/options` `0xFDDF_F576`, and `IOStorageFamily`
//! `disk0s2` / `disk3s1`).

extern crate alloc;

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use std::path::Path;

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_bsd::nvram::register_iodtnvram_service;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::XnuSyscallRouter;
use rxnu_bsd::vfs::disk_consts::UUID_STR_HFS_PLUS;
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

type TestEnv = (Arc<IoRegistry>, Arc<IokitMigServer>, Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>);
fn new_test_env(pid: u32) -> TestEnv {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(true);
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    (reg, mig, vfs, router, proc)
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
