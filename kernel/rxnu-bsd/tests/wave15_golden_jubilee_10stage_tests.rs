//! Wave 15 (`Phase LI`, `M251 -> M255`, `v50.0.0` Golden Jubilee GA) External Integration Tests:
//! `v40.0.0` `kern.version`/`txm_domain_guard_v40`, `proc_translated`/`imgsrcinfo`, `disk3s1`, `IODTNVRAM`,
//! `127.0.0.1:18080` HTTP, `fionread_bytes`/`poll_fd_readiness`, `EVFILT_MACHPORT` Port-Set `EV_ONESHOT`,
//! `EVFILT_WORKLOOP`/`EVFILT_TIMER`, Clutch `CLUTCH_BAND_UI`, `register_task`, 10-stage `IoSurfaceRoot`, & `rootfs_26/`.
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use std::{path::Path, sync::Mutex};
use rio_kit::{CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant, SizeSpec, TaskCredentials, UserClient};
use rxnu_bsd::{csr_maplink_consts::CSR_ALLOW_UNTRUSTED_KEXTS, errno::Errno, kqueue::*, nvram::*, nvram_consts::*, proc::BsdProcess};
use rxnu_bsd::sched::{qos_clutch::*, qos_clutch_consts::*, ulock_consts::*, ulock_turnstile::set_thread_qos_and_base_priority};
use rxnu_bsd::syscall::{consts::*, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::txm_domain_guard_v40::{RXNU_V40_MILESTONE_COUNT, RXNU_V40_RELEASE_VERSION, RXNU_V40_VTD_DOMAIN_COUNT, RXNU_V40_XNU_BSD_SYSCALL_COUNT};
use rxnu_bsd::vfs::{disk_dev::register_iostorage_hierarchy, RamFs};
use rxnu_hal::{arch::*, executor::KernelExecutor};
use rxnu_mach::{kmsg::copyin_mach_message_from_task, vm::{MachTaskContext, VmProt}, wire::*, IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::{client_wire::*, cleanup_iosurface_va_cache_for_pid, iosurface_va_cache_count_for_pid, IokitMigServer, MIG_IOKIT_ITERATOR_NEXT, MIG_IOKIT_SERVICE_CLOSE, MIG_MACH_PORT_DEALLOCATE};
use rxnu_net::SockAddrIn;
use rxnu_osserialize::{decode_auto, encode_binary, OsValue, PropMap};

const SOL_SOCKET_DARWIN: u64 = 0xFFFF;
const SO_REUSEPORT_DARWIN: u64 = 0x0200;

fn frame_cls(cls: u8, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame { raw_rax: encode_xnu_syscall(cls, num), arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5, user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202, rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0 }
}
fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame { frame_cls(SYSCALL_CLASS_UNIX, num, a0, a1, a2, a3, a4, a5) }
fn mach(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame { frame_cls(SYSCALL_CLASS_MACH, num, a0, a1, a2, a3, a4, a5) }
fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 { let SyscallAction::ReturnToUser(v) = r.dispatch(p, &f, st) else { panic!("expected ReturnToUser") }; v }
fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 { let SyscallAction::ReturnBsdError(c) = r.dispatch(p, &f, st) else { panic!("expected ReturnBsdError") }; c }
type TestEnv = (Arc<IoRegistry>, Arc<IokitMigServer>, Arc<RamFs>, Arc<XnuSyscallRouter>, Arc<BsdProcess>);
fn new_test_env(pid: u32, native: bool) -> TestEnv {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let (vfs, router) = (RamFs::new(true), XnuSyscallRouter::new(Arc::clone(&mig)));
    let proc = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs), false);
    proc.task.set_single_user_null_bootstrap(native);
    (reg, mig, vfs, router, proc)
}
fn vm_alloc(proc: &BsdProcess, size: usize) -> u64 { proc.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, size, 0, VmProt::RW).unwrap() }
fn vm_write(proc: &BsdProcess, va: u64, data: &[u8]) { proc.task.vm.lock().write_user_bytes(va, data).unwrap(); }
fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> { proc.task.vm.lock().read_user_bytes(va, len).unwrap() }
fn write_user_cstr(proc: &BsdProcess, va: u64, s: &str) { let mut b = s.as_bytes().to_vec(); b.push(0); vm_write(proc, va, &b); }
fn sysctlbyname_raw(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, name: &str) -> Vec<u8> {
    write_user_cstr(p, sc, name);
    vm_write(p, sc + 0x100, &512u64.to_le_bytes());
    assert_eq!(call_ok(r, p, bsd(SYS_SYSCTLBYNAME, sc, name.len() as u64, sc + 0x200, sc + 0x100, 0, 0), st), 0);
    let n = u64::from_le_bytes(vm_read(p, sc + 0x100, 8).try_into().unwrap()) as usize;
    if n == 0 { Vec::new() } else { vm_read(p, sc + 0x200, n) }
}
fn push_mig_cstring(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&((s.len() + 1) as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.resize((buf.len() + 4) & !3, 0);
}
fn mig_call(mig: &IokitMigServer, task: &Arc<MachTaskContext>, remote: PortName, id: i32, payload: &[u8]) -> Vec<u8> {
    let reply_pn = task.ipc.lock().allocate_receive_port();
    let mut pkt = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire { msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE), msgh_size: 0, msgh_remote_port: remote, msgh_local_port: reply_pn, msgh_voucher_port: 0, msgh_id: id }.encode(&mut pkt);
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
    assert!(MachMsgHeaderWire::decode(&reply).is_ok_and(|h| h.msgh_id == 2909 && h.is_complex()));
    MachPortDescriptorWire::decode(&reply[28..40]).expect("MIG 2909 port").name
}
fn mig_2879_get_property_bin(mig: &IokitMigServer, task: &Arc<MachTaskContext>, entry_pn: PortName, plane: &str, prop: &str) -> OsValue {
    let mut arg = Vec::new();
    push_mig_cstring(&mut arg, plane);
    push_mig_cstring(&mut arg, prop);
    arg.extend_from_slice(&0u32.to_le_bytes());
    let reply = mig_call(mig, task, entry_pn, 2879, &arg);
    assert!(MachMsgHeaderWire::decode(&reply).is_ok_and(|h| h.msgh_id == 2979 && h.is_complex()));
    let ool = MachOolDescriptor64Wire::decode(&reply[28..44]).unwrap();
    decode_auto(&task.vm.lock().read_user_bytes(ool.address, ool.size as usize).unwrap()).unwrap()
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
            if s[i] == b'"' { i = parse_json_str(s, i).1; } else { if s[i] == open { depth += 1; } else if s[i] == close { depth -= 1; } i += 1; }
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
const fn ios_spec(selector: u32) -> MethodSpec { MethodSpec { selector, scalar_in: CountSpec::Any, struct_in: SizeSpec::Any, scalar_out: CountSpec::Any, struct_out: SizeSpec::Any, allow_async: false } }
static W15_IOS_METHODS: [MethodSpec; 6] = [ios_spec(0), ios_spec(1), ios_spec(4), ios_spec(13), ios_spec(34), ios_spec(35)];
struct W15IoSurfaceSvc { released: Arc<Mutex<Vec<u64>>> }
struct W15IoSurfaceUc { released: Arc<Mutex<Vec<u64>>> }
impl ServiceInstance for W15IoSurfaceSvc {
    fn class_name(&self) -> &'static str { "IOSurfaceRoot" }
    fn new_user_client(&self, _: &TaskCredentials, _: u32, _: Option<&OsValue>) -> Result<Arc<dyn UserClient>, KernReturn> { Ok(Arc::new(W15IoSurfaceUc { released: Arc::clone(&self.released) })) }
}
impl W15IoSurfaceUc {
    fn emit_cd(sid: u32, out: &mut Vec<u8>) { let mut buf = vec![0u8; 0xE8]; buf[0x18..0x1C].copy_from_slice(&sid.to_le_bytes()); buf[0x20..0x28].copy_from_slice(&8192u64.to_le_bytes()); out.extend_from_slice(&buf); }
}
impl UserClient for W15IoSurfaceUc {
    fn client_class_name(&self) -> &'static str { "IOSurfaceRootUserClient" }
    fn method_table(&self) -> &'static [MethodSpec] { &W15_IOS_METHODS }
    fn call_sync(&self, sel: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let arg0 = args.scalars_in.first().copied().unwrap_or(0);
        match sel {
            0 => { Self::emit_cd(arg0.max(1) as u32, args.struct_out); Ok(()) }
            1 => Ok(()),
            4 if (arg0 as u32) != 0 => { Self::emit_cd(arg0 as u32, args.struct_out); Ok(()) }
            13 | 35 if (arg0 & 0xFFFF_FFFF) != 0 => { args.scalars_out.push((if sel == 35 { 0x494F_5335_0000_0000u64 } else { 0x494F_5331_0000_0000u64 }) | (arg0 & 0xFFFF_FFFF)); Ok(()) }
            34 if matches!(arg0 & 0xFFFF_FFFF_0000_0000, 0x494F_5335_0000_0000 | 0x494F_5331_0000_0000) => { Self::emit_cd((arg0 & 0xFFFF_FFFF) as u32, args.struct_out); Ok(()) }
            4 | 34 => Err(KernReturn::IoNotFound),
            13 | 35 => Err(KernReturn::IoBadArgument),
            _ => Err(KernReturn::IoUnsupported),
        }
    }
    fn client_memory_for_type(&self, mem_ty: u32, _: u32) -> Result<SharedMemGrant, KernReturn> {
        let sid = (mem_ty & 0x3FFF_FFFF) as u64;
        if sid == 0 { return Err(KernReturn::IoNotFound); }
        let base = 0xB500_0000u64 + (sid << 16);
        let frames = if (mem_ty & 0x8000_0000) != 0 { vec![base + 0x2000] } else if (mem_ty & 0x4000_0000) != 0 { vec![base + 0x3000] } else { vec![base, base + 0x1000] };
        Ok(SharedMemGrant::new(frames, true))
    }
    fn release_mach_port_token(&self, token: u64) { self.released.lock().unwrap().push(token); }
}

#[test]
fn test_w15_01_v40_quadragesimal_abi_and_sysctl_kern_version_invariant() {
    assert_eq!((RXNU_V40_RELEASE_VERSION, RXNU_V40_MILESTONE_COUNT, RXNU_V40_VTD_DOMAIN_COUNT, RXNU_V40_XNU_BSD_SYSCALL_COUNT), ("v40.0.0", 205, 41, 455));
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1501, true);
    let (mut st, sc) = (SyscallStats::default(), vm_alloc(&proc, 4096));
    let expected_ver = b"Darwin Kernel Version 24.2.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0";
    assert_eq!(sysctlbyname_raw(&router, &proc, &mut st, sc, "kern.version").as_slice(), &expected_ver[..]);
    vm_write(&proc, sc + 0x500, &[1, 0, 0, 0, 4, 0, 0, 0]);
    vm_write(&proc, sc + 0x520, &256u64.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTL, sc + 0x500, 2, sc + 0x600, sc + 0x520, 0, 0), &mut st), 0);
    let mib_len = u64::from_le_bytes(vm_read(&proc, sc + 0x520, 8).try_into().unwrap()) as usize;
    assert_eq!(vm_read(&proc, sc + 0x600, mib_len).as_slice(), &expected_ver[..]);
    let txm_raw = sysctlbyname_raw(&router, &proc, &mut st, sc, "kern.txm_domain_guard_v40_summary");
    let txm_str = core::str::from_utf8(&txm_raw[..txm_raw.len().saturating_sub(1)]).unwrap();
    assert!(txm_str.starts_with("release=v40.0.0 milestones=205 ") && txm_str.contains("vtd_domains=41 xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_w15_02_sysctl_proc_translated_native_x86_64_and_kern_imgsrcinfo_recoveryos_parity() {
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1502, true);
    let (mut st, sc) = (SyscallStats::default(), vm_alloc(&proc, 4096));
    assert_eq!(i32::from_le_bytes(sysctlbyname_raw(&router, &proc, &mut st, sc, "sysctl.proc_translated").try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(sysctlbyname_raw(&router, &proc, &mut st, sc, "sysctl.proc_native").try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(sysctlbyname_raw(&router, &proc, &mut st, sc, "sysctl.proc_cputype").try_into().unwrap()), 0x0100_0007);
    vm_write(&proc, sc + 0x500, &[0, 0, 0, 0, 3, 0, 0, 0]);
    write_user_cstr(&proc, sc + 0x540, "kern.imgsrcinfo");
    vm_write(&proc, sc + 0x580, &64u64.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTL, sc + 0x500, 2, sc + 0x600, sc + 0x580, sc + 0x540, 15), &mut st), 0);
    assert_eq!(u64::from_le_bytes(vm_read(&proc, sc + 0x580, 8).try_into().unwrap()), 8);
    let oid_raw = vm_read(&proc, sc + 0x600, 8);
    assert_eq!((i32::from_le_bytes(oid_raw[0..4].try_into().unwrap()), i32::from_le_bytes(oid_raw[4..8].try_into().unwrap())), (1, 289));
    assert!(sysctlbyname_raw(&router, &proc, &mut st, sc, "kern.imgsrcinfo").iter().all(|&b| b == 0));
}

#[test]
fn test_w15_03_disk3s1_apfs_volume_role_data_volbootable_false_iolocation_and_iomedia_icon() {
    let (reg, mig, _vfs, _router, proc) = new_test_env(1503, true);
    register_iostorage_hierarchy(&reg, 2_147_483_648);
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("AppleAPFSVolume"));
    let iter = reg.find_matching_services(&match_map.into_os_value());
    let mut disk3s1_opt: Option<Arc<RegistryEntry>> = None;
    while let Some(ent) = iter.next() {
        if ent.snapshot_properties().get("BSD Name").and_then(|v| v.as_str()) == Some("disk3s1") { disk3s1_opt = Some(ent); break; }
    }
    let disk3s1 = disk3s1_opt.expect("disk3s1 AppleAPFSVolume");
    assert!(disk3s1.conforms_to("AppleAPFSVolume") && disk3s1.conforms_to("IOMedia"));
    let props = disk3s1.snapshot_properties();
    assert_eq!(props.get("Role"), Some(&OsValue::Array(vec![OsValue::string("Data")])));
    assert_eq!((props.get("VolBootable"), props.get("IOLocation")), (Some(&OsValue::Bool(false)), Some(&OsValue::string("1"))));
    assert_eq!(props.get("VolGroupUUID").and_then(|v| v.as_str()).map(str::len), Some(36));
    let Some(OsValue::Dict(icon_entries)) = props.get("IOMediaIcon") else { panic!("missing IOMediaIcon Dict") };
    assert!(icon_entries.iter().any(|(k, v)| k == "CFBundleIdentifier" && v.as_str() == Some("com.apple.iokit.IOStorageFamily")));
    assert!(icon_entries.iter().any(|(k, v)| k == "IOBundleResourceFile" && v.as_str() == Some("Internal.icns")));
    let d3_pn = proc.task.ipc.lock().insert_send_right(disk3s1.into_service_port()).unwrap();
    assert_eq!(mig_2879_get_property_bin(&mig, &proc.task, d3_pn, "IOService", "Role"), OsValue::Array(vec![OsValue::string("Data")]));
    assert_eq!(mig_2879_get_property_bin(&mig, &proc.task, d3_pn, "IOService", "VolBootable"), OsValue::Bool(false));
    let mut loc_arg = Vec::new();
    push_mig_cstring(&mut loc_arg, "IOService");
    let loc_rep = mig_call(&mig, &proc.task, d3_pn, 2854, &loc_arg);
    assert!(i32::from_le_bytes(loc_rep[32..36].try_into().unwrap()) == 0 && &loc_rep[44..46] == b"1\0");
}

#[test]
fn test_w15_04_iodtnvram_options_csr_active_config_boot_args_and_efi_boot_device_roundtrip() {
    let (reg, mig, _vfs, router, proc) = new_test_env(1504, true);
    let nvram_entry = register_iodtnvram_service(&reg, None);
    let opt_pn = mig_2809_entry_from_path(&reg, &mig, &proc.task, "IODeviceTree:/options");
    assert_ne!(opt_pn, PortName::NULL);
    let orig_csr = get_kernel_nvram_u32_le("csr-active-config").expect("seeded csr-active-config");
    let (orig_boot, orig_efi) = (get_kernel_nvram_string("boot-args").expect("seeded boot-args"), nvram_entry.lookup_service_property("efi-boot-device"));
    assert_eq!(nvram_csr_config_mirror(), orig_csr);
    let root_creds = TaskCredentials { pid: 1504, uid: 0, is_root: true };
    let (new_csr, new_boot) = (orig_csr ^ CSR_ALLOW_UNTRUSTED_KEXTS, "dyld_flags=0x00000008 -v rxnu_w15_jubilee=1");
    let efi_xml = "<array><dict><key>IOMatch</key><dict><key>IOProviderClass</key><string>IOMedia</string></dict></dict></array>";
    let mut upd = PropMap::new();
    upd.insert("csr-active-config", OsValue::Data(new_csr.to_le_bytes().to_vec()));
    upd.insert("boot-args", OsValue::string(new_boot));
    upd.insert(&format!("{APPLE_NVRAM_COMMON_GUID}:efi-boot-device"), OsValue::string(efi_xml));
    upd.insert(IONVRAM_SYNCNOW_PROPERTY_KEY, OsValue::string("efi-boot-device"));
    nvram_entry.set_properties(&root_creds, &upd.into_os_value()).expect("root NVRAM mutation + sync");
    assert_eq!((nvram_csr_config_mirror(), get_kernel_nvram_u32_le("csr-active-config")), (new_csr, Some(new_csr)));
    assert_eq!((get_kernel_nvram_string("boot-args").as_deref(), get_kernel_nvram_string("efi-boot-device").as_deref()), (Some(new_boot), Some(efi_xml)));
    assert_eq!(mig_2879_get_property_bin(&mig, &proc.task, opt_pn, "IODeviceTree", "efi-boot-device"), OsValue::string(efi_xml));
    let (mut st, sc) = (SyscallStats::default(), vm_alloc(&proc, 4096));
    let live_ba = sysctlbyname_raw(&router, &proc, &mut st, sc, "kern.bootargs");
    assert_eq!(&live_ba[..live_ba.iter().position(|&b| b == 0).unwrap_or(live_ba.len())], new_boot.as_bytes());
    let mut rxnv_snap = PropMap::new();
    rxnv_snap.insert("efi-boot-device", nvram_entry.lookup_service_property("efi-boot-device").unwrap());
    assert_eq!(decode_rxnv_image(&encode_rxnv_disk_block(&rxnv_snap).0).unwrap().get("efi-boot-device"), Some(&OsValue::string(efi_xml)));
    let mut restore = PropMap::new();
    restore.insert("csr-active-config", OsValue::Data(orig_csr.to_le_bytes().to_vec()));
    restore.insert("boot-args", OsValue::string(&orig_boot));
    match orig_efi {
        Some(prev) => { restore.insert("efi-boot-device", prev); }
        None => { restore.insert(IONVRAM_DELETE_PROPERTY_KEY, OsValue::string("efi-boot-device")); }
    }
    nvram_entry.set_properties(&root_creds, &restore.into_os_value()).unwrap();
    assert_eq!(nvram_csr_config_mirror(), orig_csr);
}

#[test]
fn test_w15_05_loopback_tcp_18080_http_200_ok_end_to_end_over_syscall_router() {
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1505, true);
    let (mut st, va) = (SyscallStats::default(), vm_alloc(&proc, 16_384));
    let srv = call_ok(&router, &proc, bsd(SYS_SOCKET, 2, 1, 0, 0, 0, 0), &mut st) as u64;
    let cli = call_ok(&router, &proc, bsd(SYS_SOCKET, 2, 1, 0, 0, 0, 0), &mut st) as u64;
    vm_write(&proc, va + 32, &1i32.to_le_bytes());
    vm_write(&proc, va + 40, &4u32.to_le_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SETSOCKOPT, srv, SOL_SOCKET_DARWIN, SO_REUSEPORT_DARWIN, va + 32, 4, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_GETSOCKOPT, srv, SOL_SOCKET_DARWIN, SO_REUSEPORT_DARWIN, va + 36, va + 40, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(vm_read(&proc, va + 36, 4).try_into().unwrap()), 1);
    vm_write(&proc, va, &SockAddrIn { ip: [127, 0, 0, 1], port: 18_080 }.encode_darwin());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_BIND, srv, va, 16, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LISTEN, srv, 8, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CONNECT, cli, va, 16, 0, 0, 0), &mut st), 0);
    let acc = call_ok(&router, &proc, bsd(SYS_ACCEPT, srv, 0, 0, 0, 0, 0), &mut st) as u64;
    let req = b"GET /jubilee HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nConnection: close\r\n\r\n";
    vm_write(&proc, va + 0x200, req);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, cli, va + 0x200, req.len() as u64, 0, 0, 0), &mut st), req.len() as i64);
    let req_n = call_ok(&router, &proc, bsd(SYS_READ, acc, va + 0x400, 512, 0, 0, 0), &mut st) as usize;
    assert_eq!(vm_read(&proc, va + 0x400, req_n).as_slice(), &req[..]);
    let body = "RXNU_LOOPBACK_HTTP_200_OK";
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n{body}", body.len());
    vm_write(&proc, va + 0x800, resp.as_bytes());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, acc, va + 0x800, resp.len() as u64, 0, 0, 0), &mut st), resp.len() as i64);
    let resp_n = call_ok(&router, &proc, bsd(SYS_READ, cli, va + 0xC00, 1024, 0, 0, 0), &mut st) as usize;
    let got = String::from_utf8(vm_read(&proc, va + 0xC00, resp_n)).unwrap();
    assert!(got.starts_with("HTTP/1.1 200 OK\r\n") && got.ends_with("RXNU_LOOPBACK_HTTP_200_OK"));
    for fd in [acc, cli, srv] {
        assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut st), 0);
        assert_eq!(call_err(&router, &proc, bsd(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut st), Errno::Ebadf.code());
    }
}

#[test]
fn test_w15_06_regular_file_fdtable_fionread_bytes_and_poll_fd_readiness_semantics() {
    let (_reg, _mig, vfs, router, proc) = new_test_env(1506, true);
    let (mut st, va) = (SyscallStats::default(), vm_alloc(&proc, 4096));
    let payload: Vec<u8> = (0..128u8).map(|i| i ^ 0x5A).collect();
    let fpath = "/private/var/root/w15_regular_fionread.bin";
    vfs.insert_file(fpath, payload.clone()).unwrap();
    write_user_cstr(&proc, va, fpath);
    let fd_u64 = call_ok(&router, &proc, bsd(SYS_OPEN, va, 0, 0, 0, 0, 0), &mut st) as u64;
    let fd = fd_u64 as i32;
    let probe_fd = || { let g = proc.fds.lock(); (g.fionread_bytes(fd), g.poll_fd_readiness(fd)) };
    assert_eq!(probe_fd(), (Ok(128), (128, true)));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd_u64, FIONREAD, va + 0x100, 0, 0, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(vm_read(&proc, va + 0x100, 4).try_into().unwrap()), 128);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_READ, fd_u64, va + 0x200, 48, 0, 0, 0), &mut st), 48);
    assert_eq!(vm_read(&proc, va + 0x200, 48), payload[..48]);
    assert_eq!(probe_fd(), (Ok(80), (80, true)));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd_u64, FIONREAD, va + 0x100, 0, 0, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(vm_read(&proc, va + 0x100, 4).try_into().unwrap()), 80);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_READ, fd_u64, va + 0x300, 80, 0, 0, 0), &mut st), 80);
    assert_eq!(probe_fd(), (Ok(0), (0, true)));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd_u64, FIONREAD, va + 0x100, 0, 0, 0), &mut st), 0);
    assert_eq!(i32::from_le_bytes(vm_read(&proc, va + 0x100, 4).try_into().unwrap()), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LSEEK, fd_u64, 200, 0, 0, 0, 0), &mut st), 200);
    assert_eq!(probe_fd(), (Ok(0), (0, true)));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd_u64, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(probe_fd(), (Err(Errno::Ebadf), (0, false)));
}

#[test]
fn test_w15_07_kqueue_evfilt_machport_port_set_single_ready_member_and_ev_oneshot_removal() {
    let task = MachTaskContext::new(1507, 0, false);
    let (pset, m2, send_m2) = {
        let mut ipc = task.ipc.lock();
        let (ps, p1, p2, p3) = (ipc.allocate_port_set(), ipc.allocate_receive_port(), ipc.allocate_receive_port(), ipc.allocate_receive_port());
        for m in [p1, p2, p3] { ipc.insert_pset_member(m, ps).unwrap(); }
        (ps, p2, ipc.make_send_from_receive(p2).unwrap())
    };
    let kq = KqueueInstance::new();
    let reg_ev = KeventQosWire { ident: pset.raw() as u64, filter: EVFILT_MACHPORT, flags: EV_ADD | EV_ENABLE | EV_ONESHOT, udata: 0x1507_BEEF, ..Default::default() };
    assert!(kq.process_qos_changes_and_poll(&task.ipc.lock(), &[reg_ev], 4).is_empty());
    assert!(!kq.is_empty());
    let mut pkt = Vec::new();
    MachMsgHeaderWire { msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0), msgh_size: 0, msgh_remote_port: send_m2, msgh_local_port: PortName::NULL, msgh_voucher_port: 0, msgh_id: 0x5015 }.encode(&mut pkt);
    pkt.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    finalize_mach_msg_size(&mut pkt);
    let (dst_port, qmsg) = copyin_mach_message_from_task(&task, &pkt).unwrap();
    dst_port.enqueue_kmsg(qmsg).unwrap();
    let ready = kq.process_qos_changes_and_poll(&task.ipc.lock(), &[], 4);
    assert_eq!(ready.len(), 1);
    assert_eq!((ready[0].ident, ready[0].filter, ready[0].udata, ready[0].data), (pset.raw() as u64, EVFILT_MACHPORT, 0x1507_BEEF, m2.raw() as i64));
    assert!(kq.is_empty());
    assert!(kq.process_qos_changes_and_poll(&task.ipc.lock(), &[], 4).is_empty());
    assert_eq!(task.ipc.lock().try_recv_kmsg_from_port_or_pset(pset).unwrap().unwrap().1, m2);
}

#[test]
fn test_w15_08_kqueue_evfilt_workloop_and_evfilt_timer_readiness_without_key_corruption() {
    let (task, kq, id0) = (MachTaskContext::new(1508, 0, false), KqueueInstance::new(), 0x7700_1508u64);
    let changes = [
        KeventQosWire { ident: id0, filter: EVFILT_WORKLOOP, flags: EV_ADD | EV_ENABLE | EV_CLEAR, qos: 0x21, udata: 0xAA01, fflags: NOTE_WL_THREAD_REQUEST, data: 1, ext: [0, 0x2000, 0, 0], ..Default::default() },
        KeventQosWire { ident: id0 + 1, filter: EVFILT_WORKLOOP, flags: EV_ADD | EV_DISABLE | EV_UDATA_SPECIFIC, qos: 0x21, udata: 0xAA02, fflags: NOTE_WL_SYNC_WAIT, ..Default::default() },
        KeventQosWire { ident: id0, filter: EVFILT_TIMER, flags: EV_ADD | EV_ENABLE | EV_ONESHOT, qos: 0x15, udata: 0xBB01, fflags: NOTE_NSECONDS, data: 0, ext: [99, 11, 22, 33], ..Default::default() },
        KeventQosWire { ident: id0 + 1, filter: EVFILT_TIMER, flags: EV_ADD | EV_ENABLE, qos: 0x15, udata: 0xBB02, fflags: NOTE_ABSOLUTE | NOTE_MACHTIME, data: 0, ..Default::default() },
        KeventQosWire { ident: id0 + 2, filter: EVFILT_TIMER, flags: EV_ADD | EV_ENABLE, qos: 0x15, udata: 0xBB03, fflags: NOTE_NSECONDS, data: 60_000_000_000, ..Default::default() },
    ];
    let evs = kq.process_qos_changes_and_poll(&task.ipc.lock(), &changes, 8);
    assert_eq!(evs.len(), 3);
    assert!(evs.iter().any(|e| e.filter == EVFILT_WORKLOOP && e.ident == id0 && e.udata == 0xAA01 && e.ext[EV_EXTIDX_WL_ADDR] == 0x2000));
    assert!(evs.iter().any(|e| e.filter == EVFILT_TIMER && e.ident == id0 && e.udata == 0xBB01 && e.ext[0] == 0 && e.ext[1] == 11));
    assert!(evs.iter().any(|e| e.filter == EVFILT_TIMER && e.ident == id0 + 1 && e.udata == 0xBB02));
    assert!(kq.is_workloop_sync_wait_pending(id0 + 1) && kq.earliest_timer_deadline_ns().is_some());
    let wl_wake = KeventQosWire { ident: id0 + 1, filter: EVFILT_WORKLOOP, flags: EV_ADD | EV_DISABLE | EV_UDATA_SPECIFIC, qos: 0x21, udata: 0xAA02, fflags: NOTE_WL_SYNC_WAKE, ..Default::default() };
    assert!(kq.process_qos_changes_and_poll(&task.ipc.lock(), &[wl_wake], 4).is_empty());
    assert!(!kq.is_workloop_sync_wait_pending(id0 + 1) && kq.try_consume_workloop_sync_wake(id0 + 1));
    let dels = [
        KeventQosWire { ident: id0, filter: EVFILT_WORKLOOP, flags: EV_DELETE, fflags: NOTE_WL_END_OWNERSHIP, ..Default::default() },
        KeventQosWire { ident: id0 + 1, filter: EVFILT_WORKLOOP, flags: EV_DELETE | EV_UDATA_SPECIFIC, udata: 0xAA02, ..Default::default() },
        KeventQosWire { ident: id0 + 2, filter: EVFILT_TIMER, flags: EV_DELETE, ..Default::default() },
    ];
    assert!(kq.process_qos_changes_and_poll(&task.ipc.lock(), &dels, 4).is_empty());
    assert!(kq.is_empty());
    let err_evs = kq.process_qos_changes_and_poll(&task.ipc.lock(), &[KeventQosWire { ident: id0, filter: EVFILT_WORKLOOP, flags: EV_DELETE, ..Default::default() }], 4);
    assert!(err_evs.len() == 1 && (err_evs[0].flags & EV_ERROR) != 0 && err_evs[0].data == Errno::Enoent.code() as i64);
}

#[test]
fn test_w15_09_clutch_qos_ui_band_priority_ordering_and_starvation_free_aging() {
    ensure_mig_thread_policy_hooks_installed();
    let (t_maint, t_bg, t_util, t_leg, t_uinit, t_ui) = (150_901u64, 150_902, 150_903, 150_904, 150_905, 150_906);
    for (t, q, bp, n) in [(t_maint, THREAD_QOS_MAINTENANCE, MAXPRI_THROTTLE, 20), (t_bg, THREAD_QOS_BACKGROUND, BASEPRI_BACKGROUND, 10), (t_util, THREAD_QOS_UTILITY, BASEPRI_UTILITY, 5), (t_leg, THREAD_QOS_LEGACY, BASEPRI_DEFAULT, 0), (t_uinit, THREAD_QOS_USER_INITIATED, BASEPRI_USER_INITIATED, 0), (t_ui, THREAD_QOS_USER_INTERACTIVE, BASEPRI_USER_INTERACTIVE, 0)] {
        set_thread_qos_and_base_priority(t, q, bp, n);
    }
    let ((p0, b0, _), (p1, b1, _), (p2, b2, _), (p3, b3, _), (p4, b4, _), (p5, b5, _)) = (
        evaluate_thread_clutch_score(t_maint, 0, 4), evaluate_thread_clutch_score(t_bg, 0, 4),
        evaluate_thread_clutch_score(t_util, 0, 4), evaluate_thread_clutch_score(t_leg, 0, 4),
        evaluate_thread_clutch_score(t_uinit, 0, 4), evaluate_thread_clutch_score(t_ui, 0, 4),
    );
    assert!(b5 == CLUTCH_BAND_UI && [b0, b1, b2, b3, b4, b5] == [0, 1, 2, 3, 4, 5] && p0 < p1 && p1 < p2 && p2 < p3 && p3 < p4 && p4 < p5);
    commit_clutch_dispatch(t_ui, 1, 4, &[t_bg, t_maint]);
    assert!(on_running_thread_quantum_tick(t_ui, Some(p1)));
    assert!((0..16).any(|_| !on_running_thread_quantum_tick(t_ui, Some(p1))) && clutch_thread_snapshot(t_ui).cpu_decay > 0);
    assert!(evaluate_thread_clutch_score(t_ui, 1, 4).0 > p1);
    note_thread_interactive_wakeup(t_ui);
    let snap_ui = clutch_thread_snapshot(t_ui);
    assert_eq!((snap_ui.cpu_decay, snap_ui.wakeup_boost), (0, CLUTCH_WAKEUP_INTERACTIVE_BOOST));
    for _ in 0..48 { commit_clutch_dispatch(t_uinit, 0, 4, &[t_maint, t_bg]); }
    let (aged_maint, aged_bg) = (evaluate_thread_clutch_score(t_maint, 0, 4).0, evaluate_thread_clutch_score(t_bg, 0, 4).0);
    assert!(aged_maint == MAXPRI_THROTTLE + CLUTCH_AGING_MAX_BOOST && aged_maint > BASEPRI_DEFAULT && aged_bg > BASEPRI_DEFAULT);
    commit_clutch_dispatch(t_maint, 0, 4, &[]);
    commit_clutch_dispatch(t_bg, 0, 4, &[]);
    assert_eq!((clutch_thread_snapshot(t_maint).aging_boost, clutch_thread_snapshot(t_bg).aging_boost), (0, 0));
}

#[test]
fn test_w15_10_mach_task_context_native_ipc_and_mig_register_task_idempotent_traps() {
    let (_reg, mig, _vfs, router, proc) = new_test_env(1510, true);
    let (mut st, va, ephem_pid) = (SyscallStats::default(), vm_alloc(&proc, 8192), 15_999u32);
    assert!(proc.task.is_single_user_null_bootstrap());
    { let ephem_task = MachTaskContext::new(ephem_pid, 501, false); for _ in 0..4 { mig.register_task(&ephem_task); } assert!(mig.lookup_task_by_pid(ephem_pid).is_some()); }
    for _ in 0..8 {
        mig.register_task(&proc.task);
        assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_TASK_SELF, 0, 0, 0, 0, 0, 0), &mut st) as u32, proc.task_self_port.raw());
        assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_HOST_SELF, 0, 0, 0, 0, 0, 0), &mut st) as u32, proc.host_self_port.raw());
        assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0), &mut st) as u32, proc.thread_self_port.raw());
        assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_MACH_TIMEBASE_INFO, va, 0, 0, 0, 0, 0), &mut st), 0);
        assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_KERNELRPC_PORT_ALLOCATE, proc.task_self_port.raw() as u64, 1, va + 16, 0, 0, 0), &mut st), 0);
        let p = u32::from_le_bytes(vm_read(&proc, va + 16, 4).try_into().unwrap());
        assert!(p != 0 && call_ok(&router, &proc, mach(MACH_TRAP_KERNELRPC_PORT_DEALLOCATE, proc.task_self_port.raw() as u64, p as u64, 0, 0, 0, 0), &mut st) == 0);
    }
    assert!(mig.lookup_task_by_pid(ephem_pid).is_none() && Arc::ptr_eq(&mig.lookup_task_by_pid(proc.pid).unwrap(), &proc.task));
    assert_eq!(vm_read(&proc, va, 8), [1, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_MACH_MSG2, va + 0x100, 1, 32, 0, 0, 0), &mut st), 0x0100_002F);
    let (rx_pn, tx_pn) = { let mut ipc = proc.task.ipc.lock(); let r = ipc.allocate_receive_port(); (r, ipc.make_send_from_receive(r).unwrap()) };
    let mut wire = Vec::new();
    MachMsgHeaderWire { msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0), msgh_size: 0, msgh_remote_port: tx_pn, msgh_local_port: PortName::NULL, msgh_voucher_port: 0, msgh_id: 0x1510 }.encode(&mut wire);
    wire.extend_from_slice(&0x5000_0255u32.to_le_bytes());
    finalize_mach_msg_size(&mut wire);
    vm_write(&proc, va + 0x200, &wire);
    assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_MACH_MSG, va + 0x200, 1, wire.len() as u64, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, mach(MACH_TRAP_MACH_MSG, va + 0x400, 2, 0, 128, rx_pn.raw() as u64, 0), &mut st), 0);
    assert_eq!(MachMsgHeaderWire::decode(&vm_read(&proc, va + 0x400, 28)).unwrap().msgh_id, 0x1510);
    assert_eq!(u32::from_le_bytes(vm_read(&proc, va + 0x400 + 24, 4).try_into().unwrap()), 0x5000_0255);
}

#[test]
fn test_w15_11_iosurface_root_mach_port_token_reclamation_across_10stage_app_cycles() {
    let (released, reg) = (Arc::new(Mutex::new(Vec::new())), IoRegistry::new());
    reg.root().publish_child(Arc::new(W15IoSurfaceSvc { released: Arc::clone(&released) }));
    let srv = IokitMigServer::new(Arc::clone(&reg), Arc::new(KernelExecutor::new()));
    let open_ios = |task: &Arc<MachTaskContext>| -> (PortName, PortName, PortName) {
        let (hp, sp, rp) = { let mut ipc = task.ipc.lock(); (ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host)).unwrap(), ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: task.pid, uid: task.uid })).unwrap(), ipc.allocate_receive_port()) };
        let bin = encode_binary(&OsValue::Dict(vec![("IOProviderClass".into(), OsValue::string("IOSurfaceRoot"))])).unwrap();
        let it = parse_single_port_complex_reply(&srv.handle_request_packet(task, &build_req_2881_matching_bin(hp, rp, &bin)), 2981).unwrap();
        let sv = parse_single_port_complex_reply(&srv.handle_request_packet(task, &build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, it, rp)), 2902).unwrap();
        let cn = parse_single_port_complex_reply(&srv.handle_request_packet(task, &build_req_2862_service_open(sv, sp, rp, 0)), 2962).unwrap();
        let _ = srv.handle_request_packet(task, &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, it, rp));
        let _ = srv.handle_request_packet(task, &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, sv, rp));
        (sp, rp, cn)
    };
    let ws_pid = 15_088u32;
    cleanup_iosurface_va_cache_for_pid(ws_pid);
    let ws_task = MachTaskContext::new(ws_pid, 88, false);
    let (ws_self, ws_reply, ws_conn) = open_ios(&ws_task);
    let mut expected_tokens = Vec::with_capacity(20);
    for stage in 0..10u32 {
        let (app_pid, sid) = (15_200 + stage, (100 + stage) as u64);
        cleanup_iosurface_va_cache_for_pid(app_pid);
        let app_task = MachTaskContext::new(app_pid, 0, false);
        let (app_self, app_reply, app_conn) = open_ios(&app_task);
        let (cd0, _, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(&app_task, &build_req_2865_connect_method(app_conn, app_reply, 0, &[sid], &[], 0, 0, 0xE8, 0, 0, 0))).unwrap();
        assert!(u64::from_le_bytes(cd0[0..8].try_into().unwrap()) != 0 && iosurface_va_cache_count_for_pid(app_pid) == 1);
        let (_, sc13, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(&app_task, &build_req_2865_connect_method(app_conn, app_reply, 13, &[sid], &[], 0, 0, 0, 1, 0, 0))).unwrap();
        let (_, sc35, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(&app_task, &build_req_2865_connect_method(app_conn, app_reply, 35, &[sid], &[], 0, 0, 0, 1, 0, 0))).unwrap();
        let (p13, p35) = (PortName(sc13[0] as u32), PortName(sc35[0] as u32));
        let shared_p35 = app_task.ipc.lock().lookup_send(p35).unwrap();
        let ws_p35 = ws_task.ipc.lock().insert_send_right(shared_p35).unwrap();
        let _ = mig_call(&srv, &app_task, app_self, MIG_MACH_PORT_DEALLOCATE, &p13.raw().to_le_bytes());
        expected_tokens.push(0x494F_5331_0000_0000u64 | sid);
        assert_eq!(*released.lock().unwrap(), expected_tokens);
        let _ = mig_call(&srv, &app_task, app_self, MIG_MACH_PORT_DEALLOCATE, &p35.raw().to_le_bytes());
        assert_eq!(released.lock().unwrap().len(), expected_tokens.len());
        let (wcd_a, _, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(&ws_task, &build_req_2865_connect_method(ws_conn, ws_reply, 34, &[ws_p35.raw() as u64], &[], 0, 0, 0xE8, 0, 0, 0))).unwrap();
        let (wcd_b, _, _) = parse_2865_connect_method_reply(&srv.handle_request_packet(&ws_task, &build_req_2865_connect_method(ws_conn, ws_reply, 4, &[sid], &[], 0, 0, 0xE8, 0, 0, 0))).unwrap();
        assert_eq!(wcd_a[0..24], wcd_b[0..24]);
        let _ = mig_call(&srv, &ws_task, ws_self, MIG_MACH_PORT_DEALLOCATE, &ws_p35.raw().to_le_bytes());
        expected_tokens.push(0x494F_5335_0000_0000u64 | sid);
        assert_eq!(*released.lock().unwrap(), expected_tokens);
        let _ = srv.handle_request_packet(&app_task, &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, app_conn, app_reply));
        cleanup_iosurface_va_cache_for_pid(app_pid);
        assert_eq!(iosurface_va_cache_count_for_pid(app_pid), 0);
    }
    assert_eq!(released.lock().unwrap().len(), 20);
    cleanup_iosurface_va_cache_for_pid(ws_pid);
}

#[test]
fn test_w15_12_workspace_declarative_sources_apfs_overlay_json_and_recoveryos_verifier_guardrails() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(repo_root.join("kernel/rxnu-apfs/Cargo.toml").is_file() && repo_root.join("kernel/rxnu-apfs/src/lib.rs").is_file());
    let verifier_py = repo_root.join("scripts/verify_macos26_gui.py");
    assert!(verifier_py.is_file() && std::fs::metadata(&verifier_py).unwrap().len() > 0);
    assert!(repo_root.join("rootfs_26/profiles/gui/Library/Preferences/com.apple.RecoveryBrowser.plist").is_file());
    let overlay_text = std::fs::read_to_string(repo_root.join("rootfs_26/overlay.json")).expect("read rootfs_26/overlay.json");
    let b = overlay_text.as_bytes();
    let ver_pos = find_json_obj_field(b, 0, "version").expect("overlay.json version field");
    assert_eq!(core::str::from_utf8(&b[ver_pos..skip_json_val(b, ver_pos)]).unwrap().trim(), "1");
    let gui_pos = find_json_obj_field(b, find_json_obj_field(b, 0, "prune_dirs").unwrap(), "gui").unwrap();
    let daemons_pos = find_json_obj_field(b, gui_pos, "/System/Library/LaunchDaemons").unwrap();
    let (mut i, mut gui_daemons) = (skip_ws(b, skip_ws(b, daemons_pos) + 1), Vec::new());
    while i < b.len() && b[i] != b']' {
        let (item, next_i) = parse_json_str(b, i);
        gui_daemons.push(item);
        i = skip_ws(b, next_i);
        if i < b.len() && b[i] == b',' { i = skip_ws(b, i + 1); }
    }
    for required in ["com.apple.xpc.smd.plist", "com.apple.system_installd.plist", "com.apple.startupdiskhelper.plist"] {
        assert!(gui_daemons.iter().any(|d| d == required), "missing {required} in rootfs_26 gui LaunchDaemons keep-list");
    }
}
