#![forbid(unsafe_code)]

//! Wave 15 (`Phase LI`, `M251 -> M255`, `v50.0.0` Golden Jubilee GA) External Integration Tests
//! (Part 1: `v40.0.0` `kern.version`/`txm_domain_guard_v40`, `proc_translated`/`imgsrcinfo`,
//! `disk3s1`, `IODTNVRAM`, `127.0.0.1:18080` HTTP, and `fionread_bytes`/`poll_fd_readiness`).

extern crate alloc;
use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use rio_kit::{IoRegistry, RegistryEntry, TaskCredentials};
use rxnu_bsd::{csr_maplink_consts::CSR_ALLOW_UNTRUSTED_KEXTS, errno::Errno, nvram::*, nvram_consts::*, proc::BsdProcess};
use rxnu_bsd::syscall::{consts::*, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::txm_domain_guard_v40::{RXNU_V40_MILESTONE_COUNT, RXNU_V40_RELEASE_VERSION, RXNU_V40_VTD_DOMAIN_COUNT, RXNU_V40_XNU_BSD_SYSCALL_COUNT};
use rxnu_bsd::vfs::{disk_dev::register_iostorage_hierarchy, RamFs};
use rxnu_hal::{arch::*, executor::KernelExecutor};
use rxnu_mach::{vm::{MachTaskContext, VmProt}, wire::*, PortName};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::SockAddrIn;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

const SOL_SOCKET_DARWIN: u64 = 0xFFFF;
const SO_REUSEPORT_DARWIN: u64 = 0x0200;

fn frame_cls(cls: u8, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame { raw_rax: encode_xnu_syscall(cls, num), arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5, user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202, rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0 }
}
fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame { frame_cls(SYSCALL_CLASS_UNIX, num, a0, a1, a2, a3, a4, a5) }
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
