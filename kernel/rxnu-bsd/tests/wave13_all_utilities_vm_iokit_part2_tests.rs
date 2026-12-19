#![forbid(unsafe_code)]

//! Wave 13 (`Phase XLIX`, `M241 -> M245`, `v48.0.0` GA) External Integration Tests (Part 2):
//! `96 KiB` Chunked `SYS_WRITE`/`SYS_READ`, `#381 SYS_MAC_SYSCALL` `0x105` `com.apple.rootless`,
//! `dylib_cache` Cryptex/Applications Paths, Live `kern.bootargs`, and Declarative `rootfs_26/`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::path::Path;

use rio_kit::{IoRegistry, TaskCredentials};
use rxnu_bsd::dylib_cache::is_cacheable_immutable_hfs_path;
use rxnu_bsd::nvram::register_iodtnvram_service;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_CLOSE, SYS_FGETXATTR, SYS_GETXATTR, SYS_LSEEK, SYS_MAC_SYSCALL, SYS_MKDIR, SYS_OPEN,
    SYS_READ, SYS_SYSCTL, SYS_SYSCTLBYNAME, SYS_WRITE,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{OsValue, PropMap};

const DARWIN_O_RDWR: u64 = 0x0002;
const DARWIN_O_CREAT: u64 = 0x0200;
const DARWIN_O_TRUNC: u64 = 0x0400;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

type TestEnv = (
    Arc<IoRegistry>,
    Arc<IokitMigServer>,
    Arc<RamFs>,
    Arc<XnuSyscallRouter>,
    Arc<BsdProcess>,
);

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

fn vm_write(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

fn write_user_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    vm_write(proc, va, &bytes);
}

fn sysctlbyname_bytes(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, st: &mut SyscallStats, sc: u64, name: &str) -> Vec<u8> {
    let (name_va, len_va, out_va) = (sc, sc + 0x100, sc + 0x200);
    write_user_cstr(proc, name_va, name);
    vm_write(proc, len_va, &512u64.to_le_bytes());
    assert_eq!(call_ok(router, proc, bsd(SYS_SYSCTLBYNAME, name_va, name.len() as u64, out_va, len_va, 0, 0), st), 0);
    let actual_len = u64::from_le_bytes(vm_read(proc, len_va, 8).try_into().unwrap()) as usize;
    vm_read(proc, out_va, actual_len)
}

fn trim_nul_str(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[test]
fn test_m243_chunked_large_sys_write_and_sys_read_96kib_compiled_sandbox() {
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1306);
    let mut st = SyscallStats::default();
    const PAYLOAD_LEN: usize = 98_304; // 96 KiB > 65,536

    let base_va = vm_alloc(&proc, 262_144);
    let (path_va, src_va, dst_va) = (base_va, base_va + 0x1000, base_va + 0x20000);
    write_user_cstr(&proc, path_va, "/private/var/root/w13_compiled_sb_96kib.sb");
    let pattern: Vec<u8> = (0..PAYLOAD_LEN).map(|i| ((i.wrapping_mul(37).wrapping_add(11)) & 0xFF) as u8).collect();
    vm_write(&proc, src_va, &pattern);

    let oflags = DARWIN_O_CREAT | DARWIN_O_RDWR | DARWIN_O_TRUNC;
    let fd = call_ok(&router, &proc, bsd(SYS_OPEN, path_va, oflags, 0o644, 0, 0, 0), &mut st) as u64;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, fd, src_va, PAYLOAD_LEN as u64, 0, 0, 0), &mut st), PAYLOAD_LEN as i64);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_LSEEK, fd, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_READ, fd, dst_va, PAYLOAD_LEN as u64, 0, 0, 0), &mut st), PAYLOAD_LEN as i64);
    assert_eq!(vm_read(&proc, dst_va, PAYLOAD_LEN), pattern);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd, 0, 0, 0, 0, 0), &mut st), 0);
}

#[test]
fn test_m243_sandbox_mac_syscall_0x105_rootless_set_storage_class_xattr() {
    let (_reg, _mig, _vfs, router, proc) = new_test_env(1307);
    let mut st = SyscallStats::default();
    let va = vm_alloc(&proc, 8192);
    let (dir_va, pol_va, cls_va, attr_va, arg_va, out1_va, out2_va) =
        (va, va + 0x100, va + 0x140, va + 0x1C0, va + 0x200, va + 0x300, va + 0x400);

    write_user_cstr(&proc, dir_va, "/private/var/root/w13_webkit_datavault");
    write_user_cstr(&proc, pol_va, "Sandbox");
    write_user_cstr(&proc, cls_va, "WebKitWebContentSandbox");
    write_user_cstr(&proc, attr_va, "com.apple.rootless");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, dir_va, 0o700, 0, 0, 0, 0), &mut st), 0);
    let dir_fd = call_ok(&router, &proc, bsd(SYS_OPEN, dir_va, 0, 0, 0, 0, 0), &mut st) as u64;

    let mut arg_struct = [0u8; 16];
    arg_struct[0..8].copy_from_slice(&dir_fd.to_le_bytes());
    arg_struct[8..16].copy_from_slice(&cls_va.to_le_bytes());
    vm_write(&proc, arg_va, &arg_struct);

    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 0x105, arg_va, 0, 0, 0), &mut st), 0);

    let expected = b"WebKitWebContentSandbox";
    let n1 = call_ok(&router, &proc, bsd(SYS_FGETXATTR, dir_fd, attr_va, out1_va, 128, 0, 0), &mut st) as usize;
    assert_eq!(vm_read(&proc, out1_va, n1), expected);
    let n2 = call_ok(&router, &proc, bsd(SYS_GETXATTR, dir_va, attr_va, out2_va, 128, 0, 0), &mut st) as usize;
    assert_eq!(vm_read(&proc, out2_va, n2), expected);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, dir_fd, 0, 0, 0, 0, 0), &mut st), 0);
}

#[test]
fn test_m244_dylib_cache_cryptex_and_applications_immutable_paths() {
    for immutable_path in [
        "/System/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/WebKit",
        "/System/Applications/Utilities/Disk Utility.app/Contents/MacOS/Disk Utility",
        "/System/Applications/Utilities/Startup Security Utility.app/Contents/MacOS/Startup Security Utility",
        "/Applications/Safari.app/Contents/MacOS/Safari",
    ] {
        assert!(is_cacheable_immutable_hfs_path(immutable_path), "expected cacheable: {immutable_path}");
    }
    assert!(!is_cacheable_immutable_hfs_path("/private/var/root/mutable.txt"));
}

#[test]
fn test_m244_sysctl_live_nvram_bootargs_machdep_cpu_and_security_mac() {
    let (reg, _mig, _vfs, router, proc) = new_test_env(1309);
    let nvram_entry = register_iodtnvram_service(&reg, None);
    let mut st = SyscallStats::default();
    let sc = vm_alloc(&proc, 16384);

    assert_eq!(trim_nul_str(&sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.vendor")), "GenuineIntel");
    let core_raw = sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.core_count");
    assert!(core_raw.len() >= 4 && i32::from_le_bytes([core_raw[0], core_raw[1], core_raw[2], core_raw[3]]) >= 1);
    assert!(!trim_nul_str(&sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.features")).is_empty());
    assert!(!sysctlbyname_bytes(&router, &proc, &mut st, sc, "machdep.cpu.leaf7_features").is_empty());
    for sec_name in ["security.mac.asp.active", "security.mac.vnode_enforce"] {
        assert!(sysctlbyname_bytes(&router, &proc, &mut st, sc, sec_name).len() >= 4);
    }

    let (mib_va, oid_out_va, oid_len_va, qname_va) = (sc + 0x800, sc + 0x840, sc + 0x880, sc + 0x900);
    let mut n2o_bytes = [0u8; 8];
    n2o_bytes[4..8].copy_from_slice(&3i32.to_le_bytes());
    vm_write(&proc, mib_va, &n2o_bytes);
    vm_write(&proc, oid_len_va, &64u64.to_le_bytes());
    write_user_cstr(&proc, qname_va, "kern.bootargs");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYSCTL, mib_va, 2, oid_out_va, oid_len_va, qname_va, 13), &mut st), 0);
    let oid_byte_len = u64::from_le_bytes(vm_read(&proc, oid_len_va, 8).try_into().unwrap()) as usize;
    assert!(oid_byte_len >= 8 && oid_byte_len % 4 == 0);

    let root_creds = TaskCredentials { pid: 1309, uid: 0, is_root: true };
    let custom_bootargs = "dyld_flags=0x00000008 -v rxnu_wave13_bootargs=1";
    let mut nv_upd = PropMap::new();
    nv_upd.insert("boot-args", OsValue::string(custom_bootargs));
    nvram_entry.set_properties(&root_creds, &nv_upd.into_os_value()).unwrap();

    vm_write(&proc, sc + 0xA00, &256u64.to_le_bytes());
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_SYSCTL, oid_out_va, (oid_byte_len / 4) as u64, sc + 0xA40, sc + 0xA00, 0, 0), &mut st),
        0
    );
    assert_eq!(trim_nul_str(&sysctlbyname_bytes(&router, &proc, &mut st, sc, "kern.bootargs")), custom_bootargs);

    let mut nv_restore = PropMap::new();
    nv_restore.insert("boot-args", OsValue::string("dyld_flags=0x00000008"));
    nvram_entry.set_properties(&root_creds, &nv_restore.into_os_value()).unwrap();
}

#[test]
fn test_m245_declarative_rootfs_safari_preferences_and_zero_kernel_hardcoding() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(repo_root.join("scripts/verify_macos26_gui.py").is_file());
    let rootfs_dir = repo_root.join("rootfs_26");
    let browser_xml = std::fs::read_to_string(rootfs_dir.join("profiles/gui/Library/Preferences/com.apple.RecoveryBrowser.plist"))
        .expect("read declarative rootfs_26 com.apple.RecoveryBrowser.plist as valid UTF-8");
    assert!(browser_xml.trim_start().starts_with("<?xml") && browser_xml.contains("<plist"));
    assert!(browser_xml.contains("RecoveryInformationIntel.html"));
    assert!(browser_xml.contains("NewWindowBehavior"));

    let overlay_json_text = std::fs::read_to_string(rootfs_dir.join("overlay.json")).expect("read rootfs_26/overlay.json");
    for required_daemon in ["com.apple.CoreAuthentication.daemon.plist", "com.apple.startupdiskhelper.plist"] {
        assert!(overlay_json_text.contains(required_daemon), "missing {required_daemon} in rootfs_26/overlay.json");
    }
}
