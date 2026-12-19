//! Wave 12 (`Phase XLVIII`, Part 1) Host Integration Tests: Darwin 24 Seatbelt `Sandbox`
//! bytecode + container extensions & `proc_get_info`.

#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox_consts::{
    SANDBOX_CONTAINER_EXT_CLASS, SANDBOX_DARWIN24_CONTAINER_PATH,
    SANDBOX_DARWIN24_EXTENSION_CONSUME, SANDBOX_DARWIN24_EXTENSION_ISSUE,
    SANDBOX_DARWIN24_EXTENSION_RELEASE, SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST,
    SANDBOX_DARWIN24_GET_CONTAINER_EXPECTED, SANDBOX_DARWIN24_PROC_GET_INFO,
    SANDBOX_DARWIN24_SET_CONTAINER_FOR_AUDIT_TOKEN, SANDBOX_DARWIN24_SET_CONTAINER_FOR_SIGNING_ID,
    SANDBOX_PROC_INFO_CONTAINER, SANDBOX_PROC_INFO_PROFILENAME, SANDBOX_SYSCALL_APPLY,
    SANDBOX_SYSCALL_NOTE,
};
use rxnu_bsd::syscall::consts::SYS_MAC_SYSCALL;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
        user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
        rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
    }
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(c) => c,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn new_router_and_vfs() -> (Arc<RamFs>, Arc<XnuSyscallRouter>) {
    let vfs = RamFs::new(true);
    (vfs, XnuSyscallRouter::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()))))
}

#[test]
fn test_wave12_darwin24_sandbox_bytecode_container_extensions_and_proc_info() {
    let (vfs, router) = new_router_and_vfs();
    let mut st = SyscallStats::default();
    let cmgrd = BsdProcess::spawn_new(1261, 0, Arc::clone(&vfs), false);
    let secinit = BsdProcess::spawn_new(1262, 0, Arc::clone(&vfs), false);
    let safari = BsdProcess::spawn_new(1263, 0, Arc::clone(&vfs), false);
    *safari.exec_path.lock() = alloc::string::String::from(
        "/System/Cryptexes/App/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent",
    );
    safari.code_sig.lock().identity = alloc::string::String::from("com.apple.Safari");

    let cva = cmgrd.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    let sva = secinit.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    let ava = safari.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 16384, 0, VmProt::RW).unwrap();
    cmgrd.task.vm.lock().write_user_bytes(cva, b"Sandbox\0").unwrap();
    secinit.task.vm.lock().write_user_bytes(sva, b"Sandbox\0").unwrap();
    safari.task.vm.lock().write_user_bytes(ava, b"Sandbox\0").unwrap();

    // 1. Before container creation: `call = 4` & `call = 51` (`which = 0` & `which = 1`) MUST return `ENOENT`!
    let mut q40 = [0u8; 40];
    q40[0..8].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    q40[16..24].copy_from_slice(&(cva + 0x400).to_le_bytes());
    q40[24..32].copy_from_slice(&1024u64.to_le_bytes());
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x100, &q40).unwrap();
    assert_eq!(
        call_err(&router, &cmgrd, bsd(SYS_MAC_SYSCALL, cva, SANDBOX_DARWIN24_CONTAINER_PATH as u64, cva + 0x100, 0, 0, 0), &mut st),
        Errno::Enoent.code()
    );

    let mut p51 = [0u8; 40];
    p51[0..8].copy_from_slice(&SANDBOX_PROC_INFO_PROFILENAME.to_le_bytes());
    p51[8..16].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    p51[24..32].copy_from_slice(&(sva + 0x400).to_le_bytes());
    p51[32..40].copy_from_slice(&(sva + 0x3F0).to_le_bytes());
    secinit.task.vm.lock().write_user_bytes(sva + 0x3F0, &64u64.to_le_bytes()).unwrap();
    secinit.task.vm.lock().write_user_bytes(sva + 0x100, &p51).unwrap();
    assert_eq!(
        call_err(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_PROC_GET_INFO as u64, sva + 0x100, 0, 0, 0), &mut st),
        Errno::Enoent.code()
    );

    // 2. `call = 67` (`_sandbox_get_container_expected`) writes 0u64 to both pointers
    safari.task.vm.lock().write_user_bytes(ava + 0x300, &0xFFu64.to_le_bytes()).unwrap();
    safari.task.vm.lock().write_user_bytes(ava + 0x308, &0xFFu64.to_le_bytes()).unwrap();
    let mut g67 = [0u8; 16];
    g67[0..8].copy_from_slice(&(ava + 0x300).to_le_bytes());
    g67[8..16].copy_from_slice(&(ava + 0x308).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x200, &g67).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_GET_CONTAINER_EXPECTED as u64, ava + 0x200, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(safari.task.vm.lock().read_user_bytes(ava + 0x300, 8).unwrap().try_into().unwrap()), 0);

    // 3. `containermanagerd` registers signing-ID (`call = 13`) & audit-token (`call = 66`) container path
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x800, b"com.apple.Safari\0").unwrap();
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x900, b"/var/root/Library/Containers/com.apple.Safari/Data\0").unwrap();
    let mut s13 = [0u8; 32];
    s13[0..8].copy_from_slice(&(cva + 0x800).to_le_bytes());
    s13[8..16].copy_from_slice(&(cva + 0x900).to_le_bytes());
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x200, &s13).unwrap();
    assert_eq!(
        call_ok(&router, &cmgrd, bsd(SYS_MAC_SYSCALL, cva, SANDBOX_DARWIN24_SET_CONTAINER_FOR_SIGNING_ID as u64, cva + 0x200, 0, 0, 0), &mut st),
        0
    );
    let mut s66 = [0u8; 24];
    s66[0..8].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    s66[16..24].copy_from_slice(&(cva + 0x900).to_le_bytes());
    cmgrd.task.vm.lock().write_user_bytes(cva + 0x240, &s66).unwrap();
    assert_eq!(
        call_ok(&router, &cmgrd, bsd(SYS_MAC_SYSCALL, cva, SANDBOX_DARWIN24_SET_CONTAINER_FOR_AUDIT_TOKEN as u64, cva + 0x240, 0, 0, 0), &mut st),
        0
    );

    // 4. `secinitd` issues generic `"com.apple.sandbox.container"` extension (`call = 5`, `data_ptr = 0`)
    secinit.task.vm.lock().write_user_bytes(sva + 0x800, format!("{}\0", SANDBOX_CONTAINER_EXT_CLASS).as_bytes()).unwrap();
    let mut i5 = [0u8; 56];
    i5[0..8].copy_from_slice(&(sva + 0x800).to_le_bytes());
    i5[32..40].copy_from_slice(&(sva + 0x1000).to_le_bytes());
    i5[40..48].copy_from_slice(&(safari.pid as i64).to_le_bytes());
    secinit.task.vm.lock().write_user_bytes(sva + 0x200, &i5).unwrap();
    assert_eq!(
        call_ok(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_EXTENSION_ISSUE as u64, sva + 0x200, 0, 0, 0), &mut st),
        0
    );
    let issued_tok = secinit.task.vm.lock().read_user_cstring(sva + 0x1000, 2048).unwrap();
    assert!(issued_tok.starts_with("rxnu-sbx-v1:com.apple.sandbox.container:*:"));

    // 5. `safari` applies compiled bytecode + container root (`call = 0`, 32-byte Darwin 24 ABI) & consumes extension (`call = 6`)
    let croot = b"/private/var/root/Library/Containers/com.apple.Safari/Data\0";
    safari.task.vm.lock().write_user_bytes(ava + 0x1000, &[0x00, 0x02, 0xAA, 0x55, 0x10, 0x20, 0x30, 0x40]).unwrap();
    safari.task.vm.lock().write_user_bytes(ava + 0x1100, croot).unwrap();
    let mut a0 = [0u8; 32];
    a0[0..8].copy_from_slice(&(ava + 0x1000).to_le_bytes());
    a0[8..16].copy_from_slice(&8u64.to_le_bytes());
    a0[16..24].copy_from_slice(&(ava + 0x1100).to_le_bytes());
    a0[24..32].copy_from_slice(&(croot.len() as u64).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x400, &a0).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_SYSCALL_APPLY as u64, ava + 0x400, 0, 0, 0), &mut st),
        0
    );

    let tok_b = alloc::format!("{}\0", issued_tok).into_bytes();
    safari.task.vm.lock().write_user_bytes(ava + 0x1400, &tok_b).unwrap();
    let mut c6 = [0u8; 24];
    c6[0..8].copy_from_slice(&(ava + 0x1400).to_le_bytes());
    c6[8..16].copy_from_slice(&(tok_b.len() as u64).to_le_bytes());
    c6[16..24].copy_from_slice(&(ava + 0x1600).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x440, &c6).unwrap();
    // CRITICAL: `_sandbox_extension_consume` (`call = 6`) MUST return `0` in RAX and write `handle >= 1`!
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_EXTENSION_CONSUME as u64, ava + 0x440, 0, 0, 0), &mut st),
        0
    );
    let handle = i64::from_le_bytes(safari.task.vm.lock().read_user_bytes(ava + 0x1600, 8).unwrap().try_into().unwrap());
    assert!(handle >= 1);

    // 6. Both `safari` (`pid=0`) and `secinitd` (`pid=safari.pid`) read back canonical container path (`call = 4`) & profilename (`call = 51`)
    let mut self_q40 = [0u8; 40];
    self_q40[16..24].copy_from_slice(&(ava + 0x2000).to_le_bytes());
    self_q40[24..32].copy_from_slice(&1024u64.to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x500, &self_q40).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_CONTAINER_PATH as u64, ava + 0x500, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        safari.task.vm.lock().read_user_cstring(ava + 0x2000, 1024).unwrap(),
        "/private/var/root/Library/Containers/com.apple.Safari/Data"
    );

    secinit.task.vm.lock().write_user_bytes(sva + 0x3F0, &64u64.to_le_bytes()).unwrap();
    assert_eq!(
        call_ok(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_PROC_GET_INFO as u64, sva + 0x100, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(secinit.task.vm.lock().read_user_cstring(sva + 0x400, 64).unwrap(), "com.apple.app-sandbox");

    p51[0..8].copy_from_slice(&SANDBOX_PROC_INFO_CONTAINER.to_le_bytes());
    secinit.task.vm.lock().write_user_bytes(sva + 0x3F0, &128u64.to_le_bytes()).unwrap();
    secinit.task.vm.lock().write_user_bytes(sva + 0x100, &p51).unwrap();
    assert_eq!(
        call_ok(&router, &secinit, bsd(SYS_MAC_SYSCALL, sva, SANDBOX_DARWIN24_PROC_GET_INFO as u64, sva + 0x100, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        secinit.task.vm.lock().read_user_cstring(sva + 0x400, 128).unwrap(),
        "/private/var/root/Library/Containers/com.apple.Safari/Data"
    );

    // 7. `_sandbox_note` (`call = 3`) & `_sandbox_extension_release` (`call = 7` / `80`) succeed cleanly
    assert_eq!(call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_SYSCALL_NOTE as u64, 0, 0, 0, 0), &mut st), 0);
    let mut r80 = [0u8; 32];
    r80[0..8].copy_from_slice(&handle.to_le_bytes());
    r80[24..32].copy_from_slice(&(ava + 0x1700).to_le_bytes());
    safari.task.vm.lock().write_user_bytes(ava + 0x600, &r80).unwrap();
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_EXTENSION_RELEASE_LAST as u64, ava + 0x600, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(safari.task.vm.lock().read_user_bytes(ava + 0x1700, 1).unwrap()[0], 1);
    assert_eq!(
        call_ok(&router, &safari, bsd(SYS_MAC_SYSCALL, ava, SANDBOX_DARWIN24_EXTENSION_RELEASE as u64, ava + 0x600, 0, 0, 0), &mut st),
        0
    );
}
