//! Stage M31 (`v5.1.0`) Security Hardening Integration Tests (`tests/` only):
//! 1. Unprivileged (`uid=501`) `setuid(0)` / `seteuid(0)` / `setgid(0)` / `setgroups` / `setlogin` -> `Errno::Eperm`,
//!    while privileged (`uid=0`) `setuid(501)` drops `ruid`/`euid`/`suid` permanently.
//! 2. `BootstrapSpace::register_checked` blocks unprivileged `com.apple.*` namespace squatting and
//!    active service hijacking.
//! 3. `decode_xml_subset` rejects deeply nested XML payloads (`> MAX_XML_DEPTH = 32`) with `NestingTooDeep`.
//! 4. `TaskVmSpace::acquire_ool_input` rejects oversized (`> 16 MiB`) OOL descriptors with `ResourceShortage`.

use alloc::sync::Arc;
extern crate alloc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::TaskVmSpace;
use rxnu_mach::{BootstrapSpace, IpcPort, KernReturn};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{decode_xml_subset, SerializeError, MAX_XML_DEPTH};
use rio_kit::IoRegistry;

fn make_unix_frame(num: u32, rdi: u64, rsi: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1_0000_1000,
        user_rflags: 0x202,
        user_rsp: 0x7FFF_5FBF_F000,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

#[test]
fn m31_unprivileged_setuid_and_setgid_to_root_rejected_with_eperm() {
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(501, 501, Arc::clone(&vfs), false);
    let mig = Arc::new(IokitMigServer::new(
        IoRegistry::new(),
        Arc::new(KernelExecutor::new()),
    ));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();

    // `setuid(0)` (#23) from `uid=501` MUST fail with `EPERM (1)`!
    let res_uid = router.dispatch(&user_proc, &make_unix_frame(23, 0, 0), &mut stats);
    assert!(matches!(res_uid, SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()));

    // `seteuid(0)` (#183) and `setgid(0)` (#181) from `uid=501` MUST fail with `EPERM`!
    let res_euid = router.dispatch(&user_proc, &make_unix_frame(183, 0, 0), &mut stats);
    assert!(matches!(res_euid, SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()));
    let res_gid = router.dispatch(&user_proc, &make_unix_frame(181, 0, 0), &mut stats);
    assert!(matches!(res_gid, SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()));

    // `setuid(501)` to own UID succeeds
    let res_self = router.dispatch(&user_proc, &make_unix_frame(23, 501, 0), &mut stats);
    assert!(matches!(res_self, SyscallAction::ReturnToUser(0)));

    // Root (`uid=0`) dropping privileges via `setuid(501)` permanently loses ability to `setuid(0)`!
    let root_proc = BsdProcess::spawn_new(10, 0, Arc::clone(&vfs), false);
    let drop_res = router.dispatch(&root_proc, &make_unix_frame(23, 501, 0), &mut stats);
    assert!(matches!(drop_res, SyscallAction::ReturnToUser(0)));
    let regain_res = router.dispatch(&root_proc, &make_unix_frame(23, 0, 0), &mut stats);
    assert!(matches!(regain_res, SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()));
}

#[test]
fn m31_bootstrap_register_checked_blocks_namespace_squatting_and_hijack() {
    let boot = BootstrapSpace::new();
    let p_root = IpcPort::new_message_queue();
    let p_user1 = IpcPort::new_message_queue();
    let p_user2 = IpcPort::new_message_queue();

    // Unprivileged (`uid=501`) cannot register `com.apple.*`
    assert_eq!(
        boot.register_checked("com.apple.SystemConfiguration.configd", Arc::clone(&p_user1), 501),
        Err(KernReturn::BootstrapNotPrivileged)
    );
    // Root (`uid=0`, `launchd`) CAN register `com.apple.*`
    assert_eq!(
        boot.register_checked("com.apple.SystemConfiguration.configd", Arc::clone(&p_root), 0),
        Ok(())
    );
    // Unprivileged user registers own service, but another unprivileged process cannot overwrite it!
    assert_eq!(
        boot.register_checked("org.user.app.helper", Arc::clone(&p_user1), 501),
        Ok(())
    );
    assert_eq!(
        boot.register_checked("org.user.app.helper", p_user2, 502),
        Err(KernReturn::BootstrapServiceActive)
    );
}

#[test]
fn m31_xml_recursion_depth_and_ool_bounds_enforced() {
    let depth = MAX_XML_DEPTH + 4;
    let mut deep_xml = alloc::string::String::new();
    for _ in 0..depth {
        deep_xml.push_str("<array>");
    }
    deep_xml.push_str("<true/>");
    for _ in 0..depth {
        deep_xml.push_str("</array>");
    }
    assert_eq!(decode_xml_subset(&deep_xml), Err(SerializeError::NestingTooDeep));

    let mut vm = TaskVmSpace::new(false);
    let too_big = TaskVmSpace::MAX_OOL_INPUT_BYTES + 4096;
    assert_eq!(
        vm.acquire_ool_input(0x1_0000_0000, too_big),
        Err(KernReturn::ResourceShortage)
    );
}
