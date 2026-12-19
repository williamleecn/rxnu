//! Shared test helpers for `m52_evfilt_vnode_fsevents_part2_tests`.

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{O_RDONLY, RamFs};
use rxnu_bsd::vfs::fsevents_consts::{
    FSEVENTS_CLONE, FSE_CONTENT_MODIFIED, FSE_CREATE_DIR, FSE_CREATE_FILE, FSE_DELETE,
    FSE_IGNORE, FSE_MAX_EVENTS, FSE_RENAME, FSE_REPORT, FSE_XATTR_MODIFIED, FSE_XATTR_REMOVED,
};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

pub(crate) fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0400,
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

pub(crate) fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

pub(crate) fn new_test_router_and_proc() -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();
    let proc = BsdProcess::spawn_new(42, 0, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x8000)
        .expect("alloc scratch");
    (router, proc, scratch)
}

pub(crate) fn open_and_clone_fsevents(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    base: u64,
    stats: &mut SyscallStats,
) -> i32 {
    proc.task
        .vm
        .lock()
        .write_user_bytes(base, b"/dev/fsevents\0")
        .unwrap();
    let ctrl_fd = match router.dispatch(
        proc,
        &bsd_frame(SYS_OPEN, base, O_RDONLY as u64, 0, 0, 0, 0),
        stats,
    ) {
        SyscallAction::ReturnToUser(fd) => fd as i32,
        other => panic!("open /dev/fsevents failed: {:?}", other),
    };

    // Subscribe to CREATE_FILE, DELETE, RENAME, CONTENT_MODIFIED, CREATE_DIR, XATTR_MODIFIED, XATTR_REMOVED
    let mut mask = [FSE_IGNORE as u8; FSE_MAX_EVENTS];
    for idx in [
        FSE_CREATE_FILE,
        FSE_DELETE,
        FSE_RENAME,
        FSE_CONTENT_MODIFIED,
        FSE_CREATE_DIR,
        FSE_XATTR_MODIFIED,
        FSE_XATTR_REMOVED,
    ] {
        mask[idx as usize] = FSE_REPORT as u8;
    }
    let mask_va = base + 0x100;
    let out_fd_va = base + 0x140;
    let clone_args_va = base + 0x180;
    proc.task.vm.lock().write_user_bytes(mask_va, &mask).unwrap();
    let mut clone_args = [0u8; 24];
    clone_args[0..8].copy_from_slice(&mask_va.to_le_bytes());
    clone_args[8..12].copy_from_slice(&(FSE_MAX_EVENTS as i32).to_le_bytes());
    clone_args[12..16].copy_from_slice(&16i32.to_le_bytes()); // queue depth = 16
    clone_args[16..24].copy_from_slice(&out_fd_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(clone_args_va, &clone_args)
        .unwrap();

    expect_ret(
        router.dispatch(
            proc,
            &bsd_frame(
                SYS_IOCTL,
                ctrl_fd as u64,
                FSEVENTS_CLONE,
                clone_args_va,
                0,
                0,
                0,
            ),
            stats,
        ),
        0,
    );
    let clone_fd_bytes = proc.task.vm.lock().read_user_bytes(out_fd_va, 4).unwrap();
    let clone_fd = i32::from_le_bytes(clone_fd_bytes.try_into().unwrap());
    assert!(clone_fd >= 3);
    let _ = router.dispatch(
        proc,
        &bsd_frame(SYS_CLOSE, ctrl_fd as u64, 0, 0, 0, 0, 0),
        stats,
    );
    clone_fd
}
