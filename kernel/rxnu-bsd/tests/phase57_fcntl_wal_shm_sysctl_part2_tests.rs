#![forbid(unsafe_code)]

//! Phase LVII (`M281b` + `M284`, `v56.0.0` GA — 100% macOS 26.7.3 Tahoe) Part 2 (`03..05`):
//! 3. `64 MiB` (`0x0400_0000`) Lock-Free/Lazy POSIX `shm_open` (`instlogd` `ftruncate` + `mmap`).
//! 4. `sysctl([CTL_USER = 8, USER_CS_PATH = 1])` (`confstr(_CS_PATH, ...)`).
//! 5. Shared `fileport` (`#430 fileport_makeport` / `#431 fileport_makefd`) `OpenFile` (`fileglob`) cursor.

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    MAP_SHARED, SYS_CLOSE, SYS_FSTAT64, SYS_FTRUNCATE, SYS_MMAP, SYS_SHM_OPEN, SYS_SHM_UNLINK,
    SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::{O_CREAT, O_RDWR};
use rxnu_bsd::vfs::posix_shm::MAX_POSIX_SHM_BYTES;
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

fn new_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn test_p57_03_posix_shm_64mib_instlogd_lazy_ftruncate_and_lock_free_mmap() {
    assert_eq!(MAX_POSIX_SHM_BYTES, 64 * 1024 * 1024);
    let len_64m: usize = 0x0400_0000; // 64 MiB (`instlogd`)

    let vfs = RamFs::new(false);
    let router = new_router();
    let mut stats = SyscallStats::default();
    let proc_a = BsdProcess::spawn_new(5721, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(5722, 0, Arc::clone(&vfs), false);

    let va = 0x3300_0000u64;
    for p in [&proc_a, &proc_b] {
        p.task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(va, false, true, 4096, 0, VmProt::RW)
            .unwrap();
        p.task
            .vm
            .lock()
            .write_user_bytes(va, b"/apple.instlogd.p57\0")
            .unwrap();
    }

    let shm_fd_a = expect_ok(router.dispatch(
        &proc_a,
        &bsd_frame(SYS_SHM_OPEN, va, (O_CREAT | O_RDWR) as u64, 0o600, 0, 0, 0),
        &mut stats,
    )) as u64;
    let shm_fd_b = expect_ok(router.dispatch(
        &proc_b,
        &bsd_frame(SYS_SHM_OPEN, va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    )) as u64;

    // > 64 MiB must return EFBIG, while 64 MiB (`0x0400_0000`) succeeds lazily via `ftruncate`.
    let (shm_obj, _) = proc_a.fds.lock().get_posix_shm(shm_fd_a as i32).unwrap();
    assert_eq!(
        shm_obj.resize(MAX_POSIX_SHM_BYTES + 4096, false),
        Err(Errno::Efbig)
    );

    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_FTRUNCATE, shm_fd_a, len_64m as u64, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_FSTAT64, shm_fd_a, va + 256, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let st_bytes = proc_a
        .task
        .vm
        .lock()
        .read_user_bytes(va + 256, 144)
        .unwrap();
    let st_size = i64::from_le_bytes(st_bytes[96..104].try_into().unwrap());
    assert_eq!(st_size, len_64m as i64);

    // Map full `64 MiB` (`0x0400_0000`) with `PROT_READ | PROT_WRITE` (0x3) & `MAP_SHARED` across both processes!
    let map_va_a = expect_ok(router.dispatch(
        &proc_a,
        &bsd_frame(
            SYS_MMAP,
            0,
            len_64m as u64,
            0x3,
            MAP_SHARED as u64,
            shm_fd_a,
            0,
        ),
        &mut stats,
    )) as u64;
    let map_va_b = expect_ok(router.dispatch(
        &proc_b,
        &bsd_frame(
            SYS_MMAP,
            0,
            len_64m as u64,
            0x3,
            MAP_SHARED as u64,
            shm_fd_b,
            0,
        ),
        &mut stats,
    )) as u64;

    let head_tag = b"INSTLOGD_64M_HDR";
    let tail_off = (len_64m - 16) as u64;
    let tail_tag = b"INSTLOGD_64M_END";
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(map_va_a, head_tag)
        .unwrap();
    proc_a
        .task
        .vm
        .lock()
        .write_user_bytes(map_va_a + tail_off, tail_tag)
        .unwrap();

    assert_eq!(
        proc_b.task.vm.lock().read_user_bytes(map_va_b, 16).unwrap(),
        head_tag
    );
    assert_eq!(
        proc_b
            .task
            .vm
            .lock()
            .read_user_bytes(map_va_b + tail_off, 16)
            .unwrap(),
        tail_tag
    );

    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_CLOSE, shm_fd_a, 0, 0, 0, 0, 0),
            &mut stats
        )),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc_b,
            &bsd_frame(SYS_CLOSE, shm_fd_b, 0, 0, 0, 0, 0),
            &mut stats
        )),
        0
    );
    assert_eq!(
        expect_ok(router.dispatch(
            &proc_a,
            &bsd_frame(SYS_SHM_UNLINK, va, 0, 0, 0, 0, 0),
            &mut stats
        )),
        0
    );
}
