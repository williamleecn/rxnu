#![forbid(unsafe_code)]

//! Stage M60 (`v11.0.0` GA) — External Integration Tests for Darwin System V Shared Memory
//! (`#262 shmat`, `#263 shmctl`, `#264 shmdt`, `#265 shmget`, `fork()` Inheritance, `IPC_RMID`,
//! and `sysctl kern.shared_region_shm_summary`) (Part 2).

extern crate alloc;

use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SYS_SHMGET,
    SYS_SYSCTLBYNAME,
};
use rxnu_bsd::sysv_shm::{
    DarwinShmidDs, DARWIN_SHMID_DS_SIZE, IPC_CREAT, IPC_EXCL, IPC_PRIVATE, IPC_RMID, IPC_SET,
    IPC_STAT, SHM_RDONLY, SHM_RND,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn make_bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0040,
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
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let mig = IokitMigServer::new(reg, exec);
    XnuSyscallRouter::new(mig)
}

fn assert_ok_zero(act: SyscallAction) {
    match act {
        SyscallAction::ReturnToUser(0) => {}
        other => panic!("expected ReturnToUser(0), got {:?}", other),
    }
}

fn assert_bsd_err(act: SyscallAction, err: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) if code == err.code() => {}
        other => panic!("expected ReturnBsdError({:?}), got {:?}", err, other),
    }
}

#[test]
fn test_sysv_shm_syscalls_fork_inheritance_rmid_and_sysctl_summary() {
    let vfs = RamFs::new(false);
    let router = new_router();
    let mut stats = SyscallStats::default();

    let parent = BsdProcess::spawn_new(700, 0, vfs.clone(), false);
    parent.task.set_single_user_null_bootstrap(true);
    let ubuf_va = 0x3000_0000u64;
    parent
        .task
        .vm
        .lock()
        .map_fixed_range(ubuf_va, 0x2000, &[0u8; 0x2000], VmProt::RW)
        .unwrap();

    let key = 0x1100_0060i32;
    let SyscallAction::ReturnToUser(shmid_i64) = router.dispatch(
        &parent,
        &make_bsd_frame(
            SYS_SHMGET,
            key as u64,
            8192,
            (IPC_CREAT | IPC_EXCL | 0o640) as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ) else {
        panic!("shmget failed");
    };
    let shmid = shmid_i64 as i32;
    assert!(shmid > 0);

    assert_bsd_err(
        router.dispatch(
            &parent,
            &make_bsd_frame(
                SYS_SHMGET,
                key as u64,
                8192,
                (IPC_CREAT | IPC_EXCL | 0o640) as u64,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        Errno::Eexist,
    );

    let SyscallAction::ReturnToUser(shm_va_i64) = router.dispatch(
        &parent,
        &make_bsd_frame(
            SYS_SHMAT,
            shmid as u64,
            0x4500_0123,
            SHM_RND as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ) else {
        panic!("shmat failed");
    };
    let shm_va = shm_va_i64 as u64;
    assert_eq!(shm_va, 0x4500_0000);

    parent
        .task
        .vm
        .lock()
        .write_user_bytes(shm_va, b"RXNU_SYSV_SHM_PARENT")
        .unwrap();

    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_STAT as u64, ubuf_va, 0, 0, 0),
        &mut stats,
    ));
    let raw_ds = parent
        .task
        .vm
        .lock()
        .read_user_bytes(ubuf_va, DARWIN_SHMID_DS_SIZE)
        .unwrap();
    let mut ds = DarwinShmidDs::decode(&raw_ds).unwrap();
    assert_eq!(ds.shm_segsz, 8192);
    assert_eq!(ds.shm_cpid, 700);
    assert_eq!(ds.shm_lpid, 700);
    assert_eq!(ds.shm_nattch, 1);
    ds.mode = 0o660;
    parent
        .task
        .vm
        .lock()
        .write_user_bytes(ubuf_va, &ds.encode())
        .unwrap();
    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_SET as u64, ubuf_va, 0, 0, 0),
        &mut stats,
    ));

    let peer = BsdProcess::spawn_new(701, 0, vfs.clone(), false);
    let SyscallAction::ReturnToUser(peer_va_i64) = router.dispatch(
        &peer,
        &make_bsd_frame(SYS_SHMAT, shmid as u64, 0, SHM_RDONLY as u64, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("peer shmat failed");
    };
    let peer_va = peer_va_i64 as u64;
    let peer_seen = peer.task.vm.lock().read_user_bytes(peer_va, 20).unwrap();
    assert_eq!(&peer_seen, b"RXNU_SYSV_SHM_PARENT");

    // Second RW process attaches and mutates page 1 while child PID 702 inherits via fork()
    let writer = BsdProcess::spawn_new(703, 0, vfs.clone(), false);
    let SyscallAction::ReturnToUser(writer_va_i64) = router.dispatch(
        &writer,
        &make_bsd_frame(SYS_SHMAT, shmid as u64, 0, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("writer shmat failed");
    };
    let writer_va = writer_va_i64 as u64;
    writer
        .task
        .vm
        .lock()
        .write_user_bytes(writer_va + 4096, b"CHILD_PAGE1_SHARED!")
        .unwrap();
    assert_eq!(
        &parent
            .task
            .vm
            .lock()
            .read_user_bytes(shm_va + 4096, 19)
            .unwrap(),
        b"CHILD_PAGE1_SHARED!"
    );
    vfs.sysv_shm.inherit_on_fork(parent.pid, 702);

    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_STAT as u64, ubuf_va, 0, 0, 0),
        &mut stats,
    ));
    let ds4 = DarwinShmidDs::decode(
        &parent
            .task
            .vm
            .lock()
            .read_user_bytes(ubuf_va, DARWIN_SHMID_DS_SIZE)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ds4.shm_nattch, 4);

    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_RMID as u64, 0, 0, 0, 0),
        &mut stats,
    ));

    let SyscallAction::ReturnToUser(priv_id) = router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMGET, IPC_PRIVATE as u64, 4096, 0o600, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("IPC_PRIVATE shmget failed");
    };
    assert_ne!(priv_id as i32, shmid);
    let _ = router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMCTL, priv_id as u64, IPC_RMID as u64, 0, 0, 0, 0),
        &mut stats,
    );

    vfs.record_child_exit_for_proc(702, 700, 700, 0, 0);
    vfs.record_child_exit_for_proc(703, 700, 700, 0, 0);
    assert_ok_zero(router.dispatch(
        &peer,
        &make_bsd_frame(SYS_SHMDT, peer_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(SYS_SHMDT, shm_va, 0, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_bsd_err(
        router.dispatch(
            &parent,
            &make_bsd_frame(SYS_SHMCTL, shmid as u64, IPC_STAT as u64, ubuf_va, 0, 0, 0),
            &mut stats,
        ),
        Errno::Einval,
    );

    let name = b"kern.shared_region_shm_summary\0";
    let name_va = ubuf_va + 0x200;
    let out_va = ubuf_va + 0x300;
    let len_va = ubuf_va + 0x700;
    {
        let mut vm = parent.task.vm.lock();
        vm.write_user_bytes(name_va, name).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert_ok_zero(router.dispatch(
        &parent,
        &make_bsd_frame(
            SYS_SYSCTLBYNAME,
            name_va,
            (name.len() - 1) as u64,
            out_va,
            len_va,
            0,
            0,
        ),
        &mut stats,
    ));
    let summary = parent
        .task
        .vm
        .lock()
        .read_user_cstring(out_va, 512)
        .unwrap();
    assert!(summary.contains("shm_active=0"), "summary={}", summary);
    assert!(summary.contains("shm_reclaimed=2"), "summary={}", summary);
}
