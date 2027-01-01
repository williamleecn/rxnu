#![forbid(unsafe_code)]

//! Wave 17 Track 2 Integration Tests (`xnu-12377.121.6/bsd/sys/fsctl.h` Darwin 25 parity):
//! - Command encodings (`FSIOC_SYNC_VOLUME`, `FSIOC_SET_PACKAGE_EXTS`,
//!   `FSIOC_SET_FSTYPENAME_OVERRIDE`, `FSIOC_ROUTEFS_SETROUTEID`, `FSIOC_FIOSEEKHOLE`,
//!   `FSIOC_FIOSEEKDATA`, `FSIOC_FREEZE_EXTENTS`, `FSIOC_THAW_EXTENTS` and `IOCBASECMD` aliases)
//! - `FSCTL_SYNC_*` flag validation on `SYS_FSCTL` (`#242`) & `SYS_FFSCTL` (`#245`)
//! - `FSIOC_FIOSEEKDATA` / `FSIOC_FIOSEEKHOLE` offset, EOF, `ENXIO`, `EFAULT`, `EISDIR` semantics
//! - `FSIOC_FREEZE_EXTENTS` / `FSIOC_THAW_EXTENTS` root privilege (`EPERM`) and state roundtrip
//! - `FSCTL_GRAFT_*` / `FSCTL_UNGRAFT_*` flag mask validation

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::Ordering;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::graft_pgo::{
    is_path_extents_frozen, is_valid_fsctl_graft_flags, is_valid_fsctl_sync_flags,
    is_valid_fsctl_ungraft_flags, validate_fsctl_graft_flags, validate_fsctl_sync_flags,
    validate_fsctl_ungraft_flags, FSCTL_FIOSEEKDATA, FSCTL_FIOSEEKHOLE, FSCTL_FREEZE_EXTENTS,
    FSCTL_GRAFT_ALTERNATE_SHARED_REGION, FSCTL_GRAFT_PANIC_ON_AUTHFAIL, FSCTL_GRAFT_PRESERVE_GRAFT,
    FSCTL_GRAFT_PRESERVE_MOUNT, FSCTL_GRAFT_STRICT_AUTH, FSCTL_GRAFT_SYSTEM_CONTENT,
    FSCTL_GRAFT_VALID_FLAGS, FSCTL_ROUTEFS_SETROUTEID, FSCTL_SET_FSTYPENAME_OVERRIDE,
    FSCTL_SET_PACKAGE_EXTS, FSCTL_SYNC_FULLSYNC, FSCTL_SYNC_VALID_FLAGS, FSCTL_SYNC_VOLUME,
    FSCTL_SYNC_WAIT, FSCTL_THAW_EXTENTS, FSCTL_UNGRAFT_NOFORCE, FSCTL_UNGRAFT_UNGRAFTALL,
    FSCTL_UNGRAFT_VALID_FLAGS, FSIOC_FIOSEEKDATA, FSIOC_FIOSEEKHOLE, FSIOC_FREEZE_EXTENTS,
    FSIOC_GRAFT_VERSION, FSIOC_ROUTEFS_SETROUTEID, FSIOC_SET_FSTYPENAME_OVERRIDE,
    FSIOC_SET_PACKAGE_EXTS, FSIOC_SYNC_VOLUME, FSIOC_THAW_EXTENTS,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_FFSCTL, SYS_FSCTL};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_RDONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0000,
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

fn setup_env(
    file_path: &str,
    data: &[u8],
) -> (Arc<BsdProcess>, Arc<XnuSyscallRouter>, u64, u64) {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode(file_path, 0o100644, data.to_vec())
        .unwrap();
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(917, 0, Arc::clone(&vfs), false);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    let mut path_bytes = file_path.as_bytes().to_vec();
    path_bytes.push(0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, &path_bytes)
        .unwrap();
    let data_va = scratch + 0x1000;
    (proc, router, scratch, data_va)
}

fn dispatch_raw(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> SyscallAction {
    let mut stats = SyscallStats::default();
    router.dispatch(proc, &bsd_frame(num, a0, a1, a2, a3), &mut stats)
}

#[test]
fn test_fsctl_h_darwin25_command_encodings_match_xnu_12377() {
    const IOCPARM_MASK: u64 = 0x1fff;
    const IOC_VOID: u64 = 0x2000_0000;
    const IOC_IN: u64 = 0x8000_0000;
    const IOC_OUT: u64 = 0x4000_0000;
    const IOC_INOUT: u64 = IOC_IN | IOC_OUT;

    let ioc = |dir: u64, grp: u8, num: u8, len: u64| -> u64 {
        dir | ((len & IOCPARM_MASK) << 16) | ((grp as u64) << 8) | (num as u64)
    };
    let iocbase = |cmd: u64| -> u64 { cmd & !(IOCPARM_MASK << 16) };

    assert_eq!(FSCTL_SYNC_FULLSYNC, 1 << 0);
    assert_eq!(FSCTL_SYNC_WAIT, 1 << 1);
    assert_eq!(FSCTL_SYNC_VALID_FLAGS, 0x3);

    assert_eq!(FSIOC_SYNC_VOLUME, ioc(IOC_IN, b'A', 1, 4));
    assert_eq!(FSCTL_SYNC_VOLUME, iocbase(FSIOC_SYNC_VOLUME));
    assert_eq!(FSIOC_SET_PACKAGE_EXTS, ioc(IOC_IN, b'A', 2, 16));
    assert_eq!(FSCTL_SET_PACKAGE_EXTS, iocbase(FSIOC_SET_PACKAGE_EXTS));
    assert_eq!(FSIOC_SET_FSTYPENAME_OVERRIDE, ioc(IOC_IN, b'A', 10, 16));
    assert_eq!(
        FSCTL_SET_FSTYPENAME_OVERRIDE,
        iocbase(FSIOC_SET_FSTYPENAME_OVERRIDE)
    );
    assert_eq!(FSIOC_ROUTEFS_SETROUTEID, ioc(IOC_VOID, b'A', 15, 0));
    assert_eq!(FSCTL_ROUTEFS_SETROUTEID, iocbase(FSIOC_ROUTEFS_SETROUTEID));
    assert_eq!(FSIOC_FIOSEEKHOLE, ioc(IOC_INOUT, b'A', 16, 8));
    assert_eq!(FSCTL_FIOSEEKHOLE, iocbase(FSIOC_FIOSEEKHOLE));
    assert_eq!(FSIOC_FIOSEEKDATA, ioc(IOC_INOUT, b'A', 17, 8));
    assert_eq!(FSCTL_FIOSEEKDATA, iocbase(FSIOC_FIOSEEKDATA));
    assert_eq!(FSIOC_FREEZE_EXTENTS, ioc(IOC_VOID, b'h', 20, 0));
    assert_eq!(FSCTL_FREEZE_EXTENTS, iocbase(FSIOC_FREEZE_EXTENTS));
    assert_eq!(FSIOC_THAW_EXTENTS, ioc(IOC_VOID, b'h', 21, 0));
    assert_eq!(FSCTL_THAW_EXTENTS, iocbase(FSIOC_THAW_EXTENTS));
    assert_eq!(FSIOC_GRAFT_VERSION, 2);
}

#[test]
fn test_fsctl_sync_volume_flag_validation_path_and_fd() {
    let (proc, router, path_va, data_va) = setup_env("/tmp/w17_sync.bin", b"sync-test");
    let fd = proc.fds.lock().open("/tmp/w17_sync.bin", O_RDONLY).unwrap();

    // Null pointer must fail with EFAULT on both fsctl and ffsctl.
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_SYNC_VOLUME, 0, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Efault as u32
    ));
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_SYNC_VOLUME, 0, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Efault as u32
    ));

    // All valid flag combinations must succeed.
    for flags in [
        0u32,
        FSCTL_SYNC_FULLSYNC,
        FSCTL_SYNC_WAIT,
        FSCTL_SYNC_FULLSYNC | FSCTL_SYNC_WAIT,
    ] {
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &flags.to_le_bytes())
            .unwrap();
        assert!(matches!(
            dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_SYNC_VOLUME, data_va, 0),
            SyscallAction::ReturnToUser(0)
        ));
        assert!(matches!(
            dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_SYNC_VOLUME, data_va, 0),
            SyscallAction::ReturnToUser(0)
        ));
    }

    // Unknown flags must be rejected with EINVAL.
    for bad in [0x4u32, 0x10, 0x8000_0000] {
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &bad.to_le_bytes())
            .unwrap();
        assert!(matches!(
            dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_SYNC_VOLUME, data_va, 0),
            SyscallAction::ReturnBsdError(e) if e == Errno::Einval as u32
        ));
        assert!(matches!(
            dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_SYNC_VOLUME, data_va, 0),
            SyscallAction::ReturnBsdError(e) if e == Errno::Einval as u32
        ));
    }
    proc.fds.lock().close(fd).unwrap();
}

#[test]
fn test_fsctl_fioseekdata_and_fioseekhole_dense_file_and_errors() {
    let payload = vec![0xABu8; 8192];
    let (proc, router, path_va, data_va) = setup_env("/tmp/w17_seek.bin", &payload);
    let fd = proc.fds.lock().open("/tmp/w17_seek.bin", O_RDONLY).unwrap();

    let read_i64 = |proc: &Arc<BsdProcess>, va: u64| -> i64 {
        let mut b = [0u8; 8];
        proc.task.vm.lock().read_user_into(va, &mut b).unwrap();
        i64::from_le_bytes(b)
    };

    // Null pointer -> EFAULT
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_FIOSEEKHOLE, 0, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Efault as u32
    ));
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_FIOSEEKDATA, 0, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Efault as u32
    ));

    // Dense file: SEEK_DATA(0) == 0, SEEK_DATA(1234) == 1234, SEEK_HOLE(0) == 8192 (via fsctl & ffsctl)
    for (cmd, input, expected, is_fd) in [
        (FSIOC_FIOSEEKDATA, 0i64, 0i64, false),
        (FSIOC_FIOSEEKDATA, 1234i64, 1234i64, true),
        (FSIOC_FIOSEEKHOLE, 0i64, 8192i64, false),
        (FSIOC_FIOSEEKHOLE, 4096i64, 8192i64, true),
    ] {
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &input.to_le_bytes())
            .unwrap();
        let act = if is_fd {
            dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, cmd, data_va, 0)
        } else {
            dispatch_raw(&router, &proc, SYS_FSCTL, path_va, cmd, data_va, 0)
        };
        assert!(matches!(act, SyscallAction::ReturnToUser(0)));
        assert_eq!(read_i64(&proc, data_va), expected);
    }

    // Offset at EOF -> ENXIO
    proc.task
        .vm
        .lock()
        .write_user_bytes(data_va, &8192i64.to_le_bytes())
        .unwrap();
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_FIOSEEKDATA, data_va, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Enxio as u32
    ));
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_FIOSEEKHOLE, data_va, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Enxio as u32
    ));

    // Negative offset -> EINVAL (matches Phase 65 RXNU contract)
    proc.task
        .vm
        .lock()
        .write_user_bytes(data_va, &(-1i64).to_le_bytes())
        .unwrap();
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_FIOSEEKHOLE, data_va, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Einval as u32
    ));

    proc.fds.lock().close(fd).unwrap();
}

#[test]
fn test_fsctl_freeze_and_thaw_extents_privilege_and_roundtrip() {
    let target = "/tmp/w17_extents.bin";
    let (proc, router, path_va, _data_va) = setup_env(target, b"extents-data");
    let fd = proc.fds.lock().open(target, O_RDONLY).unwrap();

    // Non-root must receive EPERM for both freeze and thaw.
    proc.euid.store(501, Ordering::Release);
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_FREEZE_EXTENTS, 0, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Eperm as u32
    ));
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_THAW_EXTENTS, 0, 0),
        SyscallAction::ReturnBsdError(e) if e == Errno::Eperm as u32
    ));
    assert!(!is_path_extents_frozen(target));

    // Root freeze via fsctl -> frozen, then thaw via ffsctl -> not frozen.
    proc.euid.store(0, Ordering::Release);
    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FSCTL, path_va, FSIOC_FREEZE_EXTENTS, 0, 0),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(is_path_extents_frozen(target));

    assert!(matches!(
        dispatch_raw(&router, &proc, SYS_FFSCTL, fd as u64, FSIOC_THAW_EXTENTS, 0, 0),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(!is_path_extents_frozen(target));

    proc.fds.lock().close(fd).unwrap();
}

#[test]
fn test_fsctl_graft_and_ungraft_flag_masks() {
    assert_eq!(FSCTL_GRAFT_PRESERVE_MOUNT, 0x01);
    assert_eq!(FSCTL_GRAFT_ALTERNATE_SHARED_REGION, 0x02);
    assert_eq!(FSCTL_GRAFT_SYSTEM_CONTENT, 0x04);
    assert_eq!(FSCTL_GRAFT_PANIC_ON_AUTHFAIL, 0x08);
    assert_eq!(FSCTL_GRAFT_STRICT_AUTH, 0x10);
    assert_eq!(FSCTL_GRAFT_PRESERVE_GRAFT, 0x20);
    assert_eq!(FSCTL_GRAFT_VALID_FLAGS, 0x3F);

    assert_eq!(FSCTL_UNGRAFT_UNGRAFTALL, 0x01);
    assert_eq!(FSCTL_UNGRAFT_NOFORCE, 0x02);
    assert_eq!(FSCTL_UNGRAFT_VALID_FLAGS, 0x03);

    assert!(is_valid_fsctl_sync_flags(0));
    assert!(is_valid_fsctl_sync_flags(FSCTL_SYNC_VALID_FLAGS));
    assert!(!is_valid_fsctl_sync_flags(0x4));
    assert_eq!(validate_fsctl_sync_flags(FSCTL_SYNC_WAIT), Ok(()));
    assert_eq!(validate_fsctl_sync_flags(0x8), Err(Errno::Einval));

    assert!(is_valid_fsctl_graft_flags(0));
    assert!(is_valid_fsctl_graft_flags(FSCTL_GRAFT_VALID_FLAGS));
    assert!(!is_valid_fsctl_graft_flags(0x40));
    assert_eq!(
        validate_fsctl_graft_flags(FSCTL_GRAFT_SYSTEM_CONTENT | FSCTL_GRAFT_STRICT_AUTH),
        Ok(())
    );
    assert_eq!(validate_fsctl_graft_flags(0x80), Err(Errno::Einval));

    assert!(is_valid_fsctl_ungraft_flags(0));
    assert!(is_valid_fsctl_ungraft_flags(FSCTL_UNGRAFT_VALID_FLAGS));
    assert!(!is_valid_fsctl_ungraft_flags(0x4));
    assert_eq!(validate_fsctl_ungraft_flags(FSCTL_UNGRAFT_NOFORCE), Ok(()));
    assert_eq!(validate_fsctl_ungraft_flags(0x10), Err(Errno::Einval));
}
