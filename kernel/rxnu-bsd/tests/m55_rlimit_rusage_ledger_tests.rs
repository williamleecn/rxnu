//! Stage M55 (`v10.0.0` GA) — External Integration Tests for Darwin POSIX Resource Limits
//! (`getrlimit`/`setrlimit` Live Enforcement: `RLIMIT_NOFILE`, `RLIMIT_FSIZE` + `SIGXFSZ`,
//! `RLIMIT_AS`, `RLIMIT_NPROC` + `fork` Inheritance), `proc_pid_rusage` (`RUSAGE_INFO_V0..V6`),
//! Mach Task `ledger` (`#373`), Jetsam `memorystatus_control` (`#440`/`#453`/`#534`), &
//! `sysctl kern.rlimit_ledger_summary` (`[1, 136]`).

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger_consts::*;
use rxnu_bsd::signal::{sig_bit, SIGXFSZ};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

#[allow(clippy::too_many_arguments)]
fn make_bsd_frame(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> SyscallFrame {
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

fn expect_ret(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn expect_err(act: SyscallAction, code: u32) {
    match act {
        SyscallAction::ReturnBsdError(c) => assert_eq!(c, code),
        other => panic!("expected ReturnBsdError({}), got {:?}", code, other),
    }
}

fn setup_router_and_proc(pid: u32, uid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp");
    let proc = BsdProcess::spawn_new(pid, uid, vfs, false);
    let scratch = proc
        .task
        .vm
        .lock()
        .alloc_user_rw_buffer(0x4000)
        .expect("alloc scratch");
    (router, proc, scratch)
}

#[test]
fn test_m55_rlimit_nofile_fsize_sigxfsz_and_nonroot_eperm() {
    let (router, proc, scratch) = setup_router_and_proc(550, 501);
    let mut stats = SyscallStats::default();

    // Non-root cannot raise RLIMIT_STACK hard limit above 64 MiB -> EPERM (1)
    let mut bad_rl = [0u8; 16];
    bad_rl[0..8].copy_from_slice(&(8u64 * 1024 * 1024).to_le_bytes());
    bad_rl[8..16].copy_from_slice(&(128u64 * 1024 * 1024).to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &bad_rl).unwrap();
    let act = router.dispatch(
        &proc,
        &make_bsd_frame(195, RLIMIT_STACK as u64 | 0x1000, scratch, 0, 0, 0, 0),
        &mut stats,
    );
    expect_err(act, Errno::Eperm.code());

    // Set RLIMIT_NOFILE cur=4 (fds 0,1,2 open -> 1 more open succeeds as fd=3, next fails EMFILE!)
    let mut nf_rl = [0u8; 16];
    nf_rl[0..8].copy_from_slice(&4u64.to_le_bytes());
    nf_rl[8..16].copy_from_slice(&1024u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &nf_rl).unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(195, RLIMIT_NOFILE as u64, scratch, 0, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let fd3 = proc.fds.lock().open("/dev/null", O_RDONLY).unwrap();
    assert_eq!(fd3, 3);
    assert_eq!(
        proc.fds.lock().open("/dev/null", O_RDONLY),
        Err(Errno::Emfile)
    );
    proc.fds.lock().close(fd3).unwrap();

    // Restore NOFILE=64 and test RLIMIT_FSIZE=12 -> 12B write OK, +4B write -> EFBIG + SIGXFSZ!
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, 501, RLIMIT_NOFILE as u32, 64, 1024)
        .unwrap();
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, 501, RLIMIT_FSIZE as u32, 12, RLIM_INFINITY)
        .unwrap();
    let wfd = proc
        .fds
        .lock()
        .open("/tmp/fsize_cap.bin", O_RDWR | O_CREAT)
        .unwrap();
    assert_eq!(proc.fds.lock().write(wfd, &[b'A'; 12]).unwrap(), 12);
    assert_eq!(proc.fds.lock().write(wfd, &[b'B'; 4]), Err(Errno::Efbig));
    assert_ne!(proc.signals.lock().pending_mask & sig_bit(SIGXFSZ), 0);
}

#[test]
fn test_m55_rlimit_as_enomem_nproc_eagain_and_fork_inheritance() {
    let (router, proc, _scratch) = setup_router_and_proc(551, 0);
    let mut stats = SyscallStats::default();

    // Lower RLIMIT_AS to 32 KiB -> 512 KiB anonymous mmap must fail with ENOMEM (12)
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, 0, RLIMIT_AS as u32, 32 * 1024, RLIM_INFINITY)
        .unwrap();
    let mmap_act = router.dispatch(
        &proc,
        &make_bsd_frame(197, 0, 512 * 1024, 0x3, 0x1002, u64::MAX, 0),
        &mut stats,
    );
    expect_err(mmap_act, Errno::Enomem.code());

    // Lower RLIMIT_NPROC to 1 explicitly -> check_nproc_limit must reject with EAGAIN
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, 0, RLIMIT_NPROC as u32, 1, 64)
        .unwrap();
    assert_eq!(
        proc.vfs.rlimit_ledger.check_nproc_limit(&proc.vfs, proc.pid, 0),
        Err(Errno::Eagain)
    );

    // Raise NPROC to 16 and verify `inherit_on_fork` copies custom RLIMIT_NOFILE=77 to child
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, 0, RLIMIT_NPROC as u32, 16, 64)
        .unwrap();
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, 0, RLIMIT_NOFILE as u32, 77, 512)
        .unwrap();
    proc.vfs.rlimit_ledger.inherit_on_fork(proc.pid, 552);
    let child_nf = proc
        .vfs
        .rlimit_ledger
        .get_rlimit_pair(552, RLIMIT_NOFILE as u32)
        .unwrap();
    assert_eq!((child_nf.cur, child_nf.max), (77, 512));
    let mut forked_fds = proc.fds.lock().clone_for_fork();
    forked_fds.set_owner_pid(552);
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(552, 0, RLIMIT_NOFILE as u32, 4, 512)
        .unwrap();
    let cfd3 = forked_fds.open("/dev/null", O_RDONLY).unwrap();
    assert_eq!(cfd3, 3);
    assert_eq!(forked_fds.open("/dev/null", O_RDONLY), Err(Errno::Emfile));
}

#[test]
fn test_m55_proc_pid_rusage_v0_to_v6_and_task_ledger_373() {
    let (router, proc, scratch) = setup_router_and_proc(553, 0);
    let mut stats = SyscallStats::default();

    for (flavor, expected_sz) in [
        (RUSAGE_INFO_V0, SIZEOF_RUSAGE_INFO_V0),
        (RUSAGE_INFO_V2, SIZEOF_RUSAGE_INFO_V2),
        (RUSAGE_INFO_V4, SIZEOF_RUSAGE_INFO_V4),
        (RUSAGE_INFO_V6, SIZEOF_RUSAGE_INFO_V6),
    ] {
        let (blob, rc) = proc
            .vfs
            .rlimit_ledger
            .encode_proc_pid_rusage(&proc.vfs, proc.pid, flavor, expected_sz)
            .unwrap();
        assert_eq!(rc, 0);
        assert_eq!(blob.len(), expected_sz);
        assert_eq!(&blob[0..4], b"RXNU");
        let res_sz = u64::from_le_bytes(blob[64..72].try_into().unwrap());
        let fp_sz = u64::from_le_bytes(blob[72..80].try_into().unwrap());
        assert!(res_sz >= 8192);
        assert!(fp_sz >= 8192);
    }

    // `#373 SYS_LEDGER`: LEDGER_TEMPLATE_INFO (2), LEDGER_LIMIT (3), LEDGER_ENTRY_INFO (1)
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, &5i32.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(373, LEDGER_TEMPLATE_INFO as u64, scratch + 64, scratch, 0, 0, 0),
            &mut stats,
        ),
        0,
    );
    let tpl_bytes = proc
        .task
        .vm
        .lock()
        .read_user_bytes(scratch + 64, SIZEOF_LEDGER_TEMPLATE_INFO * 3)
        .unwrap();
    assert_eq!(&tpl_bytes[2 * 96..2 * 96 + 14], b"phys_footprint");

    let mut llim = [0u8; SIZEOF_LEDGER_LIMIT_ARGS];
    llim[0..14].copy_from_slice(b"phys_footprint");
    llim[32..40].copy_from_slice(&(64u64 * 1024 * 1024).to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch + 1024, &llim)
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                373,
                LEDGER_LIMIT as u64,
                proc.pid as u64,
                scratch + 1024,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );

    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, &5i32.to_le_bytes())
        .unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                373,
                LEDGER_ENTRY_INFO as u64,
                proc.pid as u64,
                scratch + 2048,
                scratch,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let ents = proc
        .task
        .vm
        .lock()
        .read_user_bytes(scratch + 2048, 5 * SIZEOF_LEDGER_ENTRY_INFO)
        .unwrap();
    let fp_limit = u64::from_le_bytes(ents[2 * 48 + 24..2 * 48 + 32].try_into().unwrap());
    assert_eq!(fp_limit, 64 * 1024 * 1024);
}

#[test]
fn test_m55_jetsam_memorystatus_440_453_534_and_sysctl_136() {
    let (router, proc, scratch) = setup_router_and_proc(554, 0);
    let mut stats = SyscallStats::default();

    let mut props = [0u8; SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES];
    props[0..4].copy_from_slice(&JETSAM_PRIORITY_FOREGROUND.to_le_bytes());
    props[8..16].copy_from_slice(&0xCAFE_1000u64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(scratch, &props).unwrap();
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES as u64,
                proc.pid as u64,
                0,
                scratch,
                16,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    expect_ret(
        router.dispatch(
            &proc,
            &make_bsd_frame(
                440,
                MEMORYSTATUS_CMD_GET_PRIORITY_LIST as u64,
                proc.pid as u64,
                0,
                scratch + 128,
                24,
                0,
            ),
            &mut stats,
        ),
        24,
    );
    let entry = proc.task.vm.lock().read_user_bytes(scratch + 128, 24).unwrap();
    assert_eq!(
        i32::from_le_bytes(entry[4..8].try_into().unwrap()),
        JETSAM_PRIORITY_FOREGROUND
    );

    expect_ret(
        router.dispatch(&proc, &make_bsd_frame(453, scratch + 256, 0, 0, 0, 0, 0), &mut stats),
        0,
    );
    let lvl = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch + 256, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!((5..=95).contains(&lvl));

    let SyscallAction::ReturnToUser(avail) =
        router.dispatch(&proc, &make_bsd_frame(534, 0, 0, 0, 0, 0, 0), &mut stats)
    else {
        panic!("expected ReturnToUser for #534");
    };
    assert!(avail >= MIN_REPORTED_AVAILABLE_RAM_BYTES as i64);

    let sum = proc.vfs.rlimit_ledger.format_summary();
    assert!(sum.contains("jetsam_ops="));
    assert!(sum.contains("avail_mem_mb="));
}
