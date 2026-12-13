//! Stage M96 (`v18.1.0`) — Host Integration Tests for Darwin POSIX Asynchronous I/O
//! (`#313 aio_fsync`, `#314 aio_return` single-consumption, `#315 aio_suspend`,
//! `#316 aio_cancel`, `#317 aio_error`, `#318 aio_read` / `#319 aio_write`,
//! `#320 lio_listio` batched `LIO_WAIT`), 80-byte LP64 `Aiocb64Wire`, and `sysctl` `[1, 177]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_OPEN, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_AIO_FSYNC: u32 = 313;
const SYS_AIO_RETURN: u32 = 314;
const SYS_AIO_SUSPEND: u32 = 315;
const SYS_AIO_CANCEL: u32 = 316;
const SYS_AIO_ERROR: u32 = 317;
const SYS_AIO_READ: u32 = 318;
const SYS_AIO_WRITE: u32 = 319;
const SYS_LIO_LISTIO: u32 = 320;

const O_CREAT_RDWR_TRUNC: u64 = 0x0602;
const FILE_MODE_0644: u64 = 0o644;
const O_SYNC_DARWIN: u64 = 0x0080;

const AIOCB64_WIRE_LEN: usize = 80;
const LIO_WRITE: i32 = 1;
const LIO_READ: i32 = 2;
const LIO_WAIT: u64 = 2;
const AIO_ALLDONE: i64 = 4;

const TEST_PATH_CSTR: &[u8] = b"/tmp/m96_test.bin\0";
const CTL_KERN: i32 = 1;
const KERN_POSIX_AIO_SUMMARY_OID: i32 = 177;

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

fn encode_aiocb64_wire(
    fd: i32,
    offset: i64,
    buf_va: u64,
    nbytes: u64,
    prio: i32,
    lio_opcode: i32,
) -> [u8; AIOCB64_WIRE_LEN] {
    let mut out = [0u8; AIOCB64_WIRE_LEN];
    out[0..4].copy_from_slice(&fd.to_le_bytes());
    out[8..16].copy_from_slice(&offset.to_le_bytes());
    out[16..24].copy_from_slice(&buf_va.to_le_bytes());
    out[24..32].copy_from_slice(&nbytes.to_le_bytes());
    out[32..36].copy_from_slice(&prio.to_le_bytes());
    out[68..72].copy_from_slice(&lio_opcode.to_le_bytes());
    out
}

#[test]
fn test_m96_posix_aio_write_suspend_return_lio_listio_fsync_cancel_and_sysctl() {
    assert_eq!(SYS_OPEN, 5);
    assert_eq!(SYS_AIO_FSYNC, 313);
    assert_eq!(SYS_AIO_RETURN, 314);
    assert_eq!(SYS_AIO_SUSPEND, 315);
    assert_eq!(SYS_AIO_CANCEL, 316);
    assert_eq!(SYS_AIO_ERROR, 317);
    assert_eq!(SYS_AIO_READ, 318);
    assert_eq!(SYS_AIO_WRITE, 319);
    assert_eq!(SYS_LIO_LISTIO, 320);
    assert_eq!(AIOCB64_WIRE_LEN, 80);
    assert_eq!(Errno::Einval.code(), 22);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(9601, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4400_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let path_va = va;
    let wbuf0_va = va + 0x40;
    let cb0_va = va + 0x80;
    let susp_list_va = va + 0x100;
    let wbuf1_va = va + 0x140;
    let rbuf_va = va + 0x180;
    let lio_cb0_va = va + 0x200;
    let lio_cb1_va = va + 0x280;
    let lio_list_va = va + 0x300;
    let fsync_cb_va = va + 0x380;

    proc.task
        .vm
        .lock()
        .write_user_bytes(path_va, TEST_PATH_CSTR)
        .unwrap();

    // 1. Open "/tmp/m96_test.bin" (SYS_OPEN = 5, O_CREAT | O_RDWR | O_TRUNC = 0x0602, 0o644).
    let fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_CREAT_RDWR_TRUNC, FILE_MODE_0644, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(f) if f >= 3 => f as i32,
        other => panic!("open(/tmp/m96_test.bin) failed: {:?}", other),
    };

    // 2. Encode 80-byte Aiocb64Wire and dispatch #319 (aio_write, 12 bytes "RXNU-AIO-96!" at 0).
    let payload0 = b"RXNU-AIO-96!";
    assert_eq!(payload0.len(), 12);
    let cb0 = encode_aiocb64_wire(fd, 0, wbuf0_va, payload0.len() as u64, 0, 0);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(wbuf0_va, payload0).unwrap();
        vm.write_user_bytes(cb0_va, &cb0).unwrap();
        vm.write_user_bytes(susp_list_va, &cb0_va.to_le_bytes()).unwrap();
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_WRITE, cb0_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));

    // 3. Dispatch #317 (aio_error) -> 0, #315 (aio_suspend, 1 entry) -> 0,
    //    #314 (aio_return) -> 12, and verify second #314 returns EINVAL (22).
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_ERROR, cb0_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_AIO_SUSPEND, susp_list_va, 1, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN, cb0_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(12)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN, cb0_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnBsdError(22)
    ));

    // 4. Dispatch #320 (lio_listio, LIO_WAIT = 2, 2 entries: LIO_WRITE = 1 "@OK" at offset 12,
    //    LIO_READ = 2 15 bytes at offset 0), consume both via #314, assert read == b"RXNU-AIO-96!@OK".
    let payload1 = b"@OK";
    let lio_cb0 = encode_aiocb64_wire(fd, 12, wbuf1_va, payload1.len() as u64, 0, LIO_WRITE);
    let lio_cb1 = encode_aiocb64_wire(fd, 0, rbuf_va, 15, 0, LIO_READ);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(wbuf1_va, payload1).unwrap();
        vm.write_user_bytes(rbuf_va, &[0u8; 16]).unwrap();
        vm.write_user_bytes(lio_cb0_va, &lio_cb0).unwrap();
        vm.write_user_bytes(lio_cb1_va, &lio_cb1).unwrap();
        vm.write_user_bytes(
            lio_list_va,
            &[lio_cb0_va.to_le_bytes(), lio_cb1_va.to_le_bytes()].concat(),
        )
        .unwrap();
    }

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_LIO_LISTIO, LIO_WAIT, lio_list_va, 2, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN, lio_cb0_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(3)
    ));
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_AIO_RETURN, lio_cb1_va, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(15)
    ));

    let read_back = proc.task.vm.lock().read_user_bytes(rbuf_va, 15).unwrap();
    assert_eq!(read_back.as_slice(), b"RXNU-AIO-96!@OK");

    // 5. Test #313 (aio_fsync) and #316 (aio_cancel -> AIO_ALLDONE = 4).
    let fsync_cb = encode_aiocb64_wire(fd, 0, 0, 0, 0, 0);
    proc.task
        .vm
        .lock()
        .write_user_bytes(fsync_cb_va, &fsync_cb)
        .unwrap();

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_AIO_FSYNC, O_SYNC_DARWIN, fsync_cb_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_AIO_CANCEL, fd as u64, fsync_cb_va, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(AIO_ALLDONE)
    ));
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_AIO_RETURN, fsync_cb_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 6. Query sysctl [1, 177] asserting reads=1, writes=2, fsyncs=1, lio_batches=1.
    let (mib_va, len_va, sum_va) = (va + 0x500, va + 0x510, va + 0x540);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                CTL_KERN.to_le_bytes(),
                KERN_POSIX_AIO_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    assert!(slen > 0);
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in ["reads=1", "writes=2", "fsyncs=1", "lio_batches=1"] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
