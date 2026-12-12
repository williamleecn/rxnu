//! Stage M86 (`v16.1.0`) — Host Integration Tests for Darwin `mach_eventlink` (`#496`
//! `mach_eventlink_signal`, `#497` `mach_eventlink_wait_until`, `#498`
//! `mach_eventlink_signal_wait_until`), `/dev/eventlink` (`EVENTLINK_IOC_CREATE_PAIR` /
//! `EVENTLINK_IOC_DESTROY`), and `sysctl` `[1, 167]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const DEV_EVENTLINK_PATH: &[u8] = b"/dev/eventlink\0";
const SYS_MACH_EVENTLINK_SIGNAL: u32 = 496;
const SYS_MACH_EVENTLINK_WAIT_UNTIL: u32 = 497;
const SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL: u32 = 498;

const EVENTLINK_IOC_CREATE_PAIR: u64 = 0xC00C_4511;
const EVENTLINK_IOC_DESTROY: u64 = 0x8004_4512;

const KERN_CLOCK_MACH_ABSOLUTE_TIME: u64 = 1;
const MELSW_OPTION_NONE: u64 = 0;
const MELSW_OPTION_NO_WAIT: u64 = 1;
const EVENTLINK_ERR_TIMED_OUT: u64 = 49;
const EVENTLINK_COUNT_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
const KERN_EVENTLINK_SUMMARY_OID: i32 = 167;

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

fn read_u32_le(proc: &Arc<BsdProcess>, va: u64) -> u32 {
    let b = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
const fn unpack_eventlink_ret(rv: i64) -> (u64, u64) {
    let raw = rv as u64;
    (raw >> 56, raw & EVENTLINK_COUNT_MASK)
}

#[test]
fn test_m86_mach_eventlink_pair_signal_wait_handoff_destroy_and_sysctl() {
    assert_eq!(SYS_MACH_EVENTLINK_SIGNAL, 496);
    assert_eq!(SYS_MACH_EVENTLINK_WAIT_UNTIL, 497);
    assert_eq!(SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL, 498);
    assert_eq!(EVENTLINK_IOC_CREATE_PAIR, 0xC00C_4511);
    assert_eq!(EVENTLINK_IOC_DESTROY, 0x8004_4512);
    assert_eq!(KERN_EVENTLINK_SUMMARY_OID, 167);
    assert_eq!(Errno::Ebadf.code(), 9);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(8601, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3C00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. Open `"/dev/eventlink"` (`O_RDWR`) and invoke `EVENTLINK_IOC_CREATE_PAIR`
    //    with 12-byte `[option=1u32, port_a=0u32, port_b=0u32]`.
    let (dev_path_va, pair_va, destroy_va) = (va, va + 0x40, va + 0x80);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(dev_path_va, DEV_EVENTLINK_PATH).unwrap();
        let create_buf = [1u32.to_le_bytes(), 0u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
        assert_eq!(create_buf.len(), 12);
        vm.write_user_bytes(pair_va, &create_buf).unwrap();
    }

    let el_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, dev_path_va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/eventlink, O_RDWR) failed: {:?}", other),
    };

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, el_fd, EVENTLINK_IOC_CREATE_PAIR, pair_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let port_a = read_u32_le(&proc, pair_va + 4);
    let port_b = read_u32_le(&proc, pair_va + 8);
    assert!(port_a > 0 && port_b > 0 && port_a != port_b);
    let (pa, pb) = (u64::from(port_a), u64::from(port_b));

    // 2. `#497` (`port_b, wait_count=0, deadline=0, clock_id=1, option=1` `MELSW_OPTION_NO_WAIT`)
    //    returns `ReturnToUser(rv)` with `((rv as u64) >> 56) == 49` (`EVENTLINK_ERR_TIMED_OUT`).
    match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            pb,
            0,
            0,
            KERN_CLOCK_MACH_ABSOLUTE_TIME,
            MELSW_OPTION_NO_WAIT,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(rv) => {
            let (err_hi, _) = unpack_eventlink_ret(rv);
            assert_eq!(err_hi, EVENTLINK_ERR_TIMED_OUT);
        }
        other => panic!("#497 NO_WAIT expected ReturnToUser, got {:?}", other),
    }

    // 3. Call `#496` (`port_a, 0`) twice, then `#497` (`port_b, 0, 0, 1, 0`)
    //    asserting error == 0 and count == 2.
    for _ in 0..2 {
        match router.dispatch(
            &proc,
            &bsd_frame(SYS_MACH_EVENTLINK_SIGNAL, pa, 0, 0, 0, 0, 0),
            &mut stats,
        ) {
            SyscallAction::ReturnToUser(rv) => assert_eq!((rv as u64) >> 56, 0),
            other => panic!("#496 signal(port_a, 0) failed: {:?}", other),
        }
    }

    match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            pb,
            0,
            0,
            KERN_CLOCK_MACH_ABSOLUTE_TIME,
            MELSW_OPTION_NONE,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(rv) => {
            let (err_hi, cnt) = unpack_eventlink_ret(rv);
            assert_eq!(err_hi, 0);
            assert_eq!(cnt, 2);
        }
        other => panic!("#497 wait_until(port_b) failed: {:?}", other),
    }

    // 4. Pre-signal `#496(port_b, 0)` once, call `#498(port_a, 0, 0, 0, 1, 0)` asserting
    //    error == 0 & count == 1, and verify `#497(port_b, 2, 0, 1, 0)` returns count == 3.
    match router.dispatch(
        &proc,
        &bsd_frame(SYS_MACH_EVENTLINK_SIGNAL, pb, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(rv) => assert_eq!((rv as u64) >> 56, 0),
        other => panic!("#496 pre-signal(port_b, 0) failed: {:?}", other),
    }

    match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL,
            pa,
            0,
            0,
            0,
            KERN_CLOCK_MACH_ABSOLUTE_TIME,
            MELSW_OPTION_NONE,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(rv) => {
            let (err_hi, cnt) = unpack_eventlink_ret(rv);
            assert_eq!(err_hi, 0);
            assert_eq!(cnt, 1);
        }
        other => panic!("#498 signal_wait_until(port_a) failed: {:?}", other),
    }

    match router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MACH_EVENTLINK_WAIT_UNTIL,
            pb,
            2,
            0,
            KERN_CLOCK_MACH_ABSOLUTE_TIME,
            MELSW_OPTION_NONE,
            0,
        ),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(rv) => {
            let (err_hi, cnt) = unpack_eventlink_ret(rv);
            assert_eq!(err_hi, 0);
            assert_eq!(cnt, 3);
        }
        other => panic!("#497 wait_until(port_b, wait_count=2) failed: {:?}", other),
    }

    // 5. Destroy `port_a` via `EVENTLINK_IOC_DESTROY`, verify `#496(port_a, 0)` returns
    //    `EBADF (9)`, and inspect `sysctl [1, 167]`.
    proc.task
        .vm
        .lock()
        .write_user_bytes(destroy_va, &port_a.to_le_bytes())
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, el_fd, EVENTLINK_IOC_DESTROY, destroy_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_MACH_EVENTLINK_SIGNAL, pa, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Ebadf.code()
    ));

    let (mib_va, len_va, sum_va) = (va + 0x200, va + 0x210, va + 0x240);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_EVENTLINK_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen).unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in ["created_pairs=1", "destroyed=1", "handoffs=1", "timeouts=1"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, el_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
