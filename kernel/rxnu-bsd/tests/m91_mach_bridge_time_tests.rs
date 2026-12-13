//! Stage M91 (`v17.1.0`) — Host Integration Tests for Darwin `#531 __mach_bridge_remote_time`
//! T2/Bridge Clock Translation, `#527 ntp_adjtime` RFC 5905 Clock Discipline & Frequency Slew,
//! `#482 thread_selfusage` Monotonic Thread CPU Accounting, and `sysctl` `[1, 172]` summary.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_THREAD_SELFUSAGE: u32 = 482;
const SYS_NTP_ADJTIME: u32 = 527;
const SYS_MACH_BRIDGE_REMOTE_TIME: u32 = 531;

const MOD_OFFSET: u32 = 0x0001;
const MOD_FREQUENCY: u32 = 0x0002;
const MOD_NANO: u32 = 0x2000;
const TIME_OK: i64 = 0;

const NTP_FREQ_SCALE: i64 = 65_536;
const NTP_TIMEX_WIRE_LEN: usize = 64;
const KERN_MACH_BRIDGE_TIME_SUMMARY_OID: i32 = 172;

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

fn encode_ntp_timex_wire(modes: u32, offset: i64, freq: i64) -> [u8; NTP_TIMEX_WIRE_LEN] {
    let mut out = [0u8; NTP_TIMEX_WIRE_LEN];
    out[0..4].copy_from_slice(&modes.to_le_bytes());
    out[8..16].copy_from_slice(&offset.to_le_bytes());
    out[16..24].copy_from_slice(&freq.to_le_bytes());
    out
}

fn read_i64_le(proc: &Arc<BsdProcess>, va: u64) -> i64 {
    let b = proc.task.vm.lock().read_user_bytes(va, 8).unwrap();
    i64::from_le_bytes(b.try_into().unwrap())
}

#[test]
fn test_m91_mach_bridge_remote_time_ntp_adjtime_thread_selfusage_and_sysctl_summary() {
    assert_eq!(SYS_THREAD_SELFUSAGE, 482);
    assert_eq!(SYS_NTP_ADJTIME, 527);
    assert_eq!(SYS_MACH_BRIDGE_REMOTE_TIME, 531);
    assert_eq!(MOD_OFFSET | MOD_FREQUENCY | MOD_NANO, 0x2003);
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    let root_proc = BsdProcess::spawn_new(9101, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(9102, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4100_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4100_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. `#531` (`SYS_MACH_BRIDGE_REMOTE_TIME`, `arg0 = 1_000_000_000`) -> `1_500_000_000`.
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_MACH_BRIDGE_REMOTE_TIME, 1_000_000_000, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(1_500_000_000)
    ));

    // 2. Non-root (`euid = 501`) `#527` (`SYS_NTP_ADJTIME`) with `modes = 0x2003` -> `EPERM (1)`.
    let modes = MOD_OFFSET | MOD_FREQUENCY | MOD_NANO;
    let slew_offset_ns: i64 = 250_000;
    let slew_freq_scaled: i64 = 10 * NTP_FREQ_SCALE;
    let timex_wire = encode_ntp_timex_wire(modes, slew_offset_ns, slew_freq_scaled);

    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &timex_wire)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(SYS_NTP_ADJTIME, user_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));

    // 3. Root (`euid = 0`) `#527` applies `+250_000 ns` offset and `+10 ppm` frequency slew
    //    (`ReturnToUser(0)` = `TIME_OK`), and `#531(1_000_000_000)` returns `1_500_260_000`.
    let timex_va = root_va;
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(timex_va, &timex_wire)
        .unwrap();
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_NTP_ADJTIME, timex_va, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(TIME_OK)
    ));
    assert_eq!(read_i64_le(&root_proc, timex_va + 8), slew_offset_ns);
    assert_eq!(read_i64_le(&root_proc, timex_va + 16), slew_freq_scaled);

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_MACH_BRIDGE_REMOTE_TIME, 1_000_000_000, 0, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(1_500_260_000)
    ));

    // 4. `#482` (`SYS_THREAD_SELFUSAGE`) twice -> `u2 > u1 && u1 > 0`.
    let u1 = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_THREAD_SELFUSAGE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("thread_selfusage #1 unexpected action: {:?}", other),
    };
    let u2 = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_THREAD_SELFUSAGE, 0, 0, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("thread_selfusage #2 unexpected action: {:?}", other),
    };
    assert!(u1 > 0, "expected u1 > 0, got {}", u1);
    assert!(u2 > u1, "expected u2 ({}) > u1 ({})", u2, u1);

    // 5. Query `sysctl [1, 172]` asserting exact Stage M91 telemetry counters.
    let (mib_va, len_va, sum_va) = (root_va + 0x400, root_va + 0x410, root_va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[
                1i32.to_le_bytes(),
                KERN_MACH_BRIDGE_TIME_SUMMARY_OID.to_le_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    let slen = u64::from_le_bytes(
        root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "bridge_queries=2",
        "ntp_adj_calls=1",
        "ntp_slews=1",
        "selfusage_calls=2",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }
}
