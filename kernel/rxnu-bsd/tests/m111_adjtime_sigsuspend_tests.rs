//! Stage M111 (`v21.1.0`) — External Host Integration Tests for Darwin / XNU BSD `#122 settimeofday`
//! Wall-Clock Calibration & Timezone State, `#140 adjtime` `500 ppm` (`500 us/s`) Monotonic Clock
//! Slew Engine, `#111 sigsuspend` / `#410 sigsuspend_nocancel` Atomic Signal Mask Suspension, and
//! `sysctl kern.adjtime_sigsuspend_summary` (`[1, 192]`) Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::adjtime_sigsuspend::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{sig_bit, SIGINT, SIGKILL, SIGSTOP, SIGTERM, SIGUSR1};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn bsd_frame(num: u32, a0: u64, a1: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: 0,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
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

#[test]
fn test_m111_01_constants_and_unmaskable_sig_bits() {
    assert_eq!(SYS_SIGSUSPEND, 111);
    assert_eq!(SYS_SETTIMEOFDAY, 122);
    assert_eq!(SYS_ADJTIME, 140);
    assert_eq!(SYS_SIGSUSPEND_NOCANCEL, 410);
    assert_eq!(KERN_ADJTIME_SIGSUSPEND_SUMMARY_OID, 192);
    assert_eq!(ADJTIME_SLEW_RATE_US_PER_SEC, 500);
    assert_eq!(UNMASKABLE_SIG_BITS, (1 << 8) | (1 << 16));
    assert_eq!(UNMASKABLE_SIG_BITS, sig_bit(SIGKILL) | sig_bit(SIGSTOP));
    assert_eq!((USER64_TIMEVAL_WIRE_LEN, USER64_TIMEZONE_WIRE_LEN), (16, 8));
    assert_eq!(MAX_ADJTIME_DELTA_US, 86_400_000_000);
}

#[test]
fn test_m111_02_timeval_and_timezone_wire_roundtrips_and_usec_conversions() {
    let tv = User64TimevalWire::new(1_797_206_400, 250_750);
    let raw_tv = tv.encode();
    assert_eq!(raw_tv.len(), USER64_TIMEVAL_WIRE_LEN);
    assert_eq!(User64TimevalWire::decode(&raw_tv), Some(tv));
    assert_eq!(User64TimevalWire::decode(&raw_tv[..15]), None);
    assert_eq!(tv.to_epoch_usec(), Some(1_797_206_400_250_750));
    assert_eq!(User64TimevalWire::from_epoch_usec(1_797_206_400_250_750), Some(tv));
    assert_eq!(User64TimevalWire::from_epoch_usec(-1), None);

    // Invalid epoch inputs (`tv_sec < 0`, `tv_usec < 0`, or `tv_usec >= 1_000_000`).
    assert_eq!(User64TimevalWire::new(-1, 0).to_epoch_usec(), None);
    assert_eq!(User64TimevalWire::new(100, -1).to_epoch_usec(), None);
    assert_eq!(User64TimevalWire::new(100, 1_500_000).to_epoch_usec(), None);

    // Signed `#140 adjtime` delta roundtrips (`positive` and `negative`).
    let pos_delta = User64TimevalWire::from_signed_delta_usec(2_345_678);
    assert_eq!((pos_delta.tv_sec, pos_delta.tv_usec), (2, 345_678));
    assert_eq!(pos_delta.to_signed_delta_usec(), Some(2_345_678));

    let neg_delta = User64TimevalWire::from_signed_delta_usec(-2_345_678);
    assert_eq!((neg_delta.tv_sec, neg_delta.tv_usec), (-2, -345_678));
    assert_eq!(User64TimevalWire::decode(&neg_delta.encode()), Some(neg_delta));
    assert_eq!(neg_delta.to_signed_delta_usec(), Some(-2_345_678));
    assert_eq!(User64TimevalWire::new(0, 1_000_000).to_signed_delta_usec(), None);
    assert_eq!(User64TimevalWire::new(0, -1_000_000).to_signed_delta_usec(), None);

    // 8B `User64TimezoneWire` codec & `[-1440, 1440]` minuteswest validation.
    let tz_jst = User64TimezoneWire::new(-540, 0);
    let raw_tz = tz_jst.encode();
    assert_eq!(raw_tz.len(), USER64_TIMEZONE_WIRE_LEN);
    assert_eq!(User64TimezoneWire::decode(&raw_tz), Some(tz_jst));
    assert_eq!(User64TimezoneWire::decode(&raw_tz[..7]), None);
    assert!(tz_jst.is_valid_minuteswest());
    assert!(!User64TimezoneWire::new(1441, 0).is_valid_minuteswest());
    assert!(!User64TimezoneWire::new(-1441, 0).is_valid_minuteswest());
}

#[test]
fn test_m111_03_settimeofday_raw_privilege_validation_wall_offset_and_timezone() {
    let subsys = AdjtimeSigsuspendSubsystem::new();
    assert_eq!(subsys.wall_offset_us(), 0);
    assert_eq!(subsys.timezone_snapshot(), User64TimezoneWire::new(0, 0));

    let valid_tv = User64TimevalWire::new(1_797_206_410, 500_000);
    let valid_tz = User64TimezoneWire::new(-540, 0);
    assert_eq!(
        subsys.settimeofday_raw(NON_ROOT_EUID, Some(valid_tv), Some(valid_tz), 1_797_206_400_000_000),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.settimeofday_raw(0, Some(User64TimevalWire::new(1_797_206_410, 1_500_000)), None, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        subsys.settimeofday_raw(0, Some(User64TimevalWire::new(-10, 0)), None, 0),
        Err(Errno::Einval)
    );
    assert_eq!(
        subsys.settimeofday_raw(0, None, Some(User64TimezoneWire::new(2_000, 0)), 0),
        Err(Errno::Einval)
    );
    assert_eq!(subsys.settimeofday_calls_count(), 0);

    assert_eq!(
        subsys.settimeofday_raw(0, Some(valid_tv), Some(valid_tz), 1_797_206_400_000_000),
        Ok(10_500_000)
    );
    assert_eq!(subsys.wall_offset_us(), 10_500_000);
    assert_eq!(subsys.timezone_snapshot(), valid_tz);
    assert_eq!(subsys.settimeofday_calls_count(), 1);
}

#[test]
fn test_m111_04_adjtime_raw_privilege_bounds_and_linear_500ppm_slew() {
    let subsys = AdjtimeSigsuspendSubsystem::new();

    // Non-root mutation rejected (`Eperm`), read-only query allowed (`Ok(0)`).
    assert_eq!(subsys.adjtime_raw(NON_ROOT_EUID, Some(500), 0), Err(Errno::Eperm));
    assert_eq!(subsys.adjtime_raw(NON_ROOT_EUID, None, 0), Ok(0));

    // Out-of-range `> 24h` (`> 86_400_000_000` us) delta rejected with `Einval`.
    assert_eq!(subsys.adjtime_raw(0, Some(MAX_ADJTIME_DELTA_US + 1), 0), Err(Errno::Einval));
    assert_eq!(subsys.adjtime_raw(0, Some(-MAX_ADJTIME_DELTA_US - 1), 0), Err(Errno::Einval));

    // Slew `+2_000` us linearly at `500 us/s` across `mono_now_us = 0 -> 2_000_000 -> 4_000_000`.
    assert_eq!(subsys.adjtime_raw(0, Some(2_000), 0), Ok(0));
    assert_eq!((subsys.pending_slew_us(0), subsys.wall_offset_us()), (2_000, 0));

    // After `2` seconds (`2_000_000` us): `1_000` us applied, `1_000` us pending.
    assert_eq!(subsys.pending_slew_us(2_000_000), 1_000);
    assert_eq!(subsys.wall_offset_us(), 1_000);

    // After `4` seconds (`4_000_000` us): `0` us pending, `+2_000` us accumulated in `wall_offset_us`.
    assert_eq!(subsys.pending_slew_us(4_000_000), 0);
    assert_eq!(subsys.wall_offset_us(), 2_000);

    // Further monotonic time advances do not overshoot `+2_000` us.
    assert_eq!(subsys.pending_slew_us(6_000_000), 0);
    assert_eq!(subsys.wall_offset_us(), 2_000);
}

#[test]
fn test_m111_05_adjtime_negative_slew_replacement_and_settimeofday_cancel() {
    let subsys = AdjtimeSigsuspendSubsystem::new();

    // Install `-1_500` us slew at `t = 10_000_000`; after 1s (`t = 11_000_000`), `-500` us has applied
    // and replacing with `+1_000` us returns the unfinished residual `-1_000` us.
    assert_eq!(subsys.adjtime_raw(0, Some(-1_500), 10_000_000), Ok(0));
    assert_eq!(subsys.adjtime_raw(0, Some(1_000), 11_000_000), Ok(-1_000));
    assert_eq!(subsys.wall_offset_us(), -500);
    assert_eq!(subsys.pending_slew_us(11_000_000), 1_000);

    // `#122 settimeofday` jump cancels active `pending_slew_us` immediately.
    let jump_tv = User64TimevalWire::new(2_000, 0);
    assert_eq!(subsys.settimeofday_raw(0, Some(jump_tv), None, 1_999_000_000), Ok(1_000_000));
    assert_eq!(subsys.pending_slew_us(12_000_000), 0);
    assert_eq!(subsys.wall_offset_us(), 1_000_000);
}

#[test]
fn test_m111_06_evaluate_sigsuspend_raw_strips_sigkill_sigstop_and_wakes_pending() {
    let subsys = AdjtimeSigsuspendSubsystem::new();
    let saved = sig_bit(SIGUSR1);

    // Attempting to block every bit (`u32::MAX`) still strips `SIGKILL (9)` and `SIGSTOP (17)`.
    let (eff_none, woke_none) = subsys.evaluate_sigsuspend_raw(4100, saved, u32::MAX, 0);
    assert_eq!(eff_none, u32::MAX & !UNMASKABLE_SIG_BITS);
    assert_eq!(woke_none, None);
    assert_eq!((subsys.sigsuspend_calls_count(), subsys.sigsuspend_wakeups_count()), (1, 0));

    // Pending `SIGKILL (9)` or `SIGSTOP (17)` wakes immediately even when `temp_mask == u32::MAX`.
    let (_, woke_kill) = subsys.evaluate_sigsuspend_raw(4100, saved, u32::MAX, sig_bit(SIGKILL));
    assert_eq!(woke_kill, Some(SIGKILL));
    let (_, woke_stop) = subsys.evaluate_sigsuspend_raw(4100, saved, u32::MAX, sig_bit(SIGSTOP));
    assert_eq!(woke_stop, Some(SIGSTOP));

    // Lowest unmasked pending signal (`SIGINT = 2` before `SIGUSR1 = 30`) wins while `SIGTERM` is masked.
    let temp = sig_bit(SIGTERM) | UNMASKABLE_SIG_BITS;
    let pending = sig_bit(SIGTERM) | sig_bit(SIGUSR1) | sig_bit(SIGINT);
    let (eff, woke) = subsys.evaluate_sigsuspend_raw(4100, saved, temp, pending);
    assert_eq!((eff, woke), (sig_bit(SIGTERM), Some(SIGINT)));
    assert_eq!((subsys.sigsuspend_calls_count(), subsys.sigsuspend_wakeups_count()), (4, 3));

    assert_eq!(
        subsys.last_sigsuspend_record(4100),
        Some(SigsuspendInspectionRecord {
            pid: 4100,
            saved_mask: saved,
            effective_temp_mask: sig_bit(SIGTERM),
        })
    );
    subsys.on_process_exit(4100);
    assert_eq!(subsys.last_sigsuspend_record(4100), None);
}

#[test]
fn test_m111_07_handle_sys_sigsuspend_and_nocancel_eintr_and_mask_restoration() {
    let vfs = RamFs::new(false);
    let subsys = AdjtimeSigsuspendSubsystem::new();
    let proc = BsdProcess::spawn_new(11107, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let orig_mask = sig_bit(SIGUSR1) | sig_bit(SIGTERM);
    {
        let mut sigs = proc.signals.lock();
        sigs.set_blocked_mask(orig_mask);
        sigs.post_signal(SIGUSR1).unwrap();
        assert_eq!(sigs.blocked_mask, orig_mask);
        assert_ne!(sigs.pending_mask & sig_bit(SIGUSR1), 0);
    }

    // `#111 sigsuspend(0)` temporarily unmasks `SIGUSR1`, wakes, returns `EINTR`, & restores `orig_mask`!
    assert_eq!(
        subsys.handle_sys_sigsuspend(&proc, &bsd_frame(SYS_SIGSUSPEND, 0, 0)),
        Err(Errno::Eintr)
    );
    {
        let sigs = proc.signals.lock();
        assert_eq!(sigs.blocked_mask, orig_mask);
        assert_eq!(sigs.pending_mask & sig_bit(SIGUSR1), 0);
    }
    assert_eq!((subsys.sigsuspend_calls_count(), subsys.sigsuspend_wakeups_count()), (1, 1));

    // `#410 sigsuspend_nocancel(u32::MAX)` strips `SIGKILL`/`SIGSTOP`, returns `EINTR`, & restores `orig_mask`.
    assert_eq!(
        subsys.handle_sys_sigsuspend_nocancel(&proc, &bsd_frame(SYS_SIGSUSPEND_NOCANCEL, u32::MAX as u64, 0)),
        Err(Errno::Eintr)
    );
    assert_eq!(proc.signals.lock().blocked_mask, orig_mask);
    assert_eq!(
        subsys.last_sigsuspend_record(11107).unwrap().effective_temp_mask,
        u32::MAX & !UNMASKABLE_SIG_BITS
    );
}

#[test]
fn test_m111_08_user_vm_trapframe_handlers_settimeofday_and_adjtime() {
    let vfs = RamFs::new(false);
    let subsys = AdjtimeSigsuspendSubsystem::new();
    let root_proc = BsdProcess::spawn_new(11108, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11109, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4D00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4D00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let (tv_va, tz_va, delta_va, old_va) = (root_va, root_va + 0x20, root_va + 0x40, root_va + 0x60);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(tv_va, &User64TimevalWire::new(1_797_206_400, 125_000).encode()).unwrap();
        vm.write_user_bytes(tz_va, &User64TimezoneWire::new(-540, 0).encode()).unwrap();
        vm.write_user_bytes(delta_va, &User64TimevalWire::from_signed_delta_usec(4_500).encode()).unwrap();
    }
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &User64TimevalWire::from_signed_delta_usec(500).encode())
        .unwrap();

    assert_eq!(
        subsys.handle_sys_settimeofday(&user_proc, &bsd_frame(SYS_SETTIMEOFDAY, user_va, 0)),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.handle_sys_adjtime(&user_proc, &bsd_frame(SYS_ADJTIME, user_va, 0)),
        Err(Errno::Eperm)
    );

    assert_eq!(
        subsys.handle_sys_settimeofday(&root_proc, &bsd_frame(SYS_SETTIMEOFDAY, tv_va, tz_va)),
        Ok(0)
    );
    assert_eq!(subsys.timezone_snapshot(), User64TimezoneWire::new(-540, 0));

    assert_eq!(
        subsys.handle_sys_adjtime(&root_proc, &bsd_frame(SYS_ADJTIME, delta_va, old_va)),
        Ok(0)
    );
    let first_old = User64TimevalWire::decode(&root_proc.task.vm.lock().read_user_bytes(old_va, 16).unwrap()).unwrap();
    assert_eq!(first_old.to_signed_delta_usec(), Some(0));

    // Unprivileged read-only `#140 adjtime(NULL, olddelta)` observes the active slew!
    assert_eq!(
        subsys.handle_sys_adjtime(&user_proc, &bsd_frame(SYS_ADJTIME, 0, user_va + 0x20)),
        Ok(0)
    );
    let observed =
        User64TimevalWire::decode(&user_proc.task.vm.lock().read_user_bytes(user_va + 0x20, 16).unwrap()).unwrap();
    assert!(observed.to_signed_delta_usec().unwrap() > 0);
}

#[test]
fn test_m111_09_format_summary_verifies_all_six_telemetry_counters() {
    let subsys = AdjtimeSigsuspendSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "settime_calls=0 adjtime_calls=0 pending_slew_us=0 wall_offset_us=0 sigsuspend_calls=0 sigsuspend_wakeups=0"
    );

    subsys
        .settimeofday_raw(0, Some(User64TimevalWire::new(1_000, 0)), None, 995_000_000)
        .unwrap();
    let base_mono = 1_000_000_000_000u64;
    subsys.adjtime_raw(0, Some(2_000), base_mono).unwrap();
    subsys.adjtime_raw(0, None, base_mono + 2_000_000).unwrap();
    let _ = subsys.evaluate_sigsuspend_raw(5001, 0, sig_bit(SIGUSR1), 0);
    let _ = subsys.evaluate_sigsuspend_raw(5001, sig_bit(SIGUSR1), 0, sig_bit(SIGUSR1));

    let expected = "settime_calls=1 adjtime_calls=2 pending_slew_us=1000 wall_offset_us=5001000 sigsuspend_calls=2 sigsuspend_wakeups=1";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}
