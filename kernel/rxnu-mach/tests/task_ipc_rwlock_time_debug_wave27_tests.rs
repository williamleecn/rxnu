#![forbid(unsafe_code)]

//! Wave 27 Track 1 (Phase 161): `TaskIpcLock(IrqRwLock<IpcSpace>)` shared-read
//! port lookup tests + Darwin 25 `mach_time.h`, `kmod.h`, and `debug.h` parity tests.

use std::sync::Mutex;

use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::vm::consts::*;
use rxnu_mach::vm::{MachTaskContext, TaskIpcLock};
use rxnu_mach::voucher::{lookup_voucher_port_in_task, voucher_to_ipc_port, IpcVoucherObject};
use rxnu_mach::IpcSpace;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

#[test]
fn task_ipc_read_lookup_send_uses_shared_rw_read_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let task = MachTaskContext::new(16101, 501, false);
    let recv_name = task.ipc.write().allocate_receive_port();
    let port_obj = task.ipc.read().lookup_receive_or_send(recv_name).unwrap();
    let port_name = task.ipc.write().insert_send_right(port_obj).unwrap();

    let before = snapshot_lock_stats();
    let got = task.ipc.read().lookup_send(port_name);
    let after = snapshot_lock_stats();

    assert!(got.is_ok());
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
}

#[test]
fn task_ipc_read_lookup_receive_or_send_and_port_names_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let task = MachTaskContext::new(16102, 501, false);
    let p1 = task.ipc.write().allocate_receive_port();
    let p2 = task.ipc.lock().allocate_receive_port();

    let before = snapshot_lock_stats();
    let g1 = task.ipc.read().lookup_receive_or_send(p1);
    let (names, types) = task.ipc.read().port_names_and_types();
    let after = snapshot_lock_stats();

    assert!(g1.is_ok());
    assert!(names.contains(&p1.raw()));
    assert!(names.contains(&p2.raw()));
    assert_eq!(names.len(), types.len());
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 2);
}

#[test]
fn task_ipc_lock_alias_remains_exclusive_write_compatible() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let lock = TaskIpcLock::new(IpcSpace::new(16103));
    let before = snapshot_lock_stats();
    let p = lock.lock().allocate_receive_port();
    let after_w = snapshot_lock_stats();

    assert!(stat_delta(before.rw_write_fast, after_w.rw_write_fast) >= 1);
    assert_eq!(stat_delta(before.spin_fast, after_w.spin_fast), 0);

    let before_r = snapshot_lock_stats();
    assert!(lock.read().lookup_receive_or_send(p).is_ok());
    let after_r = snapshot_lock_stats();
    assert!(stat_delta(before_r.rw_read_fast, after_r.rw_read_fast) >= 1);
    assert_eq!(stat_delta(before_r.rw_write_fast, after_r.rw_write_fast), 0);
}

#[test]
fn voucher_lookup_port_in_task_uses_shared_read() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let task = MachTaskContext::new(16104, 501, false);
    let v = std::sync::Arc::new(IpcVoucherObject::new(
        0x161,
        0xdead_beef,
        Default::default(),
        None,
    ));
    let vp = voucher_to_ipc_port(&v);
    let vname = task.ipc.write().insert_send_right(vp).unwrap();

    let before = snapshot_lock_stats();
    let res = lookup_voucher_port_in_task(&task, vname);
    let after = snapshot_lock_stats();

    assert!(res.is_ok());
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
}

#[test]
fn mach_time_u128_conversions_are_overflow_safe() {
    let apple_silicon = MachTimebaseInfo::new(125, 3);
    assert!(apple_silicon.is_valid());
    assert!(!MachTimebaseInfo::new(0, 3).is_valid());
    assert!(!MachTimebaseInfo::new(125, 0).is_valid());

    // 24 ticks * 125 / 3 = 1000 ns
    assert_eq!(apple_silicon.abs_to_nanos(24), Some(1000));
    assert_eq!(apple_silicon.nanos_to_abs(1000), Some(24));

    // Large value that would overflow u64 multiplication but fits after division.
    let x86 = MachTimebaseInfo::new(1_000_000_000, 1_000_000_000);
    assert_eq!(x86.abs_to_nanos(u64::MAX), Some(u64::MAX));
    assert_eq!(x86.nanos_to_abs(u64::MAX), Some(u64::MAX));

    // Divide-by-zero and overflow checks.
    assert_eq!(mach_absolute_to_nanos_u128(100, 10, 0), None);
    assert_eq!(nanos_to_mach_absolute_u128(100, 0, 10), None);
    assert_eq!(mach_absolute_to_nanos_u128(u64::MAX, 2, 1), None);
    assert_eq!(nanos_to_mach_absolute_u128(u64::MAX, 1, 2), None);
}

#[test]
fn kmod_header_constants_match_darwin25() {
    assert_eq!(KMOD_MAX_NAME, 64);
    assert_eq!(KMOD_INFO_VERSION, 1);
    assert_eq!(KMOD_RETURN_SUCCESS, 0);
    assert_eq!(KMOD_RETURN_FAILURE, 5);
    assert_eq!(KMOD_DTRACE_FORCE_INIT, 0x01);
    assert_eq!(KMOD_DTRACE_STATIC_KEXT, 0x02);
    assert_eq!(KMOD_DTRACE_NO_KERNEL_SYMS, 0x04);
    assert!(is_valid_kmod_name_len(63));
    assert!(!is_valid_kmod_name_len(64));
}

#[test]
fn kern_debug_header_flags_match_darwin25() {
    assert_eq!(DB_HALT, 0x1);
    assert_eq!(DB_PRT, 0x2);
    assert_eq!(DB_NMI, 0x4);
    assert_eq!(DB_KPRT, 0x8);
    assert_eq!(DB_KDB, 0x10);
    assert_eq!(DB_ARP, 0x40);
    assert_eq!(DB_KERN_DUMP_ON_PANIC, 0x400);
    assert_eq!(DB_KERN_DUMP_ON_NMI, 0x800);
    assert_eq!(DB_DBG_POST_CORE, 0x1000);
    assert_eq!(DB_PANICLOG_DUMP, 0x2000);
    assert_eq!(DB_REBOOT_POST_CORE, 0x4000);
    assert_eq!(DB_NMI_BTN_ENA, 0x8000);
    assert_eq!(DB_REBOOT_ALWAYS, 0x100000);
    assert_eq!(DB_SOC_HALT_ENABLE, 0x800000);
    assert!(is_known_db_boot_arg(DB_HALT | DB_PRT | DB_KERN_DUMP_ON_PANIC));
    assert!(!is_known_db_boot_arg(0x10000)); // obsolete DB_PRT_KDEBUG

    assert_eq!(DEBUGGER_OPTION_NONE, 0x0);
    assert_eq!(DEBUGGER_OPTION_PANICLOGANDREBOOT, 0x1);
    assert_eq!(DEBUGGER_OPTION_INITPROC_PANIC, 0x20);
    assert_eq!(DEBUGGER_OPTION_ATTEMPTCOREDUMPANDREBOOT, 0x100);
    assert_eq!(DEBUGGER_INTERNAL_OPTION_THREAD_BACKTRACE, 0x200);
    assert_eq!(DEBUGGER_OPTION_USER_WATCHDOG, 0x8000);
    assert_eq!(
        DEBUGGER_INTERNAL_OPTIONS_MASK,
        DEBUGGER_INTERNAL_OPTION_THREAD_BACKTRACE
    );
    assert!(is_known_debugger_option(
        DEBUGGER_OPTION_PANICLOGANDREBOOT | DEBUGGER_OPTION_USER_WATCHDOG
    ));
    assert!(is_debugger_reboot_option(DEBUGGER_OPTION_PANICLOGANDREBOOT));
    assert!(is_debugger_reboot_option(
        DEBUGGER_OPTION_ATTEMPTCOREDUMPANDREBOOT
    ));
    assert!(!is_debugger_reboot_option(DEBUGGER_OPTION_USER_WATCHDOG));
}
