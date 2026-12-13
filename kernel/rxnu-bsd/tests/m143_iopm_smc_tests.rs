//! Stage M143 (`v27.3.0`, Phase XXIX) — External Host Integration Tests for Darwin IOKit
//! `IOPMrootDomain` Power Assertions, 4-Tier `OSThermalNotificationLevel` Pressure Engine, and
//! `AppleSMC` (`/dev/smc0`, `IopmSmcSubsystem`) FourCC Sensor & Fan Control Bus, `SmcKeyReadWire`
//! (40B) / `IopmAssertionWire` (16B) / `IopmThermalWire` (8B) Codecs, `/dev/smc0` `ioctl`s,
//! Automatic `on_process_exit` Sleep Assertion Reclamation, and `sysctl [1, 224]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iopm_smc::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m143_01_iopm_smc_constants_and_thermal_identifiers() {
    assert_eq!(DEV_SMC0_PATH, "/dev/smc0");
    assert_eq!(KERN_IOPM_SMC_SUMMARY_OID, 224);
    assert_eq!(CTL_KERN_IOPM_SMC_SUMMARY, 224);
    assert_eq!(SMC_KEY_TC0P, 0x5443_3050);
    assert_eq!(SMC_KEY_F0AC, 0x4630_4163);
    assert_eq!(SMC_KEY_BATP, 0x4241_5450);
    assert_eq!(SMC_KEY_NUM_KEYS, 0x234B_4559);
    assert_eq!((SMC_KEY_OSK0, SMC_KEY_OSK1), (0x4F53_4B30, 0x4F53_4B31));
    assert_eq!(
        (
            THERMAL_LEVEL_NOMINAL,
            THERMAL_LEVEL_FAIR,
            THERMAL_LEVEL_SERIOUS,
            THERMAL_LEVEL_CRITICAL,
        ),
        (0, 1, 2, 3)
    );
    assert_eq!(
        (
            IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP,
            IOPM_ASSERT_PREVENT_IDLE_DISPLAY_SLEEP,
            IOPM_ASSERT_PREVENT_DISK_IDLE,
            IOPM_ASSERT_VALID_MASK,
        ),
        (1, 2, 4, 7)
    );
    assert_eq!((SMC_FAN_MIN_RPM, SMC_F0AC_DEFAULT_RPM, SMC_FAN_MAX_RPM), (800, 2150, 6500));
    assert_eq!(
        (SMC_KEY_READ_WIRE_LEN, IOPM_ASSERTION_WIRE_LEN, IOPM_THERMAL_WIRE_LEN),
        (40, 16, 8)
    );
    assert_eq!(
        (SMC_IOC_READ_KEY, SMC_IOC_IOPM_ASSERT, SMC_IOC_THERMAL_LEVEL),
        (0xC028_4D01, 0xC010_4D02, 0xC008_4D03)
    );
}

#[test]
fn test_m143_02_smc_key_read_40b_iopm_assertion_16b_and_thermal_8b_wire_codecs() {
    assert_eq!((SmcKeyReadWire::SIZE, SMC_KEY_READ_WIRE_LEN), (40, 40));
    assert_eq!((IopmAssertionWire::SIZE, IOPM_ASSERTION_WIRE_LEN), (16, 16));
    assert_eq!((IopmThermalWire::SIZE, IOPM_THERMAL_WIRE_LEN), (8, 8));

    let mut smc_w = SmcKeyReadWire::new(SMC_KEY_TC0P);
    smc_w.data_type_fourcc = SMC_TYPE_SP78;
    smc_w.data_len = 2;
    smc_w.status = SMC_STATUS_OK;
    smc_w.data[0..2].copy_from_slice(&encode_smc_sp78(SMC_TC0P_DEFAULT_SP78));
    let smc_b = smc_w.encode();
    assert_eq!((smc_b.len(), SmcKeyReadWire::decode(&smc_b)), (40, Some(smc_w)));
    assert_eq!(
        SmcKeyReadWire::decode(&SmcKeyReadWire::zeroed().encode()),
        Some(SmcKeyReadWire::default())
    );
    assert_eq!((SmcKeyReadWire::decode(&smc_b[..39]), SmcKeyReadWire::decode(&[])), (None, None));

    let mut as_create = IopmAssertionWire::new_create(IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP);
    as_create.assertion_id = 7;
    as_create.out_sleep_blocked = 1;
    let as_b = as_create.encode();
    assert_eq!((as_b.len(), IopmAssertionWire::decode(&as_b)), (16, Some(as_create)));
    let as_rel = IopmAssertionWire::new_release(7);
    assert_eq!(IopmAssertionWire::decode(&as_rel.encode()), Some(as_rel));
    assert_eq!(
        IopmAssertionWire::decode(&IopmAssertionWire::zeroed().encode()),
        Some(IopmAssertionWire::default())
    );
    assert_eq!((IopmAssertionWire::decode(&as_b[..15]), IopmAssertionWire::decode(&[])), (None, None));

    let th_set = IopmThermalWire::new_set(THERMAL_LEVEL_CRITICAL);
    let th_b = th_set.encode();
    assert_eq!((th_b.len(), IopmThermalWire::decode(&th_b)), (8, Some(th_set)));
    let th_get = IopmThermalWire::new_get();
    assert_eq!(IopmThermalWire::decode(&th_get.encode()), Some(th_get));
    assert_eq!(
        IopmThermalWire::decode(&IopmThermalWire::zeroed().encode()),
        Some(IopmThermalWire::default())
    );
    assert_eq!((IopmThermalWire::decode(&th_b[..7]), IopmThermalWire::decode(&[])), (None, None));
}

#[test]
fn test_m143_03_read_smc_key_raw_builtin_sensors_and_write_smc_fan_target_bounds() {
    let sub = IopmSmcSubsystem::new();

    assert_eq!(sub.read_smc_key_raw(0xDEAD_BEEF), Err(Errno::Enoent));
    assert_eq!(sub.smc_reads_count(), 0);

    let (t_type, t_bytes) = sub.read_smc_key_raw(SMC_KEY_TC0P).unwrap();
    assert_eq!(
        (t_type, decode_smc_sp78([t_bytes[0], t_bytes[1]])),
        (SMC_TYPE_SP78, SMC_TC0P_DEFAULT_SP78)
    );

    let (f_type, f_bytes) = sub.read_smc_key_raw(SMC_KEY_F0AC).unwrap();
    assert_eq!(
        (f_type, decode_smc_fpe2_rpm([f_bytes[0], f_bytes[1]])),
        (SMC_TYPE_FPE2, 2150)
    );

    assert_eq!(sub.read_smc_key_raw(SMC_KEY_BATP).unwrap(), (SMC_TYPE_FLAG, vec![1u8]));
    assert_eq!(
        sub.read_smc_key_raw(SMC_KEY_NUM_KEYS).unwrap(),
        (SMC_TYPE_UI32, SMC_BUILTIN_KEY_COUNT.to_be_bytes().to_vec())
    );
    assert_eq!(
        sub.read_smc_key_raw(SMC_KEY_OSK0).unwrap(),
        (SMC_TYPE_CH8, SMC_OSK0_DEFAULT_BYTES.to_vec())
    );
    assert_eq!(
        sub.read_smc_key_raw(SMC_KEY_OSK1).unwrap(),
        (SMC_TYPE_CH8, SMC_OSK1_DEFAULT_BYTES.to_vec())
    );

    // Non-root (`euid != 0`) fan target updates fail with `Eperm`; out-of-range (`800..=6500`) fail with `Einval`.
    assert_eq!(sub.write_smc_fan_target_raw(501, 3000), Err(Errno::Eperm));
    assert_eq!(sub.write_smc_fan_target_raw(0, 799), Err(Errno::Einval));
    assert_eq!(sub.write_smc_fan_target_raw(0, 6501), Err(Errno::Einval));
    assert_eq!(sub.smc_writes_count(), 0);

    for valid_rpm in [800u16, 4200, 6500] {
        assert_eq!(sub.write_smc_fan_target_raw(0, valid_rpm), Ok(()));
        assert_eq!(sub.fan0_actual_rpm(), valid_rpm);
        let (_, raw_rpm) = sub.read_smc_key_raw(SMC_KEY_F0AC).unwrap();
        assert_eq!(decode_smc_fpe2_rpm([raw_rpm[0], raw_rpm[1]]), valid_rpm);
    }
    assert_eq!(sub.smc_writes_count(), 3);
}

#[test]
fn test_m143_04_register_custom_smc_key_raw_and_key_count_increment() {
    let sub = IopmSmcSubsystem::new();
    let custom_key = 0x5447_3050u32; // "TG0P"

    assert_eq!(
        sub.register_custom_smc_key_raw(501, custom_key, SMC_TYPE_SP78, vec![0x30, 0x00]),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.register_custom_smc_key_raw(0, 0, SMC_TYPE_SP78, vec![0x30, 0x00]),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.register_custom_smc_key_raw(0, custom_key, 0, vec![0x30, 0x00]),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.register_custom_smc_key_raw(0, custom_key, SMC_TYPE_SP78, Vec::new()),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.register_custom_smc_key_raw(0, custom_key, SMC_TYPE_CH8, vec![0xAA; 25]),
        Err(Errno::Einval)
    );

    sub.register_custom_smc_key_raw(0, custom_key, SMC_TYPE_SP78, vec![0x38, 0x40])
        .unwrap();
    assert_eq!(sub.read_smc_key_raw(custom_key), Ok((SMC_TYPE_SP78, vec![0x38, 0x40])));
    assert_eq!(
        sub.read_smc_key_raw(SMC_KEY_NUM_KEYS).unwrap().1,
        (SMC_BUILTIN_KEY_COUNT + 1).to_be_bytes().to_vec()
    );
}

#[test]
fn test_m143_05_create_and_release_power_assertion_idle_sleep_prevention() {
    let sub = IopmSmcSubsystem::new();
    let (pid_a, pid_b) = (14305u32, 14306u32);

    assert!(!sub.is_system_idle_sleep_prevented());
    assert_eq!(sub.create_power_assertion_raw(pid_a, 0), Err(Errno::Einval));
    assert_eq!(sub.create_power_assertion_raw(pid_a, 0x8), Err(Errno::Einval));

    // Display-only assertion does NOT prevent system idle sleep.
    let a_disp = sub
        .create_power_assertion_raw(pid_a, IOPM_ASSERT_PREVENT_IDLE_DISPLAY_SLEEP)
        .unwrap();
    assert_eq!(a_disp, 1);
    assert!(!sub.is_system_idle_sleep_prevented());

    // System idle sleep assertion engages `is_system_idle_sleep_prevented()`.
    let a_sys = sub
        .create_power_assertion_raw(
            pid_b,
            IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP | IOPM_ASSERT_PREVENT_DISK_IDLE,
        )
        .unwrap();
    assert_eq!(a_sys, 2);
    assert!(sub.is_system_idle_sleep_prevented());
    assert_eq!(sub.aggregate_assertion_mask(), IOPM_ASSERT_VALID_MASK);
    assert_eq!(
        sub.inspect_assertion(a_sys),
        Some(IopmAssertionSnapshot {
            assertion_id: 2,
            owner_pid: pid_b,
            assertion_mask: IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP | IOPM_ASSERT_PREVENT_DISK_IDLE,
        })
    );

    // Cross-PID release fails with `Enoent`.
    assert_eq!(sub.release_power_assertion_raw(pid_a, a_sys), Err(Errno::Enoent));
    assert_eq!(sub.release_power_assertion_raw(pid_b, a_sys), Ok(()));
    assert_eq!(sub.release_power_assertion_raw(pid_b, a_sys), Err(Errno::Enoent));
    assert!(!sub.is_system_idle_sleep_prevented());

    assert_eq!(sub.release_power_assertion_raw(pid_a, a_disp), Ok(()));
    assert_eq!(
        (sub.active_assertions_count(), sub.assertions_created_count(), sub.assertions_released_count()),
        (0, 2, 2)
    );
}

#[test]
fn test_m143_06_set_thermal_pressure_level_raw_root_gate_and_tier_bounds() {
    let sub = IopmSmcSubsystem::new();
    assert_eq!(sub.thermal_pressure_level(), THERMAL_LEVEL_NOMINAL);

    assert_eq!(
        sub.set_thermal_pressure_level_raw(501, THERMAL_LEVEL_FAIR),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.set_thermal_pressure_level_raw(0, THERMAL_LEVEL_CRITICAL + 1),
        Err(Errno::Einval)
    );
    assert_eq!(sub.thermal_transitions_count(), 0);

    for lvl in [
        THERMAL_LEVEL_FAIR,
        THERMAL_LEVEL_SERIOUS,
        THERMAL_LEVEL_CRITICAL,
        THERMAL_LEVEL_NOMINAL,
    ] {
        assert_eq!(sub.set_thermal_pressure_level_raw(0, lvl), Ok(()));
        assert_eq!(sub.thermal_pressure_level(), lvl);
    }
    assert_eq!(sub.thermal_transitions_count(), 4);
}

#[test]
fn test_m143_07_on_process_exit_automatically_releases_leaked_sleep_assertions() {
    let sub = IopmSmcSubsystem::new();
    let (pid_crash, pid_keep) = (14320u32, 14321u32);

    let c1 = sub
        .create_power_assertion_raw(pid_crash, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP)
        .unwrap();
    let c2 = sub
        .create_power_assertion_raw(pid_crash, IOPM_ASSERT_PREVENT_DISK_IDLE)
        .unwrap();
    let k1 = sub
        .create_power_assertion_raw(pid_keep, IOPM_ASSERT_PREVENT_IDLE_DISPLAY_SLEEP)
        .unwrap();
    assert!(sub.is_system_idle_sleep_prevented());
    assert_eq!(sub.active_assertions_count(), 3);

    sub.on_process_exit(pid_crash);

    assert_eq!((sub.inspect_assertion(c1), sub.inspect_assertion(c2)), (None, None));
    assert!(sub.inspect_assertion(k1).is_some());
    assert!(!sub.is_system_idle_sleep_prevented());
    assert_eq!(
        (sub.active_assertions_count(), sub.assertions_released_count()),
        (1, 2)
    );
}

#[test]
fn test_m143_08_ioctl_dev_smc0_end_to_end_user_vm_dispatch() {
    let sub = IopmSmcSubsystem::new();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14330, 501, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14331, 0, Arc::clone(&vfs), false);
    let u_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5500_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let r_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5600_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [SMC_IOC_READ_KEY, SMC_IOC_IOPM_ASSERT, SMC_IOC_THERMAL_LEVEL] {
        assert_eq!(sub.ioctl_dev_smc0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_smc0(0xDEAD_BEEF, r_va, &root_proc), Err(Errno::Enotty));

    // 1. `SMC_IOC_READ_KEY` for `TC0P`.
    let key_req = SmcKeyReadWire::new(SMC_KEY_TC0P);
    user_proc.task.vm.lock().write_user_bytes(u_va, &key_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_smc0(SMC_IOC_READ_KEY, u_va, &user_proc), Ok(0));
    let key_raw = user_proc.task.vm.lock().read_user_bytes(u_va, SMC_KEY_READ_WIRE_LEN).unwrap();
    let key_out = SmcKeyReadWire::decode(&key_raw).unwrap();
    assert_eq!(
        (key_out.data_type_fourcc, key_out.data_len, decode_smc_sp78([key_out.data[0], key_out.data[1]])),
        (SMC_TYPE_SP78, 2, SMC_TC0P_DEFAULT_SP78)
    );

    // 2. `SMC_IOC_IOPM_ASSERT` create + release lifecycle.
    let as_req = IopmAssertionWire::new_create(IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x40, &as_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_smc0(SMC_IOC_IOPM_ASSERT, u_va + 0x40, &user_proc), Ok(0));
    let as_raw = user_proc.task.vm.lock().read_user_bytes(u_va + 0x40, IOPM_ASSERTION_WIRE_LEN).unwrap();
    let as_out = IopmAssertionWire::decode(&as_raw).unwrap();
    assert_eq!((as_out.assertion_id, as_out.out_sleep_blocked), (1, 1));

    let rel_req = IopmAssertionWire::new_release(as_out.assertion_id);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x40, &rel_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_smc0(SMC_IOC_IOPM_ASSERT, u_va + 0x40, &user_proc), Ok(0));
    let rel_raw = user_proc.task.vm.lock().read_user_bytes(u_va + 0x40, IOPM_ASSERTION_WIRE_LEN).unwrap();
    assert_eq!(IopmAssertionWire::decode(&rel_raw).unwrap().out_sleep_blocked, 0);

    // 3. `SMC_IOC_THERMAL_LEVEL` non-root SET -> `Eperm`; root SET -> `CRITICAL`; user GET -> `CRITICAL`.
    let th_set = IopmThermalWire::new_set(THERMAL_LEVEL_CRITICAL);
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &th_set.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_smc0(SMC_IOC_THERMAL_LEVEL, u_va + 0x80, &user_proc), Err(Errno::Eperm));

    root_proc.task.vm.lock().write_user_bytes(r_va, &th_set.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_smc0(SMC_IOC_THERMAL_LEVEL, r_va, &root_proc), Ok(0));

    let th_get = IopmThermalWire::new_get();
    user_proc.task.vm.lock().write_user_bytes(u_va + 0x80, &th_get.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_smc0(SMC_IOC_THERMAL_LEVEL, u_va + 0x80, &user_proc), Ok(0));
    let th_raw = user_proc.task.vm.lock().read_user_bytes(u_va + 0x80, IOPM_THERMAL_WIRE_LEN).unwrap();
    assert_eq!(IopmThermalWire::decode(&th_raw).unwrap().level, THERMAL_LEVEL_CRITICAL);
}

#[test]
fn test_m143_09_read_at_poll_readiness_and_format_summary_exact_output() {
    let sub = IopmSmcSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_asserts=0 sleep_blocked=0 thermal_level=0 smc_reads=0 smc_writes=0 asserts_created=0 thermal_changes=0"
    );

    let _ = sub.read_smc_key_raw(SMC_KEY_TC0P).unwrap();
    sub.write_smc_fan_target_raw(0, 3400).unwrap();
    let _aid = sub
        .create_power_assertion_raw(14390, IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP)
        .unwrap();
    sub.set_thermal_pressure_level_raw(0, THERMAL_LEVEL_SERIOUS).unwrap();

    let expected =
        "active_asserts=1 sleep_blocked=1 thermal_level=2 smc_reads=1 smc_writes=1 asserts_created=1 thermal_changes=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    let mut snap_buf = [0u8; 256];
    let n = sub.read_at(0, &mut snap_buf).unwrap();
    assert_eq!(&snap_buf[..n], format!("{expected}\n").as_bytes());
    assert_eq!(sub.poll_readiness(), (expected.len() + 1, true));
}
