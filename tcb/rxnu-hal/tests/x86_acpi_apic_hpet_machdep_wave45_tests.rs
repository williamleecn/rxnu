#![forbid(unsafe_code)]

use rxnu_hal::x86_acpi_apic_hpet_machdep_darwin25::{
    dispatch_machdep_syscall64, lapic_mmio_offset, lookup_machdep_call64, program_lapic_timer,
    synthesize_pm1_sleep_control, validate_real_mode_wake_vector, AcpiGpeEnableMask,
    AcpiSleepState, HpetCapabilities, HpetFsbMsiRoute, HpetMainCounter, IpiDeliveryMode,
    IpiDestShorthand, IpiTriggerMode, LapicIcrCommand, LapicTimerDivider, LapicTimerMode,
    MachdepState, RtclockCalibrator, ACPI_PM1_SCI_EN, ACPI_PM1_SLP_EN, ACPI_PM1_SLP_TYP_SHIFT,
    HPET_ADDR, HPET_REQFL_64BIT, IOAPIC_START, IO_REG_NULL, LAPIC_ICR_HIGH, LAPIC_ICR_LOW,
    LAPIC_ID, LAPIC_LVT_TSC_DEADLINE, LAPIC_START, LAPIC_TIMER_DIVIDE,
    MACHDEP_CALL_I386_GET_LDT, MACHDEP_CALL_I386_SET_LDT,
    MACHDEP_CALL_THREAD_FAST_SET_CTHREAD_SELF64, MACHDEP_SYSCALL_CLASS, PROT_MODE_START,
    REAL_MODE_BOOTSTRAP_OFFSET,
};
use rxnu_hal::HalError;

#[test]
fn acpi_pm1_sleep_control_synthesizer_preserves_sci_en() {
    let words =
        synthesize_pm1_sleep_control(ACPI_PM1_SCI_EN, Some(ACPI_PM1_SCI_EN), 5, Some(7), AcpiSleepState::S3)
            .unwrap();
    assert_eq!(words.state, AcpiSleepState::S3);
    assert_eq!(words.pm1a_cnt, ACPI_PM1_SCI_EN | (5 << ACPI_PM1_SLP_TYP_SHIFT) | ACPI_PM1_SLP_EN);
    assert_eq!(words.pm1b_cnt, Some(ACPI_PM1_SCI_EN | (7 << ACPI_PM1_SLP_TYP_SHIFT) | ACPI_PM1_SLP_EN));
    assert_eq!(synthesize_pm1_sleep_control(0, None, 0, None, AcpiSleepState::S0), Err(HalError::InvalidArgument));
    assert_eq!(synthesize_pm1_sleep_control(0, None, 8, None, AcpiSleepState::S5), Err(HalError::InvalidArgument));
}

#[test]
fn acpi_wake_vector_alignment_and_gpe_enable_mask() {
    assert_eq!(PROT_MODE_START, 0x0800);
    assert_eq!(REAL_MODE_BOOTSTRAP_OFFSET, 0x2000);
    assert_eq!(validate_real_mode_wake_vector(0x2000), Ok((0x0000, 0x2000)));
    assert_eq!(validate_real_mode_wake_vector(0x1_2340), Ok((0x1000, 0x2340)));
    assert_eq!(validate_real_mode_wake_vector(0x2004), Err(HalError::MisalignedAccess));
    assert_eq!(validate_real_mode_wake_vector(0x10_0000), Err(HalError::OutOfBounds));

    let mut gpe = AcpiGpeEnableMask::new(4).unwrap();
    gpe.enable_gpe(0).unwrap();
    gpe.enable_gpe(19).unwrap();
    assert!(gpe.is_enabled(0));
    assert!(gpe.is_enabled(19));
    assert_eq!(gpe.enabled_count(), 2);
    gpe.disable_gpe(0).unwrap();
    assert!(!gpe.is_enabled(0));
    gpe.clear_all();
    assert_eq!(gpe.enabled_count(), 0);
}

#[test]
fn apic_offsets_and_icr_delivery_mode_roundtrip() {
    assert_eq!(IOAPIC_START, 0xFEC0_0000);
    assert_eq!(LAPIC_START, 0xFEE0_0000);
    assert_eq!(LAPIC_ID, 0x20);
    assert_eq!(LAPIC_ICR_LOW, 0x300);
    assert_eq!(LAPIC_ICR_HIGH, 0x310);
    assert_eq!(LAPIC_TIMER_DIVIDE, 0x3E0);
    assert_eq!(lapic_mmio_offset(0x30), LAPIC_ICR_LOW);

    for dm in [
        IpiDeliveryMode::Fixed, IpiDeliveryMode::LowPri, IpiDeliveryMode::Smi,
        IpiDeliveryMode::Nmi, IpiDeliveryMode::Init, IpiDeliveryMode::Startup,
    ] {
        let cmd = LapicIcrCommand {
            vector: 0x42, delivery_mode: dm, logical_dest: true, level_assert: true,
            trigger_mode: IpiTriggerMode::Level, shorthand: IpiDestShorthand::None, dest_apic_id: 7,
        };
        let (low, high) = cmd.pack();
        assert_eq!(LapicIcrCommand::unpack(low, high).unwrap(), cmd);
    }
}

#[test]
fn lapic_timer_tsc_deadline_vs_oneshot_divider() {
    let oneshot = program_lapic_timer(LapicTimerMode::OneShot, 0xEF, false, LapicTimerDivider::Div16, 123_456);
    assert_eq!(oneshot.divide_config, 0x03);
    assert_eq!(oneshot.initial_count, 123_456);
    assert_eq!(oneshot.lvt_timer & LAPIC_LVT_TSC_DEADLINE, 0);

    let deadline = program_lapic_timer(LapicTimerMode::TscDeadline, 0xEF, false, LapicTimerDivider::Div1, 999);
    assert_eq!(deadline.lvt_timer & LAPIC_LVT_TSC_DEADLINE, LAPIC_LVT_TSC_DEADLINE);
    assert_eq!(deadline.initial_count, 0);
}

#[test]
fn hpet_gcap_period_conversion_and_main_counter() {
    assert_eq!(HPET_ADDR, 0xFED0_0000);
    assert_eq!(HPET_REQFL_64BIT, 1);
    let gcap = (69_841_279u64 << 32) | (0x8086u64 << 16) | (1 << 13) | (2 << 8) | 0x01;
    let caps = HpetCapabilities::from_gcap_id(gcap);
    assert_eq!(caps.num_timers, 3);
    assert!(caps.count_size_64);
    assert_eq!(caps.vendor_id, 0x8086);
    let freq = caps.freq_hz().unwrap();
    assert!((14_318_000..=14_319_000).contains(&freq));
    let ticks = caps.ns_to_ticks(1_000_000).unwrap();
    assert!((999_900..=1_000_100).contains(&caps.ticks_to_ns(ticks).unwrap()));

    let mut hpet = HpetMainCounter::new(gcap);
    hpet.configure_comparator(0, 500, false, true).unwrap();
    hpet.advance(600);
    assert!(!hpet.comparator_fired(0));
    hpet.set_enabled(true);
    hpet.advance(499);
    assert!(!hpet.comparator_fired(0));
    hpet.advance(1);
    assert!(hpet.comparator_fired(0));
}

#[test]
fn hpet_fsb_msi_route_encoder() {
    let route = HpetFsbMsiRoute::encode(3, 0xD0, IpiDeliveryMode::Fixed, false, true, IpiTriggerMode::Edge);
    assert_eq!(route.msi_addr, LAPIC_START | (3u64 << 12) | (1 << 3));
    assert_eq!(route.msi_data, 0xD0);

    let lvl = HpetFsbMsiRoute::encode(5, 0xE1, IpiDeliveryMode::LowPri, true, false, IpiTriggerMode::Level);
    assert_eq!(lvl.msi_addr, LAPIC_START | (5u64 << 12) | (1 << 2));
    assert_eq!(lvl.msi_data, 0xE1 | (1 << 8) | (1 << 14) | (1 << 15));
}

#[test]
fn machdep_syscall64_dispatch_and_rtclock_calibrator() {
    assert_eq!(IO_REG_NULL, 0x00FF);
    assert_eq!(MACHDEP_SYSCALL_CLASS, 0x03);
    assert!(lookup_machdep_call64(MACHDEP_CALL_THREAD_FAST_SET_CTHREAD_SELF64).is_some());
    assert!(lookup_machdep_call64(MACHDEP_CALL_I386_SET_LDT).is_some());
    assert!(lookup_machdep_call64(MACHDEP_CALL_I386_GET_LDT).is_some());

    let mut state = MachdepState::default();
    assert_eq!(dispatch_machdep_syscall64(MACHDEP_CALL_THREAD_FAST_SET_CTHREAD_SELF64, &[0x7FFF_1234], &mut state), Ok(0));
    assert_eq!(state.cthread_self64, 0x7FFF_1234);
    assert_eq!(dispatch_machdep_syscall64(MACHDEP_CALL_I386_SET_LDT, &[2, 0x1000, 3], &mut state), Ok(2));
    assert_eq!(dispatch_machdep_syscall64(MACHDEP_CALL_I386_GET_LDT, &[0, 0, 0], &mut state), Ok(5));
    assert_eq!(dispatch_machdep_syscall64(99, &[], &mut state), Err(HalError::InvalidArgument));

    let mut cal = RtclockCalibrator::calibrate(2_500_000_000, 1_000, 50_000).unwrap();
    assert!((999..=1_001).contains(&cal.absolutetime_to_nanotime(2_500)));
    assert!((2_499_990..=2_500_010).contains(&cal.nanotime_to_absolutetime(1_000_000)));
    assert!((50_999..=51_001).contains(&cal.nanotime_read(3_500)));
    cal.nanotime_adjust(500);
    assert_eq!(cal.base_tsc, 1_500);
}
