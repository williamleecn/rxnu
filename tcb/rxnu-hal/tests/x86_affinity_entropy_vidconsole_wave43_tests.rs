#![forbid(unsafe_code)]
extern crate alloc;
use alloc::{vec, vec::Vec};
use rxnu_hal::x86_affinity_entropy_vidconsole_darwin25::*;

#[test]
fn affinity_sets_build_and_resolve_tags() {
    let entries = [
        CpuCacheTopologyEntry { cpu_id: 0, cache_ids: [0, 0, 0] },
        CpuCacheTopologyEntry { cpu_id: 1, cache_ids: [0, 0, 0] },
        CpuCacheTopologyEntry { cpu_id: 2, cache_ids: [1, 1, 0] },
        CpuCacheTopologyEntry { cpu_id: 3, cache_ids: [1, 1, 0] },
    ];
    let l2 = AffinitySetTable::build(&entries, CPU_CACHE_DEPTH_L2).unwrap();
    assert_eq!(l2.ml_get_max_affinity_sets(), 2);
    assert_eq!(l2.ml_affinity_to_pset(0), Some(0));
    assert_eq!(l2.ml_affinity_to_pset(1), Some(1));
    assert_eq!(l2.ml_affinity_to_pset(2), None);
    assert_eq!(l2.resolve_tag_to_cpu_mask(THREAD_AFFINITY_TAG_NULL), 0b1111);
    assert_eq!(l2.resolve_tag_to_cpu_mask(1), 0b0011);
    assert_eq!(l2.resolve_tag_to_cpu_mask(2), 0b1100);
    assert_eq!(l2.resolve_tag_to_cpu_mask(3), 0b0011);

    let l3 = AffinitySetTable::build(&entries, CPU_CACHE_DEPTH_L3).unwrap();
    assert_eq!(l3.ml_get_max_affinity_sets(), 1);
    assert_eq!(l3.resolve_tag_to_cpu_mask(1), 0b1111);
    assert!(AffinitySetTable::build(&entries, MAX_CACHE_DEPTH as u8).is_none());
}

#[test]
fn machine_routines_irq_context_timebase_and_delay_spin() {
    let info = MlCpuInfo {
        vector_unit: 3, cache_line_size: 64,
        l1_icache_size: 32 * 1024, l1_dcache_size: 32 * 1024,
        l2_settings: 1, l2_cache_size: 256 * 1024,
        l3_settings: 1, l3_cache_size: 8 * 1024 * 1024,
    };
    let mut ml = MlMachineState::new(info, 500);
    assert!(ml.ml_get_interrupts_enabled());
    assert!(ml.ml_set_interrupts_enabled(false));
    assert!(!ml.ml_get_interrupts_enabled());
    assert!(!ml.ml_at_interrupt_context());
    ml.enter_interrupt_context();
    assert!(ml.ml_at_interrupt_context());
    ml.exit_interrupt_context();
    assert!(!ml.ml_at_interrupt_context());
    assert_eq!(ml.advance_timebase(1234), 1234);
    assert_eq!(ml.ml_get_timebase(), 1234);
    assert!(ml.ml_delay_should_spin(500));
    assert!(!ml.ml_delay_should_spin(501));
    ml.ml_init_delay_spin_threshold(1000);
    assert!(ml.ml_delay_should_spin(900));
    assert_eq!(ml.ml_cpu_get_info().cache_line_size, 64);
}

#[test]
fn ml_phys_access_bounds_and_alignment() {
    assert_eq!(ml_phys_validate_access(0x1000, 8, 0x2000), Ok(0x1008));
    assert_eq!(ml_phys_validate_access(0x1001, 4, 0x2000), Err(PhysAccessError::Misaligned));
    assert_eq!(ml_phys_validate_access(0x1000, 3, 0x2000), Err(PhysAccessError::InvalidSize));
    assert_eq!(ml_phys_validate_access(0x1FF8, 8, 0x1FFE), Err(PhysAccessError::OutOfBounds));
    assert_eq!(ml_phys_validate_access(u64::MAX - 7, 8, u64::MAX), Err(PhysAccessError::OutOfBounds));
    assert_eq!(ml_phys_validate_access(u64::MAX - 3, 4, u64::MAX), Err(PhysAccessError::OutOfBounds));
    assert_eq!(ml_phys_validate_access(0xFFF8, 8, 0xFFFC), Err(PhysAccessError::OutOfBounds));
}

#[test]
fn panic_hooks_and_phys_dump_range_validation() {
    let mut reg = PanicHookRegistry::new();
    let h1 = PanicHook { id: 1, opaque: [0; 6] };
    assert!(reg.panic_hook(h1));
    assert!(!reg.panic_hook(h1));
    assert_eq!(reg.hook_count(), 1);
    assert!(reg.panic_unhook(1));
    assert!(!reg.panic_unhook(1));

    let r1 = PanicPhysRange { range_type: 1, phys_start: 0x1000, len: 0x1000 };
    let r2 = PanicPhysRange { range_type: 2, phys_start: 0x4000, len: 0x2000 };
    let overlap = PanicPhysRange { range_type: 3, phys_start: 0x1800, len: 0x1000 };
    let oob = PanicPhysRange { range_type: 4, phys_start: 0x9000, len: 0x2000 };
    assert!(reg.register_dump_range(r2, 0xA000));
    assert!(reg.register_dump_range(r1, 0xA000));
    assert!(!reg.register_dump_range(overlap, 0xA000));
    assert!(!reg.register_dump_range(oob, 0xA000));
    assert_eq!(reg.panic_phys_range_before(0x1000), None);
    assert_eq!(reg.panic_phys_range_before(0x3000), Some(r1));
    assert_eq!(reg.panic_phys_range_before(0x5000), Some(r2));
}

#[test]
fn vm_tuning_thresholds_and_pressure_levels() {
    let tuning = VmTuningParams::default_x86_64(1024 * 1024);
    assert!(tuning.is_valid());
    assert!(tuning.should_steal(tuning.pageout_steal_threshold - 1));
    assert!(!tuning.should_steal(tuning.pageout_steal_threshold));
    assert_eq!(tuning.pressure_level(tuning.page_free_target), VmPressureLevel::Normal);
    assert_eq!(tuning.pressure_level(tuning.page_free_min), VmPressureLevel::Warning);
    assert_eq!(tuning.pressure_level(tuning.page_free_reserved), VmPressureLevel::Critical);
    assert_eq!(tuning.pressure_level(tuning.page_free_reserved - 1), VmPressureLevel::Emergency);
}

#[test]
fn entropy_accumulator_rct_apt_health_tests() {
    let mut acc = EntropyAccumulator::new(16, 4, 8, 5);
    for i in 0..8u32 {
        acc.entropy_collect(i.wrapping_mul(2654435761) ^ (i << 3));
    }
    assert!(acc.startup_done);
    assert_eq!(acc.rct_stats.failure_count, 0);
    assert_eq!(acc.apt_stats.failure_count, 0);
    let mut kept = Vec::new();
    let passed = acc.entropy_filter(&[10, 10, 20, 30, 30, 30, 40], &mut kept);
    assert_eq!(passed, 4);
    assert_eq!(kept, vec![true, false, true, true, false, false, true]);

    let mut out = [0u8; 16];
    assert_eq!(acc.entropy_provide(&mut out), Ok(16));
    assert_eq!(acc.buffered_samples(), 0);
    assert_eq!(acc.entropy_provide(&mut out), Err(EntropyError::InsufficientEntropy));

    for _ in 0..4 { acc.entropy_collect(0xDEAD_BEEF); }
    assert!(acc.rct_stats.failure_count > 0);
    assert_eq!(acc.entropy_provide(&mut out), Err(EntropyError::HealthTestFailed));
}

#[test]
fn video_console_damage_tracker_and_bgra_rgb30_blitter() {
    let info = VcInfo {
        v_height: 32, v_width: 32, v_depth: 32, v_rowbytes: 32 * 4,
        v_baseaddr: 0, v_type: 0, v_physaddr: 0, v_rows: 4, v_columns: 4,
        v_rowscanbytes: 32 * 4, v_scale: 1, v_rotate: VcRotate::Rotate0,
    };
    assert!(info.is_valid());
    let mut fb = vec![0u8; info.fb_size_bytes().unwrap()];
    let mut dmg = DamageRectTracker::new(info.v_height);
    let glyph = [0xFFu8, 0x81, 0x81, 0xFF];
    let fg_bgra = encode_bgra32(0x11, 0x22, 0x33, 0xFF);
    let bg_bgra = encode_bgra32(0x00, 0x00, 0x00, 0xFF);
    assert!(blit_glyph_cell(&mut fb, &info, 1, 2, 8, 4, &glyph, fg_bgra, bg_bgra, &mut dmg));
    assert!(dmg.is_dirty());
    assert_eq!(dmg.dirty_row_count(), 4);
    assert_eq!(dmg.take_damage(), Some((8, 11)));
    assert!(!dmg.is_dirty());
    let px0 = u32::from_le_bytes(fb[8 * 128 + 8 * 4..8 * 128 + 8 * 4 + 4].try_into().unwrap());
    assert_eq!(px0, fg_bgra);

    let fg_rgb30 = encode_rgb30(0x3FF, 0x100, 0x055);
    assert_eq!(fg_rgb30 >> 30, 0x3);
    assert_eq!(fg_rgb30 & 0x3FF, 0x055);
    assert!(blit_glyph_cell(&mut fb, &info, 0, 0, 8, 4, &glyph, fg_rgb30, 0, &mut dmg));
    assert_eq!(dmg.take_damage(), Some((0, 3)));
    assert!(!blit_glyph_cell(&mut fb, &info, 10, 0, 8, 4, &glyph, fg_rgb30, 0, &mut dmg));
}
