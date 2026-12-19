//! Stage M184 (`v35.4.0`, Phase XXXVII) — `drv-pci-virtio-pmem` Integration Suite (Part 2:
//! `160`-Flush Virtqueue `0` Ring Wrap-Around Stress, Multi-GiB Config Validation, `4 KiB` Host
//! `IoMem` Window, Staged vs. Persisted Commit Semantics, and `SeqLock` / `IoRegistry` Service).

#![forbid(unsafe_code)]

use drv_pci_virtio_pmem::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use std::sync::Arc;

#[test]
fn test_m184_07_virtqueue0_descriptor_ring_wraparound_stress_160_flushes() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();

    for i in 0..160u32 {
        let page_off = (i * 101) % VIRTIO_PMEM_DEFAULT_WINDOW_PAGES_4K;
        let pattern = 0xA184_0000_0000_0000u64 | ((i as u64) << 16) | (page_off as u64);
        assert_eq!(
            ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, page_off, pattern),
            Ok((0, i + 1, pattern))
        );
    }

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(ctrl.flushes_completed(), 160);
    assert_eq!(snap.flushes_completed, 160);
    assert_eq!(snap.flush_requests_total, 160);
    assert_eq!(ctrl.telemetry_sequence(), 320);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let p0 = 0xA184_0000_0000_0000u64;
    let last_i = 159u32;
    let last_off = (last_i * 101) % VIRTIO_PMEM_DEFAULT_WINDOW_PAGES_4K;
    let last_pat = 0xA184_0000_0000_0000u64 | ((last_i as u64) << 16) | (last_off as u64);
    assert_eq!(ctrl.read_persisted_window_u64(0), Ok(p0));
    assert_eq!(ctrl.read_persisted_window_u64(last_off), Ok(last_pat));
}

#[test]
fn test_m184_08_custom_multi_gib_geometry_and_config_validation() {
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(4, 0x1_0400_0000, 0).err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(
            4,
            0x1_0400_0800,
            64 * 1024 * 1024
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(
            4,
            0x1_0400_0000,
            0x400_0100
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(4, u64::MAX - 0xFFF, 0x2000)
            .err(),
        Some(KernReturn::InvalidArgument)
    );

    let ctrl = PciVirtioPmemController::from_simulated_with_config_for_test(
        0,
        0x2_0000_0000,
        1024 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(ctrl.pci_bus(), 4);
    assert_eq!(ctrl.region_mb(), 1024);
    assert_eq!(ctrl.window_pages_4k(), 262_144);
    assert_eq!(
        ctrl.controller_info(),
        (4, 0x2_0000_0000, 1_073_741_824, 0x4E00_0000)
    );

    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 262_143, 0x9988_7766_5544_3322),
        Ok((0, 1, 0x9988_7766_5544_3322))
    );
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 262_144, 0x9988_7766_5544_3322),
        Err(KernReturn::InvalidArgument)
    );
}

#[test]
fn test_m184_09_native_4kib_host_iomem_window_compatibility() {
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x0800) {
        assert_eq!(
            PciVirtioPmemController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(VIRTIO_PMEM_MIN_MMIO_BYTES) {
        Ok(bar4_4k) => {
            let ctrl = PciVirtioPmemController::from_mmio_for_test(bar4_4k).unwrap();
            assert_eq!(ctrl.bar4_len_bytes(), 4096);
            assert!(ctrl.is_compact_4k_mmio());
            assert_eq!(
                ctrl.controller_info(),
                (4, 0x1_0400_0000, 67_108_864, 0x4E00_0000)
            );

            let pat1 = 0x1840_ABCD_EF01_2345u64;
            let pat2 = 0x5432_10FE_DCBA_0481u64;
            assert_eq!(
                ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 7, pat1),
                Ok((0, 1, pat1))
            );
            assert_eq!(
                ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 16_383, pat2),
                Ok((0, 2, pat2))
            );
            assert_eq!(
                ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 16_384, pat2),
                Err(KernReturn::InvalidArgument)
            );
            assert_eq!(ctrl.flushes_completed(), 2);
            assert_eq!(ctrl.read_persisted_window_u64(7), Ok(pat1));
            assert_eq!(ctrl.read_persisted_window_u64(16_383), Ok(pat2));
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m184_10_shadow_pmem_window_staged_vs_persisted_commit_semantics() {
    let mut win = ShadowPmemWindow::new();
    assert_eq!(win.read_u64_at_page(0), 0);
    assert_eq!(win.read_persisted_u64_at_page(0), 0);

    win.write_u64_at_page(42, 0xFEED_FACE_CAFE_BEEF);
    assert_eq!(win.read_u64_at_page(42), 0xFEED_FACE_CAFE_BEEF);
    assert_eq!(win.read_persisted_u64_at_page(42), 0);
    assert_eq!(win.device_flushes, 0);

    win.commit_flush();
    assert_eq!(win.read_u64_at_page(42), 0xFEED_FACE_CAFE_BEEF);
    assert_eq!(win.read_persisted_u64_at_page(42), 0xFEED_FACE_CAFE_BEEF);
    assert_eq!(win.device_flushes, 1);
}

#[test]
fn test_m184_11_seqlock_even_sequence_parity_and_apple_virtio_pmem_ioreg_service() {
    let sl = SeqLock::new(VirtioPmemTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.flushes_completed = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), raw);

    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);

    let pat_a = 0x0123_4567_89AB_CDEFu64;
    let pat_b = 0xFEDC_BA98_7654_3210u64;
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 12, pat_a),
        Ok((0, 1, pat_a))
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);

    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 255, pat_b),
        Ok((0, 2, pat_b))
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 37);
    assert_eq!(snap.pci_bus, 4);
    assert_eq!(snap.aer_cap_offset, 0x0100);
    assert_eq!(snap.ats_cap_offset, 0x0148);
    assert_eq!(snap.region_base_pa, 0x1_0400_0000);
    assert_eq!(snap.region_size_bytes, 67_108_864);
    assert_eq!(snap.region_mb, 64);
    assert_eq!(snap.window_pages_4k, 16_384);
    assert_eq!(snap.iova_base, 0x4E00_0000);
    assert_eq!(snap.flushes_completed, 2);
    assert_eq!(snap.flush_requests_total, 2);
    assert_eq!(snap.last_req_type, VIRTIO_PMEM_REQ_TYPE_FLUSH);
    assert_eq!(snap.last_flush_ret, VIRTIO_PMEM_RESP_RET_OK);
    assert_eq!(snap.last_window_offset_4k, 255);
    assert_eq!(snap.last_write_pattern, pat_b);
    assert_eq!(snap.last_readback_pattern, pat_b);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=37"));
    assert!(summary.contains("pci_bus=4"));
    assert!(summary.contains("iova_base=0x4e000000"));
    assert!(summary.contains("region_pa=0x104000000"));
    assert!(summary.contains("region_mb=64"));
    assert!(summary.contains("pages_4k=16384"));
    assert!(summary.contains("flushes=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleVirtIOPmemController");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_VIRTIO_PMEM_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleVirtIOPmemController"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_VIRTIO_PMEM_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(37)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4E00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(4)));
    assert_eq!(props.get("RegionBasePA"), Some(&OsValue::u64(0x1_0400_0000)));
    assert_eq!(props.get("RegionSizeBytes"), Some(&OsValue::u64(67_108_864)));
    assert_eq!(props.get("RegionMB"), Some(&OsValue::u64(64)));
    assert_eq!(props.get("WindowPages4K"), Some(&OsValue::u64(16_384)));
    assert_eq!(props.get("FlushesCompleted"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("FlushRequestsTotal"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("LastWindowOffset4K"), Some(&OsValue::u64(255)));
    assert_eq!(props.get("LastReadbackPattern"), Some(&OsValue::u64(pat_b)));

    match IntelVtdEngine::init_passthrough() {
        Ok(engine) => {
            let drv = PciVirtioPmemDriver::new(Arc::new(engine));
            assert_eq!(drv.driver_name(), "drv-pci-virtio-pmem");
            assert_eq!(
                drv.bundle_id(),
                "com.rxnu.driver.AppleVirtIOPmemController"
            );
            assert_eq!(drv.match_rules().len(), 1);
            assert!(drv.controller().is_none());
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}
