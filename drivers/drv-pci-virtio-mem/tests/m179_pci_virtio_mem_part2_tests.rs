//! Stage M179 (`v34.4.0`, Phase XXXVI) — `drv-pci-virtio-mem` Quota/Error Handling, Virtqueue `0`
//! Wraparound Stress, Multi-GiB NUMA Geometry, Native `4 KiB` Host `IoMem`, and `SeqLock` /
//! `AppleVirtIOMemController` `IoRegistry` Integration Suite (Part 2: Tests 06..10).

#![forbid(unsafe_code)]

use drv_pci_virtio_mem::*;
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use std::sync::Arc;

#[test]
fn test_m179_06_quota_nack_duplicate_plug_unplug_error_and_dynamic_requested_resize() {
    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();

    // Plugging 10 blocks (20 MiB) exceeds `requested_size` (16 MiB) -> `VIRTIO_MEM_RESP_NACK` (`1`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 10, 0),
        Ok((VIRTIO_MEM_RESP_NACK as u32, 0, 0, 16_777_216))
    );
    assert_eq!(ctrl.plugged_bytes(), 0);

    // Plug 4 blocks (8 MiB) at offset 0 -> `ACK`.
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 4, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 8_388_608, 16_777_216))
    );

    // Duplicate `PLUG` overlapping block 3 -> `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 2, 3),
        Ok((VIRTIO_MEM_RESP_ERROR as u32, 0, 8_388_608, 16_777_216))
    );

    // `UNPLUG` overlapping unplugged block 4 -> `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 2, 3),
        Ok((VIRTIO_MEM_RESP_ERROR as u32, 0, 8_388_608, 16_777_216))
    );

    // Out-of-bounds `PLUG` past `64 MiB` (`block_offset_idx = 32`) -> `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 1, 32),
        Ok((VIRTIO_MEM_RESP_ERROR as u32, 0, 8_388_608, 16_777_216))
    );

    // Non-zero raw `UNPLUG_ALL` payload yields device-level `VIRTIO_MEM_RESP_ERROR` (`3`).
    assert_eq!(
        ctrl.submit_raw_request(&VirtioMemReqWire::new(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 1)),
        Ok((VirtioMemRespWire::error(), 8_388_608, 16_777_216))
    );

    // Dynamically raise `requested_size` to `32 MiB` and plug `12` more blocks (`24 MiB`) -> `32 MiB` total!
    assert_eq!(ctrl.set_simulated_requested_size_bytes(32 * 1024 * 1024), Ok(()));
    assert_eq!(ctrl.requested_mb(), 32);
    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 12, 4),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 33_554_432, 33_554_432))
    );
    assert_eq!(ctrl.plugged_mb(), 32);
}

#[test]
fn test_m179_07_virtqueue0_descriptor_ring_wraparound_stress_160_requests() {
    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();

    // `Queue 0` has `128` descriptors (`64` 2-descriptor chains); 160 requests wrap the ring > 2.5x.
    for i in 0..80u32 {
        let blk = i % 8;
        assert_eq!(
            ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 1, blk),
            Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 2_097_152, 16_777_216))
        );
        assert_eq!(
            ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 1, blk),
            Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 0, 16_777_216))
        );
    }

    let snap = ctrl.telemetry_snapshot();
    assert_eq!(snap.guest_requests, 160);
    assert_eq!(snap.plug_ops, 80);
    assert_eq!(snap.unplug_ops, 80);
    assert_eq!(ctrl.plugged_bytes(), 0);
}

#[test]
fn test_m179_08_custom_numa_node_multi_gib_geometry_and_argument_guards() {
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0000_0000, 64 * 1024 * 1024, 0, 16 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0000_0000, 64 * 1024 * 1024, 3 * 1024 * 1024, 15 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0010_0000, 64 * 1024 * 1024, 2 * 1024 * 1024, 16 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioMemController::from_simulated_with_config_for_test(
            3, 0x1_0000_0000, 64 * 1024 * 1024, 2 * 1024 * 1024, 128 * 1024 * 1024, 0
        )
        .err(),
        Some(KernReturn::InvalidArgument)
    );

    let ctrl = PciVirtioMemController::from_simulated_with_config_for_test(
        0,
        0x2_0000_0000,
        1024 * 1024 * 1024,
        4 * 1024 * 1024,
        256 * 1024 * 1024,
        1,
    )
    .unwrap();
    assert_eq!(ctrl.pci_bus(), 3);
    assert_eq!(ctrl.node_id(), 1);
    assert_eq!(
        ctrl.controller_info(),
        (3, 0x2_0000_0000, 1_073_741_824, 4_194_304, 0, 0x4D00_0000)
    );

    let seq0 = ctrl.telemetry_sequence();
    assert_eq!(ctrl.submit_plug_request(4, 1, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(0xFFFF, 1, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 0, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG, 0, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 0, 0), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u32(0x0001), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u64(0x2004), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u32(VIRTIO_MEM_BAR4_MMIO_BYTES), Err(KernReturn::InvalidArgument));

    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().guest_requests, 0);
}

#[test]
fn test_m179_09_native_4kib_host_iomem_window_compatibility() {
    if let Ok(tiny) = IoMem::alloc_ram_backed_test_window(0x0800) {
        assert_eq!(
            PciVirtioMemController::from_mmio_for_test(tiny).err(),
            Some(KernReturn::NotSupported)
        );
    }

    match IoMem::alloc_ram_backed_test_window(VIRTIO_MEM_MIN_MMIO_BYTES) {
        Ok(bar4_4k) => {
            let ctrl = PciVirtioMemController::from_mmio_for_test(bar4_4k).unwrap();
            assert_eq!(ctrl.bar4_len_bytes(), 4096);
            assert!(ctrl.is_compact_4k_mmio());
            assert_eq!(
                ctrl.controller_info(),
                (3, 0x1_0000_0000, 67_108_864, 2_097_152, 0, 0x4D00_0000)
            );
            assert_eq!(
                ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 3, 0),
                Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 6_291_456, 16_777_216))
            );
            assert_eq!(ctrl.plugged_mb(), 6);
            assert_eq!(
                ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 4, 0),
                Ok((
                    VIRTIO_MEM_RESP_ACK as u32,
                    VIRTIO_MEM_STATE_MIXED as u32,
                    6_291_456,
                    16_777_216
                ))
            );
            assert_eq!(
                ctrl.submit_plug_request(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 0),
                Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 0, 16_777_216))
            );
            assert_eq!(ctrl.telemetry_snapshot().guest_requests, 3);
        }
        Err(err) => {
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m179_10_seqlock_even_sequence_parity_and_apple_virtio_mem_ioreg_service() {
    let sl = SeqLock::new(VirtioMemTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    assert_eq!(sl.sequence() & 1, 0);

    let mut raw = sl.read();
    raw.online = true;
    raw.plugged_mb = 8;
    raw.guest_requests = 1;
    sl.write(raw);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), raw);

    let ctrl = PciVirtioMemController::from_simulated_for_test(3).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_PLUG, 6, 0),
        Ok((VIRTIO_MEM_RESP_ACK as u32, 0, 12_582_912, 16_777_216))
    );
    assert_eq!(ctrl.telemetry_sequence(), 2);

    assert_eq!(
        ctrl.submit_plug_request(VIRTIO_MEM_REQ_STATE, 6, 0),
        Ok((
            VIRTIO_MEM_RESP_ACK as u32,
            VIRTIO_MEM_STATE_PLUGGED as u32,
            12_582_912,
            16_777_216
        ))
    );
    assert_eq!(ctrl.telemetry_sequence(), 4);
    assert_eq!(ctrl.telemetry_sequence() & 1, 0);

    let snap = ctrl.telemetry_snapshot();
    assert!(snap.online);
    assert_eq!(snap.vtd_domain_id, 36);
    assert_eq!(snap.pci_bus, 3);
    assert_eq!(snap.node_id, 0);
    assert_eq!(snap.aer_cap_offset, 0x0100);
    assert_eq!(snap.ats_cap_offset, 0x0148);
    assert!(snap.acpi_pxm);
    assert_eq!(snap.block_size_bytes, 2_097_152);
    assert_eq!(snap.plugged_mb, 12);
    assert_eq!(snap.requested_mb, 16);
    assert_eq!(snap.region_base_pa, 0x1_0000_0000);
    assert_eq!(snap.region_size_bytes, 67_108_864);
    assert_eq!(snap.plugged_bytes, 12_582_912);
    assert_eq!(snap.requested_bytes, 16_777_216);
    assert_eq!(snap.iova_base, 0x4D00_0000);
    assert_eq!(snap.guest_requests, 2);
    assert_eq!(snap.plug_ops, 1);
    assert_eq!(snap.state_queries, 1);
    assert_eq!(snap.last_req_type, VIRTIO_MEM_REQ_STATE);
    assert_eq!(snap.last_resp_type, VIRTIO_MEM_RESP_ACK as u32);
    assert_eq!(snap.last_state, VIRTIO_MEM_STATE_PLUGGED as u32);

    let summary = ctrl.format_summary();
    assert!(summary.contains("online=1"));
    assert!(summary.contains("vtd_domain=36"));
    assert!(summary.contains("pci_bus=3"));
    assert!(summary.contains("iova_base=0x4d000000"));
    assert!(summary.contains("region_pa=0x100000000"));
    assert!(summary.contains("plugged_mb=12"));
    assert!(summary.contains("requested_mb=16"));
    assert!(summary.contains("reqs=2"));
    assert!(summary.contains("seqlock_seq=4"));

    assert_eq!(ctrl.class_name(), "AppleVirtIOMemController");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string(IOREG_VIRTIO_MEM_BUNDLE_ID))
    );
    assert_eq!(
        props.get("IOClass"),
        Some(&OsValue::string("AppleVirtIOMemController"))
    );
    assert_eq!(
        props.get("Transport"),
        Some(&OsValue::string(IOREG_VIRTIO_MEM_TRANSPORT))
    );
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(36)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x4D00_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(3)));
    assert_eq!(props.get("NumaNodeId"), Some(&OsValue::u64(0)));
    assert_eq!(props.get("RegionBasePA"), Some(&OsValue::u64(0x1_0000_0000)));
    assert_eq!(props.get("RegionSizeBytes"), Some(&OsValue::u64(67_108_864)));
    assert_eq!(props.get("BlockSizeBytes"), Some(&OsValue::u64(2_097_152)));
    assert_eq!(props.get("PluggedBytes"), Some(&OsValue::u64(12_582_912)));
    assert_eq!(props.get("PluggedMB"), Some(&OsValue::u64(12)));
    assert_eq!(props.get("RequestedMB"), Some(&OsValue::u64(16)));
    assert_eq!(props.get("GuestRequests"), Some(&OsValue::u64(2)));

    match IntelVtdEngine::init_passthrough() {
        Ok(engine) => {
            let drv = PciVirtioMemDriver::new(Arc::new(engine));
            assert_eq!(drv.driver_name(), "drv-pci-virtio-mem");
            assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleVirtIOMemController");
            assert_eq!(drv.match_rules().len(), 1);
            assert!(drv.controller().is_none());
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}
