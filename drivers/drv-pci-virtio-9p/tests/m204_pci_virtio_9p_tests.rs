//! Stage M204 (`v39.4.0`, Phase XLI) — `drv-pci-virtio-9p` Secondary PCIe `Bus 8` (`08:00.0`
//! behind `00:1e.7` `pcie-root-port` `rp8` `1b36:000c`, completing the full 8-function root-port
//! cluster `00:1e.0..00:1e.7`) OASIS VirtIO 1.2 Shared `9P2000.L` IPC Tag RPC Transport Controller
//! (`virtio-9p-pci` `1af4:1049`, Darwin `AppleVirtIO9PTransport`, Intel VT-d Domain `41`,
//! `SID = 0x0800`, `IOVA = 0x5200_0000`, `BAR4` `16 KiB` Modern MMIO + Split Virtqueue `0`
//! `Tversion`/`Tattach`/`Tclunk` DMA + `4096B` Host `IoMem` Parity) External Integration Suite.

#![forbid(unsafe_code)]

use drv_pci_virtio_9p::*;
use rio_kit::ServiceInstance;
use rxnu_hal::io::IoMem;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_m204_01_exact_pci_match_rule_secondary_bus8_rp8_completion_and_vtd_domain41_dma_layout() {
    assert_eq!(PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_9P_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_9P_PCI_DEVICE_ID, 0x1049);
    assert_eq!((VIRTIO_9P_PCI_SUBSYSTEM_VENDOR_ID, VIRTIO_9P_PCI_SUBSYSTEM_ID), (0x1AF4, 0x1100));
    assert_eq!(
        (VIRTIO_9P_PCI_CLASS, VIRTIO_9P_PCI_SUBCLASS, VIRTIO_9P_PCI_PROG_IF, VIRTIO_9P_PCI_REVISION_ID),
        (0x00, 0x02, 0x00, 0x01)
    );

    assert_eq!((PCIE_ROOT_PORT_VENDOR_ID, PCIE_ROOT_PORT_DEVICE_ID), (0x1B36, 0x000C));
    assert_eq!((PCIE_ROOT_PORT_DEFAULT_DEV, PCIE_ROOT_PORT_RP8_FUNC, PCIE_ROOT_PORT_CLUSTER_FUNCTIONS), (0x1E, 0x07, 8));
    assert_eq!(VIRTIO_9P_SECONDARY_BUS_DEFAULT, 8);
    assert_eq!(VIRTIO_9P_DEFAULT_PCI_SID, 0x0800);

    assert_eq!(VIRTIO_9P_PCI_MATCH_RULES.len(), 1);
    assert_eq!(VIRTIO_9P_PCI_MATCH_RULES[0].vendor_id, Some(0x1AF4));
    assert_eq!(VIRTIO_9P_PCI_MATCH_RULES[0].device_id, Some(0x1049));
    assert_eq!(VIRTIO_9P_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(VIRTIO_9P_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(VIRTIO_9P_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!((VTD_VIRTIO_9P_DOMAIN_ID, VIRTIO_9P_VTD_DOMAIN_ID), (41, 41));
    assert_eq!(VIRTIO_9P_DMA_IOVA_BASE, 0x5200_0000);
    assert!(VIRTIO_9P_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(VIRTIO_9P_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!((VIRTIO_9P_DMA_PAGE_BYTES, VIRTIO_9P_DMA_PAGES, VIRTIO_9P_DMA_REGION_BYTES), (4096, 4, 16_384));
    assert_eq!(VIRTIO_9P_DESC_DMA_IOVA, 0x5200_0000);
    assert_eq!(VIRTIO_9P_AVAIL_DMA_IOVA, 0x5200_1000);
    assert_eq!(VIRTIO_9P_USED_DMA_IOVA, 0x5200_2000);
    assert_eq!(VIRTIO_9P_PAYLOAD_DMA_IOVA, 0x5200_3000);

    assert_eq!(IOREG_VIRTIO_9P_CLASS, "AppleVirtIO9PTransport");
    assert_eq!(IOREG_VIRTIO_9P_DRIVER_NAME, "drv-pci-virtio-9p");
    assert_eq!(IOREG_VIRTIO_9P_BUNDLE_ID, "com.rxnu.driver.AppleVirtIO9PTransport");
}

#[test]
fn test_m204_02_modern_bar4_16k_bar1_4k_msix_features_and_9p2000_l_constants() {
    assert_eq!((VIRTIO_9P_BAR1_MSIX_INDEX, VIRTIO_9P_BAR1_MSIX_BYTES), (1, 4096));
    assert_eq!((VIRTIO_9P_BAR4_MMIO_INDEX, VIRTIO_9P_BAR4_MMIO_BYTES, VIRTIO_9P_MIN_MMIO_BYTES), (4, 16_384, 4096));
    assert_eq!(
        (VIRTIO_9P_COMMON_CFG_OFFSET, VIRTIO_9P_ISR_CFG_OFFSET, VIRTIO_9P_DEVICE_CFG_OFFSET, VIRTIO_9P_NOTIFY_CFG_OFFSET),
        (0x0000, 0x1000, 0x2000, 0x3000)
    );
    assert_eq!(VIRTIO_9P_NOTIFY_OFF_MULTIPLIER_DEFAULT, 4);

    assert_eq!(VIRTIO_9P_F_MOUNT_TAG, 1 << 0);
    assert_eq!(VIRTIO_9P_QEMU_DF0_DEFAULT, 0x3000_0001);
    assert_eq!(VIRTIO_9P_QEMU_DF1_DEFAULT, 0x0000_0103);
    assert_eq!((VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT, VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT), (0x0100, 0x0148));

    assert_eq!((P9_RLERROR, P9_TVERSION, P9_RVERSION), (7, 100, 101));
    assert_eq!((P9_TATTACH, P9_RATTACH, P9_RERROR, P9_TCLUNK, P9_RCLUNK), (104, 105, 107, 120, 121));
    assert_eq!((P9_HEADER_BYTES, P9_TVERSION_WIRE_BYTES, P9_TATTACH_EMPTY_WIRE_BYTES, P9_TCLUNK_WIRE_BYTES), (7, 21, 23, 11));
    assert_eq!((P9_NOTAG, P9_NOFID, P9_DEFAULT_ROOT_FID, P9_DEFAULT_MSIZE), (0xFFFF, 0xFFFF_FFFF, 1, 8192));
}

#[test]
fn test_m204_03_virtio_9p_config_and_9p2000_l_pdu_wire_codecs() {
    let cfg = Virtio9pConfigWire::qemu_default();
    assert_eq!((cfg.tag_len, cfg.effective_len(), cfg.tag_slice()), (14, 14, b"rxnu_ipc_tag00".as_slice()));
    let cfg_raw = cfg.encode();
    assert_eq!(Virtio9pConfigWire::decode(&cfg_raw), Some(cfg));
    assert_eq!(Virtio9pConfigWire::decode(&[0]), None);

    let hdr = P9HeaderWire::new(21, P9_TVERSION, P9_NOTAG);
    let hdr_raw = hdr.encode();
    assert_eq!(P9HeaderWire::decode(&hdr_raw), Some(hdr));
    assert_eq!(P9HeaderWire::decode(&hdr_raw[..6]), None);

    let qid = P9QidWire::root_dir_default();
    let qid_raw = qid.encode();
    assert_eq!(P9QidWire::decode(&qid_raw), Some(qid));
    assert_eq!(P9QidWire::decode(&qid_raw[..12]), None);

    let tver = P9VersionWire::new_tversion(8192);
    let tver_raw = tver.encode();
    assert_eq!((tver_raw.len(), tver_raw[4]), (21, P9_TVERSION));
    assert_eq!(P9VersionWire::decode(&tver_raw), Some(tver));
    assert_eq!(P9VersionWire::decode(&tver_raw[..20]), None);

    let tatt = P9TattachWire::new_root(7, 1);
    let tatt_raw = tatt.encode();
    assert_eq!((tatt_raw.len(), tatt_raw[4]), (23, P9_TATTACH));
    assert_eq!(P9TattachWire::decode(&tatt_raw), Some(tatt));
    assert_eq!(P9TattachWire::decode(&tatt_raw[..22]), None);

    let tclk = P9TclunkWire::new(8, 1);
    let tclk_raw = tclk.encode();
    assert_eq!((tclk_raw.len(), tclk_raw[4]), (11, P9_TCLUNK));
    assert_eq!(P9TclunkWire::decode(&tclk_raw), Some(tclk));
    assert_eq!(P9TclunkWire::decode(&tclk_raw[..10]), None);

    assert_eq!(normalize_requested_msize(0), Some(8192));
    assert_eq!(normalize_requested_msize(4096), Some(4096));
    assert_eq!(normalize_requested_msize(8192), Some(8192));
    assert_eq!(normalize_requested_msize(65536), Some(8192));
    assert_eq!(normalize_requested_msize(63), None);
    assert_eq!(normalize_requested_msize(1_048_577), None);

    let d1 = compute_p9_rpc_digest(b"rxnu_ipc_tag00", &[&tver_raw], 0x1111);
    let d2 = compute_p9_rpc_digest(b"rxnu_ipc_tag00", &[&tver_raw], 0x2222);
    assert_ne!(d1, 0);
    assert_ne!(d1, d2);
}

#[test]
fn test_m204_04_simulated_16k_bar4_init_mount_tag_discovery_and_boot_tversion_handshake() {
    let ctrl = PciVirtio9pController::from_simulated_for_test(8).unwrap();
    assert_eq!(ctrl.bdf(), bus_pcie::PciBdf { bus: 8, device: 0, function: 0 });
    assert_eq!(ctrl.pci_bus(), 8);
    assert_eq!(ctrl.pci_source_id(), 0x0800);
    assert_eq!(ctrl.vtd_domain_id(), 41);
    assert_eq!(ctrl.dma_iova_base(), 0x5200_0000);
    assert_eq!(ctrl.bar4_len_bytes(), 16_384);
    assert!(!ctrl.is_compact_4k_mmio());
    assert_eq!(ctrl.mount_tag_len(), 14);
    assert_eq!(ctrl.mount_tag_bytes(), VIRTIO_9P_DEFAULT_MOUNT_TAG_16B);
    assert_eq!(ctrl.mount_tag_str(), "rxnu_ipc_tag00");
    assert_eq!(ctrl.negotiated_msize(), 8192);
    assert_eq!(ctrl.completed_rpcs(), 1);
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(
        ctrl.controller_info(),
        (8, VIRTIO_9P_DEFAULT_MOUNT_TAG_16B, 14, 8192, 16_384, 0x5200_0000)
    );
    assert_eq!(ctrl.page_bus_addrs(), [0x5200_0000, 0x5200_1000, 0x5200_2000, 0x5200_3000]);
    assert_eq!(ctrl.read_config_dma_mirror(), Ok(Virtio9pConfigWire::qemu_default()));
    assert_eq!(ctrl.read_last_resp_header_dma(), Ok(P9HeaderWire::new(21, P9_RVERSION, P9_NOTAG)));
}

#[test]
fn test_m204_05_submit_rpc_probe_op1_tversion_rversion_msize_negotiation_and_digest() {
    let ctrl = PciVirtio9pController::from_simulated_for_test(8).unwrap();
    let (ms0, rpcs0, dig0) = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 0, 0x2040_0001).unwrap();
    assert_eq!((ms0, rpcs0), (8192, 2));
    assert_ne!(dig0, 0);

    let (ms4k, rpcs4k, dig4k) = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 4096, 0x2040_0002).unwrap();
    assert_eq!((ms4k, rpcs4k), (4096, 3));
    assert_eq!(ctrl.controller_info().3, 4096);
    assert_ne!(dig4k, 0);
    assert_ne!(dig0, dig4k);

    let (ms64k, rpcs64k, dig64k) = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 65536, 0x2040_0003).unwrap();
    assert_eq!((ms64k, rpcs64k), (8192, 4));
    assert_eq!(ctrl.negotiated_msize(), 8192);
    assert_ne!(dig64k, 0);
}

#[test]
fn test_m204_06_submit_rpc_probe_op2_tversion_tattach_rattach_qid_and_tclunk_round_trip() {
    let ctrl = PciVirtio9pController::from_simulated_for_test(8).unwrap();
    let cookie = 0x5258_4E55_1AF4_1049u64;
    let (msize, rpcs, digest) = ctrl
        .submit_rpc_probe(VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, 8192, cookie)
        .unwrap();
    assert_eq!((msize, rpcs), (8192, 4));
    assert_ne!(digest, 0);
    assert_eq!(ctrl.last_root_qid().qtype, P9_QTDIR);
    assert_eq!(ctrl.last_root_qid().path, P9_DEFAULT_ROOT_QID_PATH);
    assert_eq!(ctrl.read_last_req_header_dma().unwrap().ptype, P9_TCLUNK);
    assert_eq!(ctrl.read_last_resp_header_dma().unwrap().ptype, P9_RCLUNK);
}

#[test]
fn test_m204_07_submit_rpc_probe_op2_rlerror_attach_response_verified_round_trip() {
    let ctrl = PciVirtio9pController::from_simulated_with_mode_for_test(
        8,
        b"rxnu_ipc_tag00",
        Some(13),
    )
    .unwrap();
    let (msize, rpcs, digest) = ctrl
        .submit_rpc_probe(VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, 8192, 0xEACC_E500_0204)
        .unwrap();
    // Boot TVERSION (1) + probe TVERSION (1) + TATTACH -> RLERROR (1) = 3 verified Virtqueue RPCs!
    assert_eq!((msize, rpcs), (8192, 3));
    assert_ne!(digest, 0);
    assert_eq!(ctrl.read_last_resp_header_dma().unwrap().ptype, P9_RLERROR);
}

#[test]
fn test_m204_08_virtqueue0_128_slot_wraparound_96_rpc_stress() {
    let ctrl = PciVirtio9pController::from_simulated_for_test(8).unwrap();
    for seq in 0..48u64 {
        let op = if (seq & 1) == 0 {
            VIRTIO_9P_PROBE_OP_TVERSION
        } else {
            VIRTIO_9P_PROBE_OP_ATTACH_CLUNK
        };
        let (msize, _rpcs, digest) = ctrl
            .submit_rpc_probe(op, 8192, 0xCAFE_2040_0000_0000 | seq)
            .unwrap();
        assert_eq!(msize, 8192);
        assert_ne!(digest, 0);
    }
    // 1 boot RPC + 24 * 1 (op1) + 24 * 3 (op2) = 97 completed Virtqueue 0 RPCs (> 64 descriptor pairs)!
    assert_eq!(ctrl.completed_rpcs(), 97);
}

#[test]
fn test_m204_09_ram_backed_4096b_compact_iomem_window_full_op1_and_op2_parity() {
    if let Ok(small_io) = IoMem::alloc_ram_backed_test_window(128) {
        assert_eq!(PciVirtio9pController::from_mmio_for_test(small_io).err(), Some(KernReturn::NotSupported));
    }
    match IoMem::alloc_ram_backed_test_window(VIRTIO_9P_MIN_MMIO_BYTES) {
        Ok(bar4) => {
            let ctrl = PciVirtio9pController::from_mmio_for_test(bar4).unwrap();
            assert!(ctrl.is_compact_4k_mmio());
            assert_eq!(
                ctrl.controller_info(),
                (8, VIRTIO_9P_DEFAULT_MOUNT_TAG_16B, 14, 8192, 4096, 0x5200_0000)
            );
            let (ms1, rpcs1, dig1) = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 4096, 0x77).unwrap();
            assert_eq!((ms1, rpcs1), (4096, 2));
            assert_ne!(dig1, 0);

            let (ms2, rpcs2, dig2) = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, 8192, 0x88).unwrap();
            assert_eq!((ms2, rpcs2), (8192, 5));
            assert_ne!(dig2, 0);
            assert_eq!(ctrl.last_root_qid().qtype, P9_QTDIR);
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}

#[test]
fn test_m204_10_custom_mount_tags_16b_truncation_and_empty_tag_sanitization() {
    let short_ctrl = PciVirtio9pController::from_simulated_with_mode_for_test(8, b"ipc0", None).unwrap();
    assert_eq!((short_ctrl.mount_tag_len(), short_ctrl.mount_tag_str().as_str()), (4, "ipc0"));

    let long_ctrl = PciVirtio9pController::from_simulated_with_mode_for_test(
        8,
        b"rxnu_long_ipc_mount_tag_99",
        None,
    )
    .unwrap();
    assert_eq!(long_ctrl.mount_tag_len(), 16);
    assert_eq!(&long_ctrl.mount_tag_bytes(), b"rxnu_long_ipc_mo");

    let empty_ctrl = PciVirtio9pController::from_simulated_with_mode_for_test(0, b"", None).unwrap();
    assert_eq!(
        (empty_ctrl.pci_bus(), empty_ctrl.mount_tag_len(), empty_ctrl.mount_tag_str().as_str()),
        (8, 14, "rxnu_ipc_tag00")
    );

    let ff_ctrl = PciVirtio9pController::from_simulated_with_mode_for_test(0, &[0xFFu8; 8], None).unwrap();
    assert_eq!(ff_ctrl.mount_tag_bytes(), VIRTIO_9P_DEFAULT_MOUNT_TAG_16B);
}

#[test]
fn test_m204_11_invalid_ops_msize_bounds_and_legacy_only_feature_rejection() {
    let ctrl = PciVirtio9pController::from_simulated_for_test(8).unwrap();
    assert_eq!(ctrl.submit_rpc_probe(0, 8192, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_rpc_probe(3, 8192, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_rpc_probe(u32::MAX, 8192, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 1, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 63, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, 1_048_577, 1), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.enable_msix_interrupt_vector(0, 0x61), Err(KernReturn::NotSupported));

    let mut sim = SimulatedVirtio9pBar4::new(Virtio9pConfigWire::qemu_default(), None);
    sim.write_u8(COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER).unwrap();
    sim.write_u32(COMMON_CFG_GFSELECT, 1).unwrap();
    sim.write_u32(COMMON_CFG_GF, 0).unwrap();
    sim.write_u8(
        COMMON_CFG_STATUS,
        VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK,
    )
    .unwrap();
    assert_eq!(sim.read_u8(COMMON_CFG_STATUS).unwrap() & VIRTIO_STATUS_FEATURES_OK, 0);
}

#[test]
fn test_m204_12_seqlock_even_sequence_bus_driver_trait_and_apple_virtio_9p_ioregistry() {
    let sl = SeqLock::new(Virtio9pTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut t0 = sl.read();
    t0.online = true;
    sl.write(t0);
    assert_eq!(sl.sequence(), 2);

    if let Ok(vtd) = IntelVtdEngine::init_passthrough() {
        let drv = PciVirtio9pDriver::new(std::sync::Arc::new(vtd));
        assert_eq!(BusDriver::driver_name(&*drv), "drv-pci-virtio-9p");
        assert_eq!(BusDriver::bundle_id(&*drv), "com.rxnu.driver.AppleVirtIO9PTransport");
        assert_eq!(BusDriver::match_rules(&*drv).len(), 1);
        assert!(drv.controller().is_none());
    }

    let ctrl = PciVirtio9pController::from_simulated_for_test(8).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 0);
    let _ = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_TVERSION, 8192, 0xAA).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 2);
    let _ = ctrl.submit_rpc_probe(VIRTIO_9P_PROBE_OP_ATTACH_CLUNK, 8192, 0xBB).unwrap();
    assert_eq!(ctrl.telemetry_sequence(), 4);

    let summary = ctrl.format_summary();
    for needle in [
        "online=1", "vtd_domain=41", "sid=0x0800", "pci_bus=8", "iova_base=0x52000000",
        "bar4_bytes=16384", "mount_tag=rxnu_ipc_tag00", "tag_len=14", "msize=8192",
        "rpcs=5", "seqlock_seq=4",
    ] {
        assert!(summary.contains(needle), "missing {needle} in {summary}");
    }

    assert_eq!(ctrl.class_name(), "AppleVirtIO9PTransport");
    let mut props = PropMap::new();
    ctrl.export_properties(&mut props);
    assert_eq!(props.get("IOClass"), Some(&OsValue::string("AppleVirtIO9PTransport")));
    assert_eq!(props.get("Online"), Some(&OsValue::Bool(true)));
    assert_eq!(props.get("VtdDomainId"), Some(&OsValue::u64(41)));
    assert_eq!(props.get("VtdIovaBase"), Some(&OsValue::u64(0x5200_0000)));
    assert_eq!(props.get("PciSecondaryBus"), Some(&OsValue::u64(8)));
    assert_eq!(props.get("PciSourceId"), Some(&OsValue::u64(0x0800)));
    assert_eq!(props.get("Bar4LenBytes"), Some(&OsValue::u64(16_384)));
    assert_eq!(props.get("MountTag"), Some(&OsValue::string("rxnu_ipc_tag00")));
    assert_eq!(props.get("MountTagLen"), Some(&OsValue::u64(14)));
    assert_eq!(props.get("NegotiatedMsize"), Some(&OsValue::u64(8192)));
    assert_eq!(props.get("CompletedRpcs"), Some(&OsValue::u64(5)));
}
