//! Stage M184 (`v35.4.0`, Phase XXXVII) — `drv-pci-virtio-pmem` Secondary PCIe `Bus 4` (`04:00.0`
//! behind `00:1e.3` `pcie-root-port` `rp4` `1b36:000c`) OASIS VirtIO 1.2 Byte-Addressable Physical
//! Persistent Memory Window & Async Flush Virtqueue Controller (`virtio-pmem-pci` `1af4:105b`,
//! Intel VT-d Domain `37`, `IOVA = 0x4E00_0000`, `BAR4` `16 KiB` 64-Bit MMIO + `64 MiB` Window at
//! `0x1_0400_0000` + Native `4096`-Byte Host `IoMem` Compatibility), `16B` `virtio_pmem_config`,
//! `4B` `VirtioPmemReqWire` & `4B` `VirtioPmemRespWire` Wire Codecs, `160`-Flush Virtqueue `0`
//! Ring Wrap-Around Stress, OOB `window_offset_4k >= 16384` Guard, and
//! `SeqLock<VirtioPmemTelemetry>` / `AppleVirtIOPmemController` `IoRegistry` Integration Suite.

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
fn test_m184_01_exact_pci_match_rule_secondary_bus4_and_vtd_domain37_dma_layout() {
    assert_eq!(PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_PMEM_PCI_DEVICE_ID, 0x105B);
    assert_eq!(VIRTIO_PMEM_PCI_DEVICE_ID, 0x1040 + 27);
    assert_eq!(VIRTIO_PMEM_PCI_CLASS, 0x05);
    assert_eq!(VIRTIO_PMEM_PCI_SUBCLASS, 0x80);
    assert_eq!(VIRTIO_PMEM_PCI_PROG_IF, 0x00);
    assert_eq!(VIRTIO_PMEM_PCI_REVISION_ID, 0x01);

    assert_eq!(PCIE_ROOT_PORT_VENDOR_ID, 0x1B36);
    assert_eq!(PCIE_ROOT_PORT_DEVICE_ID, 0x000C);
    assert_eq!(PCIE_ROOT_PORT_DEFAULT_DEV, 0x1E);
    assert_eq!(PCIE_ROOT_PORT_RP4_FUNC, 0x03);
    assert_eq!(VIRTIO_PMEM_SECONDARY_BUS_DEFAULT, 4);

    // Must bind ONLY exact vendor/device `1af4:105b` (`virtio-pmem-pci`), with zero class wildcard collision.
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES.len(), 1);
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].vendor_id, Some(0x1AF4));
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].device_id, Some(0x105B));
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(VIRTIO_PMEM_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_VIRTIO_PMEM_DOMAIN_ID, 37);
    assert_eq!(VIRTIO_PMEM_VTD_DOMAIN_ID, 37);
    assert_eq!(VIRTIO_PMEM_DMA_IOVA_BASE, 0x4E00_0000);
    assert!(VIRTIO_PMEM_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(VIRTIO_PMEM_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(VIRTIO_PMEM_DMA_PAGE_BYTES, 4096);
    assert_eq!(VIRTIO_PMEM_WINDOW_PAGE_BYTES, 4096);
    assert_eq!(VIRTIO_PMEM_DMA_PAGES, 4);
    assert_eq!(VIRTIO_PMEM_DMA_REGION_BYTES, 16_384);

    assert_eq!(VIRTIO_PMEM_DESC_DMA_IOVA, 0x4E00_0000);
    assert_eq!(VIRTIO_PMEM_AVAIL_DMA_IOVA, 0x4E00_1000);
    assert_eq!(VIRTIO_PMEM_USED_DMA_IOVA, 0x4E00_2000);
    assert_eq!(VIRTIO_PMEM_PAYLOAD_DMA_IOVA, 0x4E00_3000);
    assert_eq!(VIRTIO_PMEM_REQ_DMA_IOVA, 0x4E00_3000);
    assert_eq!(VIRTIO_PMEM_RESP_DMA_IOVA, 0x4E00_3040);
    assert_eq!(VIRTIO_PMEM_CFG_MIRROR_DMA_IOVA, 0x4E00_3100);
    assert_eq!(VIRTIO_PMEM_STAGING_DMA_IOVA, 0x4E00_3200);

    assert_eq!(PCI_EXT_CAP_ID_AER, 0x0001);
    assert_eq!(PCI_EXT_CAP_ID_ATS, 0x000F);
    assert_eq!(VIRTIO_PMEM_QEMU_AER_CAP_OFFSET_DEFAULT, 0x0100);
    assert_eq!(VIRTIO_PMEM_QEMU_ATS_CAP_OFFSET_DEFAULT, 0x0148);

    assert_eq!(IOREG_VIRTIO_PMEM_CLASS, "AppleVirtIOPmemController");
    assert_eq!(IOREG_VIRTIO_PMEM_DRIVER_NAME, "drv-pci-virtio-pmem");
    assert_eq!(
        IOREG_VIRTIO_PMEM_BUNDLE_ID,
        "com.rxnu.driver.AppleVirtIOPmemController"
    );
}

#[test]
fn test_m184_02_modern_bar4_16k_and_compact_4k_register_map_and_feature_bits() {
    assert_eq!(VIRTIO_PMEM_BAR4_MMIO_INDEX, 4);
    assert_eq!(VIRTIO_PMEM_BAR4_MMIO_BYTES, 0x4000);
    assert_eq!(VIRTIO_PMEM_MIN_MMIO_BYTES, 0x1000);

    let full = VirtioPmemBarLayout::full_16k();
    assert_eq!(full.common_off, 0x0000);
    assert_eq!(full.isr_off, 0x1000);
    assert_eq!(full.device_off, 0x2000);
    assert_eq!(full.notify_off, 0x3000);
    assert_eq!(full.notify_mult, 4);
    assert_eq!(full.bar_bytes, 16_384);
    assert!(!full.compact_4k);

    let compact = VirtioPmemBarLayout::compact_4k();
    assert_eq!(compact.common_off, 0x0000);
    assert_eq!(compact.isr_off, 0x0100);
    assert_eq!(compact.device_off, 0x0200);
    assert_eq!(compact.notify_off, 0x0300);
    assert_eq!(compact.bar_bytes, 4096);
    assert!(compact.compact_4k);

    assert_eq!(VIRTIO_PMEM_QEMU_DF0_DEFAULT, 0x3000_0000);
    assert_eq!(VIRTIO_PMEM_QEMU_DF1_DEFAULT, 0x0000_0103);
    assert_eq!(VIRTIO_F_VERSION_1, 1u64 << 32);
    assert_eq!(VIRTIO_F_ACCESS_PLATFORM, 1u64 << 33);
    assert_eq!(VIRTIO_PMEM_VQ_REQ, 0);
    assert_eq!(VIRTIO_PMEM_QUEUE_SIZE_DEFAULT, 128);
}

#[test]
fn test_m184_03_oasis_virtio_pmem_config_16b_req_4b_and_resp_4b_wire_codecs() {
    assert_eq!(VirtioPmemConfigWire::SIZE, 16);
    let cfg = VirtioPmemConfigWire::qemu_default();
    assert!(cfg.is_valid_geometry());
    assert_eq!(cfg.start, 0x1_0400_0000);
    assert_eq!(cfg.size, 0x0400_0000);
    assert_eq!(cfg.region_mb(), 64);
    assert_eq!(cfg.window_pages_4k(), 16_384);
    assert_eq!(cfg.window_page_pa(0), Some(0x1_0400_0000));
    assert_eq!(cfg.window_page_pa(1), Some(0x1_0400_1000));
    assert_eq!(cfg.window_page_pa(16_383), Some(0x1_07FF_F000));
    assert_eq!(cfg.window_page_pa(16_384), None);
    assert_eq!(cfg.window_page_pa(u32::MAX), None);

    let raw_cfg = cfg.encode();
    assert_eq!(raw_cfg.len(), 16);
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_PMEM_CFG_START_OFFSET..0x08].try_into().unwrap()),
        0x1_0400_0000
    );
    assert_eq!(
        u64::from_le_bytes(raw_cfg[VIRTIO_PMEM_CFG_SIZE_OFFSET..0x10].try_into().unwrap()),
        0x0400_0000
    );
    assert_eq!(VirtioPmemConfigWire::decode(&raw_cfg), Some(cfg));
    assert_eq!(VirtioPmemConfigWire::decode(&raw_cfg[..15]), None);

    // 4-byte `VirtioPmemReqWire`: `[0..4] req_type: u32` (`VIRTIO_PMEM_REQ_TYPE_FLUSH = 0`).
    assert_eq!(VirtioPmemReqWire::SIZE, 4);
    assert_eq!(
        VirtioPmemReqWire::from_checked_type(VIRTIO_PMEM_REQ_TYPE_FLUSH),
        Some(VirtioPmemReqWire::flush())
    );
    assert_eq!(VirtioPmemReqWire::from_checked_type(1), None);
    assert_eq!(VirtioPmemReqWire::from_checked_type(u32::MAX), None);

    let req = VirtioPmemReqWire::flush();
    let raw_req = req.encode();
    assert_eq!(raw_req, [0, 0, 0, 0]);
    assert_eq!(VirtioPmemReqWire::decode(&raw_req), Some(req));
    assert_eq!(VirtioPmemReqWire::decode(&raw_req[..3]), None);
    assert_eq!(eval_qemu_virtio_pmem_req(&req), VirtioPmemRespWire::ok());
    assert_eq!(
        eval_qemu_virtio_pmem_req(&VirtioPmemReqWire::new(1)),
        VirtioPmemRespWire::err_io()
    );

    // 4-byte `VirtioPmemRespWire`: `[0..4] ret: u32` (`0 = OK`).
    assert_eq!(VirtioPmemRespWire::SIZE, 4);
    let resp = VirtioPmemRespWire::ok();
    let raw_resp = resp.encode();
    assert_eq!(raw_resp, [0, 0, 0, 0]);
    assert_eq!(VirtioPmemRespWire::decode(&raw_resp), Some(resp));
    assert_eq!(VirtioPmemRespWire::decode(&raw_resp[..3]), None);
}

#[test]
fn test_m184_04_simulated_bar4_16k_init_virtio12_handshake_and_dma_config_mirror() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();
    assert_eq!(ctrl.bdf(), bus_pcie::PciBdf { bus: 4, device: 0, function: 0 });
    assert_eq!(ctrl.pci_bus(), 4);
    assert_eq!(ctrl.region_base_pa(), 0x1_0400_0000);
    assert_eq!(ctrl.region_size_bytes(), 67_108_864);
    assert_eq!(ctrl.region_mb(), 64);
    assert_eq!(ctrl.window_pages_4k(), 16_384);
    assert_eq!(ctrl.dma_iova_base(), 0x4E00_0000);
    assert_eq!(ctrl.vtd_domain_id(), 37);
    assert_eq!(ctrl.flushes_completed(), 0);
    assert_eq!(ctrl.mapped_bar_index(), 4);
    assert_eq!(ctrl.bar4_len_bytes(), 16_384);
    assert!(!ctrl.is_compact_4k_mmio());
    assert!(!ctrl.is_vtd_iova_active());
    assert_eq!(ctrl.last_vtd_fsts(), 0);
    assert_eq!(
        ctrl.controller_info(),
        (4, 0x1_0400_0000, 67_108_864, 0x4E00_0000)
    );
    assert_eq!(
        ctrl.page_bus_addrs(),
        [0x4E00_0000, 0x4E00_1000, 0x4E00_2000, 0x4E00_3000]
    );

    // Verify Virtqueue 0 IOVAs programmed into `BAR4 + COMMON_CFG` (`+0x20/+0x28/+0x30`).
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_DESCLO), Ok(0x4E00_0000));
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_AVAILLO), Ok(0x4E00_1000));
    assert_eq!(ctrl.read_reg_u64(COMMON_CFG_Q_USEDLO), Ok(0x4E00_2000));
    assert_eq!(
        ctrl.read_reg_u64(VIRTIO_PMEM_DEVICE_CFG_OFFSET + VIRTIO_PMEM_CFG_START_OFFSET),
        Ok(0x1_0400_0000)
    );
    assert_eq!(
        ctrl.read_reg_u64(VIRTIO_PMEM_DEVICE_CFG_OFFSET + VIRTIO_PMEM_CFG_SIZE_OFFSET),
        Ok(0x0400_0000)
    );

    let cfg_dma = ctrl.read_config_dma_mirror().unwrap();
    assert_eq!(cfg_dma, VirtioPmemConfigWire::qemu_default());
}

#[test]
fn test_m184_05_byte_addressable_window_write_flush_and_multi_page_persistence() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();

    let pat0 = 0x5258_4E55_504D_454Du64; // "RXNUPMEM"
    let pat_mid = 0xCAFE_BABE_1840_3540u64;
    let pat_last = 0xDEAD_BEEF_F00D_7777u64;

    // 1. Write & flush page 0 (`0x1_0400_0000`).
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 0, pat0),
        Ok((0, 1, pat0))
    );
    assert_eq!(ctrl.flushes_completed(), 1);
    assert_eq!(ctrl.read_last_req_dma_mirror(), Ok(VirtioPmemReqWire::flush()));
    assert_eq!(ctrl.read_last_resp_dma_mirror(), Ok(VirtioPmemRespWire::ok()));
    assert_eq!(ctrl.read_staging_dma_mirror(), Ok(pat0));

    // 2. Write & flush interior page `8192` (`0x1_0600_0000`, +32 MiB).
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 8192, pat_mid),
        Ok((0, 2, pat_mid))
    );

    // 3. Write & flush last valid `4096`-byte page `16383` (`0x1_07FF_F000`, `64 MiB - 4 KiB`).
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 16_383, pat_last),
        Ok((0, 3, pat_last))
    );

    // Verify all three flushed pages remain durably persisted across independent offsets,
    // and untouched pages read back 0.
    assert_eq!(ctrl.read_persisted_window_u64(0), Ok(pat0));
    assert_eq!(ctrl.read_persisted_window_u64(8192), Ok(pat_mid));
    assert_eq!(ctrl.read_persisted_window_u64(16_383), Ok(pat_last));
    assert_eq!(ctrl.read_persisted_window_u64(1), Ok(0));

    // Overwrite page 0 with a new pattern and flush -> durable value updates cleanly.
    let pat0_v2 = !pat0;
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 0, pat0_v2),
        Ok((0, 4, pat0_v2))
    );
    assert_eq!(ctrl.read_persisted_window_u64(0), Ok(pat0_v2));
    assert_eq!(ctrl.read_persisted_window_u64(16_383), Ok(pat_last));
}

#[test]
fn test_m184_06_oob_window_offset_16384_and_invalid_req_type_guards() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();
    let seq0 = ctrl.telemetry_sequence();

    // Non-zero `req_type != VIRTIO_PMEM_REQ_TYPE_FLUSH (0)` MUST return `InvalidArgument`.
    assert_eq!(
        ctrl.submit_flush_probe(1, 0, 0x1122_3344_5566_7788),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.submit_flush_probe(u32::MAX, 0, 0x1122_3344_5566_7788),
        Err(KernReturn::InvalidArgument)
    );

    // `64 MiB` window has `16384` `4 KiB` pages (`0..=16383`); `window_offset_4k >= 16384` MUST fail!
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 16_384, 0xAAAA_5555_AAAA_5555),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, 32_768, 0xAAAA_5555_AAAA_5555),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.submit_flush_probe(VIRTIO_PMEM_REQ_TYPE_FLUSH, u32::MAX, 0xAAAA_5555_AAAA_5555),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        ctrl.read_persisted_window_u64(16_384),
        Err(KernReturn::InvalidArgument)
    );

    // Misaligned and OOB BAR4 register reads MUST return `InvalidArgument`.
    assert_eq!(ctrl.read_reg_u32(0x0001), Err(KernReturn::InvalidArgument));
    assert_eq!(ctrl.read_reg_u64(0x2004), Err(KernReturn::InvalidArgument));
    assert_eq!(
        ctrl.read_reg_u32(VIRTIO_PMEM_BAR4_MMIO_BYTES),
        Err(KernReturn::InvalidArgument)
    );

    // Rejected calls MUST NOT mutate `flushes_completed` or `SeqLock` sequence!
    assert_eq!(ctrl.flushes_completed(), 0);
    assert_eq!(ctrl.telemetry_sequence(), seq0);
    assert_eq!(ctrl.telemetry_snapshot().flush_requests_total, 0);
}

#[test]
fn test_m184_07_virtqueue0_descriptor_ring_wraparound_stress_160_flushes() {
    let ctrl = PciVirtioPmemController::from_simulated_for_test(4).unwrap();

    // `Queue 0` (`req_vq`) has `128` descriptors (`64` 2-descriptor chains); `160` flushes wrap the ring 2.5x.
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

    // Spot-check persisted values from early and late ring wrap iterations.
    let p0 = 0xA184_0000_0000_0000u64;
    let last_i = 159u32;
    let last_off = (last_i * 101) % VIRTIO_PMEM_DEFAULT_WINDOW_PAGES_4K;
    let last_pat = 0xA184_0000_0000_0000u64 | ((last_i as u64) << 16) | (last_off as u64);
    assert_eq!(ctrl.read_persisted_window_u64(0), Ok(p0));
    assert_eq!(ctrl.read_persisted_window_u64(last_off), Ok(last_pat));
}

#[test]
fn test_m184_08_custom_multi_gib_geometry_and_config_validation() {
    // Zero size, misaligned start, misaligned size, or overflowing PA range MUST return `InvalidArgument`.
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(4, 0x1_0400_0000, 0).err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(4, 0x1_0400_0800, 64 * 1024 * 1024)
            .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(4, 0x1_0400_0000, 0x400_0100)
            .err(),
        Some(KernReturn::InvalidArgument)
    );
    assert_eq!(
        PciVirtioPmemController::from_simulated_with_config_for_test(4, u64::MAX - 0xFFF, 0x2000)
            .err(),
        Some(KernReturn::InvalidArgument)
    );

    // `pci_bus == 0` defaults to Secondary Bus `4`; test `1 GiB` region (`262_144` 4K pages) at `0x2_0000_0000`.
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

    // Store before `FLUSH` is visible in volatile window view, not yet in durable `persisted_pages`.
    win.write_u64_at_page(42, 0xFEED_FACE_CAFE_BEEF);
    assert_eq!(win.read_u64_at_page(42), 0xFEED_FACE_CAFE_BEEF);
    assert_eq!(win.read_persisted_u64_at_page(42), 0);
    assert_eq!(win.device_flushes, 0);

    // `commit_flush` durably persists staged writes and increments `device_flushes`.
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
            assert_eq!(drv.bundle_id(), "com.rxnu.driver.AppleVirtIOPmemController");
            assert_eq!(drv.match_rules().len(), 1);
            assert!(drv.controller().is_none());
        }
        Err(err) => assert_eq!(err, HalError::OutOfMemory),
    }
}
