//! Stage M104 (`v19.4.0`) — `drv-pvpanic-pci` PCI/VT-d/BAR0 Constants (`1b36:0011`,
//! Intel VT-d Domain `21`, `IOVA = 0x3E00_0000`, BAR0 `host_caps = 0x03`), Non-Halting
//! `arm_crash_loaded` / `sanitize_nonfatal_pvpanic_write` (`PVPANIC_CRASH_LOADED = 0x02`
//! with `(bar0_byte & PVPANIC_PANICKED) == 0`), 40-Byte `PvPanicDmaScratchRecord` Wire Codec,
//! and Lock-Free `SeqLock<PvPanicTelemetry>` Snapshot Consistency Suite.

#![forbid(unsafe_code)]

use drv_pvpanic_pci::{
    sanitize_nonfatal_pvpanic_write, PvPanicDmaScratchRecord, PvPanicPciController,
    PvPanicTelemetry, IOREG_PVPANIC_BUNDLE_ID, IOREG_PVPANIC_CLASS, IOREG_PVPANIC_DRIVER_NAME,
    IOREG_PVPANIC_TRANSPORT, PVPANIC_BAR0_INDEX, PVPANIC_BAR0_MIN_BYTES, PVPANIC_CRASH_LOADED,
    PVPANIC_DMA_IOVA_BASE, PVPANIC_DMA_SCRATCH_BYTES, PVPANIC_DMA_SCRATCH_MAGIC,
    PVPANIC_KNOWN_EVENTS_MASK, PVPANIC_PANICKED, PVPANIC_PCI_DEV_ID, PVPANIC_PCI_MATCH_RULES,
    PVPANIC_REG_EVENTS, REDHAT_QEMU_VENDOR_ID, VTD_PVPANIC_DOMAIN_ID,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::sync::SeqLock;
use rxnu_hal::HalError;

/// Safe software model of QEMU's 1-byte `pvpanic-pci` BAR0 `PVPANIC_REG_EVENTS` (`offset 0x00`)
/// verifying capability readback (`0x03`) and non-halting `arm_crash_loaded` writes (`0x02`).
struct SimulatedPvPanicBar0 {
    host_caps: u8,
    last_written_byte: u8,
}

impl SimulatedPvPanicBar0 {
    const fn new(host_caps: u8) -> Self {
        Self {
            host_caps,
            last_written_byte: 0,
        }
    }

    const fn read_host_caps(&self) -> u8 {
        self.host_caps
    }

    fn arm_crash_loaded(&mut self) -> u8 {
        let safe_val = sanitize_nonfatal_pvpanic_write(PVPANIC_CRASH_LOADED) & self.host_caps;
        if (safe_val & PVPANIC_CRASH_LOADED) != 0 {
            self.last_written_byte = PVPANIC_CRASH_LOADED;
            PVPANIC_CRASH_LOADED
        } else {
            0
        }
    }
}

#[test]
fn test_m104_pvpanic_pci_match_rule_and_vtd_domain21_constants() {
    assert_eq!(REDHAT_QEMU_VENDOR_ID, 0x1b36);
    assert_eq!(PVPANIC_PCI_DEV_ID, 0x0011);
    assert_eq!(PVPANIC_PCI_MATCH_RULES.len(), 1);
    assert_eq!(PVPANIC_PCI_MATCH_RULES[0].vendor_id, Some(0x1b36));
    assert_eq!(PVPANIC_PCI_MATCH_RULES[0].device_id, Some(0x0011));
    assert_eq!(PVPANIC_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(PVPANIC_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(PVPANIC_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_PVPANIC_DOMAIN_ID, 21);
    assert_eq!(PVPANIC_DMA_IOVA_BASE, 0x3E00_0000);
    assert_eq!(PVPANIC_DMA_SCRATCH_BYTES, 4096);

    assert_eq!(PVPANIC_BAR0_INDEX, 0);
    assert_eq!(PVPANIC_BAR0_MIN_BYTES, 1);
    assert_eq!(PVPANIC_REG_EVENTS, 0x00);
    assert_eq!(PVPANIC_PANICKED, 0x01);
    assert_eq!(PVPANIC_CRASH_LOADED, 0x02);
    assert_eq!(PVPANIC_KNOWN_EVENTS_MASK, 0x03);
    assert_eq!(PVPANIC_PANICKED | PVPANIC_CRASH_LOADED, PVPANIC_KNOWN_EVENTS_MASK);

    assert_eq!(IOREG_PVPANIC_CLASS, "AppleQemuPvPanicController");
    assert_eq!(IOREG_PVPANIC_DRIVER_NAME, "AppleQemuPvPanicDriver");
    assert_eq!(IOREG_PVPANIC_BUNDLE_ID, "org.rxnu.driver.QemuPvPanic");
    assert_eq!(IOREG_PVPANIC_TRANSPORT, "PCIe-MMIO-PvPanic");
}

#[test]
fn test_m104_pvpanic_bar0_caps_read_and_nonhalting_arm_crash_loaded_masking() {
    // Verify QEMU default BAR0 host capability byte (`0x03 = PANICKED | CRASH_LOADED`).
    let mut sim_bar0 = SimulatedPvPanicBar0::new(0x03);
    let host_caps = sim_bar0.read_host_caps();
    assert_eq!(host_caps, 0x03);
    assert_ne!(host_caps & PVPANIC_PANICKED, 0);
    assert_ne!(host_caps & PVPANIC_CRASH_LOADED, 0);

    let written = sim_bar0.arm_crash_loaded();
    let bar0_byte = sim_bar0.last_written_byte;
    assert_eq!(written, PVPANIC_CRASH_LOADED);
    assert_eq!(bar0_byte, PVPANIC_CRASH_LOADED);
    assert_eq!(bar0_byte, 0x02);
    assert_eq!(bar0_byte & PVPANIC_PANICKED, 0);

    // When host only advertises `PVPANIC_PANICKED (0x01)`, non-fatal arming must emit `0x00`.
    let mut panic_only_bar0 = SimulatedPvPanicBar0::new(PVPANIC_PANICKED);
    assert_eq!(panic_only_bar0.arm_crash_loaded(), 0x00);
    assert_eq!(panic_only_bar0.last_written_byte & PVPANIC_PANICKED, 0);

    // Exhaustively prove across all 256 `u8` inputs that `PVPANIC_PANICKED (0x01)` is stripped.
    assert_eq!(sanitize_nonfatal_pvpanic_write(PVPANIC_PANICKED), 0x00);
    assert_eq!(sanitize_nonfatal_pvpanic_write(PVPANIC_CRASH_LOADED), PVPANIC_CRASH_LOADED);
    assert_eq!(sanitize_nonfatal_pvpanic_write(0x03), PVPANIC_CRASH_LOADED);
    assert_eq!(sanitize_nonfatal_pvpanic_write(0xFF), PVPANIC_CRASH_LOADED);
    for candidate in 0u8..=u8::MAX {
        let sanitized = sanitize_nonfatal_pvpanic_write(candidate);
        assert_eq!(sanitized & PVPANIC_PANICKED, 0);
        assert!(sanitized == 0x00 || sanitized == PVPANIC_CRASH_LOADED);
    }
}

#[test]
fn test_m104_pvpanic_iomem_window_bounds_and_controller_mmio_injection() {
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(0).err(),
        Some(HalError::InvalidArgument)
    );
    assert_eq!(
        IoMem::alloc_ram_backed_test_window(PVPANIC_DMA_SCRATCH_BYTES + 1).err(),
        Some(HalError::InvalidArgument)
    );

    match IoMem::alloc_ram_backed_test_window(16) {
        Ok(mmio) => {
            mmio.write_u8(PVPANIC_REG_EVENTS, 0x03).unwrap();
            let ctrl = PvPanicPciController::from_mmio_for_test(mmio).unwrap();
            assert_eq!(ctrl.host_caps(), 0x03);
            let bar0_after_probe = ctrl.read_events_reg().unwrap();
            assert_eq!(bar0_after_probe, PVPANIC_CRASH_LOADED);
            assert_eq!(bar0_after_probe & PVPANIC_PANICKED, 0);

            assert_eq!(ctrl.arm_crash_loaded().unwrap(), PVPANIC_CRASH_LOADED);
            let bar0_byte = ctrl.read_events_reg().unwrap();
            assert_eq!(bar0_byte, PVPANIC_CRASH_LOADED);
            assert_eq!(bar0_byte & PVPANIC_PANICKED, 0);
            assert_eq!(ctrl.telemetry_snapshot().crash_loaded_handshakes, 2);
        }
        Err(err) => {
            // Host test binary runs without bare-metal `init_mm` physical direct-map frames.
            assert_eq!(err, HalError::OutOfMemory);
        }
    }
}

#[test]
fn test_m104_pvpanic_dma_scratch_record_40b_wire_roundtrip() {
    assert_eq!(PvPanicDmaScratchRecord::SIZE, 40);
    assert_eq!(PVPANIC_DMA_SCRATCH_MAGIC, 0x5056_5041_4E49_4331);
    assert_eq!(&PVPANIC_DMA_SCRATCH_MAGIC.to_be_bytes(), b"PVPANIC1");

    let rec = PvPanicDmaScratchRecord::new(
        VTD_PVPANIC_DOMAIN_ID,
        0x03,
        true,
        0,
        PVPANIC_DMA_IOVA_BASE,
        2,
        0,
    );
    assert_eq!(rec.magic, PVPANIC_DMA_SCRATCH_MAGIC);
    assert_eq!(rec.vtd_domain_id, 21);
    assert_eq!(rec.host_caps, 0x03);
    assert_eq!(rec.online, 1);
    assert_eq!(rec.iova_base, 0x3E00_0000);
    assert_eq!(rec.crash_loaded_handshakes, 2);
    assert_eq!(rec.fatal_panics_signaled, 0);

    let wire = rec.encode();
    assert_eq!(wire.len(), 40);
    assert_eq!(PvPanicDmaScratchRecord::decode(&wire), Some(rec));
    assert_eq!(PvPanicDmaScratchRecord::decode(&wire[..39]), None);

    let mut bad_magic = wire;
    bad_magic[0] ^= 0xFF;
    assert_eq!(PvPanicDmaScratchRecord::decode(&bad_magic), None);
}

#[test]
fn test_m104_pvpanic_seqlock_telemetry_snapshot_consistency() {
    let sl = SeqLock::new(PvPanicTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);

    let mut snap = sl.read();
    assert_eq!(snap, PvPanicTelemetry::default());
    assert_eq!(snap.vtd_domain_id, VTD_PVPANIC_DOMAIN_ID);
    assert_eq!(snap.vtd_domain_id, 21);
    assert_eq!(snap.iova_base, PVPANIC_DMA_IOVA_BASE);
    assert_eq!(snap.iova_base, 0x3E00_0000);
    assert_eq!(snap.host_caps, 0);
    assert_eq!(snap.crash_loaded_handshakes, 0);
    assert_eq!(snap.fatal_panics_signaled, 0);
    assert!(!snap.online);

    snap.host_caps = 0x03;
    snap.online = true;
    snap.crash_loaded_handshakes = 1;
    sl.write(snap);
    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), snap);

    snap.crash_loaded_handshakes = 3;
    sl.write(snap);
    assert_eq!(sl.sequence(), 4);
    let final_snap = sl.read();
    assert_eq!(final_snap, snap);
    assert_eq!(final_snap.host_caps, 0x03);
    assert_eq!(final_snap.fatal_panics_signaled, 0);
}
