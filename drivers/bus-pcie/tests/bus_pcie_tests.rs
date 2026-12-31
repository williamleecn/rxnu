#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec;
use bus_pcie::*;
use rio_kit::{BusManager, IoRegistry};
use rxnu_hal::HalError;
use rxnu_osserialize::OsValue;

fn build_mock_igpu_device() -> PciDevice {
    let mut cfg = vec![0u8; 256];
    // Vendor = 0x8086, Device = 0x5912 (Intel HD Graphics 630)
    cfg[0x00..0x02].copy_from_slice(&0x8086u16.to_le_bytes());
    cfg[0x02..0x04].copy_from_slice(&0x5912u16.to_le_bytes());
    // Status: Capabilities List present (bit 4)
    cfg[0x06..0x08].copy_from_slice(&PCI_STATUS_CAP_LIST.to_le_bytes());
    // Subsystem Vendor = 0x106B (Apple), Subsystem ID = 0x0179
    cfg[PCI_CFG_SUBSYS_VENDOR_ID..PCI_CFG_SUBSYS_VENDOR_ID + 2]
        .copy_from_slice(&0x106Bu16.to_le_bytes());
    cfg[PCI_CFG_SUBSYS_ID..PCI_CFG_SUBSYS_ID + 2].copy_from_slice(&0x0179u16.to_le_bytes());
    // CapPtr -> 0xAC (MSI capability, 64-bit)
    cfg[PCI_CFG_CAP_PTR] = 0xAC;
    cfg[0xAC] = PCI_CAP_ID_MSI;
    cfg[0xAD] = 0x00;
    cfg[0xAE..0xB0].copy_from_slice(&(1u16 << 7).to_le_bytes()); // 64-bit address capable
    cfg[PCI_CFG_INTERRUPT_LINE] = 11;
    cfg[PCI_CFG_INTERRUPT_PIN] = 1;

    let bars = [
        Some(PciBar {
            index: 0,
            phys_addr: 0x0000_0000_9000_0000,
            size_bytes: 16 * 1024 * 1024, // 16 MiB GTTMMADR (8 MiB MMIO + 8 MiB GGTT)
            is_64bit: true,
            prefetchable: false,
        }),
        None,
        Some(PciBar {
            index: 2,
            phys_addr: 0x0000_0001_8000_0000,
            size_bytes: 256 * 1024 * 1024, // 256 MiB GMADR
            is_64bit: true,
            prefetchable: true,
        }),
        None,
        Some(PciBar {
            index: 4,
            phys_addr: 0xFE00_0000,
            size_bytes: 64 * 1024, // 64 KiB 32-bit BAR
            is_64bit: false,
            prefetchable: false,
        }),
        None,
    ];

    PciDevice::with_simulated_config_space(
        PciBdf {
            bus: 0,
            device: 2,
            function: 0,
        },
        0x8086,
        0x5912,
        0x106B,
        0x0179,
        0x04,
        0x00,
        0x00,
        0x03,
        11,
        1,
        bars,
        cfg,
    )
}

#[test]
fn test_pci_device_cfg_read_write_helpers_and_bar_range_bounds() {
    let dev = build_mock_igpu_device();

    assert_eq!(dev.subsystem_vendor_id, 0x106B);
    assert_eq!(dev.subsystem_id, 0x0179);
    assert_eq!(dev.interrupt_line, 11);
    assert_eq!(dev.interrupt_pin, 1);

    // Verify u8 / u16 / u32 config reads & writes
    assert_eq!(dev.read_cfg_u16(0x00), Ok(0x8086));
    assert_eq!(dev.read_cfg_u16(0x02), Ok(0x5912));
    assert_eq!(dev.read_cfg_u16(PCI_CFG_SUBSYS_VENDOR_ID), Ok(0x106B));
    assert_eq!(dev.read_cfg_u16(PCI_CFG_SUBSYS_ID), Ok(0x0179));

    dev.write_cfg_u8(0x50, 0xA5).unwrap();
    assert_eq!(dev.read_cfg_u8(0x50), Ok(0xA5));

    dev.write_cfg_u16(0x52, 0xBEEF).unwrap();
    assert_eq!(dev.read_cfg_u16(0x52), Ok(0xBEEF));

    dev.write_cfg_u32(0x54, 0xDEAD_C0DE).unwrap();
    assert_eq!(dev.read_cfg_u32(0x54), Ok(0xDEAD_C0DE));

    // Alignment & bounds checks
    assert_eq!(dev.read_cfg_u16(0x51), Err(HalError::MisalignedAccess));
    assert_eq!(dev.write_cfg_u16(0x51, 1), Err(HalError::MisalignedAccess));
    assert_eq!(dev.write_cfg_u32(0x52, 1), Err(HalError::MisalignedAccess));
    assert_eq!(dev.read_cfg_u32(0x100), Err(HalError::OutOfBounds));

    // Command register enable & MSI programming via cfg helpers
    dev.enable_bus_master_and_mem().unwrap();
    let cmd = dev.read_cfg_u16(PCI_CFG_COMMAND).unwrap();
    assert_eq!(cmd & 0x0006, 0x0006);

    let msi_off = dev.enable_msi(0, 0x45).unwrap();
    assert_eq!(msi_off, 0xAC);
    assert_eq!(dev.read_cfg_u32(msi_off + 4), Ok(0xFEE0_0000));
    assert_eq!(dev.read_cfg_u16(msi_off + 12), Ok(0x0045));
    assert_ne!(dev.read_cfg_u16(PCI_CFG_COMMAND).unwrap() & PCI_CMD_INTX_DISABLE, 0);

    // `map_bar_range` validation bounds
    assert_eq!(dev.map_bar_range(0, 0, 0).err(), Some(HalError::InvalidArgument));
    assert_eq!(dev.map_bar_range(1, 0, 4096).err(), Some(HalError::InvalidArgument));
    assert_eq!(dev.map_bar_range(6, 0, 4096).err(), Some(HalError::InvalidArgument));
    assert_eq!(
        dev.map_bar_range(0, 16 * 1024 * 1024, 4096).err(),
        Some(HalError::OutOfBounds)
    );
    assert_eq!(
        dev.map_bar_range(0, u64::MAX - 16, 4096).err(),
        Some(HalError::OutOfBounds)
    );
}

#[test]
fn test_apple_pci_assigned_addresses_and_ioregistry_publication() {
    let dev = build_mock_igpu_device();
    let raw = dev.apple_pci_assigned_addresses();

    // 3 valid BARs -> 3 * 20 = 60 bytes
    assert_eq!(raw.len(), 3 * APPLE_PCI_ASSIGNED_ENTRY_BYTES);

    let read_cell = |entry_idx: usize, cell: usize| -> u32 {
        let off = entry_idx * APPLE_PCI_ASSIGNED_ENTRY_BYTES + cell * 4;
        u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
    };

    // Entry 0: BAR0 @ 0x10, 64-bit non-prefetchable, BDF 0:2.0, 16 MiB @ 0x9000_0000
    assert_eq!(read_cell(0, 0), 0x8300_1010);
    assert_eq!(read_cell(0, 1), 0x0000_0000);
    assert_eq!(read_cell(0, 2), 0x9000_0000);
    assert_eq!(read_cell(0, 3), 0x0000_0000);
    assert_eq!(read_cell(0, 4), 0x0100_0000);

    // Entry 1: BAR2 @ 0x18, 64-bit prefetchable, BDF 0:2.0, 256 MiB @ 0x1_8000_0000
    assert_eq!(read_cell(1, 0), 0xC300_1018);
    assert_eq!(read_cell(1, 1), 0x0000_0001);
    assert_eq!(read_cell(1, 2), 0x8000_0000);
    assert_eq!(read_cell(1, 3), 0x0000_0000);
    assert_eq!(read_cell(1, 4), 0x1000_0000);

    // Entry 2: BAR4 @ 0x20, 32-bit non-prefetchable, BDF 0:2.0, 64 KiB @ 0xFE00_0000
    assert_eq!(read_cell(2, 0), 0x8200_1020);
    assert_eq!(read_cell(2, 1), 0x0000_0000);
    assert_eq!(read_cell(2, 2), 0xFE00_0000);
    assert_eq!(read_cell(2, 3), 0x0000_0000);
    assert_eq!(read_cell(2, 4), 0x0001_0000);

    // Verify `PciBus` publishes all required properties onto `IOPCIDevice` in `IoRegistry`
    let reg = IoRegistry::new();
    let pci_mgr = BusManager::new(PciBus, &reg);
    let entry = pci_mgr.add_device(dev);
    assert_eq!(entry.class_name(), "IOPCIDevice");

    let props = entry.snapshot_properties();
    assert_eq!(props.get("vendor-id"), Some(&OsValue::Data(0x8086u32.to_le_bytes().to_vec())));
    assert_eq!(props.get("device-id"), Some(&OsValue::Data(0x5912u32.to_le_bytes().to_vec())));
    assert_eq!(props.get("subsystem-vendor-id"), Some(&OsValue::Data(0x106Bu32.to_le_bytes().to_vec())));
    assert_eq!(props.get("subsystem-id"), Some(&OsValue::Data(0x0179u32.to_le_bytes().to_vec())));
    assert_eq!(props.get("class-code"), Some(&OsValue::Data(0x0003_0000u32.to_le_bytes().to_vec())));
    assert_eq!(props.get("revision-id"), Some(&OsValue::Data(0x04u32.to_le_bytes().to_vec())));
    assert_eq!(props.get("device_type"), None);
    assert_eq!(props.get("assigned-addresses"), Some(&OsValue::Data(raw)));
}
