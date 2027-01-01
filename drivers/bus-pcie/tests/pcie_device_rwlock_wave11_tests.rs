#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use bus_pcie::{PciBar, PciBdf, PciDevice, PCI_CFG_COMMAND, PCI_CFG_SUBSYS_ID, PCI_CFG_SUBSYS_VENDOR_ID};
use rxnu_hal::HalError;
use std::thread;

fn mock_device(cfg_len: usize) -> Arc<PciDevice> {
    let mut cfg = vec![0u8; cfg_len];
    if cfg_len >= 4 {
        cfg[0x00..0x02].copy_from_slice(&0x1AF4u16.to_le_bytes());
        cfg[0x02..0x04].copy_from_slice(&0x1042u16.to_le_bytes());
    }
    if cfg_len >= PCI_CFG_SUBSYS_ID + 2 {
        cfg[PCI_CFG_SUBSYS_VENDOR_ID..PCI_CFG_SUBSYS_VENDOR_ID + 2]
            .copy_from_slice(&0x1AF4u16.to_le_bytes());
        cfg[PCI_CFG_SUBSYS_ID..PCI_CFG_SUBSYS_ID + 2].copy_from_slice(&0x1100u16.to_le_bytes());
    }
    let bars = [
        Some(PciBar {
            index: 0,
            phys_addr: 0xFE00_0000,
            size_bytes: 0x4000,
            is_64bit: false,
            prefetchable: false,
        }),
        None,
        None,
        None,
        None,
        None,
    ];
    Arc::new(PciDevice::with_simulated_config_space(
        PciBdf {
            bus: 0,
            device: 5,
            function: 0,
        },
        0x1AF4,
        0x1042,
        0x1AF4,
        0x1100,
        1,
        0,
        0,
        1,
        11,
        1,
        bars,
        cfg,
    ))
}

#[test]
fn pcie_simulated_cfg_oob_and_alignment_checks_fast_path() {
    let dev = mock_device(16);
    assert_eq!(dev.read_cfg_u8(16), Err(HalError::OutOfBounds));
    assert_eq!(dev.write_cfg_u8(16, 0xFF), Err(HalError::OutOfBounds));
    assert_eq!(dev.read_cfg_u16(15), Err(HalError::MisalignedAccess));
    assert_eq!(dev.read_cfg_u16(16), Err(HalError::OutOfBounds));
    assert_eq!(dev.read_cfg_u32(14), Err(HalError::MisalignedAccess));
    assert_eq!(dev.read_cfg_u32(16), Err(HalError::OutOfBounds));
    assert_eq!(dev.write_cfg_u32(16, 1), Err(HalError::OutOfBounds));
}

#[test]
fn pcie_simulated_cfg_concurrent_rwlock_readers_and_writer() {
    let dev = mock_device(256);
    dev.write_cfg_u32(0x40, 0x1234_5678).unwrap();

    let mut handles = Vec::new();
    for _ in 0..4 {
        let d = Arc::clone(&dev);
        handles.push(thread::spawn(move || {
            for _ in 0..5_000 {
                assert_eq!(d.read_cfg_u16(0x00), Ok(0x1AF4));
                assert_eq!(d.read_cfg_u16(0x02), Ok(0x1042));
                assert_eq!(d.read_cfg_u32(0x40), Ok(0x1234_5678));
            }
        }));
    }
    let w = Arc::clone(&dev);
    handles.push(thread::spawn(move || {
        for i in 0..1_000u16 {
            w.write_cfg_u16(PCI_CFG_COMMAND, i & 0x0007).unwrap();
        }
    }));

    for h in handles {
        h.join().expect("thread must succeed");
    }
    assert_eq!(dev.read_cfg_u32(0x40), Ok(0x1234_5678));
}
