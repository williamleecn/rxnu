#![forbid(unsafe_code)]

use drv_virtio_console::*;

#[test]
fn virtio_console_v12_features_config_and_events() {
    assert_eq!(VIRTIO_ID_CONSOLE, 3);
    assert_eq!(VIRTIO_CONSOLE_F_SIZE_BIT, 0);
    assert_eq!(VIRTIO_CONSOLE_F_MULTIPORT_BIT, 1);
    assert_eq!(VIRTIO_CONSOLE_F_EMERG_WRITE_BIT, 2);
    assert_eq!(VIRTIO_CONSOLE_F_SIZE, 1 << VIRTIO_CONSOLE_F_SIZE_BIT);
    assert_eq!(VIRTIO_CONSOLE_F_MULTIPORT, 1 << VIRTIO_CONSOLE_F_MULTIPORT_BIT);
    assert_eq!(VIRTIO_CONSOLE_F_EMERG_WRITE, 1 << VIRTIO_CONSOLE_F_EMERG_WRITE_BIT);

    assert_eq!(CFG_COLS_OFFSET, 0);
    assert_eq!(CFG_ROWS_OFFSET, 2);
    assert_eq!(CFG_MAX_NR_PORTS_OFFSET, 4);
    assert_eq!(CFG_EMERG_WR_OFFSET, 8);
    assert_eq!(VIRTIO_CONSOLE_CONFIG_SIZE, 12);

    assert_eq!(VIRTIO_CONSOLE_DEVICE_READY, 0);
    assert_eq!(VIRTIO_CONSOLE_PORT_ADD, 1);
    assert_eq!(VIRTIO_CONSOLE_PORT_REMOVE, 2);
    assert_eq!(VIRTIO_CONSOLE_PORT_READY, 3);
    assert_eq!(VIRTIO_CONSOLE_CONSOLE_PORT, 4);
    assert_eq!(VIRTIO_CONSOLE_RESIZE, 5);
    assert_eq!(VIRTIO_CONSOLE_PORT_OPEN, 6);
    assert_eq!(VIRTIO_CONSOLE_PORT_NAME, 7);
}

#[test]
fn virtio_console_multiport_queue_indices() {
    assert_eq!(port_rxq_index(0), 0);
    assert_eq!(port_txq_index(0), 1);
    assert_eq!(VQ_CTRL_RX, 2);
    assert_eq!(VQ_CTRL_TX, 3);
    assert_eq!(port_rxq_index(1), 4);
    assert_eq!(port_txq_index(1), 5);
    assert_eq!(port_rxq_index(2), 6);
    assert_eq!(port_txq_index(2), 7);
    assert_eq!(port_rxq_index(5), 12);
    assert_eq!(port_txq_index(5), 13);
}

#[test]
fn virtio_console_control_and_resize_wire_roundtrip() {
    let ctrl = VirtioConsoleControlWire::new(7, VIRTIO_CONSOLE_PORT_OPEN, 1);
    let raw = ctrl.encode();
    assert_eq!(raw.len(), 8);
    assert_eq!(&raw[0..4], &7u32.to_le_bytes());
    assert_eq!(&raw[4..6], &6u16.to_le_bytes());
    assert_eq!(&raw[6..8], &1u16.to_le_bytes());
    assert_eq!(VirtioConsoleControlWire::decode(&raw), Some(ctrl));
    assert_eq!(VirtioConsoleControlWire::decode(&raw[..7]), None);

    let rsz = VirtioConsoleResizeWire::new(132, 43);
    let rraw = rsz.encode();
    assert_eq!(rraw.len(), 4);
    assert_eq!(VirtioConsoleResizeWire::decode(&rraw), Some(rsz));
    assert_eq!(VirtioConsoleResizeWire::decode(&rraw[..3]), None);
}

#[test]
fn virtio_console_config_wire_roundtrip() {
    let cfg = VirtioConsoleConfigWire::new(120, 40, 16, b'!' as u32);
    let raw = cfg.encode();
    assert_eq!(raw.len(), 12);
    assert_eq!(VirtioConsoleConfigWire::decode(&raw), Some(cfg));
    assert_eq!(VirtioConsoleConfigWire::decode(&raw[..11]), None);
}
