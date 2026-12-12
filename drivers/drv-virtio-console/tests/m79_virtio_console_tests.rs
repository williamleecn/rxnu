//! Stage M79 (`v14.4.0`) — `drv-virtio-console` Constants, 8-Byte `VirtioConsoleControl`
//! Wire Encode/Decode Roundtrip (`DEVICE_READY`, `PORT_READY`, `RESIZE`, `PORT_OPEN`),
//! 4-Slot `ConsoleTxRotator` Wraparound (`0 -> 1 -> 2 -> 3 -> 0`), and Lock-Free
//! `SeqLock<VirtioConsoleTelemetry>` Snapshot Consistency Suite.

#![forbid(unsafe_code)]

use drv_virtio_console::{
    ConsoleTxRotator, VirtioConsoleControl, VirtioConsoleResize, VirtioConsoleTelemetry,
    CONSOLE_QUEUE_SIZE, CONSOLE_RX_SLOTS, CONSOLE_TX_SLOTS, DEFAULT_CONSOLE_COLS,
    DEFAULT_CONSOLE_ROWS, VIRTIO_CONSOLE_DEVICE_READY, VIRTIO_CONSOLE_F_EMERG_WRITE,
    VIRTIO_CONSOLE_F_MULTIPORT, VIRTIO_CONSOLE_F_SIZE, VIRTIO_CONSOLE_IOVA_BASE,
    VIRTIO_CONSOLE_MODERN_DEV_ID, VIRTIO_CONSOLE_PORT_OPEN, VIRTIO_CONSOLE_PORT_READY,
    VIRTIO_CONSOLE_RESIZE, VIRTIO_CONSOLE_TRANSITIONAL_DEV_ID, VIRTIO_CONSOLE_VTD_DOMAIN_ID,
    VIRTIO_VENDOR_ID, VQ_CTRL_RX, VQ_CTRL_TX, VQ_PORT0_RX, VQ_PORT0_TX,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn virtio_console_constants_and_control_8b_wire_roundtrip() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_CONSOLE_MODERN_DEV_ID, 0x1043);
    assert_eq!(VIRTIO_CONSOLE_TRANSITIONAL_DEV_ID, 0x1003);
    assert_eq!(VIRTIO_CONSOLE_VTD_DOMAIN_ID, 16);
    assert_eq!(VIRTIO_CONSOLE_IOVA_BASE, 0x3900_0000);
    assert_eq!(VIRTIO_CONSOLE_F_SIZE, 1 << 0);
    assert_eq!(VIRTIO_CONSOLE_F_MULTIPORT, 1 << 1);
    assert_eq!(VIRTIO_CONSOLE_F_EMERG_WRITE, 1 << 2);
    assert_eq!(VQ_PORT0_RX, 0);
    assert_eq!(VQ_PORT0_TX, 1);
    assert_eq!(VQ_CTRL_RX, 2);
    assert_eq!(VQ_CTRL_TX, 3);
    assert_eq!(CONSOLE_QUEUE_SIZE, 8);
    assert_eq!(CONSOLE_RX_SLOTS, 4);
    assert_eq!(CONSOLE_TX_SLOTS, 4);
    assert_eq!(VirtioConsoleControl::SIZE, 8);

    let cases = [
        (0u32, VIRTIO_CONSOLE_DEVICE_READY, 1u16),
        (0u32, VIRTIO_CONSOLE_PORT_READY, 1u16),
        (0u32, VIRTIO_CONSOLE_RESIZE, 0u16),
        (0u32, VIRTIO_CONSOLE_PORT_OPEN, 1u16),
    ];

    for (id, event, value) in cases {
        let msg = VirtioConsoleControl::new(id, event, value);
        let wire = msg.encode();
        assert_eq!(wire.len(), 8);
        assert_eq!(u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]), id);
        assert_eq!(u16::from_le_bytes([wire[4], wire[5]]), event);
        assert_eq!(u16::from_le_bytes([wire[6], wire[7]]), value);
        assert_eq!(VirtioConsoleControl::decode(&wire), Some(msg));
        assert_eq!(VirtioConsoleControl::decode(&wire[..7]), None);
    }
    assert_eq!(VirtioConsoleControl::decode(&[]), None);

    let rsz = VirtioConsoleResize::new(160, 48);
    let rsz_wire = rsz.encode();
    assert_eq!(rsz_wire.len(), 4);
    assert_eq!(VirtioConsoleResize::decode(&rsz_wire), Some(rsz));
    assert_eq!(VirtioConsoleResize::decode(&rsz_wire[..3]), None);
}

#[test]
fn four_slot_console_tx_rotator_wraparound_and_seqlock_telemetry_consistency() {
    let mut rot = ConsoleTxRotator::new();
    assert_eq!(rot.peek_next_slot(), 0);
    assert_eq!(rot.rotations, 0);
    assert_eq!(rot.bytes_tx, 0);

    // Explicit `0 -> 1 -> 2 -> 3 -> 0` wraparound across the 4 TX bounce-buffer slots
    assert_eq!(rot.next_slot(14), 0);
    assert_eq!(rot.next_slot(14), 1);
    assert_eq!(rot.next_slot(14), 2);
    assert_eq!(rot.next_slot(14), 3);
    assert_eq!(rot.next_slot(14), 0);
    assert_eq!(rot.rotations, 5);
    assert_eq!(rot.last_slot, 0);
    assert_eq!(rot.bytes_tx, 70);
    assert_eq!(rot.peek_next_slot(), 1);
    assert_eq!(rot.rotate(10), 1);
    assert_eq!(rot.rotations, 6);
    assert_eq!(rot.bytes_tx, 80);

    let sl = SeqLock::new(VirtioConsoleTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut snap = sl.read();
    assert_eq!(snap.vtd_domain_id, VIRTIO_CONSOLE_VTD_DOMAIN_ID);
    assert_eq!(snap.cols, DEFAULT_CONSOLE_COLS);
    assert_eq!(snap.rows, DEFAULT_CONSOLE_ROWS);
    assert!(!snap.multiport);

    snap.cols = 160;
    snap.rows = 48;
    snap.max_ports = 4;
    snap.multiport = true;
    snap.tx_frames = 6;
    snap.rx_frames = 6;
    snap.tx_bytes = 80;
    snap.rx_bytes = 80;
    snap.ctrl_events = 4;
    snap.tx_rotations = 6;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), snap);
}
