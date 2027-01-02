//! Wave 27 Track 3 (Phase 163): VirtIO 1.2 SCSI TMF, response codes & event queue tests.

use drv_virtio_scsi::*;

#[test]
fn virtio_scsi_v12_features_task_attrs_and_responses() {
    assert_eq!(VIRTIO_SCSI_F_INOUT, 1 << 0);
    assert_eq!(VIRTIO_SCSI_F_HOTPLUG, 1 << 1);
    assert_eq!(VIRTIO_SCSI_F_CHANGE, 1 << 2);
    assert_eq!(VIRTIO_SCSI_F_T10_PI, 1 << 3);

    assert_eq!(VIRTIO_SCSI_S_SIMPLE, 0);
    assert_eq!(VIRTIO_SCSI_S_ORDERED, 1);
    assert_eq!(VIRTIO_SCSI_S_HEAD, 2);
    assert_eq!(VIRTIO_SCSI_S_ACA, 3);

    assert_eq!(VIRTIO_SCSI_S_OK, 0);
    assert_eq!(VIRTIO_SCSI_S_FUNCTION_COMPLETE, 0);
    assert_eq!(VIRTIO_SCSI_S_FUNCTION_SUCCEEDED, 10);
    assert_eq!(VIRTIO_SCSI_S_FUNCTION_REJECTED, 11);
    assert_eq!(VIRTIO_SCSI_S_INCORRECT_LUN, 12);
}

#[test]
fn virtio_scsi_v12_tmf_wire_roundtrip() {
    let req = VirtioScsiCtrlTmfReqWire {
        req_type: VIRTIO_SCSI_T_TMF,
        subtype: VIRTIO_SCSI_T_TMF_ABORT_TASK,
        lun: encode_scsi_lun_address(1, 0),
        tag: 0xDEAD_BEEF_CAFE_0007,
    };
    let wire = req.encode();
    assert_eq!(wire.len(), 24);
    let decoded = VirtioScsiCtrlTmfReqWire::decode(&wire).expect("decode 24B tmf req");
    assert_eq!(decoded, req);
    assert_eq!(VIRTIO_SCSI_T_TMF_QUERY_TASK_SET, 7);
    assert!(VirtioScsiCtrlTmfReqWire::decode(&wire[..23]).is_none());
}

#[test]
fn virtio_scsi_v12_event_wire_decode_and_missed_flag() {
    let mut raw = [0u8; 16];
    let ev_val = VIRTIO_SCSI_T_EVENTS_MISSED | VIRTIO_SCSI_T_TRANSPORT_RESET;
    raw[0..4].copy_from_slice(&ev_val.to_le_bytes());
    raw[4..12].copy_from_slice(&encode_scsi_lun_address(2, 1));
    raw[12..16].copy_from_slice(&VIRTIO_SCSI_EVT_RESET_RESCAN.to_le_bytes());

    let ev = VirtioScsiEventWire::decode(&raw).expect("decode 16B event");
    assert!(ev.events_missed());
    assert_eq!(ev.event_kind(), VIRTIO_SCSI_T_TRANSPORT_RESET);
    assert_eq!(ev.reason, VIRTIO_SCSI_EVT_RESET_RESCAN);
    assert!(VirtioScsiEventWire::decode(&raw[..15]).is_none());
}
