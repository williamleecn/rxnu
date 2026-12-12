//! Stage M89 (`v16.4.0`) — `drv-virtio-scsi` PCI/VT-d/Virtqueue Constants, 8-Byte SAM-5 LUN
//! Addressing, 51-Byte `VirtioScsiCmdReq` & 108-Byte `VirtioScsiCmdResp` Wire Roundtrips,
//! SPC-4/SBC-3 CDB Builders (`INQUIRY`, `READ_CAPACITY_10`, `READ_10`, `WRITE_10`),
//! and Lock-Free `SeqLock<VirtioScsiTelemetry>` Snapshot Consistency Suite.

#![forbid(unsafe_code)]

use drv_virtio_scsi::{
    build_cdb_inquiry, build_cdb_read_capacity10, build_cdb_rw10, encode_scsi_lun_address,
    VirtioScsiCmdReq, VirtioScsiCmdResp, VirtioScsiTelemetry, CFG_CDB_SIZE, CFG_CMD_PER_LUN,
    CFG_MAX_CHANNEL, CFG_MAX_LUN, CFG_MAX_SECTORS, CFG_MAX_TARGET, CFG_NUM_QUEUES, CFG_SEG_MAX,
    CFG_SENSE_SIZE, SCSI_OP_INQUIRY, SCSI_OP_READ_10, SCSI_OP_READ_CAPACITY_10,
    SCSI_OP_TEST_UNIT_READY, SCSI_OP_WRITE_10, SCSI_QUEUE_SIZE, SCSI_STATUS_CHECK_CONDITION,
    SCSI_STATUS_GOOD, VIRTIO_SCSI_F_CHANGE, VIRTIO_SCSI_F_HOTPLUG, VIRTIO_SCSI_F_INOUT,
    VIRTIO_SCSI_IOVA_BASE, VIRTIO_SCSI_MODERN_DEV_ID, VIRTIO_SCSI_S_BAD_TARGET, VIRTIO_SCSI_S_OK,
    VIRTIO_SCSI_TRANSITIONAL_DEV_ID, VIRTIO_SCSI_VTD_DOMAIN_ID, VIRTIO_VENDOR_ID,
    VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VQ_CONTROL, VQ_EVENT, VQ_REQUEST0,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn virtio_scsi_pci_vtd_vq_constants_and_8b_lun_encoding() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_SCSI_MODERN_DEV_ID, 0x1048);
    assert_eq!(VIRTIO_SCSI_TRANSITIONAL_DEV_ID, 0x1004);
    assert_eq!(VIRTIO_SCSI_VTD_DOMAIN_ID, 18);
    assert_eq!(VIRTIO_SCSI_IOVA_BASE, 0x0000_0000_3B00_0000);

    assert_eq!(VIRTIO_SCSI_F_INOUT, 1 << 0);
    assert_eq!(VIRTIO_SCSI_F_HOTPLUG, 1 << 1);
    assert_eq!(VIRTIO_SCSI_F_CHANGE, 1 << 2);

    assert_eq!(CFG_NUM_QUEUES, 0);
    assert_eq!(CFG_SEG_MAX, 4);
    assert_eq!(CFG_MAX_SECTORS, 8);
    assert_eq!(CFG_CMD_PER_LUN, 12);
    assert_eq!(CFG_SENSE_SIZE, 20);
    assert_eq!(CFG_CDB_SIZE, 24);
    assert_eq!(CFG_MAX_CHANNEL, 28);
    assert_eq!(CFG_MAX_TARGET, 30);
    assert_eq!(CFG_MAX_LUN, 32);

    assert_eq!(VQ_CONTROL, 0);
    assert_eq!(VQ_EVENT, 1);
    assert_eq!(VQ_REQUEST0, 2);
    assert_eq!(SCSI_QUEUE_SIZE, 8);
    assert_eq!(VRING_DESC_F_NEXT, 1);
    assert_eq!(VRING_DESC_F_WRITE, 2);

    assert_eq!(VIRTIO_SCSI_S_OK, 0);
    assert_eq!(VIRTIO_SCSI_S_BAD_TARGET, 3);
    assert_eq!(SCSI_STATUS_GOOD, 0x00);
    assert_eq!(SCSI_STATUS_CHECK_CONDITION, 0x02);

    // VirtIO 1.2 Sec 5.6.6.1 8-byte single-level LUN addressing `[1, target, 0x40 | hi, lo, 0,0,0,0]`.
    assert_eq!(
        encode_scsi_lun_address(0, 0),
        [1, 0, 0x40, 0x00, 0, 0, 0, 0]
    );
    assert_eq!(
        encode_scsi_lun_address(3, 0x02A5),
        [1, 3, 0x42, 0xA5, 0, 0, 0, 0]
    );
    assert_eq!(
        encode_scsi_lun_address(255, 0x3FFF),
        [1, 255, 0x7F, 0xFF, 0, 0, 0, 0]
    );
}

#[test]
fn virtio_scsi_51b_cmd_req_and_108b_cmd_resp_wire_roundtrips() {
    assert_eq!(VirtioScsiCmdReq::SIZE, 51);
    assert_eq!(VirtioScsiCmdResp::SIZE, 108);

    let inq_cdb = build_cdb_inquiry(36);
    let mut req = VirtioScsiCmdReq::new(2, 0x0109, 0xDEAD_BEEF_CAFE_0089, &inq_cdb);
    req.task_attr = 0;
    req.prio = 3;
    req.crn = 7;

    let req_wire = req.encode();
    assert_eq!(req_wire.len(), 51);
    assert_eq!(&req_wire[0..8], &[1, 2, 0x41, 0x09, 0, 0, 0, 0]);
    assert_eq!(
        u64::from_le_bytes([
            req_wire[8],
            req_wire[9],
            req_wire[10],
            req_wire[11],
            req_wire[12],
            req_wire[13],
            req_wire[14],
            req_wire[15],
        ]),
        0xDEAD_BEEF_CAFE_0089
    );
    assert_eq!(req_wire[16], 0);
    assert_eq!(req_wire[17], 3);
    assert_eq!(req_wire[18], 7);
    assert_eq!(&req_wire[19..35], &inq_cdb);
    assert_eq!(&req_wire[35..51], &[0u8; 16]);
    assert_eq!(VirtioScsiCmdReq::decode(&req_wire), Some(req));
    assert_eq!(VirtioScsiCmdReq::decode(&req_wire[..50]), None);
    assert_eq!(VirtioScsiCmdReq::decode(&[]), None);

    let mut sense = [0u8; 96];
    sense[0] = 0x70;
    sense[2] = 0x05; // ILLEGAL REQUEST
    sense[7] = 0x0A;
    sense[12] = 0x20;
    let resp = VirtioScsiCmdResp {
        sense_len: 18,
        resid: 512,
        status_qualifier: 0x0040,
        status: SCSI_STATUS_CHECK_CONDITION,
        response: VIRTIO_SCSI_S_OK,
        sense,
    };
    assert!(!resp.is_ok());

    let resp_wire = resp.encode();
    assert_eq!(resp_wire.len(), 108);
    assert_eq!(
        u32::from_le_bytes([resp_wire[0], resp_wire[1], resp_wire[2], resp_wire[3]]),
        18
    );
    assert_eq!(
        u32::from_le_bytes([resp_wire[4], resp_wire[5], resp_wire[6], resp_wire[7]]),
        512
    );
    assert_eq!(u16::from_le_bytes([resp_wire[8], resp_wire[9]]), 0x0040);
    assert_eq!(resp_wire[10], SCSI_STATUS_CHECK_CONDITION);
    assert_eq!(resp_wire[11], VIRTIO_SCSI_S_OK);
    assert_eq!(&resp_wire[12..108], &sense);
    assert_eq!(VirtioScsiCmdResp::decode(&resp_wire), Some(resp));
    assert_eq!(VirtioScsiCmdResp::decode(&resp_wire[..107]), None);
    assert_eq!(VirtioScsiCmdResp::decode(&[]), None);

    let ok_resp = VirtioScsiCmdResp::zeroed();
    assert!(ok_resp.is_ok());
}

#[test]
fn scsi_cdb_builders_and_seqlock_telemetry_snapshot_consistency() {
    assert_eq!(SCSI_OP_TEST_UNIT_READY, 0x00);
    assert_eq!(SCSI_OP_INQUIRY, 0x12);
    assert_eq!(SCSI_OP_READ_CAPACITY_10, 0x25);
    assert_eq!(SCSI_OP_READ_10, 0x28);
    assert_eq!(SCSI_OP_WRITE_10, 0x2A);

    let inq = build_cdb_inquiry(36);
    assert_eq!(inq[0], SCSI_OP_INQUIRY);
    assert_eq!(inq[4], 36);
    assert_eq!(&inq[5..16], &[0u8; 11]);

    let cap10 = build_cdb_read_capacity10();
    assert_eq!(cap10[0], SCSI_OP_READ_CAPACITY_10);
    assert_eq!(&cap10[1..16], &[0u8; 15]);

    let rd10 = build_cdb_rw10(false, 0x1234_5678, 8);
    assert_eq!(rd10[0], SCSI_OP_READ_10);
    assert_eq!(u32::from_be_bytes([rd10[2], rd10[3], rd10[4], rd10[5]]), 0x1234_5678);
    assert_eq!(u16::from_be_bytes([rd10[7], rd10[8]]), 8);
    assert_eq!(&rd10[9..16], &[0u8; 7]);

    let wr10 = build_cdb_rw10(true, 0x0000_0040, 2);
    assert_eq!(wr10[0], SCSI_OP_WRITE_10);
    assert_eq!(u32::from_be_bytes([wr10[2], wr10[3], wr10[4], wr10[5]]), 0x0000_0040);
    assert_eq!(u16::from_be_bytes([wr10[7], wr10[8]]), 2);

    let sl = SeqLock::new(VirtioScsiTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut snap = sl.read();
    assert_eq!(snap.vtd_domain_id, VIRTIO_SCSI_VTD_DOMAIN_ID);
    assert_eq!(snap.vtd_domain_id, 18);
    assert_eq!(snap.cdb_requests, 0);
    assert_eq!(snap.errors, 0);

    snap.max_target = 255;
    snap.max_lun = 16_383;
    snap.cdb_requests = 4;
    snap.tx_bytes = 512;
    snap.rx_bytes = 556;
    snap.errors = 0;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), snap);
}
