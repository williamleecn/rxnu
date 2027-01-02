#![forbid(unsafe_code)]

use drv_pci_virtio_9p::*;

#[test]
fn virtio_9p_spec_ids_and_message_pairs() {
    assert_eq!(VIRTIO_ID_9P, 9);
    assert_eq!(VIRTIO_9P_F_MOUNT_TAG, 1 << VIRTIO_9P_F_MOUNT_TAG_BIT);
    assert_eq!(VIRTIO_9P_MAX_TAG_LEN, 32);
    assert_eq!(VIRTIO_9P_SPEC_MAX_TAG_LEN, u16::MAX);

    let pairs: &[(u8, u8)] = &[
        (P9_TSTATFS, P9_RSTATFS),
        (P9_TLOPEN, P9_RLOPEN),
        (P9_TLCREATE, P9_RLCREATE),
        (P9_TSYMLINK, P9_RSYMLINK),
        (P9_TMKNOD, P9_RMKNOD),
        (P9_TRENAME, P9_RRENAME),
        (P9_TREADLINK, P9_RREADLINK),
        (P9_TGETATTR, P9_RGETATTR),
        (P9_TSETATTR, P9_RSETATTR),
        (P9_TXATTRWALK, P9_RXATTRWALK),
        (P9_TXATTRCREATE, P9_RXATTRCREATE),
        (P9_TREADDIR, P9_RREADDIR),
        (P9_TFSYNC, P9_RFSYNC),
        (P9_TLOCK, P9_RLOCK),
        (P9_TGETLOCK, P9_RGETLOCK),
        (P9_TLINK, P9_RLINK),
        (P9_TMKDIR, P9_RMKDIR),
        (P9_TRENAMEAT, P9_RRENAMEAT),
        (P9_TUNLINKAT, P9_RUNLINKAT),
        (P9_TVERSION, P9_RVERSION),
        (P9_TAUTH, P9_RAUTH),
        (P9_TATTACH, P9_RATTACH),
        (P9_TFLUSH, P9_RFLUSH),
        (P9_TWALK, P9_RWALK),
        (P9_TOPEN, P9_ROPEN),
        (P9_TCREATE, P9_RCREATE),
        (P9_TREAD, P9_RREAD),
        (P9_TWRITE, P9_RWRITE),
        (P9_TCLUNK, P9_RCLUNK),
        (P9_TREMOVE, P9_RREMOVE),
        (P9_TSTAT, P9_RSTAT),
        (P9_TWSTAT, P9_RWSTAT),
    ];
    for &(t_id, r_id) in pairs {
        assert_eq!(r_id, t_id + 1);
        assert!(p9_msg_is_request(t_id));
        assert!(!p9_msg_is_request(r_id));
        assert_eq!(p9_reply_for_request(t_id), Some(r_id));
    }
    assert_eq!(P9_RLERROR, 7);
    assert_eq!(p9_reply_for_request(P9_RLERROR), None);
}

#[test]
fn virtio_9p_qid_dotl_and_getattr_bits() {
    assert_eq!(P9_QTDIR, 0x80);
    assert_eq!(P9_QTAPPEND, 0x40);
    assert_eq!(P9_QTEXCL, 0x20);
    assert_eq!(P9_QTMOUNT, 0x10);
    assert_eq!(P9_QTAUTH, 0x08);
    assert_eq!(P9_QTTMP, 0x04);
    assert_eq!(P9_QTSYMLINK, 0x02);
    assert_eq!(P9_QTFILE, 0x00);

    assert_eq!(P9_DOTL_RDONLY, 0);
    assert_eq!(P9_DOTL_WRONLY, 1);
    assert_eq!(P9_DOTL_RDWR, 2);
    assert_eq!(P9_DOTL_NOFOLLOW, 0x0002_0000);
    assert_eq!(P9_GETATTR_BASIC, 0x0000_07FF);
    assert_eq!(P9_GETATTR_ALL, 0x0000_3FFF);
    assert_eq!(P9_GETATTR_BASIC & P9_GETATTR_ALL, P9_GETATTR_BASIC);
}

#[test]
fn virtio_9p_header_and_qid_wire_roundtrip() {
    let hdr = P9HeaderWire::new(128, P9_TGETATTR, 0x0042);
    let enc = hdr.encode();
    assert_eq!(enc.len(), P9_HEADER_BYTES);
    assert_eq!(enc, [128, 0, 0, 0, P9_TGETATTR, 0x42, 0x00]);
    assert_eq!(P9HeaderWire::decode(&enc), Some(hdr));
    assert_eq!(P9HeaderWire::decode(&enc[..6]), None);

    let qid = P9QidWire {
        qtype: P9_QTDIR | P9_QTEXCL,
        version: 0x0102_0304,
        path: 0x0102_0304_0506_0708,
    };
    let qenc = qid.encode();
    assert_eq!(qenc.len(), P9_QID_BYTES);
    assert_eq!(P9QidWire::decode(&qenc), Some(qid));
    assert_eq!(P9QidWire::decode(&qenc[..12]), None);
}

#[test]
fn virtio_9p_rlerror_wire_roundtrip() {
    let err = P9RlerrorWire::new(7, 2);
    let enc = err.encode();
    assert_eq!(enc.len(), P9_RLERROR_MSG_BYTES);
    assert_eq!(P9RlerrorWire::decode(&enc), Some(err));
    assert_eq!(P9RlerrorWire::decode(&enc[..10]), None);

    let mut bad = enc;
    bad[4] = P9_RCLUNK;
    assert_eq!(P9RlerrorWire::decode(&bad), None);
}
