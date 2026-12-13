//! Stage M94 (`v17.4.0`) — `drv-virtio-crypto` PCI/VT-d/Virtqueue Constants (`1af4:1054`,
//! Domain `19`, `IOVA 0x3C00_0000`), 16-Byte `VirtioCryptoCtrlHeader`, 72-Byte
//! `VirtioCryptoOpCtrlReq`, 16-Byte `VirtioCryptoSessionInput`, 24-Byte `VirtioCryptoOpHeader`,
//! 72-Byte `VirtioCryptoOpDataReq`, 1-Byte `VirtioCryptoInhdr` Wire Roundtrips,
//! and Lock-Free `SeqLock<VirtioCryptoTelemetry>` Snapshot Consistency Suite.

#![forbid(unsafe_code)]

use drv_virtio_crypto::{
    virtio_crypto_opcode, VirtioCryptoCtrlHeader, VirtioCryptoInhdr, VirtioCryptoOpCtrlReq,
    VirtioCryptoOpDataReq, VirtioCryptoOpHeader, VirtioCryptoSessionInput, VirtioCryptoTelemetry,
    CFG_CIPHER_ALGO_L, CFG_CRYPTO_SERVICES, CFG_HASH_ALGO, CFG_MAX_DATAQUEUES, CFG_STATUS,
    CRYPTO_QUEUE_SIZE, DEFAULT_VQ_CONTROLQ, VIRTIO_CRYPTO_BADMSG, VIRTIO_CRYPTO_CIPHER_AES_CBC,
    VIRTIO_CRYPTO_CIPHER_AES_CTR, VIRTIO_CRYPTO_CIPHER_CREATE_SESSION,
    VIRTIO_CRYPTO_CIPHER_DECRYPT, VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION,
    VIRTIO_CRYPTO_CIPHER_ENCRYPT, VIRTIO_CRYPTO_ERR, VIRTIO_CRYPTO_HASH_OP,
    VIRTIO_CRYPTO_HASH_SHA256, VIRTIO_CRYPTO_IOVA_BASE, VIRTIO_CRYPTO_MAC_HMAC_SHA256,
    VIRTIO_CRYPTO_MODERN_DEV_ID, VIRTIO_CRYPTO_NOTSUPP, VIRTIO_CRYPTO_OK, VIRTIO_CRYPTO_OP_DECRYPT,
    VIRTIO_CRYPTO_OP_ENCRYPT, VIRTIO_CRYPTO_SERVICE_AEAD, VIRTIO_CRYPTO_SERVICE_CIPHER,
    VIRTIO_CRYPTO_SERVICE_HASH, VIRTIO_CRYPTO_SERVICE_MAC, VIRTIO_CRYPTO_SVC_AEAD_MASK,
    VIRTIO_CRYPTO_SVC_CIPHER_MASK, VIRTIO_CRYPTO_SVC_HASH_MASK, VIRTIO_CRYPTO_SVC_MAC_MASK,
    VIRTIO_CRYPTO_SYM_OP_CIPHER, VIRTIO_CRYPTO_S_HW_READY, VIRTIO_CRYPTO_VTD_DOMAIN_ID,
    VIRTIO_VENDOR_ID, VQ_DATAQ0, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn virtio_crypto_pci_vtd_vq_config_and_opcode_constants() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_CRYPTO_MODERN_DEV_ID, 0x1054);
    assert_eq!(VIRTIO_CRYPTO_MODERN_DEV_ID, 0x1040 + 20);
    assert_eq!(VIRTIO_CRYPTO_VTD_DOMAIN_ID, 19);
    assert_eq!(VIRTIO_CRYPTO_IOVA_BASE, 0x0000_0000_3C00_0000);

    assert_eq!(CFG_STATUS, 0);
    assert_eq!(VIRTIO_CRYPTO_S_HW_READY, 1);
    assert_eq!(CFG_MAX_DATAQUEUES, 4);
    assert_eq!(CFG_CRYPTO_SERVICES, 8);
    assert_eq!(CFG_CIPHER_ALGO_L, 12);
    assert_eq!(CFG_HASH_ALGO, 20);

    assert_eq!(VIRTIO_CRYPTO_SVC_CIPHER_MASK, 1 << 0);
    assert_eq!(VIRTIO_CRYPTO_SVC_HASH_MASK, 1 << 1);
    assert_eq!(VIRTIO_CRYPTO_SVC_MAC_MASK, 1 << 2);
    assert_eq!(VIRTIO_CRYPTO_SVC_AEAD_MASK, 1 << 3);

    assert_eq!(VQ_DATAQ0, 0);
    assert_eq!(DEFAULT_VQ_CONTROLQ, 1);
    assert_eq!(CRYPTO_QUEUE_SIZE, 8);
    assert_eq!(VRING_DESC_F_NEXT, 1);
    assert_eq!(VRING_DESC_F_WRITE, 2);

    assert_eq!(VIRTIO_CRYPTO_SERVICE_CIPHER, 0);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_HASH, 1);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_MAC, 2);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_AEAD, 3);

    assert_eq!(VIRTIO_CRYPTO_CIPHER_AES_CBC, 7);
    assert_eq!(VIRTIO_CRYPTO_CIPHER_AES_CTR, 9);
    assert_eq!(VIRTIO_CRYPTO_HASH_SHA256, 4);
    assert_eq!(VIRTIO_CRYPTO_MAC_HMAC_SHA256, 51);

    assert_eq!(VIRTIO_CRYPTO_CIPHER_CREATE_SESSION, 0x0002);
    assert_eq!(VIRTIO_CRYPTO_CIPHER_DESTROY_SESSION, 0x0003);
    assert_eq!(VIRTIO_CRYPTO_CIPHER_ENCRYPT, 0x0000);
    assert_eq!(VIRTIO_CRYPTO_CIPHER_DECRYPT, 0x0001);
    assert_eq!(VIRTIO_CRYPTO_HASH_OP, 0x0100);
    assert_eq!(
        virtio_crypto_opcode(VIRTIO_CRYPTO_SERVICE_CIPHER, 0x02),
        VIRTIO_CRYPTO_CIPHER_CREATE_SESSION
    );
    assert_eq!(
        virtio_crypto_opcode(VIRTIO_CRYPTO_SERVICE_HASH, 0x00),
        VIRTIO_CRYPTO_HASH_OP
    );

    assert_eq!(VIRTIO_CRYPTO_OK, 0);
    assert_eq!(VIRTIO_CRYPTO_ERR, 1);
    assert_eq!(VIRTIO_CRYPTO_BADMSG, 2);
    assert_eq!(VIRTIO_CRYPTO_NOTSUPP, 3);
}

#[test]
fn virtio_crypto_72b_ctrl_req_and_16b_session_input_wire_roundtrips() {
    assert_eq!(VirtioCryptoCtrlHeader::SIZE, 16);
    assert_eq!(VirtioCryptoOpCtrlReq::SIZE, 72);
    assert_eq!(VirtioCryptoSessionInput::SIZE, 16);

    let create_req = VirtioCryptoOpCtrlReq::cipher_create_session(
        VIRTIO_CRYPTO_CIPHER_AES_CBC,
        16,
        VIRTIO_CRYPTO_OP_ENCRYPT,
        VQ_DATAQ0 as u32,
    );
    assert_eq!(
        create_req.cipher_session_params(),
        (
            VIRTIO_CRYPTO_CIPHER_AES_CBC,
            16,
            VIRTIO_CRYPTO_OP_ENCRYPT,
            VIRTIO_CRYPTO_SYM_OP_CIPHER,
        )
    );

    let wire = create_req.encode();
    assert_eq!(wire.len(), 72);
    assert_eq!(
        u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]),
        VIRTIO_CRYPTO_CIPHER_CREATE_SESSION
    );
    assert_eq!(
        u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]),
        VIRTIO_CRYPTO_CIPHER_AES_CBC
    );
    assert_eq!(
        u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]),
        16
    );
    assert_eq!(
        u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]),
        VIRTIO_CRYPTO_OP_ENCRYPT
    );
    assert_eq!(
        u32::from_le_bytes([wire[64], wire[65], wire[66], wire[67]]),
        VIRTIO_CRYPTO_SYM_OP_CIPHER
    );
    assert_eq!(VirtioCryptoOpCtrlReq::decode(&wire), Some(create_req));
    assert_eq!(VirtioCryptoOpCtrlReq::decode(&wire[..71]), None);
    assert_eq!(VirtioCryptoCtrlHeader::decode(&wire[..15]), None);

    let destroy_req = VirtioCryptoOpCtrlReq::cipher_destroy_session(0xCAFE_BABE_0000_0094);
    assert_eq!(destroy_req.destroy_session_id(), 0xCAFE_BABE_0000_0094);
    let destroy_wire = destroy_req.encode();
    assert_eq!(
        VirtioCryptoOpCtrlReq::decode(&destroy_wire),
        Some(destroy_req)
    );

    let sess_in = VirtioCryptoSessionInput {
        session_id: 0x0102_0304_0506_0708,
        status: VIRTIO_CRYPTO_OK as u32,
        pad: 0,
    };
    assert!(sess_in.is_ok());
    let sess_wire = sess_in.encode();
    assert_eq!(sess_wire.len(), 16);
    assert_eq!(VirtioCryptoSessionInput::decode(&sess_wire), Some(sess_in));
    assert_eq!(VirtioCryptoSessionInput::decode(&sess_wire[..15]), None);

    let bad_sess = VirtioCryptoSessionInput {
        session_id: 0,
        status: VIRTIO_CRYPTO_NOTSUPP as u32,
        pad: 0,
    };
    assert!(!bad_sess.is_ok());
}

#[test]
fn virtio_crypto_72b_data_req_inhdr_and_seqlock_telemetry_roundtrips() {
    assert_eq!(VirtioCryptoOpHeader::SIZE, 24);
    assert_eq!(VirtioCryptoOpDataReq::SIZE, 72);
    assert_eq!(VirtioCryptoInhdr::SIZE, 1);

    let data_req = VirtioCryptoOpDataReq::cipher_data(
        VIRTIO_CRYPTO_CIPHER_DECRYPT,
        VIRTIO_CRYPTO_CIPHER_AES_CTR,
        0xDEAD_BEEF_1234_5678,
        16,
        64,
        64,
    );
    assert_eq!(
        data_req.cipher_data_params(),
        (16, 64, 64, VIRTIO_CRYPTO_SYM_OP_CIPHER)
    );
    assert_eq!(VIRTIO_CRYPTO_OP_DECRYPT, 2);

    let data_wire = data_req.encode();
    assert_eq!(data_wire.len(), 72);
    assert_eq!(
        u32::from_le_bytes([data_wire[0], data_wire[1], data_wire[2], data_wire[3]]),
        VIRTIO_CRYPTO_CIPHER_DECRYPT
    );
    assert_eq!(
        u32::from_le_bytes([data_wire[4], data_wire[5], data_wire[6], data_wire[7]]),
        VIRTIO_CRYPTO_CIPHER_AES_CTR
    );
    assert_eq!(
        u64::from_le_bytes([
            data_wire[8],
            data_wire[9],
            data_wire[10],
            data_wire[11],
            data_wire[12],
            data_wire[13],
            data_wire[14],
            data_wire[15],
        ]),
        0xDEAD_BEEF_1234_5678
    );
    assert_eq!(
        u32::from_le_bytes([data_wire[24], data_wire[25], data_wire[26], data_wire[27]]),
        16
    );
    assert_eq!(
        u32::from_le_bytes([data_wire[28], data_wire[29], data_wire[30], data_wire[31]]),
        64
    );
    assert_eq!(
        u32::from_le_bytes([data_wire[32], data_wire[33], data_wire[34], data_wire[35]]),
        64
    );
    assert_eq!(
        u32::from_le_bytes([data_wire[64], data_wire[65], data_wire[66], data_wire[67]]),
        VIRTIO_CRYPTO_SYM_OP_CIPHER
    );
    assert_eq!(VirtioCryptoOpDataReq::decode(&data_wire), Some(data_req));
    assert_eq!(VirtioCryptoOpDataReq::decode(&data_wire[..71]), None);
    assert_eq!(VirtioCryptoOpHeader::decode(&data_wire[..23]), None);

    let hash_req = VirtioCryptoOpDataReq::hash_data(VIRTIO_CRYPTO_HASH_SHA256, 0, 128, 32);
    let hash_wire = hash_req.encode();
    assert_eq!(VirtioCryptoOpDataReq::decode(&hash_wire), Some(hash_req));

    let ok_inhdr = VirtioCryptoInhdr {
        status: VIRTIO_CRYPTO_OK,
    };
    assert!(ok_inhdr.is_ok());
    assert_eq!(VirtioCryptoInhdr::decode(&ok_inhdr.encode()), Some(ok_inhdr));
    assert_eq!(VirtioCryptoInhdr::decode(&[]), None);

    let sl = SeqLock::new(VirtioCryptoTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut snap = sl.read();
    assert_eq!(snap.vtd_domain_id, VIRTIO_CRYPTO_VTD_DOMAIN_ID);
    assert_eq!(snap.vtd_domain_id, 19);
    assert_eq!(snap.hw_ready, 0);
    assert_eq!(snap.sessions_created, 0);
    assert_eq!(snap.data_ops, 0);
    assert_eq!(snap.bytes_processed, 0);
    assert_eq!(snap.errors, 0);

    snap.hw_ready = 1;
    snap.max_dataqueues = 1;
    snap.services_mask = VIRTIO_CRYPTO_SVC_CIPHER_MASK | VIRTIO_CRYPTO_SVC_HASH_MASK;
    snap.sessions_created = 2;
    snap.data_ops = 6;
    snap.bytes_processed = 384;
    snap.errors = 0;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), snap);
}
