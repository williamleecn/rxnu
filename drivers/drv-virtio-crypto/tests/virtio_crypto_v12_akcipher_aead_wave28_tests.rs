#![forbid(unsafe_code)]

use drv_virtio_crypto::*;

#[test]
fn virtio_crypto_v12_features_services_and_status() {
    assert_eq!(VIRTIO_ID_CRYPTO, 20);
    assert_eq!(VIRTIO_CRYPTO_F_REVISION_1, 1 << 0);
    assert_eq!(VIRTIO_CRYPTO_F_CIPHER_STATELESS_MODE, 1 << 1);
    assert_eq!(VIRTIO_CRYPTO_F_HASH_STATELESS_MODE, 1 << 2);
    assert_eq!(VIRTIO_CRYPTO_F_MAC_STATELESS_MODE, 1 << 3);
    assert_eq!(VIRTIO_CRYPTO_F_AEAD_STATELESS_MODE, 1 << 4);
    assert_eq!(VIRTIO_CRYPTO_F_AKCIPHER_STATELESS_MODE, 1 << 5);

    assert_eq!(VIRTIO_CRYPTO_SERVICE_CIPHER, 0);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_HASH, 1);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_MAC, 2);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_AEAD, 3);
    assert_eq!(VIRTIO_CRYPTO_SERVICE_AKCIPHER, 4);
    assert_eq!(VIRTIO_CRYPTO_SVC_AKCIPHER_MASK, 1 << 4);

    assert_eq!(VIRTIO_CRYPTO_OK, 0);
    assert_eq!(VIRTIO_CRYPTO_ERR, 1);
    assert_eq!(VIRTIO_CRYPTO_BADMSG, 2);
    assert_eq!(VIRTIO_CRYPTO_NOTSUPP, 3);
    assert_eq!(VIRTIO_CRYPTO_INVSESS, 4);
    assert_eq!(VIRTIO_CRYPTO_NOSPC, 5);
    assert_eq!(VIRTIO_CRYPTO_KEY_REJECTED, 6);
}

#[test]
fn virtio_crypto_v12_akcipher_algos_modes_and_opcodes() {
    assert_eq!(VIRTIO_CRYPTO_NO_AKCIPHER, 0);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_RSA, 1);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_ECDSA, 2);
    assert_eq!(VIRTIO_CRYPTO_RSA_RAW_PADDING, 0);
    assert_eq!(VIRTIO_CRYPTO_RSA_PKCS1_PADDING, 1);
    assert_eq!(VIRTIO_CRYPTO_RSA_SHA256, 6);

    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_ENCRYPT, 0x0400);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_DECRYPT, 0x0401);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_SIGN, 0x0402);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_VERIFY, 0x0403);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_CREATE_SESSION, 0x0404);
    assert_eq!(VIRTIO_CRYPTO_AKCIPHER_DESTROY_SESSION, 0x0405);
    assert_eq!(virtio_crypto_opcode(VIRTIO_CRYPTO_SERVICE_AKCIPHER, 4), 0x0404);
}

#[test]
fn virtio_crypto_ctrl_header_wire_72_bytes_roundtrip() {
    let req = VirtioCryptoCtrlHeaderWire::akcipher_create_session(
        VIRTIO_CRYPTO_AKCIPHER_RSA,
        1,
        256,
        VIRTIO_CRYPTO_RSA_PKCS1_PADDING,
        VIRTIO_CRYPTO_RSA_SHA256,
        0,
    );
    let raw = req.encode();
    assert_eq!(raw.len(), 72);
    assert_eq!(&raw[0..4], &VIRTIO_CRYPTO_AKCIPHER_CREATE_SESSION.to_le_bytes());
    assert_eq!(&raw[4..8], &VIRTIO_CRYPTO_AKCIPHER_RSA.to_le_bytes());
    assert_eq!(VirtioCryptoCtrlHeaderWire::decode(&raw), Some(req));
    assert_eq!(VirtioCryptoCtrlHeaderWire::decode(&raw[..71]), None);

    let destroy = VirtioCryptoCtrlHeaderWire::akcipher_destroy_session(0xDEAD_BEEF_CAFE_BABEu64);
    let draw = destroy.encode();
    assert_eq!(VirtioCryptoCtrlHeaderWire::decode(&draw), Some(destroy));
}

#[test]
fn virtio_crypto_op_header_wire_24_bytes_roundtrip() {
    let hdr = VirtioCryptoOpHeaderWire::new(
        VIRTIO_CRYPTO_AKCIPHER_SIGN,
        VIRTIO_CRYPTO_AKCIPHER_RSA,
        0x1122_3344_5566_7788u64,
        0,
        0,
    );
    let raw = hdr.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(&raw[0..4], &VIRTIO_CRYPTO_AKCIPHER_SIGN.to_le_bytes());
    assert_eq!(&raw[8..16], &0x1122_3344_5566_7788u64.to_le_bytes());
    assert_eq!(VirtioCryptoOpHeaderWire::decode(&raw), Some(hdr));
    assert_eq!(VirtioCryptoOpHeaderWire::decode(&raw[..23]), None);
    assert_eq!(hdr.to_header().encode(), raw);
}
