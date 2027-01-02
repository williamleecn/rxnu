#![forbid(unsafe_code)]

use rxnu_bsd::openbsm_oncrpc_nfsv3_darwin25::*;

#[test]
fn openbsm_constants_and_auditon_commands_match_xnu() {
    assert_eq!(AUDIT_RECORD_MAGIC, 0x828a_0f1b);
    assert_eq!(AUT_TRAILER, 0x13);
    assert_eq!(AUT_HEADER32, 0x14);
    assert_eq!(AUT_PATH, 0x23);
    assert_eq!(AUT_SUBJECT32, 0x24);
    assert_eq!(AUT_RETURN32, 0x27);
    assert_eq!(AUT_TEXT, 0x28);
    assert_eq!(AUT_ARG32, 0x2d);
    assert_eq!(AUT_ARG64, 0x71);
    assert_eq!(AUT_RETURN64, 0x72);
    assert_eq!(AUT_ATTR64, 0x73);
    assert_eq!(AUT_HEADER64, 0x74);
    assert_eq!(AUT_SUBJECT64, 0x75);
    assert_eq!(AUT_TRAILER_MAGIC, 0xb105);

    assert_eq!(A_GETPOLICY, 33);
    assert_eq!(A_SENDTRIGGER, 31);
    assert_eq!(A_GETEXPAFTER, 43);
    assert_eq!(A_SETEXPAFTER, 44);
    assert!(aue_is_a_kevent(AUE_EXECVE));
    assert!(aue_is_a_kevent(AUE_OPEN_RW));
    assert!(!aue_is_a_kevent(AUE_NULL));
}

#[test]
fn openbsm_record64_full_round_trip() {
    let rec = BsmRecord64 {
        version: AUDIT_HEADER_VERSION_OPENBSM,
        event_type: AUE_OPEN_RW,
        event_modifier: 0,
        seconds: 1_767_300_000,
        msec: 250,
        tokens: vec![
            BsmToken::Subject64 {
                auid: 501,
                euid: 501,
                egid: 20,
                ruid: 501,
                rgid: 20,
                pid: 4242,
                asid: 1001,
                tid_port: 0x0001_0002_0003_0004,
                tid_machine: 0x7f00_0001,
            },
            BsmToken::Path(String::from("/etc/hosts")),
            BsmToken::Arg64 {
                arg_num: 1,
                value: 0x0202,
                desc: String::from("oflag"),
            },
            BsmToken::Return64 {
                status: 0,
                value: 3,
            },
        ],
    };

    let bytes = rec.encode().unwrap();
    assert_eq!(bytes[0], AUT_HEADER64);
    let len_hdr = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    assert_eq!(len_hdr, bytes.len());
    assert_eq!(bytes[bytes.len() - 7], AUT_TRAILER);
    assert_eq!(
        u16::from_be_bytes([bytes[bytes.len() - 6], bytes[bytes.len() - 5]]),
        AUT_TRAILER_MAGIC
    );
    assert_eq!(BsmRecord64::decode(&bytes), Ok(rec));
}

#[test]
fn openbsm_record64_rejects_corrupt_trailer() {
    let rec = BsmRecord64 {
        version: AUDIT_HEADER_VERSION_OPENBSM,
        event_type: AUE_EXIT,
        event_modifier: 0,
        seconds: 10,
        msec: 1,
        tokens: vec![BsmToken::Text(String::from("ok"))],
    };
    let mut bytes = rec.encode().unwrap();
    let n = bytes.len();
    bytes[n - 5] ^= 0x01; // corrupt AUT_TRAILER_MAGIC
    assert_eq!(BsmRecord64::decode(&bytes), Err(EINVAL));
}

#[test]
fn oncrpc_v2_auth_unix_call_and_tcp_record_marking() {
    let auth = RpcAuthUnix {
        stamp: 42,
        machine_name: String::from("rxnu-host"),
        uid: 501,
        gid: 20,
        gids: vec![20, 80, 12],
    };
    let call = encode_rpc_call_unix(0x1234_5678, NFS_PROG, NFS_VER3, NFSPROC3_LOOKUP, &auth).unwrap();
    let frame = encode_rpc_tcp_record(&call, true).unwrap();
    let (last, payload) = decode_rpc_tcp_record(&frame).unwrap();
    assert!(last);
    assert_eq!(payload, call.as_slice());

    let mut dec = XdrDecoder::new(payload);
    assert_eq!(dec.get_u32(), Ok(0x1234_5678));
    assert_eq!(dec.get_u32(), Ok(RPC_CALL));
    assert_eq!(dec.get_u32(), Ok(RPC_VER2));
    assert_eq!(dec.get_u32(), Ok(NFS_PROG));
    assert_eq!(dec.get_u32(), Ok(NFS_VER3));
    assert_eq!(dec.get_u32(), Ok(NFSPROC3_LOOKUP));
    assert_eq!(dec.get_u32(), Ok(RPCAUTH_UNIX));
    let cred = dec.get_opaque(RPCAUTH_MAXSIZ).unwrap();
    assert_eq!(RpcAuthUnix::decode(&cred), Ok(auth));
    assert_eq!(dec.get_u32(), Ok(RPCAUTH_NULL));
    assert_eq!(dec.get_opaque(RPCAUTH_MAXSIZ), Ok(Vec::new()));
}

#[test]
fn oncrpc_v2_reply_accepted_encoding() {
    let reply = encode_rpc_reply_accepted(0xdead_beef, RPC_SUCCESS);
    let mut dec = XdrDecoder::new(&reply);
    assert_eq!(dec.get_u32(), Ok(0xdead_beef));
    assert_eq!(dec.get_u32(), Ok(RPC_REPLY));
    assert_eq!(dec.get_u32(), Ok(RPC_MSGACCEPTED));
    assert_eq!(dec.get_u32(), Ok(RPCAUTH_NULL));
    assert_eq!(dec.get_u32(), Ok(0));
    assert_eq!(dec.get_u32(), Ok(RPC_SUCCESS));
    assert_eq!(dec.remaining(), 0);
}

#[test]
fn nfsv3_constants_and_fh3_xdr_round_trip() {
    assert_eq!(NFS_PORT, 2049);
    assert_eq!(NFS_PROG, 100003);
    assert_eq!(NFS_VER3, 3);
    assert_eq!(NFS_VER4, 4);
    assert_eq!(NFS_OK, 0);
    assert_eq!(NFSERR_BAD_COOKIE, 10003);
    assert_eq!(NFSERR_JUKEBOX, 10008);
    assert_eq!(NFSPROC3_NULL, 0);
    assert_eq!(NFSPROC3_COMMIT, 21);
    assert_eq!(NFNON, 0);
    assert_eq!(NFNAMEDATTR, 9);

    let fh = NfsFh3::new(vec![1, 2, 3, 4, 5]).unwrap();
    let mut enc = XdrEncoder::new();
    fh.encode_xdr(&mut enc).unwrap();
    let wire = enc.into_bytes();
    assert_eq!(wire.len(), 4 + 8); // 4B length + 5B padded to 8B

    let mut dec = XdrDecoder::new(&wire);
    assert_eq!(NfsFh3::decode_xdr(&mut dec), Ok(fh));
    assert_eq!(NfsFh3::new(vec![0u8; NFSX_V3FHMAX + 1]), Err(EINVAL));
}

#[test]
fn nfsv3_fattr3_84_byte_xdr_round_trip() {
    let attr = Fattr3 {
        ftype: NFREG,
        mode: 0o644,
        nlink: 2,
        uid: 501,
        gid: 20,
        size: 65536,
        used: 69632,
        rdev_major: 0,
        rdev_minor: 0,
        fsid: 0x0102_0304_0506_0708,
        fileid: 99999,
        atime_sec: 1_700_000_001,
        atime_nsec: 100,
        mtime_sec: 1_700_000_002,
        mtime_nsec: 200,
        ctime_sec: 1_700_000_003,
        ctime_nsec: 300,
    };
    let mut enc = XdrEncoder::new();
    attr.encode_xdr(&mut enc);
    let wire = enc.into_bytes();
    assert_eq!(wire.len(), NFSX_V3FATTR);
    assert_eq!(wire.len(), 84);

    let mut dec = XdrDecoder::new(&wire);
    assert_eq!(Fattr3::decode_xdr(&mut dec), Ok(attr));
    assert_eq!(dec.remaining(), 0);
}
