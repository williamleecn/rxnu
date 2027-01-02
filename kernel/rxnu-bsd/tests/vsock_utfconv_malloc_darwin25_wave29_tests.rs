#![forbid(unsafe_code)]

use rxnu_bsd::vsock_utfconv_malloc_darwin25::*;

#[test]
fn vsock_constants_and_ioctl_match_xnu_darwin25() {
    assert_eq!(AF_VSOCK, 40);
    assert_eq!(PF_VSOCK, AF_VSOCK);
    assert_eq!(VMADDR_CID_ANY, u32::MAX);
    assert_eq!(VMADDR_CID_HYPERVISOR, 0);
    assert_eq!(VMADDR_CID_RESERVED, 1);
    assert_eq!(VMADDR_CID_HOST, 2);
    assert_eq!(VMADDR_PORT_ANY, u32::MAX);
    assert_eq!(IOCTL_VM_SOCKETS_GET_LOCAL_CID, 0x4004_73D1);
}

#[test]
fn sockaddr_vm_12_and_16_wire_roundtrip() {
    let addr = SockaddrVmWire::new(VMADDR_CID_HOST, 12345);
    assert_eq!(addr.svm_len, 12);
    assert_eq!(addr.svm_family, AF_VSOCK);
    assert_eq!(addr.svm_reserved1, 0);

    let raw12 = addr.encode_12();
    assert_eq!(raw12.len(), SOCKADDR_VM_DARWIN_SIZE);
    assert_eq!(SockaddrVmWire::decode_12(&raw12), addr);

    let mut raw16 = addr.encode_le();
    assert_eq!(raw16.len(), SOCKADDR_VM_WIRE_SIZE);
    assert_eq!(&raw16[12..16], &[0, 0, 0, 0]);
    assert_eq!(SockaddrVmWire::decode_le(&raw16), Some(addr));

    // Non-zero trailing pad bytes must be rejected by strict 16-byte decoder.
    raw16[15] = 0xAA;
    assert_eq!(SockaddrVmWire::decode_le(&raw16), None);
}

#[test]
fn utfconv_flags_match_xnu_darwin25() {
    assert_eq!(UTF_REVERSE_ENDIAN, 0x0001);
    assert_eq!(UTF_NO_NULL_TERM, 0x0002);
    assert_eq!(UTF_DECOMPOSED, 0x0004);
    assert_eq!(UTF_PRECOMPOSED, 0x0008);
    assert_eq!(UTF_ESCAPE_ILLEGAL, 0x0010);
    assert_eq!(UTF_SFM_CONVERSIONS, 0x0020);
    assert_ne!(UTF_BIG_ENDIAN, UTF_LITTLE_ENDIAN);
}

#[test]
fn utfconv_sfm_encode_decode_roundtrip() {
    // All NTFS-illegal printable chars map to F020..F027; trailing space/dot to F028/F029.
    assert_eq!(ucs_to_sfm(b'"' as u16, false), 0xF020);
    assert_eq!(ucs_to_sfm(b'*' as u16, false), 0xF021);
    assert_eq!(ucs_to_sfm(b':' as u16, false), 0xF022);
    assert_eq!(ucs_to_sfm(b'<' as u16, false), 0xF023);
    assert_eq!(ucs_to_sfm(b'>' as u16, false), 0xF024);
    assert_eq!(ucs_to_sfm(b'?' as u16, false), 0xF025);
    assert_eq!(ucs_to_sfm(b'\\' as u16, false), 0xF026);
    assert_eq!(ucs_to_sfm(b'|' as u16, false), 0xF027);
    assert_eq!(ucs_to_sfm(b' ' as u16, false), b' ' as u16);
    assert_eq!(ucs_to_sfm(b' ' as u16, true), 0xF028);
    assert_eq!(ucs_to_sfm(b'.' as u16, false), b'.' as u16);
    assert_eq!(ucs_to_sfm(b'.' as u16, true), 0xF029);

    // Control characters 0x01..=0x1F -> 0xF001..=0xF01F.
    for c in 0x01u16..=0x1F {
        let sfm = ucs_to_sfm(c, false);
        assert_eq!(sfm, 0xF000 | c);
        assert_eq!(sfm_to_ucs(sfm), c);
    }

    // Filename roundtrip (colon represents POSIX '/' in macOS HFS+/SMB).
    let name = "a\"b*c:d<e>f?g\\h|i.";
    let encoded = sfm_encode_filename(name);
    assert_ne!(encoded, name);
    assert!(encoded.ends_with('\u{F029}'));
    assert_eq!(sfm_decode_filename(&encoded), name);

    let trailing_space = "notes ";
    let enc_sp = sfm_encode_filename(trailing_space);
    assert!(enc_sp.ends_with('\u{F028}'));
    assert_eq!(sfm_decode_filename(&enc_sp), trailing_space);
}

#[test]
fn utf8_to_utf16_len_estimates_bmp_and_astral() {
    assert_eq!(utf8_to_utf16_len(""), 0);
    assert_eq!(utf8_to_utf16_len("hello"), 5);
    assert_eq!(utf8_to_utf16_len("café"), 4);
    // U+1F600 requires a surrogate pair (2 UTF-16 code units).
    assert_eq!(utf8_to_utf16_len("a😀b"), 4);
}

#[test]
fn malloc_flags_and_types_match_xnu_darwin25() {
    assert_eq!(M_WAITOK, 0x0000);
    assert_eq!(M_NOWAIT, 0x0001);
    assert_eq!(M_ZERO, 0x0004);
    assert_eq!(M_NULL, 0x0008);

    let expected: &[(u32, &str)] = &[
        (M_PCB, "M_PCB"),
        (M_RTABLE, "M_RTABLE"),
        (M_IFADDR, "M_IFADDR"),
        (M_SONAME, "M_SONAME"),
        (M_PGRP, "M_PGRP"),
        (M_FHANDLE, "M_FHANDLE"),
        (M_VNODE, "M_VNODE"),
        (M_CACHE, "M_CACHE"),
        (M_DQUOT, "M_DQUOT"),
        (M_PROC_UUID_POLICY, "M_PROC_UUID_POLICY"),
        (M_SHM, "M_SHM"),
        (M_LOCKF, "M_LOCKF"),
        (M_PROC, "M_PROC"),
        (M_NETADDR, "M_NETADDR"),
        (M_NFSSVC, "M_NFSSVC"),
        (M_NFSD, "M_NFSD"),
        (M_IPMOPTS, "M_IPMOPTS"),
        (M_TTYS, "M_TTYS"),
        (M_OFILETABL, "M_OFILETABL"),
        (M_TEMP, "M_TEMP"),
        (M_SECA, "M_SECA"),
        (M_UDFNODE, "M_UDFNODE"),
        (M_UDFMNT, "M_UDFMNT"),
        (M_KQUEUE, "M_KQUEUE"),
        (M_KAUTH, "M_KAUTH"),
        (M_SBUF, "M_SBUF"),
        (M_SELECT, "M_SELECT"),
        (M_IP6MOPTS, "M_IP6MOPTS"),
        (M_IP6CGA, "M_IP6CGA"),
        (M_NECP, "M_NECP"),
        (M_FD_VN_DATA, "M_FD_VN_DATA"),
        (M_FD_DIRBUF, "M_FD_DIRBUF"),
        (M_EVENTHANDLER, "M_EVENTHANDLER"),
        (M_LLTABLE, "M_LLTABLE"),
        (M_CFIL, "M_CFIL"),
        (M_TRACKER, "M_TRACKER"),
    ];
    for &(tag, name) in expected {
        assert_eq!(malloc_type_name(tag), Some(name));
    }
    assert_eq!(malloc_type_name(0), None);
    assert_eq!(malloc_type_name(130), None);
}

#[test]
fn disklabel_constants_and_dkcksum_match_xnu_darwin25() {
    assert_eq!(DISKMAGIC, 0x8256_4557);
    assert_eq!(MAXPARTITIONS, 8);
    assert_eq!(MAXMAXPARTITIONS, 22);
    assert_eq!(NDDATA, 5);
    assert_eq!(NSPARE, 5);

    assert_eq!(DTYPE_SMD, 1);
    assert_eq!(DTYPE_MSCP, 2);
    assert_eq!(DTYPE_DEC, 3);
    assert_eq!(DTYPE_SCSI, 4);
    assert_eq!(DTYPE_ESDI, 5);
    assert_eq!(DTYPE_ST506, 6);
    assert_eq!(DTYPE_HPIB, 7);
    assert_eq!(DTYPE_HPFL, 8);
    assert_eq!(DTYPE_FLOPPY, 10);

    assert_eq!(FS_UNUSED, 0);
    assert_eq!(FS_SWAP, 1);
    assert_eq!(FS_V6, 2);
    assert_eq!(FS_V7, 3);
    assert_eq!(FS_SYSV, 4);
    assert_eq!(FS_V71K, 5);
    assert_eq!(FS_V8, 6);
    assert_eq!(FS_BSDFFS, 7);
    assert_eq!(FS_MSDOS, 8);
    assert_eq!(FS_BSDLFS, 9);
    assert_eq!(FS_OTHER, 10);
    assert_eq!(FS_HPFS, 11);
    assert_eq!(FS_ISO9660, 12);
    assert_eq!(FS_BOOT, 13);
    assert_eq!(FS_ADOS, 14);
    assert_eq!(FS_HFS, 15);

    assert_eq!(D_REMOVABLE, 0x01);
    assert_eq!(D_ECC, 0x02);
    assert_eq!(D_BADSECT, 0x04);
    assert_eq!(D_RAMDISK, 0x08);
    assert_eq!(D_CHAIN, 0x10);
    assert_eq!(D_SSE, 0x01);

    let words = [0x8256u16, 0x4557, 0x0004, 0x0200];
    let cksum = bsd_dkcksum(&words);
    assert_eq!(cksum, 0x8256 ^ 0x4557 ^ 0x0004 ^ 0x0200);
    // Appending the checksum makes the total XOR zero.
    let with_cksum = [0x8256u16, 0x4557, 0x0004, 0x0200, cksum];
    assert_eq!(bsd_dkcksum(&with_cksum), 0);
}
