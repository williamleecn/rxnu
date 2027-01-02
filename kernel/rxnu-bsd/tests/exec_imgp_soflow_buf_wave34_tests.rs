#![forbid(unsafe_code)]

use rxnu_bsd::exec_imgp_soflow_buf_darwin25::*;

#[test]
fn test_imgpf_constants_and_shebang_parser() {
    assert_eq!(IMG_SHSIZE, 512);
    assert_eq!(IMGPF_NONE, 0);
    assert_eq!(IMGPF_INTERPRET, 0x0000_0001);
    assert_eq!(IMGPF_WAS_64BIT_ADDR, 0x0000_0004);
    assert_eq!(IMGPF_IS_64BIT_ADDR, 0x0000_0008);
    assert_eq!(IMGPF_SPAWN, 0x0000_0010);
    assert_eq!(IMGPF_DISABLE_ASLR, 0x0000_0020);
    assert_eq!(IMGPF_EXEC, 0x0000_0100);
    assert_eq!(IMGPF_ROSETTA, 0x1000_0000);
    assert_eq!(IMGPF_ALT_ROSETTA, 0x2000_0000);
    assert_eq!(IMGPF_NOJOP, 0x8000_0000);

    // Non-shebang binary returns Ok(None).
    assert_eq!(parse_exec_shebang_512(b"\xcf\xfa\xed\xfe"), Ok(None));

    // Simple interpreter with leading/trailing whitespace and CRLF.
    let parsed = parse_exec_shebang_512(b"#!  \t /bin/sh  \r\nexit 0\n")
        .unwrap()
        .unwrap();
    assert_eq!(parsed.interpreter, b"/bin/sh");
    assert_eq!(parsed.arg, None);

    // Interpreter with combined single optional argument string.
    let parsed2 = parse_exec_shebang_512(b"#!/usr/bin/env -S python3 -u   \n")
        .unwrap()
        .unwrap();
    assert_eq!(parsed2.interpreter, b"/usr/bin/env");
    assert_eq!(parsed2.arg, Some(b"-S python3 -u".as_slice()));

    // Empty / whitespace-only -> ENOEXEC.
    assert_eq!(parse_exec_shebang_512(b"#!\n"), Err(ENOEXEC_ERRNO));
    assert_eq!(parse_exec_shebang_512(b"#!   \t  \n"), Err(ENOEXEC_ERRNO));

    // Unterminated >= IMG_SHSIZE line -> ENOEXEC.
    let mut long = vec![b'a'; IMG_SHSIZE + 10];
    long[0] = b'#';
    long[1] = b'!';
    assert_eq!(parse_exec_shebang_512(&long), Err(ENOEXEC_ERRNO));
}

#[test]
fn test_socket_flow_table_accounting_and_eviction() {
    assert_eq!(SOFLOW_HASH_SIZE, 16);
    assert_eq!(SOFLOWF_SO_DELAYED_DEAD, 0x0001);

    let mut tbl = SocketFlowTable::new(2);
    assert!(tbl.is_empty());

    tbl.record(0x1111, 5000, 443, 1200, true, 100);
    tbl.record(0x2222, 5001, 443, 800, false, 200);
    tbl.record(0x1111, 5000, 443, 400, false, 250);
    assert_eq!(tbl.len(), 2);

    let f1 = tbl.get(0x1111).unwrap();
    assert_eq!(f1.tx_packets, 1);
    assert_eq!(f1.tx_bytes, 1200);
    assert_eq!(f1.rx_packets, 1);
    assert_eq!(f1.rx_bytes, 400);

    // Adding a third flow evicts the oldest (0x2222 at t=200).
    tbl.record(0x3333, 5002, 53, 64, true, 300);
    assert_eq!(tbl.len(), 2);
    assert!(tbl.get(0x2222).is_none());
    assert!(tbl.get(0x1111).is_some());
    assert!(tbl.get(0x3333).is_some());

    // Idle eviction drops 0x1111 (idle 100 ticks > 75) while keeping 0x3333 (idle 50 ticks).
    let evicted = tbl.evict_idle(350, 75);
    assert_eq!(evicted, 1);
    assert!(tbl.get(0x1111).is_none());
    assert!(tbl.get(0x3333).is_some());
}

#[test]
fn test_mem_acct_subsystem_transitions() {
    assert_eq!(MEMACCT_PRESOFTLIMIT, 1);
    assert_eq!(MEMACCT_SOFTLIMIT, 2);
    assert_eq!(MEMACCT_HARDLIMIT, 3);

    // hard=1000, soft=50% (500), pre_soft=80% of soft (400).
    let mut acct = MemAcctSubsystemTracker::new(1000, 50);
    assert_eq!(acct.limit_state(), MEMACCT_OK);
    assert_eq!(acct.add(399), MEMACCT_OK);
    assert_eq!(acct.add(1), MEMACCT_PRESOFTLIMIT);
    assert_eq!(acct.add(100), MEMACCT_SOFTLIMIT);
    assert_eq!(acct.add(500), MEMACCT_HARDLIMIT);
    assert_eq!(acct.sub(550), MEMACCT_PRESOFTLIMIT);
    assert_eq!(acct.sub(100), MEMACCT_OK);
}

#[test]
fn test_buf_and_bl_flags() {
    assert_eq!(B_WRITE, 0x0000_0000);
    assert_eq!(B_READ, 0x0000_0001);
    assert_eq!(B_ASYNC, 0x0000_0002);
    assert_eq!(B_NOCACHE, 0x0000_0004);
    assert_eq!(B_DELWRI, 0x0000_0008);
    assert_eq!(B_LOCKED, 0x0000_0010);
    assert_eq!(B_CLUSTER, 0x0000_0040);
    assert_eq!(B_PAGEIO, 0x0000_0080);
    assert_eq!(B_META, 0x0000_0100);
    assert_eq!(B_FUA, 0x0000_0400);
    assert_eq!(B_ENCRYPTED_IO, 0x0000_4000);
    assert_eq!(B_STATICCONTENT, 0x0000_8000);

    assert_eq!(BL_BUSY, 0x0000_0001);
    assert_eq!(BL_WANTED, 0x0000_0002);
    assert_eq!(BL_IOBUF, 0x0000_0004);
    assert_eq!(BL_IOBUF_VDEV, 0x0000_0400);
    assert_eq!(BUF_STALE_THRESHHOLD, 30);
    assert_eq!(BUF_MAX_GC_BATCH_SIZE, 64);
}

#[test]
fn test_bitstring_ops_and_ranges() {
    assert_eq!(bitstr_size(0), 0);
    assert_eq!(bitstr_size(1), 1);
    assert_eq!(bitstr_size(8), 1);
    assert_eq!(bitstr_size(9), 2);

    let mut bits = [0u8; 4]; // 32 bits
    assert_eq!(bit_ffs(&bits, 32), None);
    assert_eq!(bit_ffc(&bits, 32), Some(0));

    bit_set(&mut bits, 5);
    assert!(bit_test(&bits, 5));
    assert_eq!(bit_ffs(&bits, 32), Some(5));

    bit_nset(&mut bits, 10, 14);
    for b in 10..=14 {
        assert!(bit_test(&bits, b));
    }
    assert_eq!(bit_ffs_area(&bits, 32, 5), Some(10));
    assert_eq!(bit_ffs_area(&bits, 32, 6), None);

    bit_nclear(&mut bits, 11, 13);
    assert!(bit_test(&bits, 10));
    assert!(!bit_test(&bits, 11));
    assert!(!bit_test(&bits, 13));
    assert!(bit_test(&bits, 14));
}

#[test]
fn test_bitstring_ffc_area() {
    let mut bits = [0xFFu8; 3]; // 24 bits all set
    assert_eq!(bit_ffc(&bits, 24), None);
    assert_eq!(bit_ffc_area(&bits, 24, 3), None);

    bit_nclear(&mut bits, 6, 9); // 4-bit zero run across byte boundary
    assert_eq!(bit_ffc(&bits, 24), Some(6));
    assert_eq!(bit_ffc_area(&bits, 24, 4), Some(6));
    assert_eq!(bit_ffc_area(&bits, 24, 5), None);
    assert_eq!(bit_ffc_area(&bits, 24, 0), Some(0));
}
