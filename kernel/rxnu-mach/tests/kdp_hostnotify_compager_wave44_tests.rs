#![forbid(unsafe_code)]

use rxnu_mach::kdp_hostnotify_compager_darwin25::*;

#[test]
fn kdp_hdr_roundtrip_and_bounds() {
    let hdr = KdpPktHdr::new(KdpReq::WriteMsr64, true, 0xAB, 64, 0xDEAD_BEEF);
    let encoded = hdr.encode();
    let mut buf = vec![0u8; 64];
    buf[..KDP_HDR_SIZE].copy_from_slice(&encoded);
    assert_eq!(KdpPktHdr::decode(&buf).expect("valid hdr"), hdr);
    assert_eq!(KdpPktHdr::decode(&encoded[..4]), Err(KdpCodecError::Truncated));

    let mut bad_len = encoded;
    bad_len[2..4].copy_from_slice(&((MAX_KDP_PKT_SIZE + 1) as u16).to_le_bytes());
    assert_eq!(KdpPktHdr::decode(&bad_len), Err(KdpCodecError::BadLength));

    assert_eq!(KdpReq::Connect as u8, 0);
    assert_eq!(KdpReq::KernelVersion as u8, 24);
    assert_eq!(KdpReq::WriteMsr64 as u8, 30);
    assert_eq!(KdpReq::InvalidRequest as u8, 32);
}

#[test]
fn kdp_rw_mem64_codec_and_limits() {
    let req = encode_readmem64_req(7, 0x1234, 0xFFFF_8000_0010_0000, 128).unwrap();
    let (hdr, addr, nbytes) = decode_readmem64_req(&req).unwrap();
    assert_eq!((hdr.seq, hdr.key, addr, nbytes), (7, 0x1234, 0xFFFF_8000_0010_0000, 128));
    assert_eq!(encode_readmem64_req(8, 0x1234, 0, (MAX_KDP_DATA_SIZE + 1) as u32), Err(KdpCodecError::DataTooLarge));

    let payload = vec![0x5Au8; 64];
    let reply = encode_readmem64_reply(7, 0x1234, KdpError::NoError, &payload).unwrap();
    let (rhdr, err, rdata) = decode_readmem64_reply(&reply).unwrap();
    assert!(rhdr.is_reply);
    assert_eq!((err, rdata), (KdpError::NoError, payload));

    let wreq = encode_writemem64_req(9, 0x1234, 0x4000, b"rxnu-kdp").unwrap();
    let (whdr, waddr, wdata) = decode_writemem64_req(&wreq).unwrap();
    assert_eq!((whdr.seq, waddr, wdata.as_slice()), (9, 0x4000, b"rxnu-kdp".as_slice()));
}

#[test]
fn kdp_session_fsm_transitions() {
    let mut fsm = KdpSessionState::new();
    let hdr0 = KdpPktHdr::new(KdpReq::Version, false, 1, KDP_HDR_SIZE as u16, 0xAA);
    assert_eq!(fsm.validate_request(&hdr0), Err(KdpCodecError::NotConnected));
    assert_eq!(fsm.connect(0xAA, 41140, 41145, 0), KdpError::NoError);
    assert_eq!(fsm.connect(0xBB, 41140, 41145, 0), KdpError::AlreadyConnected);
    assert_eq!(fsm.expected_seq(), 1);
    let bad_key = KdpPktHdr::new(KdpReq::Version, false, 1, KDP_HDR_SIZE as u16, 0xBB);
    assert_eq!(fsm.validate_request(&bad_key), Err(KdpCodecError::SessionKeyMismatch));
    let bad_seq = KdpPktHdr::new(KdpReq::Version, false, 5, KDP_HDR_SIZE as u16, 0xAA);
    assert_eq!(fsm.validate_request(&bad_seq), Err(KdpCodecError::BadSequence));
    assert!(fsm.validate_request(&hdr0).is_ok());
    assert_eq!(fsm.expected_seq(), 2);
    for _ in 0..KDP_REXMIT_TRIES { assert!(fsm.record_rexmit()); }
    assert!(!fsm.record_rexmit());
    assert_eq!(fsm.reattach(0xAA, 41141), KdpError::NoError);
    assert_eq!(fsm.disconnect(0xAA), KdpError::NoError);
    assert!(!fsm.is_connected());
}

#[test]
fn kdp_core_headers_and_config() {
    let ch = CoreHdr { opcode: KDP_DATA, block_or_code: 42 };
    assert_eq!(CoreHdr::decode(&ch.encode()), Some(ch));
    let mut cfg = KernCoredumpCallbackConfig::new("kernel.core".into(), KernDumpType::Disk, true);
    cfg.add_segment(MachOCoreSegmentHeader {
        vmaddr: 0xFFFF_8000_0000_0000, vmsize: 0x10000, fileoff: 0x1000, filesize: 0x4000, initprot: 5, maxprot: 7,
    });
    assert_eq!(cfg.total_filesize(), 0x4000);
    let seg_tbl = cfg.build_segment_table();
    assert_eq!(seg_tbl.len(), 44);
    assert_eq!(u32::from_le_bytes([seg_tbl[0], seg_tbl[1], seg_tbl[2], seg_tbl[3]]), 1);
    let zchunk = ZlibChunkHeader::new(4096, 1024, 0xCAFE_BABE).encode();
    assert_eq!(u32::from_le_bytes([zchunk[0], zchunk[1], zchunk[2], zchunk[3]]), ZLIB_CHUNK_MAGIC);
}

#[test]
fn kdp_dyld_uuid_table_crud() {
    let mut tbl = KdpDyldImageTable::new();
    let uuid = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    tbl.register_image(KdpDyldImageInfo { load_address: 0x1000_0000, uuid, path: "/usr/lib/dyld".into(), mod_date: 1_700_000_000 });
    assert_eq!(tbl.len(), 1);
    assert_eq!(tbl.find_by_uuid(&uuid).unwrap().path, "/usr/lib/dyld");
    assert_eq!(tbl.find_by_address(0x1000_0000).unwrap().uuid, uuid);
    assert!(tbl.unregister_by_address(0x1000_0000));
    assert!(tbl.is_empty());
}

#[test]
fn host_notify_fanout_and_reboot_flags() {
    let opts = HostRebootOptions(HOST_REBOOT_HALT | HOST_REBOOT_UPSDELAY);
    assert!(opts.is_halt() && opts.is_ups_delay() && !opts.is_debugger() && opts.is_valid());
    assert!(!HostRebootOptions(0x2000).is_valid());
    let table = HostNotifyTable::new();
    assert_eq!(table.register(10, 99), Err(HostNotifyError::InvalidNotifyType));
    table.register(10, HOST_NOTIFY_CALENDAR_CHANGE).unwrap();
    table.register(20, HOST_NOTIFY_CALENDAR_CHANGE).unwrap();
    table.register(20, HOST_NOTIFY_CALENDAR_CHANGE).unwrap();
    table.register(30, HOST_NOTIFY_CALENDAR_SET).unwrap();
    assert_eq!(table.subscriber_count(HOST_NOTIFY_CALENDAR_CHANGE), 2);
    let events = table.fan_out_event(HOST_NOTIFY_CALENDAR_CHANGE, 999).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!((events[0].1.reply_id, events[1].1.timestamp_ns), (HOST_CALENDAR_CHANGED_REPLYID, 999));
    assert!(table.unregister(10, HOST_NOTIFY_CALENDAR_CHANGE));
    assert_eq!(table.subscriber_count(HOST_NOTIFY_CALENDAR_CHANGE), 1);
}

#[test]
fn compressor_pager_put_get_keep_and_cow_transfer() {
    let (src, dst) = (VmCompressorPager::new(1), VmCompressorPager::new(2));
    let (prev, delta) = src.compressor_pager_put(0x1000, vec![1, 2, 3, 4], C_PAGE_UNMODIFIED);
    assert!(prev.is_none() && delta == 1 && src.vm_compressor_pager_get_count() == 1);
    let (keep_data, keep_delta) = src.compressor_pager_get(0x1000, C_KEEP).unwrap();
    assert_eq!((keep_data, keep_delta, src.vm_compressor_pager_get_count()), (vec![1, 2, 3, 4], 0, 1));
    assert_eq!(VmCompressorPager::compressor_pager_transfer(&src, &dst, 0x1000, 0x2000).unwrap(), (-1, 1));
    assert_eq!((src.vm_compressor_pager_get_count(), dst.vm_compressor_pager_get_count()), (0, 1));
    let (popped, pop_delta) = dst.compressor_pager_get(0x2000, 0).unwrap();
    assert_eq!((popped, pop_delta, dst.vm_compressor_pager_get_count()), (vec![1, 2, 3, 4], -1, 0));
    assert_eq!(dst.compressor_pager_get(0x2000, 0), Err(CompressorPagerError::SlotNotFound));
}
