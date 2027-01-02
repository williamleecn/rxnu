#![forbid(unsafe_code)]

use rxnu_hfsplus::journal_replay_engine_spec::*;

fn make_jib(flags: u32, size: u64) -> JournalInfoBlockWire {
    JournalInfoBlockWire {
        flags,
        device_signature: [0u32; 8],
        offset: 0,
        size,
    }
}

fn write_journal_hdr(buf: &mut [u8], is_le: bool, hdr: HfsJournalHeaderWire) {
    let enc = if is_le { hdr.encode_le() } else { hdr.encode_be() };
    buf[..HFS_JOURNAL_HEADER_WIRE_SIZE].copy_from_slice(&enc);
}

#[test]
fn test_block_list_header_signed_roundtrip_and_tamper() {
    let blhdr = BlockListHeaderWire {
        max_blocks: 8,
        num_blocks: 2,
        bytes_used: 512 + 1024,
        checksum: 0,
        flags: 0,
        binfo: vec![
            BlockInfoWire { bnum: 1, bsize: 512, next: 0 },
            BlockInfoWire { bnum: 3, bsize: 512, next: 0 },
        ],
    };
    let raw = blhdr.encode_signed(true, 512).expect("encode");
    let dec = BlockListHeaderWire::decode_verified(&raw, true).expect("verify");
    assert_eq!(dec.binfo, blhdr.binfo);

    let mut tampered = raw.clone();
    tampered[20] ^= 0x55;
    assert!(matches!(
        BlockListHeaderWire::decode_verified(&tampered, true),
        Err(JournalReplayError::BlockListChecksumMismatch { .. })
    ));
}

#[test]
fn test_ring_read_wrap_around() {
    // Ring header 0..16, data region 16..32 (16 bytes)
    let mut journal = vec![0u8; 32];
    for i in 16..32 {
        journal[i] = i as u8;
    }
    let (data, next) = ring_read(&journal, 16, 32, 28, 8).expect("wrap read");
    assert_eq!(data, vec![28, 29, 30, 31, 16, 17, 18, 19]);
    assert_eq!(next, 20);
}

#[test]
fn test_atomic_replay_wrap_around_le_journal() {
    let jhdr_size = 512u64;
    let ring_size = 512 + 2048; // 4 slots of 512B
    let mut journal = vec![0u8; ring_size];

    // Write transaction starting at offset 512 + 1536 (wraps around to offset 512 for payload).
    let blhdr = BlockListHeaderWire {
        max_blocks: 4,
        num_blocks: 1,
        bytes_used: 1024,
        checksum: 0,
        flags: 0,
        binfo: vec![BlockInfoWire { bnum: 2, bsize: 512, next: 0 }],
    };
    let blhdr_bytes = blhdr.encode_signed(true, 512).expect("blhdr");
    journal[2048..2560].copy_from_slice(&blhdr_bytes);
    let payload = [0xABu8; 512];
    journal[512..1024].copy_from_slice(&payload);

    let hdr = HfsJournalHeaderWire {
        magic: JOURNAL_HEADER_MAGIC,
        endian: JOURNAL_ENDIAN_MAGIC,
        start: 2048,
        end: 1024,
        size: ring_size as u64,
        blhdr_size: 512,
        checksum: 0,
        jhdr_size: jhdr_size as u32,
        sequence_num: 1,
    };
    write_journal_hdr(&mut journal, true, hdr);

    let jib = make_jib(JOURNAL_INFO_IN_FS, ring_size as u64);
    let mut vol = vec![0u8; 4096];
    let summary = replay_journal_atomic(&jib, &mut journal, &mut vol, 512).expect("replay ok");
    assert_eq!(summary.transactions_replayed, 1);
    assert_eq!(summary.blocks_written, 1);
    assert_eq!(summary.new_start, 1024);
    assert!(summary.is_little_endian);
    assert_eq!(&vol[1024..1536], &payload);

    let (_, updated_hdr) = HfsJournalHeaderWire::decode_auto(&journal[..HFS_JOURNAL_HEADER_WIRE_SIZE]).unwrap();
    assert_eq!(updated_hdr.start, updated_hdr.end);
}

#[test]
fn test_torn_transaction_rolls_back_without_partial_write() {
    let ring_size = 512 + 2048;
    let mut journal = vec![0u8; ring_size];

    // Valid transaction #1 at offset 512..1536
    let tx1_hdr = BlockListHeaderWire {
        max_blocks: 4,
        num_blocks: 1,
        bytes_used: 1024,
        checksum: 0,
        flags: 0,
        binfo: vec![BlockInfoWire { bnum: 0, bsize: 512, next: 0 }],
    }
    .encode_signed(false, 512)
    .expect("tx1");
    journal[512..1024].copy_from_slice(&tx1_hdr);
    journal[1024..1536].fill(0xCC);

    // Corrupt transaction #2 header at offset 1536..2048
    journal[1536..2048].fill(0xEE);

    let hdr = HfsJournalHeaderWire {
        magic: JOURNAL_HEADER_MAGIC,
        endian: JOURNAL_ENDIAN_MAGIC,
        start: 512,
        end: 2048,
        size: ring_size as u64,
        blhdr_size: 512,
        checksum: 0,
        jhdr_size: 512,
        sequence_num: 2,
    };
    write_journal_hdr(&mut journal, false, hdr);

    let jib = make_jib(JOURNAL_INFO_IN_FS, ring_size as u64);
    let mut vol = vec![0x11u8; 2048];
    let res = replay_journal_atomic(&jib, &mut journal, &mut vol, 512);
    assert!(matches!(
        res,
        Err(JournalReplayError::BlockListChecksumMismatch { .. })
    ));
    // Verify ZERO partial writes from tx1
    assert!(vol.iter().all(|&b| b == 0x11));
    let (_, after_hdr) = HfsJournalHeaderWire::decode_auto(&journal[..HFS_JOURNAL_HEADER_WIRE_SIZE]).unwrap();
    assert_eq!(after_hdr.start, 512);
}

#[test]
fn test_replay_rejects_need_init_and_other_dev_flags() {
    let mut journal = vec![0u8; 1024];
    let mut vol = vec![0u8; 1024];
    assert_eq!(
        replay_journal_atomic(&make_jib(JOURNAL_INFO_NEED_INIT, 1024), &mut journal, &mut vol, 512),
        Err(JournalReplayError::JournalNeedsInit)
    );
    assert_eq!(
        replay_journal_atomic(&make_jib(JOURNAL_INFO_OTHER_DEV, 1024), &mut journal, &mut vol, 512),
        Err(JournalReplayError::JournalOnOtherDevice)
    );
}
