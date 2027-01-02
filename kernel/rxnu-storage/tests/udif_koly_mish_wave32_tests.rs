#![forbid(unsafe_code)]

use rxnu_storage::udif_koly_mish_spec::{
    encode_koly_trailer_512, encode_mish_table, find_chunk_for_sector, parse_koly_trailer,
    parse_mish_table, udif_chunk_type_name, validate_koly_trailer, UdifChunkRunWire,
    UdifKolyTrailer, UdifMishHeader, UDIF_CHUNK_ADC, UDIF_CHUNK_COMMENT, UDIF_CHUNK_IGNORE,
    UDIF_CHUNK_RAW, UDIF_CHUNK_TERM, UDIF_CHUNK_UDBZ_BZIP2, UDIF_CHUNK_UDZO_ZLIB,
    UDIF_CHUNK_ULFO_LZFSE, UDIF_CHUNK_ULMO_LZMA, UDIF_CHUNK_ZERO_FILL, UDIF_FLAG_FLATTENED,
    UDIF_KOLY_SIGNATURE_BE, UDIF_KOLY_SIZE, UDIF_KOLY_VERSION, UDIF_MISH_HEADER_SIZE,
    UDIF_MISH_SIGNATURE_BE, UDIF_MISH_VERSION,
};

fn sample_koly() -> UdifKolyTrailer {
    UdifKolyTrailer {
        signature: UDIF_KOLY_SIGNATURE_BE,
        version: UDIF_KOLY_VERSION,
        header_size: UDIF_KOLY_SIZE as u32,
        flags: UDIF_FLAG_FLATTENED,
        running_data_fork_offset: 0,
        data_fork_offset: 0,
        data_fork_length: 1_048_576,
        rsrc_fork_offset: 0,
        rsrc_fork_length: 0,
        segment_number: 1,
        segment_count: 1,
        segment_id: [0x11; 16],
        xml_offset: 1_048_576,
        xml_length: 4096,
        sector_count: 65_536,
    }
}

#[test]
fn koly_trailer_roundtrip_and_sector_count_offset() {
    let koly = sample_koly();
    assert!(validate_koly_trailer(&koly));
    let wire = encode_koly_trailer_512(&koly);
    assert_eq!(&wire[0..4], b"koly");
    assert_eq!(u64::from_be_bytes(wire[492..500].try_into().unwrap()), 65_536);
    let parsed = parse_koly_trailer(&wire).expect("valid koly trailer must parse");
    assert_eq!(parsed, koly);
}

#[test]
fn koly_rejects_short_bad_sig_version_or_header_size() {
    assert!(parse_koly_trailer(&[0u8; 100]).is_none());

    let mut bad_sig = sample_koly();
    bad_sig.signature = 0xDEAD_BEEF;
    assert!(parse_koly_trailer(&encode_koly_trailer_512(&bad_sig)).is_none());

    let mut bad_ver = sample_koly();
    bad_ver.version = 3;
    assert!(parse_koly_trailer(&encode_koly_trailer_512(&bad_ver)).is_none());

    let mut bad_sz = sample_koly();
    bad_sz.header_size = 256;
    assert!(parse_koly_trailer(&encode_koly_trailer_512(&bad_sz)).is_none());
}

#[test]
fn mish_table_roundtrip_and_chunk_type_names() {
    let chunks = [
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_RAW,
            comment: 0,
            sector_number: 0,
            sector_count: 16,
            compressed_offset: 0,
            compressed_length: 8192,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_UDZO_ZLIB,
            comment: 0,
            sector_number: 16,
            sector_count: 100,
            compressed_offset: 8192,
            compressed_length: 12_345,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_ZERO_FILL,
            comment: 0,
            sector_number: 116,
            sector_count: 64,
            compressed_offset: 20_537,
            compressed_length: 0,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_ULFO_LZFSE,
            comment: 0,
            sector_number: 180,
            sector_count: 50,
            compressed_offset: 20_537,
            compressed_length: 6_000,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_TERM,
            comment: 0,
            sector_number: 230,
            sector_count: 0,
            compressed_offset: 0,
            compressed_length: 0,
        },
    ];
    let hdr = UdifMishHeader {
        signature: UDIF_MISH_SIGNATURE_BE,
        version: UDIF_MISH_VERSION,
        sector_number: 0,
        sector_count: 230,
        data_offset: 0,
        buffers_needed: 1032,
        block_descriptors: 0,
        num_block_chunks: chunks.len() as u32,
    };

    let raw = encode_mish_table(&hdr, &chunks);
    assert_eq!(&raw[0..4], b"mish");
    assert_eq!(raw.len(), UDIF_MISH_HEADER_SIZE + chunks.len() * 40);

    let (parsed_hdr, parsed_chunks) = parse_mish_table(&raw).expect("valid mish table");
    assert_eq!(parsed_hdr, hdr);
    assert_eq!(parsed_chunks, chunks);

    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_ZERO_FILL), "ZERO_FILL");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_RAW), "RAW");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_IGNORE), "IGNORE");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_COMMENT), "COMMENT");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_ADC), "ADC");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_UDZO_ZLIB), "UDZO_ZLIB");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_UDBZ_BZIP2), "UDBZ_BZIP2");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_ULFO_LZFSE), "ULFO_LZFSE");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_ULMO_LZMA), "ULMO_LZMA");
    assert_eq!(udif_chunk_type_name(UDIF_CHUNK_TERM), "TERM");
}

#[test]
fn mish_rejects_truncated_table() {
    let hdr = UdifMishHeader {
        signature: UDIF_MISH_SIGNATURE_BE,
        version: UDIF_MISH_VERSION,
        sector_number: 0,
        sector_count: 16,
        data_offset: 0,
        buffers_needed: 1,
        block_descriptors: 0,
        num_block_chunks: 1,
    };
    let chunk = UdifChunkRunWire {
        entry_type: UDIF_CHUNK_RAW,
        comment: 0,
        sector_number: 0,
        sector_count: 16,
        compressed_offset: 0,
        compressed_length: 8192,
    };
    let mut raw = encode_mish_table(&hdr, &[chunk]);
    raw.pop();
    assert!(parse_mish_table(&raw).is_none());
}

#[test]
fn find_chunk_for_sector_binary_search_hits_and_misses() {
    let chunks = [
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_RAW,
            comment: 0,
            sector_number: 0,
            sector_count: 10,
            compressed_offset: 0,
            compressed_length: 5120,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_UDBZ_BZIP2,
            comment: 0,
            sector_number: 10,
            sector_count: 20,
            compressed_offset: 5120,
            compressed_length: 2048,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_ULMO_LZMA,
            comment: 0,
            sector_number: 40,
            sector_count: 15,
            compressed_offset: 7168,
            compressed_length: 1024,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_TERM,
            comment: 0,
            sector_number: 55,
            sector_count: 0,
            compressed_offset: 0,
            compressed_length: 0,
        },
    ];

    assert_eq!(find_chunk_for_sector(&chunks, 0).unwrap().entry_type, UDIF_CHUNK_RAW);
    assert_eq!(find_chunk_for_sector(&chunks, 9).unwrap().entry_type, UDIF_CHUNK_RAW);
    assert_eq!(
        find_chunk_for_sector(&chunks, 10).unwrap().entry_type,
        UDIF_CHUNK_UDBZ_BZIP2
    );
    assert_eq!(find_chunk_for_sector(&chunks, 35), None); // gap [30..40)
    assert_eq!(
        find_chunk_for_sector(&chunks, 54).unwrap().entry_type,
        UDIF_CHUNK_ULMO_LZMA
    );
    assert_eq!(find_chunk_for_sector(&chunks, 55), None);
}

#[test]
fn find_chunk_handles_interleaved_comment_and_empty_slice() {
    assert!(find_chunk_for_sector(&[], 0).is_none());
    let chunks = [
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_RAW,
            comment: 0,
            sector_number: 0,
            sector_count: 8,
            compressed_offset: 0,
            compressed_length: 4096,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_COMMENT,
            comment: 1,
            sector_number: 0,
            sector_count: 0,
            compressed_offset: 0,
            compressed_length: 0,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_UDZO_ZLIB,
            comment: 0,
            sector_number: 8,
            sector_count: 8,
            compressed_offset: 4096,
            compressed_length: 1024,
        },
        UdifChunkRunWire {
            entry_type: UDIF_CHUNK_TERM,
            comment: 0,
            sector_number: 16,
            sector_count: 0,
            compressed_offset: 0,
            compressed_length: 0,
        },
    ];
    assert_eq!(
        find_chunk_for_sector(&chunks, 12).unwrap().entry_type,
        UDIF_CHUNK_UDZO_ZLIB
    );
    assert_eq!(find_chunk_for_sector(&chunks, 2), Some(&chunks[0]));
}
