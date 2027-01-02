use rxnu_rkext_loader::{
    decode_dyld_chained_ptr_64, dyld_chained_ptr_stride, parse_fat_macho_headers,
    ChainedPtr64Decoded, FatMachoError, DYLD_CHAINED_FIXUPS_VERSION, DYLD_CHAINED_IMPORT,
    DYLD_CHAINED_IMPORT_ADDEND, DYLD_CHAINED_IMPORT_ADDEND64, DYLD_CHAINED_PTR_32,
    DYLD_CHAINED_PTR_32_CACHE, DYLD_CHAINED_PTR_32_FIRMWARE, DYLD_CHAINED_PTR_64,
    DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_ARM64E,
    DYLD_CHAINED_PTR_ARM64E_FIRMWARE, DYLD_CHAINED_PTR_ARM64E_KERNEL,
    DYLD_CHAINED_PTR_ARM64E_OFFSET, DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE,
    DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_USERLAND24,
    DYLD_CHAINED_PTR_START_LAST, DYLD_CHAINED_PTR_START_MULTI, DYLD_CHAINED_PTR_START_NONE,
    DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE, DYLD_CHAINED_SYMBOLS_UNCOMPRESSED,
    DYLD_CHAINED_SYMBOLS_ZLIB, FAT_ARCH_64_SIZE, FAT_ARCH_SIZE, FAT_CIGAM, FAT_CIGAM_64,
    FAT_HEADER_SIZE, FAT_MAGIC, FAT_MAGIC_64, MAX_FAT_ARCHES, N_AST, N_BCOMM, N_BINCL, N_BNSYM,
    N_ECOML, N_ECOMM, N_EINCL, N_ENSYM, N_ENTRY, N_EXCL, N_FNAME, N_FUN, N_GSYM, N_LBRAC, N_LCSYM,
    N_LENG, N_LSYM, N_OLEVEL, N_OPT, N_OSO, N_PARAMS, N_PC, N_PSYM, N_RBRAC, N_RSYM, N_SLINE,
    N_SO, N_SOL, N_SSYM, N_STSYM, N_VERSION,
};

fn build_fat32_container(entries: &[(i32, i32, u32, u32, u32)], pad_len: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    buf.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for &(cpu, sub, off, size, align) in entries {
        buf.extend_from_slice(&cpu.to_be_bytes());
        buf.extend_from_slice(&sub.to_be_bytes());
        buf.extend_from_slice(&off.to_be_bytes());
        buf.extend_from_slice(&size.to_be_bytes());
        buf.extend_from_slice(&align.to_be_bytes());
    }
    if buf.len() < pad_len {
        buf.resize(pad_len, 0);
    }
    buf
}

#[test]
fn fat_constants_and_fat32_parse_roundtrip() {
    assert_eq!(FAT_MAGIC, 0xcafe_babe);
    assert_eq!(FAT_CIGAM, 0xbeba_feca);
    assert_eq!(FAT_MAGIC_64, 0xcafe_babf);
    assert_eq!(FAT_CIGAM_64, 0xbfba_feca);
    assert_eq!(FAT_HEADER_SIZE, 8);
    assert_eq!(FAT_ARCH_SIZE, 20);
    assert_eq!(FAT_ARCH_64_SIZE, 32);

    let buf = build_fat32_container(
        &[
            (0x0100_0007, 3, 4096, 2048, 12),
            (0x0100_000c, 0, 8192, 1024, 14),
        ],
        16384,
    );
    let parsed = parse_fat_macho_headers(&buf).expect("valid fat32 container");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].cputype, 0x0100_0007);
    assert_eq!(parsed[0].cpusubtype, 3);
    assert_eq!(parsed[0].offset, 4096);
    assert_eq!(parsed[0].size, 2048);
    assert_eq!(parsed[0].align, 12);
    assert!(!parsed[0].is_64);
    assert_eq!(parsed[1].cputype, 0x0100_000c);
    assert_eq!(parsed[1].align, 14);
    assert!(!parsed[1].is_64);
}

#[test]
fn fat64_parse_roundtrip() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    buf.extend_from_slice(&1u32.to_be_bytes());
    buf.extend_from_slice(&0x0100_000ci32.to_be_bytes());
    buf.extend_from_slice(&2i32.to_be_bytes());
    buf.extend_from_slice(&16384u64.to_be_bytes());
    buf.extend_from_slice(&4096u64.to_be_bytes());
    buf.extend_from_slice(&14u32.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // reserved
    buf.resize(20480, 0);

    let parsed = parse_fat_macho_headers(&buf).expect("valid fat64 container");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].cputype, 0x0100_000c);
    assert_eq!(parsed[0].cpusubtype, 2);
    assert_eq!(parsed[0].offset, 16384);
    assert_eq!(parsed[0].size, 4096);
    assert_eq!(parsed[0].align, 14);
    assert!(parsed[0].is_64);
}

#[test]
fn fat_parser_rejects_invalid_headers_and_bounds() {
    assert_eq!(parse_fat_macho_headers(&[0u8; 4]), Err(FatMachoError::Truncated));

    let bad_magic = 0xdead_beefu32.to_be_bytes();
    let mut bad = Vec::new();
    bad.extend_from_slice(&bad_magic);
    bad.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        parse_fat_macho_headers(&bad),
        Err(FatMachoError::InvalidMagic(0xdead_beef))
    );

    let mut too_many = Vec::new();
    too_many.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    too_many.extend_from_slice(&((MAX_FAT_ARCHES as u32) + 1).to_be_bytes());
    assert_eq!(
        parse_fat_macho_headers(&too_many),
        Err(FatMachoError::TooManyArches((MAX_FAT_ARCHES as u32) + 1))
    );

    let out_of_bounds = build_fat32_container(&[(7, 3, 4096, 8192, 12)], 8192);
    assert_eq!(
        parse_fat_macho_headers(&out_of_bounds),
        Err(FatMachoError::SliceOutOfBounds)
    );

    let bad_align = build_fat32_container(&[(7, 3, 64, 64, 33)], 256);
    assert_eq!(
        parse_fat_macho_headers(&bad_align),
        Err(FatMachoError::InvalidAlignment(33))
    );
}

#[test]
fn fixup_chains_constants_and_strides() {
    assert_eq!(DYLD_CHAINED_FIXUPS_VERSION, 0);
    assert_eq!(DYLD_CHAINED_PTR_START_NONE, 0xFFFF);
    assert_eq!(DYLD_CHAINED_PTR_START_MULTI, 0x8000);
    assert_eq!(DYLD_CHAINED_PTR_START_LAST, 0x8000);
    assert_eq!(DYLD_CHAINED_IMPORT, 1);
    assert_eq!(DYLD_CHAINED_IMPORT_ADDEND, 2);
    assert_eq!(DYLD_CHAINED_IMPORT_ADDEND64, 3);
    assert_eq!(DYLD_CHAINED_SYMBOLS_UNCOMPRESSED, 0);
    assert_eq!(DYLD_CHAINED_SYMBOLS_ZLIB, 1);
    assert_eq!(DYLD_CHAINED_PTR_ARM64E_OFFSET, DYLD_CHAINED_PTR_ARM64E_KERNEL);

    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_ARM64E), Some(8));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_64), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_32), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_32_CACHE), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_32_FIRMWARE), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_64_OFFSET), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_ARM64E_KERNEL), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_64_KERNEL_CACHE), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_ARM64E_USERLAND), Some(8));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_ARM64E_FIRMWARE), Some(4));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE), Some(1));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_ARM64E_USERLAND24), Some(8));
    assert_eq!(dyld_chained_ptr_stride(DYLD_CHAINED_PTR_ARM64E_SHARED_CACHE), Some(8));
    assert_eq!(dyld_chained_ptr_stride(0), None);
    assert_eq!(dyld_chained_ptr_stride(99), None);
}

#[test]
fn decode_chained_ptr_64_rebase() {
    let target: u64 = 0x0_0123_4567;
    let high8: u64 = 0xAB;
    let next: u64 = 0x024;
    let raw = target | (high8 << 36) | (next << 51);
    assert_eq!(
        decode_dyld_chained_ptr_64(raw, DYLD_CHAINED_PTR_64),
        Some(ChainedPtr64Decoded::Rebase {
            target,
            high8: 0xAB,
            next: 0x024,
        })
    );
    assert_eq!(
        decode_dyld_chained_ptr_64(raw, DYLD_CHAINED_PTR_64_OFFSET),
        Some(ChainedPtr64Decoded::Rebase {
            target,
            high8: 0xAB,
            next: 0x024,
        })
    );
}

#[test]
fn decode_chained_ptr_64_bind_and_rejects_other_formats() {
    let ordinal: u64 = 0x0012_3456;
    let addend: u64 = 0x7E;
    let next: u64 = 0x008;
    let raw = (1u64 << 63) | (next << 51) | (addend << 24) | ordinal;
    assert_eq!(
        decode_dyld_chained_ptr_64(raw, DYLD_CHAINED_PTR_64),
        Some(ChainedPtr64Decoded::Bind {
            ordinal: 0x0012_3456,
            addend: 0x7E,
            next: 0x008,
        })
    );
    assert_eq!(decode_dyld_chained_ptr_64(raw, DYLD_CHAINED_PTR_ARM64E), None);
}

#[test]
fn stab_constants_match_darwin25_header() {
    assert_eq!(N_GSYM, 0x20);
    assert_eq!(N_FNAME, 0x22);
    assert_eq!(N_FUN, 0x24);
    assert_eq!(N_STSYM, 0x26);
    assert_eq!(N_LCSYM, 0x28);
    assert_eq!(N_BNSYM, 0x2e);
    assert_eq!(N_PC, 0x30);
    assert_eq!(N_AST, 0x32);
    assert_eq!(N_OPT, 0x3c);
    assert_eq!(N_RSYM, 0x40);
    assert_eq!(N_SLINE, 0x44);
    assert_eq!(N_ENSYM, 0x4e);
    assert_eq!(N_SSYM, 0x60);
    assert_eq!(N_SO, 0x64);
    assert_eq!(N_OSO, 0x66);
    assert_eq!(N_LSYM, 0x80);
    assert_eq!(N_BINCL, 0x82);
    assert_eq!(N_SOL, 0x84);
    assert_eq!(N_PARAMS, 0x86);
    assert_eq!(N_VERSION, 0x88);
    assert_eq!(N_OLEVEL, 0x8a);
    assert_eq!(N_PSYM, 0xa0);
    assert_eq!(N_EINCL, 0xa2);
    assert_eq!(N_ENTRY, 0xa4);
    assert_eq!(N_LBRAC, 0xc0);
    assert_eq!(N_EXCL, 0xc2);
    assert_eq!(N_RBRAC, 0xe0);
    assert_eq!(N_BCOMM, 0xe2);
    assert_eq!(N_ECOMM, 0xe4);
    assert_eq!(N_ECOML, 0xe8);
    assert_eq!(N_LENG, 0xfe);
}
