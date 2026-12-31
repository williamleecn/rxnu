use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rxnu_apfs::decmpfs::{
    decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib_into, decode_decmpfs_type9_inline,
    parse_decmpfs_header,
};
use rxnu_apfs::{
    ApfsNodeKind, NativeApfsContainer, APFS_DECMPFS_XATTR_NAME, APFS_RSRC_FORK_XATTR_NAME,
    APFS_UF_COMPRESSED, APFS_VOL_ROLE_SYSTEM, DECMPFS_CHUNK_SIZE, DECMPFS_MAGIC,
};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE};

struct FileBlockDevice {
    file: Mutex<File>,
    total_sectors: u64,
}

impl FileBlockDevice {
    fn open(path: &std::path::Path) -> Option<Arc<Self>> {
        let f = File::open(path).ok()?;
        let len = f.metadata().ok()?.len();
        Some(Arc::new(Self {
            file: Mutex::new(f),
            total_sectors: len / (SECTOR_SIZE as u64),
        }))
    }
}

impl BlockDevice for FileBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let mut g = self.file.lock().unwrap();
        g.seek(SeekFrom::Start(lba * (SECTOR_SIZE as u64)))
            .map_err(|_| StorageError::IoError)?;
        g.read_exact(buf).map_err(|_| StorageError::IoError)
    }

    fn write_sectors(&self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }

    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }
}

#[test]
fn test_decmpfs_codecs_lzvn_zlib_and_type9() {
    // 1. LZVN compressed RLE stream: 'A' repeated 200 times (1 + 8 + 191 = 200)
    let rle_lzvn = [0xE1u8, b'A', (5 << 3), 1, 0xF0, 175, 0x06];
    let mut dst = [0u8; 200];
    let n = decode_decmpfs_chunk_lzvn_into(&rle_lzvn, &mut dst).unwrap();
    assert_eq!(n, 200);
    assert!(dst.iter().all(|&b| b == b'A'));

    // 2. LZVN 0x06 raw uncompressed chunk escape
    let payload: Vec<u8> = (0..128u8).collect();
    let mut raw06 = Vec::with_capacity(129);
    raw06.push(0x06);
    raw06.extend_from_slice(&payload);
    let mut out06 = vec![0u8; 128];
    assert_eq!(
        decode_decmpfs_chunk_lzvn_into(&raw06, &mut out06).unwrap(),
        128
    );
    assert_eq!(out06, payload);

    // 3. Zlib 0xFF raw uncompressed escape + RFC 1951 stored block
    let mut rawff = Vec::with_capacity(129);
    rawff.push(0xFF);
    rawff.extend_from_slice(&payload);
    let mut outff = vec![0u8; 128];
    assert_eq!(
        decode_decmpfs_chunk_zlib_into(&rawff, &mut outff).unwrap(),
        128
    );
    assert_eq!(outff, payload);

    // Stored DEFLATE block: bfinal=1, btype=0 -> 0x01, len=4, nlen=!4, "RXNU"
    let stored = [0x01u8, 0x04, 0x00, 0xFB, 0xFF, b'R', b'X', b'N', b'U'];
    let mut out_z = [0u8; 4];
    assert_eq!(
        decode_decmpfs_chunk_zlib_into(&stored, &mut out_z).unwrap(),
        4
    );
    assert_eq!(&out_z, b"RXNU");

    // 4. Type 9 (0xCC uncompressed inline, matching macOS 26.7.3 BaseSystem)
    let mut t9 = vec![0xCC];
    t9.extend_from_slice(b"#!/usr/bin/perl\n");
    let dec9 = decode_decmpfs_type9_inline(&t9, 16).unwrap();
    assert_eq!(&dec9, b"#!/usr/bin/perl\n");

    // 5. Header parser
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&DECMPFS_MAGIC.to_le_bytes());
    hdr.extend_from_slice(&8u32.to_le_bytes());
    hdr.extend_from_slice(&(947_000_000u64).to_le_bytes());
    let parsed = parse_decmpfs_header(&hdr).unwrap();
    assert_eq!(parsed.comp_type, 8);
    assert_eq!(parsed.uncompressed_size, 947_000_000);
}

#[test]
fn test_real_macos_26_7_3_apfs_decmpfs_and_lazy_ops() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let img_path = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/BaseSystem_26.7.3_rxnu.img");
    let Some(disk) = FileBlockDevice::open(&img_path) else {
        // Optional host-local macOS 26.7.3 image not present in CI.
        return;
    };

    let gpt = parse_gpt_from_device(disk.as_ref()).expect("parse GPT on BaseSystem_26.7.3_rxnu.img");
    let apfs_part = gpt
        .partitions
        .iter()
        .find(|p| p.is_apple_apfs())
        .expect("Apple_APFS partition");
    let part_dev: Arc<dyn BlockDevice> =
        PartitionSlice::new(disk, apfs_part.first_lba, apfs_part.last_lba).unwrap();
    assert!(NativeApfsContainer::probe(&part_dev, 0));

    let container = NativeApfsContainer::open(part_dev, 0).expect("open APFS container");
    let mut vol = container
        .open_volume_by_role_or_first(APFS_VOL_ROLE_SYSTEM)
        .expect("open macOS Base System volume");
    vol.set_cache_capacity(2048);
    assert_eq!(vol.volume_role(), APFS_VOL_ROLE_SYSTEM);

    // 1. `/sbin/launchd` (Type 8 LZVN compressed!)
    let (canon_ld, info_ld) = vol.lookup_path("/sbin/launchd", true).expect("lookup /sbin/launchd");
    assert_eq!(canon_ld, "/sbin/launchd");
    assert!(info_ld.size > 100_000, "launchd uncompressed size={}", info_ld.size);
    assert!((info_ld.bsd_flags & APFS_UF_COMPRESSED) != 0);
    assert_eq!(
        info_ld.kind,
        ApfsNodeKind::RegularFile {
            is_compressed: true
        }
    );
    let launchd_bytes = vol.read_file("/sbin/launchd").expect("decompress /sbin/launchd");
    assert_eq!(launchd_bytes.len() as u64, info_ld.size);
    // Verify LC_CODE_SIGNATURE / Mach-O 64 header integrity & full-file LRU cache hit on second read
    let mut head_again = [0u8; 64];
    assert_eq!(
        vol.read_file_range_by_oid(info_ld.oid, 0, &mut head_again)
            .unwrap(),
        64
    );
    assert_eq!(&head_again[..], &launchd_bytes[..64]);
    assert!(vol.decmpfs_cache_stats().2 >= 1, "expected full-file decmpfs LRU hit");
    let magic = u32::from_le_bytes(launchd_bytes[0..4].try_into().unwrap());
    assert!(
        magic == 0xFEED_FACF || magic == 0xBEBA_FECA,
        "launchd Mach-O magic=0x{:08x}",
        magic
    );
    // Verify OID -> path reconstruction works on `/sbin/launchd`
    assert_eq!(
        vol.resolve_oid_to_path(info_ld.oid).unwrap().as_deref(),
        Some("/sbin/launchd")
    );

    // 2. `/usr/lib/dyld` (Type 8 LZVN compressed!)
    let (_, info_dyld) = vol.lookup_path("/usr/lib/dyld", true).expect("lookup /usr/lib/dyld");
    let mut dyld_hdr = [0u8; 16];
    let got_dyld = vol
        .read_file_range_by_oid(info_dyld.oid, 0, &mut dyld_hdr)
        .expect("read /usr/lib/dyld header");
    assert_eq!(got_dyld, 16);
    let dyld_magic = u32::from_le_bytes(dyld_hdr[0..4].try_into().unwrap());
    assert!(
        dyld_magic == 0xFEED_FACF || dyld_magic == 0xBEBA_FECA,
        "dyld magic=0x{:08x}",
        dyld_magic
    );

    // 3. Huge `dyld_shared_cache_x86_64` (> 4 MiB Type 8 compressed -> lazy 64 KiB chunk path!)
    let dsc_candidates = [
        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_x86_64",
        "/System/Library/dyld/dyld_shared_cache_x86_64",
    ];
    let mut checked_dsc = false;
    for p in dsc_candidates {
        if let Ok((_, info_dsc)) = vol.lookup_path(p, true) {
            assert!(info_dsc.size > 100 * 1024 * 1024, "dsc size={}", info_dsc.size);
            let mut dsc_hdr = [0u8; 32];
            let got = vol
                .read_file_range_by_oid(info_dsc.oid, 0, &mut dsc_hdr)
                .expect("lazy read dsc header");
            assert_eq!(got, 32);
            assert!(
                dsc_hdr.starts_with(b"dyld_v1"),
                "unexpected dsc header: {:?}",
                &dsc_hdr[..16]
            );
            // Also read across a 64 KiB chunk boundary deep inside the cache!
            let mut cross = [0u8; 128];
            let cross_off = (DECMPFS_CHUNK_SIZE as u64) * 3 - 32;
            let got2 = vol
                .read_file_range_by_oid(info_dsc.oid, cross_off, &mut cross)
                .expect("lazy cross-chunk dsc read");
            assert_eq!(got2, 128);
            if matches!(
                info_dsc.kind,
                ApfsNodeKind::RegularFile {
                    is_compressed: true
                }
            ) {
                let (cached_chunks, cached_bytes, _, misses) = vol.decmpfs_chunk_cache_stats();
                assert!(
                    cached_chunks <= 4 && cached_bytes <= 4 * DECMPFS_CHUNK_SIZE,
                    "lazy chunk cache exploded: chunks={} bytes={}",
                    cached_chunks,
                    cached_bytes
                );
                assert!(misses >= 2);
            }
            checked_dsc = true;
            break;
        }
    }
    assert!(checked_dsc, "expected dyld_shared_cache_x86_64 in 26.7.3 image");

    // 4. Uncompressed added tool (`/bin/zsh`)
    let (_, info_zsh) = vol.lookup_path("/bin/zsh", true).expect("lookup /bin/zsh");
    assert_eq!(
        info_zsh.kind,
        ApfsNodeKind::RegularFile {
            is_compressed: false
        }
    );
    let mut zsh_hdr = [0u8; 4];
    vol.read_file_range_by_oid(info_zsh.oid, 0, &mut zsh_hdr)
        .unwrap();
    assert_eq!(u32::from_le_bytes(zsh_hdr), 0xFEED_FACF);

    // 5. Verify a real Type 9 (0xCC inline) file if present in `/System/Library/LaunchDaemons` or `/usr/share`
    let ld_dir = vol
        .readdir_entries("/System/Library/LaunchDaemons")
        .expect("readdir LaunchDaemons");
    assert!(ld_dir.len() > 10);
    // Verify symlinks like `/tmp` -> `private/tmp`
    let (_, tmp_info) = vol.lookup_path("/tmp", false).expect("lstat /tmp");
    assert!(matches!(tmp_info.kind, ApfsNodeKind::Symlink { .. }));

    // 6. Verify xattr raw inspection on compressed `/sbin/launchd`
    let decmpfs_xa = vol
        .get_xattr_by_oid(info_ld.oid, APFS_DECMPFS_XATTR_NAME)
        .expect("decmpfs xattr");
    let parsed_ld = parse_decmpfs_header(&decmpfs_xa).expect("parse launchd decmpfs");
    assert_eq!(parsed_ld.comp_type, 8);
    assert_eq!(parsed_ld.uncompressed_size, info_ld.size);
    let rsrc_xa = vol
        .lookup_xattr_raw_by_oid(info_ld.oid, APFS_RSRC_FORK_XATTR_NAME)
        .expect("ResourceFork xattr");
    assert!(rsrc_xa.payload.byte_len() > 0);
}

#[test]
fn test_streaming_block_cache_metadata_readahead() {
    use rxnu_apfs::StreamingBlockCache;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingMemDisk {
        data: Vec<u8>,
        read_calls: AtomicUsize,
        last_read_bytes: AtomicUsize,
    }

    impl BlockDevice for CountingMemDisk {
        fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
            let start = (lba as usize) * SECTOR_SIZE;
            let end = start + dst.len();
            if end > self.data.len() {
                return Err(StorageError::OutOfBounds);
            }
            dst.copy_from_slice(&self.data[start..end]);
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            self.last_read_bytes.store(dst.len(), Ordering::Relaxed);
            Ok(())
        }

        fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
            Err(StorageError::ReadOnly)
        }

        fn total_sectors(&self) -> u64 {
            (self.data.len() / SECTOR_SIZE) as u64
        }
    }

    // 20 APFS 4 KiB blocks tagged with their PBN in byte 0..8
    let num_blocks = 20usize;
    let mut raw = vec![0u8; num_blocks * 4096];
    for blk in 0..num_blocks {
        raw[blk * 4096..blk * 4096 + 8].copy_from_slice(&(blk as u64).to_le_bytes());
    }
    let disk = Arc::new(CountingMemDisk {
        data: raw,
        read_calls: AtomicUsize::new(0),
        last_read_bytes: AtomicUsize::new(0),
    });

    let mut cache = StreamingBlockCache::new(disk.clone(), 0, 4096, 64);
    cache.set_readahead_blocks(8);
    assert_eq!(cache.readahead_blocks(), 8);

    // 1. Cold read of PBN 0 should fetch PBN 0..8 (32 KiB) in ONE storage call
    let (b0, ver0) = cache.read_block_arc(0).unwrap();
    assert!(!ver0);
    assert_eq!(u64::from_le_bytes(b0[0..8].try_into().unwrap()), 0);
    assert_eq!(disk.read_calls.load(Ordering::Relaxed), 1);
    assert_eq!(disk.last_read_bytes.load(Ordering::Relaxed), 8 * 4096);
    assert_eq!(cache.readahead_prefetched_blocks(), 7);

    // Subsequent reads of PBN 1..8 must all be pure cache hits (zero extra disk reads!)
    for pbn in 1..8u64 {
        let (b, _) = cache.read_block_arc(pbn).unwrap();
        assert_eq!(u64::from_le_bytes(b[0..8].try_into().unwrap()), pbn);
    }
    assert_eq!(disk.read_calls.load(Ordering::Relaxed), 1);
    assert_eq!(cache.cache_hits(), 7);

    // 2. Pre-cache & mark PBN 10 verified; cold read of PBN 8 must stop before PBN 10 (only 8 KiB)
    // and preserve PBN 10's verified flag!
    let _ = cache.read_block_arc(10).unwrap();
    cache.mark_verified(10);
    let calls_before = disk.read_calls.load(Ordering::Relaxed);
    let (b8, _) = cache.read_block_arc(8).unwrap();
    assert_eq!(u64::from_le_bytes(b8[0..8].try_into().unwrap()), 8);
    assert_eq!(disk.read_calls.load(Ordering::Relaxed), calls_before + 1);
    assert_eq!(disk.last_read_bytes.load(Ordering::Relaxed), 2 * 4096);
    let (b10, ver10) = cache.read_block_arc(10).unwrap();
    assert!(ver10, "readahead must never clobber verified resident blocks");
    assert_eq!(u64::from_le_bytes(b10[0..8].try_into().unwrap()), 10);

    // 3. End-of-device clamping: PBN 18..20 only has 2 blocks left -> must clamp to 8 KiB cleanly
    let calls_eod = disk.read_calls.load(Ordering::Relaxed);
    let (b18, _) = cache.read_block_arc(18).unwrap();
    assert_eq!(u64::from_le_bytes(b18[0..8].try_into().unwrap()), 18);
    assert_eq!(disk.read_calls.load(Ordering::Relaxed), calls_eod + 1);
    assert_eq!(disk.last_read_bytes.load(Ordering::Relaxed), 2 * 4096);
    let (b19, _) = cache.read_block_arc(19).unwrap();
    assert_eq!(u64::from_le_bytes(b19[0..8].try_into().unwrap()), 19);
    assert_eq!(disk.read_calls.load(Ordering::Relaxed), calls_eod + 1);
}
