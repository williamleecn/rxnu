#![forbid(unsafe_code)]

//! Wave 5 Track 3: 16-Shard 64B-Aligned `dylib_cache` Integration Tests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use rxnu_bsd::dylib_cache::{
    cached_streaming_read_at, dylib_cache_stats, insert_cached_hfs_negative_path,
    insert_cached_hfs_resolved_hit, insert_cached_hfs_resolved_miss, insert_cached_hfs_stat,
    invalidate_cached_hfs_path, is_cached_hfs_negative_path, lookup_cached_hfs_resolved_hit,
    lookup_cached_hfs_resolved_miss, lookup_cached_hfs_stat, read_source_reusing_caches,
    try_copy_cached_source_range, DYLIB_CACHE_PAGE_BYTES, MAX_CACHED_DYLIB_PREAD_PAGES,
};
use rxnu_bsd::vfs::VfsStatInfo;
use rxnu_mach::vm::{alloc_file_page_cache_id, FilePageSource};
use rxnu_mach::KernReturn;

static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct ProceduralDylibSource {
    cid: u64,
    len: u64,
    seed: u64,
    read_calls: AtomicU64,
}

impl ProceduralDylibSource {
    fn new(pages: usize, seed: u64) -> Self {
        Self {
            cid: alloc_file_page_cache_id(),
            len: (pages * DYLIB_CACHE_PAGE_BYTES) as u64,
            seed,
            read_calls: AtomicU64::new(0),
        }
    }

    fn expected_byte(&self, off: u64) -> u8 {
        let page = off / (DYLIB_CACHE_PAGE_BYTES as u64);
        let in_page = off % (DYLIB_CACHE_PAGE_BYTES as u64);
        ((page.wrapping_mul(31) ^ self.seed.wrapping_mul(17) ^ in_page.wrapping_mul(13)) & 0xFF)
            as u8
    }
}

impl FilePageSource for ProceduralDylibSource {
    fn cache_id(&self) -> u64 {
        self.cid
    }

    fn file_len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.read_calls.fetch_add(1, Ordering::Relaxed);
        if file_offset >= self.len {
            return Ok(0);
        }
        let avail = ((self.len - file_offset) as usize).min(dst.len());
        for (i, byte) in dst[..avail].iter_mut().enumerate() {
            *byte = self.expected_byte(file_offset + (i as u64));
        }
        Ok(avail)
    }
}

#[test]
fn concurrent_dylib_pread_and_reuse_cache_hits() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sources: Vec<Arc<ProceduralDylibSource>> = (0..4u64)
        .map(|i| Arc::new(ProceduralDylibSource::new(16, 0xA0 + i)))
        .collect();

    let before = dylib_cache_stats();
    let handles: Vec<_> = (0..8usize)
        .map(|tid| {
            let sources = sources.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 64];
                for round in 0..32usize {
                    let src = &sources[(tid + round) % sources.len()];
                    let dyn_src: Arc<dyn FilePageSource> = Arc::clone(src) as Arc<dyn FilePageSource>;
                    let page = ((tid * 3 + round) % 16) as u64;
                    let off = page * (DYLIB_CACHE_PAGE_BYTES as u64) + 128;

                    let n = cached_streaming_read_at(&dyn_src, off, &mut buf).unwrap();
                    assert_eq!(n, buf.len());
                    for (i, &b) in buf.iter().enumerate() {
                        assert_eq!(b, src.expected_byte(off + (i as u64)));
                    }

                    let mut reuse_buf = [0u8; 32];
                    let got = read_source_reusing_caches(&dyn_src, None, off, &mut reuse_buf).unwrap();
                    assert_eq!(got, reuse_buf.len());
                    assert_eq!(&reuse_buf[..], &buf[..32]);

                    let mut copy_buf = [0u8; 16];
                    if let Some(c) =
                        try_copy_cached_source_range(src.cache_id(), src.file_len(), off, &mut copy_buf)
                    {
                        assert_eq!(c, copy_buf.len());
                        assert_eq!(&copy_buf[..], &buf[..16]);
                    }
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    let after = dylib_cache_stats();
    assert!(after.pread_page_hits > before.pread_page_hits);
    assert!(after.pread_page_misses >= before.pread_page_misses);
}

#[test]
fn dylib_pread_cache_bounded_per_shard_eviction() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let total_pages = MAX_CACHED_DYLIB_PREAD_PAGES + 2_048;
    let src = Arc::new(ProceduralDylibSource::new(total_pages, 0x55));
    let dyn_src: Arc<dyn FilePageSource> = Arc::clone(&src) as Arc<dyn FilePageSource>;

    let mut probe = [0u8; 16];
    for p in 0..total_pages {
        let off = (p * DYLIB_CACHE_PAGE_BYTES) as u64;
        let got = cached_streaming_read_at(&dyn_src, off, &mut probe).unwrap();
        assert_eq!(got, probe.len());
        assert_eq!(probe[0], src.expected_byte(off));
    }

    let reads_after_fill = src.read_calls.load(Ordering::Acquire);
    assert_eq!(reads_after_fill, total_pages as u64);

    for p in 0..1_024usize {
        let off = (p * DYLIB_CACHE_PAGE_BYTES) as u64;
        let got = cached_streaming_read_at(&dyn_src, off, &mut probe).unwrap();
        assert_eq!(got, probe.len());
        assert_eq!(probe[0], src.expected_byte(off));
    }
    let reads_after_reread = src.read_calls.load(Ordering::Acquire);
    assert!(reads_after_reread > reads_after_fill);
}

#[test]
fn concurrent_hfs_stat_negative_and_resolve_caches_with_invalidation() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    invalidate_cached_hfs_path("/");

    let vol_key: usize = 0x5A5A_0001;
    let before = dylib_cache_stats();

    let handles: Vec<_> = (0..8usize)
        .map(|tid| {
            thread::spawn(move || {
                for i in 0..64usize {
                    let sub_path = format!("/System/Library/Wave5Sub/lib_{tid}_{i}.dylib");
                    let keep_path = format!("/System/Library/Wave5Keep/lib_{tid}_{i}.dylib");
                    let miss_path = format!("/System/Library/Wave5Sub/missing_{tid}_{i}.dylib");
                    let resolved = format!("/usr/lib/wave5_target_{tid}_{i}.dylib");

                    let st = VfsStatInfo {
                        mode: 0o100644,
                        ino: (tid * 1000 + i) as u64,
                        size: 4096 + (i as u64),
                        mtime_sec: 1_700_000_000,
                        mtime_nsec: 0,
                    };
                    insert_cached_hfs_stat(vol_key, &sub_path, st);
                    insert_cached_hfs_stat(vol_key, &keep_path, st);
                    insert_cached_hfs_negative_path(vol_key, &miss_path);
                    insert_cached_hfs_resolved_hit(vol_key, true, &sub_path, &resolved);
                    insert_cached_hfs_resolved_miss(vol_key, true, &miss_path, &miss_path);

                    assert_eq!(lookup_cached_hfs_stat(vol_key, &sub_path), Some(st));
                    assert_eq!(lookup_cached_hfs_stat(vol_key, &keep_path), Some(st));
                    assert!(is_cached_hfs_negative_path(vol_key, &miss_path));
                    assert_eq!(
                        lookup_cached_hfs_resolved_hit(vol_key, true, &sub_path).as_deref(),
                        Some(resolved.as_str())
                    );
                    assert_eq!(
                        lookup_cached_hfs_resolved_miss(vol_key, true, &miss_path).as_deref(),
                        Some(miss_path.as_str())
                    );
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    let after = dylib_cache_stats();
    assert!(after.hfs_stat_hits > before.hfs_stat_hits);
    assert!(after.hfs_negative_hits > before.hfs_negative_hits);

    invalidate_cached_hfs_path("/System/Library/Wave5Sub");
    assert_eq!(
        lookup_cached_hfs_stat(vol_key, "/System/Library/Wave5Sub/lib_0_0.dylib"),
        None
    );
    assert!(!is_cached_hfs_negative_path(
        vol_key,
        "/System/Library/Wave5Sub/missing_0_0.dylib"
    ));
    assert!(lookup_cached_hfs_stat(vol_key, "/System/Library/Wave5Keep/lib_0_0.dylib").is_some());

    invalidate_cached_hfs_path("/");
    assert_eq!(
        lookup_cached_hfs_stat(vol_key, "/System/Library/Wave5Keep/lib_0_0.dylib"),
        None
    );
}
