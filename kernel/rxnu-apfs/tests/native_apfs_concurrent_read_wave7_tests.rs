#![forbid(unsafe_code)]

//! Wave 7 Track 9: Integration tests for 16-shard 64B-aligned concurrent `NativeApfsVolume`
//! caches and 8-thread parallel `&self` read-only root APFS operations.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_apfs::native_volume::APFS_CACHE_SHARDS;
use rxnu_apfs::{NativeApfsVolume, StreamingBlockCache, APFS_BLOCK_SIZE, APFS_VOL_ROLE_SYSTEM};
use rxnu_storage::{BlockDevice, RamBlockDevice};

fn build_test_volume() -> (NativeApfsVolume, Vec<(String, Vec<u8>)>) {
    let total_blocks = 1024u64;
    let dev: Arc<dyn BlockDevice> =
        RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&dev),
        0,
        total_blocks,
        "Macintosh HD",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS volume");

    vol.mkdir_cow("/System", 0o755).expect("mkdir /System");
    vol.mkdir_cow("/System/Library", 0o755)
        .expect("mkdir /System/Library");
    vol.mkdir_cow("/System/Library/Frameworks", 0o755)
        .expect("mkdir /System/Library/Frameworks");
    vol.mkdir_cow("/bin", 0o755).expect("mkdir /bin");

    let mut expected_files = Vec::new();
    for i in 0..16usize {
        let path = format!("/System/Library/Frameworks/Framework{i}.bin");
        let mut payload = vec![0u8; 4096 + i * 137];
        for (j, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + j * 17) & 0xFF) as u8;
        }
        vol.write_file_cow(&path, &payload, 0o644)
            .expect("write framework file");
        vol.set_xattr_cow(&path, "com.apple.rxnu.tag", format!("tag-{i}").as_bytes())
            .expect("set xattr");
        expected_files.push((path, payload));
    }

    let bin_payload = b"#!/bin/sh\necho darwin25\n".to_vec();
    vol.write_file_cow("/bin/hello", &bin_payload, 0o755)
        .expect("write /bin/hello");
    vol.set_xattr_cow("/bin/hello", "user.role", b"system-bin")
        .expect("set /bin/hello xattr");
    expected_files.push((String::from("/bin/hello"), bin_payload));

    vol.symlink_cow("/hello_link", "/bin/hello")
        .expect("create symlink");
    vol.flush().expect("flush");

    // Reopen cold so we exercise cold miss -> cache populate -> hot shared hit.
    let cold = NativeApfsVolume::open(dev, 0, 0).expect("reopen cold APFS volume");
    (cold, expected_files)
}

#[test]
fn test_sharded_cache_alignment_and_shard_count() {
    assert_eq!(APFS_CACHE_SHARDS, 16);
    assert_eq!(StreamingBlockCache::shard_count(), 16);
    assert!(
        StreamingBlockCache::shard_align() >= 64,
        "block cache shard alignment must be >= 64B, got {}",
        StreamingBlockCache::shard_align()
    );

    let (vol, _) = build_test_volume();
    let stats = vol.sharded_cache_stats();
    assert_eq!(stats.shard_count, 16);
    assert!(stats.block_shard_align >= 64);
    assert!(stats.meta_shard_align >= 64);
}

#[test]
fn test_8_thread_concurrent_shared_reads_and_telemetry() {
    let (vol, expected_files) = build_test_volume();
    let vol = Arc::new(vol);
    let expected = Arc::new(expected_files);
    let n_threads = 8usize;
    let barrier = Arc::new(Barrier::new(n_threads));

    let mut handles = Vec::with_capacity(n_threads);
    for tid in 0..n_threads {
        let v = Arc::clone(&vol);
        let exp = Arc::clone(&expected);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();

            for round in 0..4usize {
                // 1. Concurrent path lookups & stat_shared
                for (path, data) in exp.iter() {
                    let (canon, info) = v.stat_shared(path).expect("stat_shared");
                    assert_eq!(&canon, path);
                    assert_eq!(info.size, data.len() as u64);
                }

                // 2. Concurrent symlink follow vs nofollow
                let (sym_canon, _) = v
                    .lookup_path_shared("/hello_link", true)
                    .expect("follow symlink");
                assert_eq!(sym_canon, "/bin/hello");
                let (raw_canon, raw_info) = v
                    .lookup_path_shared("/hello_link", false)
                    .expect("lstat symlink");
                assert_eq!(raw_canon, "/hello_link");
                assert_eq!(raw_info.oid > 0, true);

                // 3. Concurrent directory listings
                let entries = v
                    .list_dir_shared("/System/Library/Frameworks")
                    .expect("list_dir_shared");
                assert_eq!(entries.len(), 16);

                // 4. Concurrent full & partial file range reads
                for (idx, (path, data)) in exp.iter().enumerate() {
                    let mut full = vec![0u8; data.len()];
                    let got = v
                        .read_file_range_shared(path, 0, &mut full)
                        .expect("read_file_range_shared full");
                    assert_eq!(got, data.len());
                    assert_eq!(&full, data, "thread {tid} round {round} mismatch on {path}");

                    if data.len() > 256 {
                        let off = ((tid * 67 + round * 31 + idx * 13) % (data.len() - 128)) as u64;
                        let mut slice = vec![0u8; 128];
                        let n = v
                            .read_file_range_shared(path, off, &mut slice)
                            .expect("read_file_range_shared slice");
                        assert_eq!(n, 128);
                        assert_eq!(&slice[..], &data[off as usize..off as usize + 128]);
                    }
                }

                // 5. Concurrent xattr list & get
                for i in 0..16usize {
                    let path = format!("/System/Library/Frameworks/Framework{i}.bin");
                    let names = v.list_xattrs_shared(&path).expect("list_xattrs_shared");
                    assert!(names.contains(&String::from("com.apple.rxnu.tag")));
                    let val = v
                        .get_xattr_shared(&path, "com.apple.rxnu.tag")
                        .expect("get_xattr_shared");
                    assert_eq!(val, format!("tag-{i}").as_bytes());
                }
                let role = v
                    .get_xattr_shared("/bin/hello", "user.role")
                    .expect("get /bin/hello xattr");
                assert_eq!(role, b"system-bin");
            }
        }));
    }

    for h in handles {
        h.join().expect("reader thread panicked");
    }

    let stats = vol.sharded_cache_stats();
    assert_eq!(stats.shard_count, 16);
    assert!(stats.block_hits > 0, "expected block cache hits: {stats:?}");
    assert!(stats.path_hits > 0, "expected path cache hits: {stats:?}");
    assert!(stats.dir_hits > 0, "expected dir cache hits: {stats:?}");
    assert!(
        stats.extent_hits > 0,
        "expected extent cache hits: {stats:?}"
    );
    assert!(
        stats.inode_hits > 0,
        "expected inode cache hits: {stats:?}"
    );
    assert!(stats.cached_paths >= 18);
    assert!(stats.cached_dirs >= 1);
    assert!(stats.cached_extents >= 17);
}
