#![forbid(unsafe_code)]

//! Wave 6 Track 8 integration tests for 16-shard 64B-aligned `IoSurfaceSharedRegistry`
//! and lock-free `GLOBAL_IOSURFACE_SHARED_REGISTRY` fast-path.

use std::sync::{Arc, Barrier};
use std::thread;

use drv_iographics::iosurface_shared_backing::{
    global_shared_iosurface_registry, has_global_shared_iosurface_registry,
    iosurface_shard_index, set_global_shared_iosurface_registry, surface_shard_align_bytes,
    surface_shard_stride_bytes, IoSurfaceCreateSpec, IoSurfaceSharedRegistry,
    IOSURFACE_SHARD_COUNT, K_IOSURFACE_LOCK_READ_ONLY, K_IOSURFACE_PIXEL_FORMAT_BGRA,
    K_IOSURFACE_ROW_ALIGN_BYTES,
};
use drv_iographics::wire::SharedPageBuffer;

fn bgra_spec(width: u32, height: u32) -> IoSurfaceCreateSpec {
    let raw_bpr = width * 4;
    let bytes_per_row = (raw_bpr + K_IOSURFACE_ROW_ALIGN_BYTES - 1)
        & !(K_IOSURFACE_ROW_ALIGN_BYTES - 1);
    let alloc_size = (bytes_per_row as usize) * (height as usize);
    IoSurfaceCreateSpec {
        width,
        height,
        bytes_per_element: 4,
        element_width: 1,
        element_height: 1,
        bytes_per_row,
        alloc_size,
        buffer_offset: 0,
        pixel_format: K_IOSURFACE_PIXEL_FORMAT_BGRA,
        cache_mode: 0,
        subsampling: 0,
        parent_id: 0,
        is_global: true,
        is_planar: false,
        planes: Vec::new(),
        creation_properties: None,
    }
}

#[test]
fn shard_alignment_is_64_bytes_and_stride_is_multiple_of_64() {
    assert_eq!(IOSURFACE_SHARD_COUNT, 16);
    assert_eq!(surface_shard_align_bytes(), 64);
    let stride = surface_shard_stride_bytes();
    assert!(stride >= 64, "shard stride must be at least 64 bytes, got {stride}");
    assert_eq!(
        stride % 64,
        0,
        "shard stride must be a multiple of 64 bytes, got {stride}"
    );
}

#[test]
fn splitmix64_distributes_across_all_16_shards() {
    let mut buckets = [0usize; IOSURFACE_SHARD_COUNT];
    for sid in 1..=1024u32 {
        let idx = iosurface_shard_index(sid);
        assert!(idx < IOSURFACE_SHARD_COUNT);
        buckets[idx] += 1;
    }
    for (idx, &count) in buckets.iter().enumerate() {
        assert!(
            count >= 32,
            "shard {idx} received too few IDs ({count} out of 1024)"
        );
    }

    let reg = IoSurfaceSharedRegistry::new();
    let mut created = Vec::with_capacity(256);
    for pid in 1..=256u32 {
        let surf = reg.create_surface(pid, bgra_spec(16, 16)).expect("create");
        created.push((pid, surf.surface_id));
    }
    assert_eq!(reg.active_surface_count(), 256);

    let mut sum_shards = 0usize;
    let mut nonempty_shards = 0usize;
    for idx in 0..IOSURFACE_SHARD_COUNT {
        let c = reg.shard_surface_count(idx);
        if c > 0 {
            nonempty_shards += 1;
        }
        sum_shards += c;
    }
    assert_eq!(sum_shards, 256);
    assert_eq!(nonempty_shards, IOSURFACE_SHARD_COUNT);

    for (pid, sid) in created {
        assert!(reg.release_surface_for_task(pid, sid).expect("release"));
    }
    assert_eq!(reg.active_surface_count(), 0);
}

#[test]
fn global_registry_fast_path_concurrent_reads() {
    let reg = Arc::new(IoSurfaceSharedRegistry::new());
    set_global_shared_iosurface_registry(Arc::clone(&reg));
    assert!(has_global_shared_iosurface_registry());
    let fetched = global_shared_iosurface_registry().expect("global registry present");
    assert!(Arc::ptr_eq(&reg, &fetched));

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        let expected = Arc::clone(&reg);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..2000 {
                assert!(has_global_shared_iosurface_registry());
                let cur = global_shared_iosurface_registry().expect("present");
                assert!(Arc::ptr_eq(&expected, &cur));
            }
        }));
    }
    for h in handles {
        h.join().expect("thread join");
    }
}

#[test]
fn concurrent_8_thread_register_lookup_pixel_rw_and_release() {
    let reg = Arc::new(IoSurfaceSharedRegistry::new());
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for tid in 0..8u32 {
        let r = Arc::clone(&reg);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 100 + tid;
            b.wait();
            for iter in 0..24u32 {
                let spec = bgra_spec(16, 4);
                let surf = r.create_surface(pid, spec).expect("create_surface");
                let sid = surf.surface_id;
                let looked = r
                    .lookup_surface_for_task(pid, sid)
                    .expect("lookup_surface_for_task");
                assert_eq!(looked.surface_id, sid);

                // Write lock -> paint known pixel pattern -> unlock (bumps seed).
                let _ = r.lock_surface(sid, 0).expect("lock write");
                let pattern: u32 = 0xA500_0000 ^ (tid << 16) ^ iter;
                let mut src_row = [0u8; 64];
                for chunk in src_row.chunks_exact_mut(4) {
                    chunk.copy_from_slice(&pattern.to_le_bytes());
                }
                let _ = r.composite_surface_rect_to_target(
                    sid,
                    0,
                    0,
                    16,
                    1,
                    &mut SharedPageBuffer::new(1),
                    64,
                    0,
                    0,
                );
                let _ = r.unlock_surface(sid, 0).expect("unlock write");

                // Read lock -> verify lookup + token roundtrip.
                let _ = r
                    .lock_surface(sid, K_IOSURFACE_LOCK_READ_ONLY)
                    .expect("lock read");
                let tok = r.create_mach_port_token(sid).expect("token");
                let tok_surf = r
                    .lookup_from_mach_port_token(pid + 1000, tok, true)
                    .expect("lookup token");
                assert_eq!(tok_surf.surface_id, sid);
                let _ = r
                    .unlock_surface(sid, K_IOSURFACE_LOCK_READ_ONLY)
                    .expect("unlock read");

                // Release creator's lookup ref, creator's initial ref, and token ref; final release must reap.
                assert!(!r.release_surface_for_task(pid, sid).expect("release lookup ref"));
                assert!(!r.release_surface_for_task(pid, sid).expect("release creator ref"));
                assert!(r.release_surface_for_task(pid + 1000, sid).expect("release token ref"));
                assert!(r.get_surface(sid).is_none());
            }
        }));
    }

    for h in handles {
        h.join().expect("worker join");
    }
    assert_eq!(reg.active_surface_count(), 0);
    assert_eq!(reg.port_token_count(), 0);
    for idx in 0..IOSURFACE_SHARD_COUNT {
        assert_eq!(reg.shard_surface_count(idx), 0);
    }
}

#[test]
fn p65_detach_process_and_decrement_use_update_active_counter() {
    let reg = IoSurfaceSharedRegistry::new();
    let s1 = reg.create_surface(42, bgra_spec(8, 8)).expect("create s1");
    let s2 = reg.create_surface(42, bgra_spec(8, 8)).expect("create s2");
    let _ = reg.lookup_surface_for_task(42, s1.surface_id).expect("ref s1");
    let _ = reg
        .increment_use_count_for_task(42, s2.surface_id)
        .expect("use s2");
    assert_eq!(reg.active_surface_count(), 2);

    let reaped = reg.detach_process(42);
    assert_eq!(reaped, 2);
    assert_eq!(reg.active_surface_count(), 0);
    assert!(reg.get_surface(s1.surface_id).is_none());
    assert!(reg.get_surface(s2.surface_id).is_none());

    let s3 = reg.create_surface(77, bgra_spec(8, 8)).expect("create s3");
    let _ = reg
        .increment_use_count_for_task(77, s3.surface_id)
        .expect("use s3");
    assert_eq!(reg.active_surface_count(), 1);
    assert!(!reg.release_surface_for_task(77, s3.surface_id).expect("release s3 ref"));
    let rem = reg
        .decrement_use_count_for_task(77, s3.surface_id)
        .expect("dec s3");
    assert_eq!(rem, 0);
    assert_eq!(reg.active_surface_count(), 0);
    assert!(reg.get_surface(s3.surface_id).is_none());
}
