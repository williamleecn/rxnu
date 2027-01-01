use std::collections::HashSet;
use std::thread;

use rxnu_hal::csprng::{
    csprng_u64, external_hw_entropy_stats, fill_csprng_bytes, mix_external_hw_entropy,
};

#[test]
fn wave4_csprng_multithread_concurrent_fills_are_unique_and_nonzero() {
    let mut handles = Vec::new();
    for _ in 0..8 {
        handles.push(thread::spawn(|| {
            let mut blocks = Vec::with_capacity(16);
            for _ in 0..16 {
                let mut buf = [0u8; 64];
                fill_csprng_bytes(&mut buf);
                assert!(buf.iter().any(|&b| b != 0), "CSPRNG block must be non-zero");
                blocks.push(buf);
            }
            blocks
        }));
    }

    let mut seen = HashSet::new();
    let mut total = 0usize;
    for h in handles {
        for blk in h.join().expect("worker thread panicked") {
            assert!(seen.insert(blk), "duplicate 64-byte CSPRNG block observed");
            total += 1;
        }
    }
    assert_eq!(total, 128);
}

#[test]
fn wave4_csprng_external_reseed_updates_stats_and_diverges_streams() {
    let (reseed_before, bytes_before) = external_hw_entropy_stats();
    let mut pre = [0u8; 32];
    fill_csprng_bytes(&mut pre);

    let seed = [0xA5u8, 0x3C, 0x91, 0xE7, 0x5A, 0xC3, 0x19, 0x7E, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    mix_external_hw_entropy(&seed);

    let (reseed_after, bytes_after) = external_hw_entropy_stats();
    assert!(reseed_after >= reseed_before + 1);
    assert!(bytes_after >= bytes_before + seed.len() as u64);

    let mut post = [0u8; 32];
    fill_csprng_bytes(&mut post);
    assert_ne!(pre, post, "output stream must change after external TRNG reseed");
    assert_ne!(csprng_u64(), csprng_u64());
}
