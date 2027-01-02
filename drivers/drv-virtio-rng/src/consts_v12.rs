#![forbid(unsafe_code)]

//! OASIS VirtIO 1.2 §5.4 Entropy Device Complete Spec & FIPS Repetition Check Parity
//! (`Wave 28 Track 2`).

/// VirtIO 1.2 §5 Device Type ID for Entropy Source (`virtio-rng`).
pub const VIRTIO_ID_RNG: u16 = 4;

/// VirtIO 1.2 §5.4.2 Virtqueue index for `requestq`.
pub const VIRTIO_RNG_VQ_REQUESTQ: u16 = 0;

/// VirtIO 1.2 §6 Reserved Transport Feature Bit Positions.
pub const VIRTIO_F_RING_INDIRECT_DESC: u32 = 28;
pub const VIRTIO_F_RING_EVENT_IDX: u32 = 29;
pub const VIRTIO_F_VERSION_1: u32 = 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u32 = 33;
pub const VIRTIO_F_RING_PACKED: u32 = 34;
pub const VIRTIO_F_IN_ORDER: u32 = 35;
pub const VIRTIO_F_ORDER_PLATFORM: u32 = 36;
pub const VIRTIO_F_SR_IOV: u32 = 37;
pub const VIRTIO_F_NOTIFICATION_DATA: u32 = 38;
pub const VIRTIO_F_NOTIF_CONFIG_DATA: u32 = 39;
pub const VIRTIO_F_RING_RESET: u32 = 40;

/// Additional VirtIO 1.2 §2.1 Device Status bits.
pub const VIRTIO_STATUS_DEVICE_NEEDS_RESET: u8 = 64;
pub const VIRTIO_STATUS_FAILED: u8 = 128;

/// Maximum permitted consecutive identical bytes in FIPS continuous-repetition entropy check.
pub const VIRTIO_RNG_MAX_REPEAT_RUN: usize = 8;

/// Counts distinct byte values present in `sample` (`0..=256`).
#[inline]
pub fn rng_entropy_distinct_bytes(sample: &[u8]) -> usize {
    let mut seen = [false; 256];
    let mut count = 0usize;
    for &b in sample {
        if !seen[b as usize] {
            seen[b as usize] = true;
            count += 1;
        }
    }
    count
}

/// Validates a harvested VirtIO-RNG entropy sample against trivial constant buffers and
/// FIPS-style continuous-repetition stuck-output runs (`>= 8` identical consecutive bytes).
#[inline]
pub fn validate_rng_entropy_sample(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    if sample.iter().all(|&b| b == 0x00) || sample.iter().all(|&b| b == 0xFF) {
        return false;
    }
    if sample.len() >= 8 && rng_entropy_distinct_bytes(sample) < 2 {
        return false;
    }
    let mut prev = sample[0];
    let mut run = 1usize;
    for &b in &sample[1..] {
        if b == prev {
            run += 1;
            if run >= VIRTIO_RNG_MAX_REPEAT_RUN {
                return false;
            }
        } else {
            prev = b;
            run = 1;
        }
    }
    true
}
