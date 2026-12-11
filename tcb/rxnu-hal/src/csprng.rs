//! Stage M31 (`v5.1.0`) .. Stage M51 (`v9.1.0`) — Hardware-Seeded (`RDRAND` + `RDTSC` Jitter +
//! PCIe `virtio-rng-pci` TRNG Entropy Mixing) RFC 8439 ChaCha20 CSPRNG.
//!
//! Replaces the fixed-seed `splitmix64` PRNG with a real 20-round ChaCha20 cryptographic keystream
//! generator seeded from `x86_64` `RDRAND` (`CPUID.01H:ECX[30]`), `RDTSC` hardware cycle jitter,
//! external PCIe `virtio-rng-pci` TRNG DMA entropy reseeding, and fast-key-erasure rekeying!

use crate::sync::IrqSpinLock;
use core::sync::atomic::{AtomicU64, Ordering};

struct ChaCha20RngState {
    initialized: bool,
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u8; 64],
    buf_pos: usize,
    bytes_since_rekey: usize,
}

impl ChaCha20RngState {
    const fn new() -> Self {
        Self {
            initialized: false,
            key: [0; 8],
            nonce: [0; 3],
            counter: 1,
            buf: [0; 64],
            buf_pos: 64,
            bytes_since_rekey: 0,
        }
    }
}

static GLOBAL_CSPRNG: IrqSpinLock<ChaCha20RngState> = IrqSpinLock::new(ChaCha20RngState::new());
static EXTERNAL_HW_ENTROPY_RESEEDS: AtomicU64 = AtomicU64::new(0);
static EXTERNAL_HW_ENTROPY_BYTES: AtomicU64 = AtomicU64::new(0);

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    let init: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        counter,
        nonce[0],
        nonce[1],
        nonce[2],
    ];
    let mut w = init;
    for _ in 0..10 {
        qr(&mut w, 0, 4, 8, 12);
        qr(&mut w, 1, 5, 9, 13);
        qr(&mut w, 2, 6, 10, 14);
        qr(&mut w, 3, 7, 11, 15);
        qr(&mut w, 0, 5, 10, 15);
        qr(&mut w, 1, 6, 11, 12);
        qr(&mut w, 2, 7, 8, 13);
        qr(&mut w, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = w[i].wrapping_add(init[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[inline]
fn cpu_has_rdrand() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(unused_unsafe)]
        let ecx = unsafe { core::arch::x86_64::__cpuid(1).ecx };
        (ecx & (1 << 30)) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

#[inline]
fn read_hw_entropy_u64(round: u64) -> u64 {
    let mut tsc_mix = crate::time::read_tsc().wrapping_mul(0x9E37_79B9_7F4A_7C15);
    tsc_mix ^= round.wrapping_mul(0xBF58_476D_1CE4_E5B9);

    #[cfg(target_arch = "x86_64")]
    if cpu_has_rdrand() {
        for _ in 0..16 {
            let mut val: u64 = 0;
            let ok: u8;
            unsafe {
                core::arch::asm!(
                    "rdrand {v}",
                    "setc {c}",
                    v = out(reg) val,
                    c = out(reg_byte) ok,
                    options(nomem, nostack)
                );
            }
            if ok != 0 {
                return val ^ tsc_mix.rotate_left(17);
            }
        }
    }

    // Avalanche mix fallback with live hardware TSC delta sampling when RDRAND is masked in VM
    for k in 0..8u64 {
        core::hint::spin_loop();
        let t = crate::time::read_tsc();
        tsc_mix = (tsc_mix ^ t.rotate_left(((k * 7) & 63) as u32)).wrapping_mul(0x94D0_49BB_1331_11EB);
    }
    tsc_mix ^ (tsc_mix >> 31)
}

impl ChaCha20RngState {
    fn fast_key_erasure(&mut self) {
        let erase = chacha20_block(&self.key, 0, &self.nonce);
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes([
                erase[i * 4],
                erase[i * 4 + 1],
                erase[i * 4 + 2],
                erase[i * 4 + 3],
            ]);
        }
        for i in 0..3 {
            let off = 32 + i * 4;
            self.nonce[i] ^= u32::from_le_bytes([
                erase[off],
                erase[off + 1],
                erase[off + 2],
                erase[off + 3],
            ]);
        }
        self.counter = 1;
        self.buf.fill(0);
        self.buf_pos = 64;
        self.bytes_since_rekey = 0;
        self.initialized = true;
    }

    fn reseed_from_hardware(&mut self) {
        for i in 0..4 {
            let e = read_hw_entropy_u64(i as u64);
            self.key[i * 2] ^= e as u32;
            self.key[i * 2 + 1] ^= (e >> 32) as u32;
        }
        let n0 = read_hw_entropy_u64(99);
        let n1 = read_hw_entropy_u64(100);
        self.nonce[0] ^= n0 as u32;
        self.nonce[1] ^= (n0 >> 32) as u32;
        self.nonce[2] ^= n1 as u32;
        self.fast_key_erasure();
    }

    fn mix_external_seed(&mut self, seed: &[u8]) {
        if !self.initialized {
            self.reseed_from_hardware();
        }
        for (idx, chunk) in seed.chunks(4).enumerate() {
            let mut w = [0u8; 4];
            w[..chunk.len()].copy_from_slice(chunk);
            let word = u32::from_le_bytes(w).rotate_left(((idx * 5) & 31) as u32);
            if idx % 11 < 8 {
                self.key[idx % 8] ^= word;
            } else {
                self.nonce[idx % 3] ^= word;
            }
        }
        self.fast_key_erasure();
    }

    fn fill(&mut self, dst: &mut [u8]) {
        if !self.initialized || self.bytes_since_rekey >= (1024 * 1024) {
            self.reseed_from_hardware();
        }
        let mut off = 0usize;
        while off < dst.len() {
            if self.buf_pos >= 64 {
                self.buf = chacha20_block(&self.key, self.counter, &self.nonce);
                self.counter = self.counter.wrapping_add(1);
                if self.counter == 0 {
                    self.reseed_from_hardware();
                    self.buf = chacha20_block(&self.key, self.counter, &self.nonce);
                    self.counter = 2;
                }
                self.buf_pos = 0;
            }
            let avail = 64 - self.buf_pos;
            let take = (dst.len() - off).min(avail);
            dst[off..off + take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
            // Zero consumed keystream bytes immediately for forward secrecy!
            for z in &mut self.buf[self.buf_pos..self.buf_pos + take] {
                *z = 0;
            }
            self.buf_pos += take;
            self.bytes_since_rekey += take;
            off += take;
        }
    }
}

/// Mixes external hardware TRNG entropy (e.g., from PCIe `virtio-rng-pci` DMA) into the global CSPRNG!
pub fn mix_external_hw_entropy(seed: &[u8]) {
    if seed.is_empty() {
        return;
    }
    GLOBAL_CSPRNG.lock().mix_external_seed(seed);
    EXTERNAL_HW_ENTROPY_RESEEDS.fetch_add(1, Ordering::Relaxed);
    EXTERNAL_HW_ENTROPY_BYTES.fetch_add(seed.len() as u64, Ordering::Relaxed);
}

/// Returns `(external_reseeds, external_entropy_bytes_mixed)` fed into the global ChaCha20 CSPRNG.
pub fn external_hw_entropy_stats() -> (u64, u64) {
    (
        EXTERNAL_HW_ENTROPY_RESEEDS.load(Ordering::Acquire),
        EXTERNAL_HW_ENTROPY_BYTES.load(Ordering::Acquire),
    )
}

/// Fills `dst` with cryptographically strong random bytes from the hardware-seeded ChaCha20 CSPRNG.
pub fn fill_csprng_bytes(dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    GLOBAL_CSPRNG.lock().fill(dst);
}

#[inline]
pub fn csprng_u64() -> u64 {
    let mut b = [0u8; 8];
    fill_csprng_bytes(&mut b);
    u64::from_le_bytes(b)
}
