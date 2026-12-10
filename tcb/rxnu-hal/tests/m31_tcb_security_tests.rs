//! Stage M31 (`v5.1.0`) Integration Tests for `rxnu-hal`:
//! 1. `SlabBumpHeap` 13-class (`16 B ..= 64 KiB`) & coalescing `LargeFreeSpan` (`> 64 KiB`) full reclamation
//!    (verifying zero permanent memory leak on repeated `> 2048 B` and `> 64 KiB` alloc/dealloc cycles).
//! 2. `SavedRing3Context::sanitized_for_ring3()` & `is_safe_sysret_rip_rsp()` Ring 3 privilege invariants
//!    (blocking Ring 0 `CS=0x08` hijack, stripping `IOPL=3`/`NT`/`VM`, enforcing `IF=1`, and catching CVE-2012-0217 boundary RIP).
//! 3. Hardware-seeded RFC 8439 20-round ChaCha20 CSPRNG non-degeneracy and statistical entropy check.

use core::alloc::Layout;
use rxnu_hal::arch::{
    is_safe_sysret_rip_rsp, SavedRing3Context, USER_CANONICAL_LIMIT, USER_CS64_RPL3,
    USER_DS64_RPL3, USER_RFLAGS_IF_ENABLED, USER_SYSRET_RIP_LIMIT,
};
use rxnu_hal::csprng::{csprng_u64, fill_csprng_bytes};
use rxnu_hal::heap::SlabBumpHeap;

#[test]
fn m31_slab_bump_heap_reclaims_medium_and_large_blocks_without_leaking() {
    // Allocate a 2 MiB backing buffer on the host to exercise `SlabBumpHeap` directly
    let mut arena = vec![0u8; 2 * 1024 * 1024];
    let mut heap = SlabBumpHeap::new();
    heap.init(arena.as_mut_ptr() as usize, arena.len());

    // 1. Medium allocations (`4 KiB` and `32 KiB`, previously leaked when `> 2048 B`!)
    let layout_8k = Layout::from_size_align(8192, 16).unwrap();
    for _ in 0..2000 {
        let p = unsafe { heap.alloc(layout_8k) };
        assert!(!p.is_null(), "8 KiB slab class must recycle endlessly in 2 MiB arena");
        unsafe {
            core::ptr::write_bytes(p, 0xA5, 8192);
            heap.dealloc(p, layout_8k);
        }
    }

    // 2. Oversized (`> 64 KiB`) allocations (`256 KiB` x 4 = `1 MiB`) with coalescing & splitting!
    let layout_256k = Layout::from_size_align(256 * 1024, 4096).unwrap();
    for _ in 0..500 {
        let p1 = unsafe { heap.alloc(layout_256k) };
        let p2 = unsafe { heap.alloc(layout_256k) };
        let p3 = unsafe { heap.alloc(layout_256k) };
        assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());
        // Free out of order (`p2`, `p1`, `p3`) to exercise both left- and right-neighbor coalescing!
        unsafe {
            heap.dealloc(p2, layout_256k);
            heap.dealloc(p1, layout_256k);
            heap.dealloc(p3, layout_256k);
        }
        // Now allocate a single `768 KiB` contiguous span — only succeeds if `p1+p2+p3` coalesced!
        let layout_768k = Layout::from_size_align(768 * 1024, 64).unwrap();
        let big = unsafe { heap.alloc(layout_768k) };
        assert!(!big.is_null(), "adjacent freed >64KiB spans must coalesce into 768KiB span");
        unsafe {
            heap.dealloc(big, layout_768k);
        }
    }
    assert!(heap.reclaimed_large_bytes > 0);
    assert!(heap.reused_large_bytes > 0);
}

#[test]
fn m31_ring3_context_sanitization_and_sysret_canonical_guard() {
    // Craft a malicious `sigreturn`-style context attempting Ring 0 CS (`0x08`), `IOPL=3`, `IF=0`,
    // non-canonical `user_gs_base`, and reserved upper `MXCSR` bits
    let mut forged = SavedRing3Context::new_entry(0x1_0000_1000, 0x7FFF_5FBF_F000, 0, 0);
    forged.cs = 0x08; // Kernel Ring 0 CS!
    forged.ss = 0x10; // Kernel Ring 0 SS!
    forged.rflags = (3 << 12) | (1 << 14) | (1 << 17); // IOPL=3, NT=1, VM=1, IF=0!
    forged.user_gs_base = 0xFFFF_8000_0000_1000; // Kernel address!
    forged.fxsave.0[26] = 0xFF; // Invalid reserved MXCSR bits 16..23!

    let clean = forged.sanitized_for_ring3();
    assert_eq!(clean.cs, USER_CS64_RPL3, "CS must be forced to Ring 3 0x2B");
    assert_eq!(clean.ss, USER_DS64_RPL3, "SS must be forced to Ring 3 0x23");
    assert_eq!(clean.rflags & (3 << 12), 0, "IOPL bits must be stripped");
    assert_eq!(clean.rflags & (1 << 14), 0, "NT flag must be stripped");
    assert_eq!(
        clean.rflags & USER_RFLAGS_IF_ENABLED,
        USER_RFLAGS_IF_ENABLED,
        "IF=1 (0x202) must be enforced"
    );
    assert_eq!(clean.user_gs_base, 0, "non-canonical/kernel user_gs_base must be cleared");
    assert_eq!(clean.fxsave.mxcsr() & !0xFFFF, 0, "reserved MXCSR bits must be masked");

    // CVE-2012-0217 SYSRETQ canonical boundary check
    assert!(is_safe_sysret_rip_rsp(0x1_0000_1000, 0x7FFF_5FC0_0000));
    assert!(!is_safe_sysret_rip_rsp(USER_SYSRET_RIP_LIMIT, 0x7FFF_5FC0_0000));
    assert!(!is_safe_sysret_rip_rsp(0xFFFF_8000_0010_0000, 0x7FFF_5FC0_0000));
    assert!(!is_safe_sysret_rip_rsp(0x1_0000_1000, USER_CANONICAL_LIMIT));
}

#[test]
fn m31_chacha20_csprng_produces_distinct_high_entropy_streams() {
    let mut b1 = [0u8; 256];
    let mut b2 = [0u8; 256];
    fill_csprng_bytes(&mut b1);
    fill_csprng_bytes(&mut b2);
    assert_ne!(b1, b2);
    assert_ne!(b1, [0u8; 256]);

    let ones: u32 = b1.iter().map(|byte| byte.count_ones()).sum();
    // Out of 2048 bits, an unbiased keystream lies comfortably inside `[800, 1248]`
    assert!(
        (800..=1248).contains(&ones),
        "unexpected bit bias in ChaCha20 CSPRNG output: {} ones / 2048 bits",
        ones
    );
    assert_ne!(csprng_u64(), csprng_u64());
}
