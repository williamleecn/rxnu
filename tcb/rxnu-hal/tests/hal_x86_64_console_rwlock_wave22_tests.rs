#![forbid(unsafe_code)]

use rxnu_hal::arch::*;
use rxnu_hal::console::{console_is_initialized, has_serial_rx_byte};
use rxnu_hal::sync::snapshot_lock_stats;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn cr0_control_register_bits_match_intel_sdm_and_xnu() {
    assert_eq!(CR0_PE, 1 << 0);
    assert_eq!(CR0_MP, 1 << 1);
    assert_eq!(CR0_EM, 1 << 2);
    assert_eq!(CR0_TS, 1 << 3);
    assert_eq!(CR0_ET, 1 << 4);
    assert_eq!(CR0_NE, 1 << 5);
    assert_eq!(CR0_WP, 1 << 16);
    assert_eq!(CR0_AM, 1 << 18);
    assert_eq!(CR0_NW, 1 << 29);
    assert_eq!(CR0_CD, 1 << 30);
    assert_eq!(CR0_PG, 1 << 31);
}

#[test]
fn cr4_control_register_bits_match_intel_sdm_and_xnu() {
    assert_eq!(CR4_VME, 1 << 0);
    assert_eq!(CR4_PVI, 1 << 1);
    assert_eq!(CR4_TSD, 1 << 2);
    assert_eq!(CR4_DE, 1 << 3);
    assert_eq!(CR4_PSE, 1 << 4);
    assert_eq!(CR4_PAE, 1 << 5);
    assert_eq!(CR4_MCE, 1 << 6);
    assert_eq!(CR4_PGE, 1 << 7);
    assert_eq!(CR4_PCE, 1 << 8);
    assert_eq!(CR4_OSFXSR, 1 << 9);
    assert_eq!(CR4_OSXMMEXCPT, 1 << 10);
    assert_eq!(CR4_UMIP, 1 << 11);
    assert_eq!(CR4_LA57, 1 << 12);
    assert_eq!(CR4_VMXE, 1 << 13);
    assert_eq!(CR4_SMXE, 1 << 14);
    assert_eq!(CR4_FSGSBASE, 1 << 16);
    assert_eq!(CR4_PCIDE, 1 << 17);
    assert_eq!(CR4_OSXSAVE, 1 << 18);
    assert_eq!(CR4_SMEP, 1 << 20);
    assert_eq!(CR4_SMAP, 1 << 21);
    assert_eq!(CR4_PKE, 1 << 22);
}

#[test]
fn architectural_msr_addresses_and_efer_bits_match_xnu() {
    assert_eq!(MSR_IA32_APIC_BASE, 0x1B);
    assert_eq!(MSR_IA32_PAT, 0x277);
    assert_eq!(MSR_IA32_TSC_DEADLINE, 0x6E0);
    assert_eq!(MSR_IA32_EFER, 0xC000_0080);
    assert_eq!(MSR_IA32_STAR, 0xC000_0081);
    assert_eq!(MSR_IA32_LSTAR, 0xC000_0082);
    assert_eq!(MSR_IA32_CSTAR, 0xC000_0083);
    assert_eq!(MSR_IA32_FMASK, 0xC000_0084);
    assert_eq!(MSR_IA32_FS_BASE, 0xC000_0100);
    assert_eq!(MSR_IA32_GS_BASE, 0xC000_0101);
    assert_eq!(MSR_IA32_KERNEL_GS_BASE, 0xC000_0102);
    assert_eq!(MSR_IA32_TSC_AUX, 0xC000_0103);

    assert_eq!(EFER_SCE, 1 << 0);
    assert_eq!(EFER_LME, 1 << 8);
    assert_eq!(EFER_LMA, 1 << 10);
    assert_eq!(EFER_NXE, 1 << 11);
}

#[test]
fn rflags_bits_match_eflags_h_and_user_rflags_safe_mask() {
    assert_eq!(RFLAGS_CF, 0x0000_0001);
    assert_eq!(RFLAGS_PF, 0x0000_0004);
    assert_eq!(RFLAGS_AF, 0x0000_0010);
    assert_eq!(RFLAGS_ZF, 0x0000_0040);
    assert_eq!(RFLAGS_SF, 0x0000_0080);
    assert_eq!(RFLAGS_TF, 0x0000_0100);
    assert_eq!(RFLAGS_IF, 0x0000_0200);
    assert_eq!(RFLAGS_DF, 0x0000_0400);
    assert_eq!(RFLAGS_OF, 0x0000_0800);
    assert_eq!(RFLAGS_IOPL_MASK, 0x0000_3000);
    assert_eq!(RFLAGS_NT, 0x0000_4000);
    assert_eq!(RFLAGS_RF, 0x0001_0000);
    assert_eq!(RFLAGS_VM, 0x0002_0000);
    assert_eq!(RFLAGS_AC, 0x0004_0000);
    assert_eq!(RFLAGS_VIF, 0x0008_0000);
    assert_eq!(RFLAGS_VIP, 0x0010_0000);
    assert_eq!(RFLAGS_ID, 0x0020_0000);

    let safe_expected = RFLAGS_CF
        | RFLAGS_PF
        | RFLAGS_AF
        | RFLAGS_ZF
        | RFLAGS_SF
        | RFLAGS_TF
        | RFLAGS_DF
        | RFLAGS_OF
        | RFLAGS_AC
        | RFLAGS_ID;
    assert_eq!(USER_RFLAGS_SAFE_MASK, safe_expected);
    assert_eq!(USER_RFLAGS_SAFE_MASK & RFLAGS_IOPL_MASK, 0);
    assert_eq!(USER_RFLAGS_SAFE_MASK & RFLAGS_NT, 0);
    assert_eq!(USER_RFLAGS_SAFE_MASK & RFLAGS_VM, 0);
    assert_eq!(USER_RFLAGS_SAFE_MASK & RFLAGS_VIF, 0);
    assert_eq!(USER_RFLAGS_SAFE_MASK & RFLAGS_VIP, 0);
}

#[test]
fn xcr0_xfem_bits_match_xnu_proc_reg_h() {
    assert_eq!(XCR0_X87, 1 << 0);
    assert_eq!(XCR0_SSE, 1 << 1);
    assert_eq!(XCR0_AVX, 1 << 2);
    assert_eq!(XCR0_OPMASK, 1 << 5);
    assert_eq!(XCR0_ZMM_HI256, 1 << 6);
    assert_eq!(XCR0_HI16_ZMM, 1 << 7);
}

#[test]
fn console_rwlock_eight_thread_concurrent_readers_take_zero_spinlocks() {
    let threads = 8usize;
    let iters = 2_000usize;
    let barrier = Arc::new(Barrier::new(threads));

    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            for _ in 0..iters {
                let _ = console_is_initialized();
                let _ = has_serial_rx_byte();
            }
        }));
    }
    for h in handles {
        h.join().expect("reader thread panicked");
    }
    let after = snapshot_lock_stats();

    let spin_delta = (after.spin_fast + after.spin_contended)
        .saturating_sub(before.spin_fast + before.spin_contended);
    let rw_read_delta = (after.rw_read_fast + after.rw_read_contended)
        .saturating_sub(before.rw_read_fast + before.rw_read_contended);

    assert_eq!(
        spin_delta, 0,
        "expected 0 IrqSpinLock acquisitions from concurrent console readers, got {spin_delta}"
    );
    assert!(
        rw_read_delta >= (threads * iters * 2) as u64,
        "expected at least {} IrqRwLock read acquisitions, got {rw_read_delta}",
        threads * iters * 2
    );
}
