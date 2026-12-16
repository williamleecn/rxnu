//! Stage M244 (`Wave 13`) `rxnu-hal` TCB Unit Tests for x86_64 Leaf PTE `Bit 9` (`PTE_BORROWED_RO`):
//! 1. Verifies `PTE_BORROWED_RO == 1 << 9` (`0x200`) and strict rejection of writable, kernel, or uncacheable
//!    permissions on `to_borrowed_ro_pte_bits` and `map_4k_borrowed_ro_slice`.
//! 2. Verifies `W^X` immutability enforcement: `set_perms_4k*` rejects writable upgrades (`USER_RW`, `USER_RWX`)
//!    on `PTE_BORROWED_RO` PTEs with `Err(HalError::WxViolation)` while preserving `PTE_BORROWED_RO` across
//!    `USER_RO <-> USER_RX` transitions.
//! 3. Verifies CoW overwrite (`map_4k` with a private frame) clears `PTE_BORROWED_RO`, and verifies
//!    `unmapped_prefix_len`, `update_borrowed_ro_range_no_shootdown`, and `unmap_range_4k_no_shootdown`.

use rxnu_hal::mm::{PagePerms, UserPmap, PAGE_SIZE, PTE_BORROWED_RO};
use rxnu_hal::HalError;

#[test]
fn m244_pte_borrowed_ro_bit9_encoding_and_wx_upgrade_rejection() {
    assert_eq!(PTE_BORROWED_RO, 0x200);
    assert_eq!(
        PagePerms::USER_RW.to_borrowed_ro_pte_bits(),
        Err(HalError::InvalidArgument)
    );
    assert_eq!(
        PagePerms::USER_RWX.to_borrowed_ro_pte_bits(),
        Err(HalError::InvalidArgument)
    );
    assert_eq!(
        PagePerms::KERNEL_RO.to_borrowed_ro_pte_bits(),
        Err(HalError::InvalidArgument)
    );
    assert_eq!(
        PagePerms::KERNEL_MMIO_UC.to_borrowed_ro_pte_bits(),
        Err(HalError::InvalidArgument)
    );

    let ro_bits = PagePerms::USER_RO.to_borrowed_ro_pte_bits().unwrap();
    let rx_bits = PagePerms::USER_RX.to_borrowed_ro_pte_bits().unwrap();
    assert_ne!(ro_bits & PTE_BORROWED_RO, 0);
    assert_ne!(rx_bits & PTE_BORROWED_RO, 0);
    assert_eq!(ro_bits & (1 << 1), 0, "PTE_WRITABLE must never be set");

    let borrowed_pte = 0x0000_0001_2345_6000u64 | rx_bits;
    assert_eq!(
        PagePerms::apply_set_perms_to_pte(borrowed_pte, PagePerms::USER_RW, false),
        Err(HalError::WxViolation)
    );
    assert_eq!(
        PagePerms::apply_set_perms_to_pte(borrowed_pte, PagePerms::USER_RWX, true),
        Err(HalError::WxViolation)
    );
    let downgraded_ro =
        PagePerms::apply_set_perms_to_pte(borrowed_pte, PagePerms::USER_RO, false).unwrap();
    assert_ne!(downgraded_ro & PTE_BORROWED_RO, 0);
    assert_eq!(downgraded_ro & 0x000F_FFFF_FFFF_F000, 0x0000_0001_2345_6000);
}

#[test]
fn m244_user_pmap_borrowed_ro_slice_cow_overwrite_and_range_ops() {
    let pmap = UserPmap::new_host_simulated();
    let base = 0x0000_0002_4000_0000u64;
    let pas = [0x4000_1000u64, 0x4000_2000, 0x4000_3000, 0x4000_4000];

    assert_eq!(
        pmap.map_4k_borrowed_ro_slice(base, &pas, PagePerms::USER_RW),
        Err(HalError::InvalidArgument)
    );
    assert_eq!(pmap.unmapped_prefix_len(base, 8), 8);

    let newly = pmap
        .map_4k_borrowed_ro_slice(base, &pas, PagePerms::USER_RX)
        .unwrap();
    assert_eq!(newly, 4);
    // Re-mapping the first 2 pages as borrowed RO reports 0 newly borrowed slots
    assert_eq!(
        pmap.map_4k_borrowed_ro_slice(base, &pas[..2], PagePerms::USER_RX)
            .unwrap(),
        0
    );

    assert_eq!(pmap.unmapped_prefix_len(base, 8), 0);
    assert_eq!(pmap.unmapped_prefix_len(base - 2 * (PAGE_SIZE as u64), 8), 2);
    assert_eq!(pmap.translate(base + 0x123), Some(0x4000_1123));
    assert_eq!(pmap.translate_borrowed_ro_4k(base + 0x123), Some(0x4000_1000));

    // Direct writable set_perms on borrowed PTE must fail with WxViolation!
    assert_eq!(
        pmap.set_perms_4k(base, PagePerms::USER_RW),
        Err(HalError::WxViolation)
    );
    assert_eq!(
        pmap.set_perms_4k_user_jit_no_shootdown(base, PagePerms::USER_RWX),
        Err(HalError::WxViolation)
    );
    // Non-writable RX -> RO preserves PTE_BORROWED_RO
    pmap.set_perms_4k_no_shootdown(base, PagePerms::USER_RO)
        .unwrap();
    assert_eq!(pmap.translate_borrowed_ro_4k(base), Some(0x4000_1000));

    // CoW replacement on page 1 (`base + 4096`) clears PTE_BORROWED_RO and allows USER_RW!
    pmap.map_4k(base + (PAGE_SIZE as u64), 0x8888_0000, PagePerms::USER_RW)
        .unwrap();
    assert_eq!(pmap.translate_borrowed_ro_4k(base + (PAGE_SIZE as u64)), None);
    assert_eq!(pmap.translate(base + (PAGE_SIZE as u64)), Some(0x8888_0000));

    // Range permission update on borrowed PTEs (leaves page 1's owned RW PTE untouched!)
    let (unmapped_cnt, span) = pmap
        .update_borrowed_ro_range_no_shootdown(base, 4, false, PagePerms::USER_RO)
        .unwrap();
    assert_eq!(unmapped_cnt, 0);
    assert_eq!(
        span,
        Some((base + 2 * (PAGE_SIZE as u64), base + 3 * (PAGE_SIZE as u64)))
    );

    // Range unmap clears all 4 pages (3 remaining borrowed + 1 owned) and returns borrowed_cleared = 3!
    let (borrowed_cleared, unmap_span) = pmap.unmap_range_4k_no_shootdown(base, 4);
    assert_eq!(borrowed_cleared, 3);
    assert_eq!(unmap_span, Some((base, base + 3 * (PAGE_SIZE as u64))));
    assert_eq!(pmap.translate(base), None);
    assert_eq!(pmap.translate(base + (PAGE_SIZE as u64)), None);
}
