#![forbid(unsafe_code)]

use rxnu_hal::circle_queue_arith128_filter_darwin25::{
    add128_128, bit, bit_count, bit_first, bit_next, bit_rol64, bit_ror64, bitmap_and_not,
    bitmap_clear, bitmap_first, bitmap_len, bitmap_lsb_first, bitmap_lsb_next, bitmap_set,
    bitmap_test, bits_deposit, bits_extract, bits_mask, bits_range, lck_mcs_id_cpu,
    lck_mcs_id_make, lsb_first, lsb_next, mul64x64, mul_add_u128, mul_div_i128, mul_div_u128,
    multi_overflow, narrow_u128_checked, narrow_u128_saturating, scale_ticks_to_ns,
    AdaptiveSpinCtx, FilterVerdict, IndexCircleQueue, LckMcsSlot, LckType, LockWord,
    MachMsgFilterRule, MachMsgFilterTable, Uint128Data, LOCK_WORD_HAS_WAITERS,
    LOCK_WORD_INTERLOCK, LOCK_WORD_PROMOTED, LOCK_WORD_UPGRADE_REQ, LOCK_WORD_WRITER_HELD,
    MACH_MSG_FILTER_CALLBACKS_CURRENT, MACH_MSG_FILTER_CALLBACKS_VERSION_0,
    MACH_MSG_FILTER_CALLBACKS_VERSION_1,
};

#[test]
fn circle_queue_head_tail_rotate_and_mid_remove() {
    let mut q = IndexCircleQueue::new();
    assert!(q.is_empty());
    assert!(q.verify_invariants());

    let (i1, became) = q.enqueue_tail(10);
    assert!(became);
    let (i2, became) = q.enqueue_tail(20);
    assert!(!became);
    let (i3, _) = q.enqueue_head(5);
    assert_eq!(q.len(), 3);
    assert_eq!(q.iter_indices(), vec![i3, i1, i2]);
    assert_eq!(q.iter_rev_indices(), vec![i2, i1, i3]);
    assert!(q.verify_invariants());

    q.rotate_head_forward();
    assert_eq!(q.iter_indices(), vec![i1, i2, i3]);
    assert!(q.verify_invariants());

    q.rotate_head_backward();
    assert_eq!(q.iter_indices(), vec![i3, i1, i2]);
    assert!(q.verify_invariants());

    assert_eq!(q.remove(i1), Some(10));
    assert_eq!(q.len(), 2);
    assert_eq!(q.iter_indices(), vec![i3, i2]);
    assert!(q.verify_invariants());

    assert_eq!(q.dequeue_tail(), Some(20));
    assert_eq!(q.dequeue_head(), Some(5));
    assert!(q.is_empty());
    assert!(q.verify_invariants());
}

#[test]
fn arith128_mul_div_and_tick_scaling_without_overflow() {
    let mut acc = Uint128Data { high: 1, low: u64::MAX };
    add128_128(&mut acc, Uint128Data { high: 2, low: 5 });
    assert_eq!(acc.high, 4);
    assert_eq!(acc.low, 4);

    let p = mul64x64(1u64 << 40, 1u64 << 30);
    assert_eq!(p.high, 1u64 << 6);
    assert_eq!(p.low, 0);
    assert_eq!(multi_overflow(1u64 << 40, 1u64 << 30), 1u64 << 6);
    assert_eq!(mul_add_u128(10, 20, 7), 207);

    assert_eq!(scale_ticks_to_ns(1_000_000_000_000, 1_000_000_000, 24_000_000), Some(41_666_666_666_666));
    assert_eq!(mul_div_u128(u64::MAX, 2, 2), Some(u64::MAX));
    assert_eq!(mul_div_u128(u64::MAX, 2, 1), None);
    assert_eq!(mul_div_u128(10, 10, 0), None);
    assert_eq!(mul_div_i128(-1_000_000_000_000, 3, 2), Some(-1_500_000_000_000));
    assert_eq!(narrow_u128_saturating((u64::MAX as u128) + 99), u64::MAX);
    assert_eq!(narrow_u128_checked((u64::MAX as u128) + 1), None);
}

#[test]
fn bits_scalar_extract_deposit_and_scans() {
    assert_eq!(bit(5), 32);
    assert_eq!(bits_mask(4), 0xF);
    assert_eq!(bits_mask(64), u64::MAX);
    assert_eq!(bits_extract(0xABCD_1234, 8, 8), 0x12);
    assert_eq!(bits_range(0xABCD_1234, 15, 8), 0x12);
    assert_eq!(bits_deposit(0xFF00, 0xA, 4, 4), 0xFFA0);
    assert_eq!(bit_ror64(bit_rol64(0x0123_4567_89AB_CDEF, 13), 13), 0x0123_4567_89AB_CDEF);

    let w = (1u64 << 3) | (1u64 << 17) | (1u64 << 63);
    assert_eq!(bit_first(w), 63);
    assert_eq!(bit_next(w, 63), 17);
    assert_eq!(bit_next(w, 17), 3);
    assert_eq!(bit_next(w, 3), -1);
    assert_eq!(lsb_first(w), 3);
    assert_eq!(lsb_next(w, 3), 17);
    assert_eq!(lsb_next(w, 17), 63);
    assert_eq!(lsb_next(w, 63), -1);
    assert_eq!(bit_count(w), 3);
}

#[test]
fn bitmap_multiword_scans_and_and_not() {
    let nbits = 192;
    let mut map = vec![0u64; bitmap_len(nbits)];
    let mut mask = vec![0u64; bitmap_len(nbits)];
    let mut out = vec![0u64; bitmap_len(nbits)];

    bitmap_set(&mut map, 5);
    bitmap_set(&mut map, 64);
    bitmap_set(&mut map, 130);
    assert!(bitmap_test(&map, 64));
    assert_eq!(bitmap_lsb_first(&map, nbits), 5);
    assert_eq!(bitmap_lsb_next(&map, nbits, 5), 64);
    assert_eq!(bitmap_lsb_next(&map, nbits, 64), 130);
    assert_eq!(bitmap_lsb_next(&map, nbits, 130), -1);
    assert_eq!(bitmap_first(&map, nbits), 130);

    bitmap_set(&mut mask, 64);
    bitmap_and_not(&mut out, &map, &mask, nbits);
    assert!(!bitmap_test(&out, 64));
    assert!(bitmap_test(&out, 5));
    assert!(bitmap_test(&out, 130));

    bitmap_clear(&mut map, 130);
    assert_eq!(bitmap_first(&map, nbits), 64);
}

#[test]
fn lock_word_bitpacking_and_mcs_id_transitions() {
    let id = lck_mcs_id_make(12, LckMcsSlot::Spinning1);
    assert_eq!(lck_mcs_id_cpu(id), 12);
    assert_eq!(id & 0x3, LckMcsSlot::Spinning1 as u16);

    let mut lw = LockWord::new(LckType::Rw);
    assert_eq!(lw.lock_type(), LckType::Rw as u8);
    assert!(lw.try_acquire_shared());
    assert!(lw.try_acquire_shared());
    assert_eq!(lw.shared_count(), 2);

    lw.set_flag(LOCK_WORD_UPGRADE_REQ | LOCK_WORD_HAS_WAITERS | LOCK_WORD_PROMOTED, true);
    assert!(lw.upgrade_requested());
    assert!(lw.has_waiters());
    assert!(lw.is_promoted());
    assert!(!lw.try_acquire_shared());

    lw.set_flag(LOCK_WORD_INTERLOCK, true);
    assert!(lw.is_interlocked());
    assert!(lw.release_shared());
    assert!(lw.release_shared());
    assert!(!lw.release_shared());

    lw.set_flag(LOCK_WORD_WRITER_HELD, true);
    assert!(lw.writer_held());
    assert!(!lw.try_acquire_shared());
}

#[test]
fn adaptive_spin_exponential_backoff_and_preempt_expiry() {
    let mut ctx = AdaptiveSpinCtx::new(100, 50, 8);
    assert_eq!(ctx.step(105, false), 1);
    assert_eq!(ctx.step(110, false), 2);
    assert_eq!(ctx.step(115, false), 4);
    assert_eq!(ctx.step(120, false), 8);
    assert_eq!(ctx.step(125, false), 8);
    assert!(!ctx.expired);
    assert_eq!(ctx.snoops, 5);

    assert_eq!(ctx.step(130, true), 0);
    assert!(ctx.expired);

    let mut deadline_ctx = AdaptiveSpinCtx::new(10, 20, 4);
    assert_eq!(deadline_ctx.step(31, false), 0);
    assert!(deadline_ctx.expired);
}

#[test]
fn mach_msg_filter_policy_evaluation_and_version_gate() {
    let mut tbl = MachMsgFilterTable::new(MACH_MSG_FILTER_CALLBACKS_CURRENT, FilterVerdict::Deny);
    assert!(tbl.at_least(MACH_MSG_FILTER_CALLBACKS_VERSION_0));
    assert!(tbl.at_least(MACH_MSG_FILTER_CALLBACKS_VERSION_1));

    tbl.add_rule(MachMsgFilterRule {
        port_label: 7,
        kobject_kind: 2,
        msgid_start: 1000,
        msgid_end: 1010,
        policy_id: 42,
        verdict: FilterVerdict::Allow,
    });
    tbl.add_rule(MachMsgFilterRule {
        port_label: 7,
        kobject_kind: 2,
        msgid_start: 2000,
        msgid_end: 2005,
        policy_id: 99,
        verdict: FilterVerdict::Audit,
    });

    assert_eq!(tbl.evaluate(7, 2, 1005), (FilterVerdict::Allow, 42));
    assert_eq!(tbl.evaluate(7, 2, 2000), (FilterVerdict::Audit, 99));
    assert_eq!(tbl.evaluate(7, 2, 1500), (FilterVerdict::Deny, 0));
    assert_eq!(tbl.evaluate(8, 2, 1005), (FilterVerdict::Deny, 0));
}
