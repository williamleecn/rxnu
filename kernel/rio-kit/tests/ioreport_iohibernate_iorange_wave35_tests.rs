#![forbid(unsafe_code)]

//! Wave 35 Track 3 (Phase 231) integration tests for `rio_kit::ioreport_iohibernate_iorange_darwin25`.

use rio_kit::ioreport_iohibernate_iorange_darwin25::*;

#[test]
fn ioreport_constants_make_id_and_simple_value() {
    assert_eq!(K_IO_REPORT_FORMAT_SIMPLE, 1);
    assert_eq!(K_IO_REPORT_FORMAT_STATE, 2);
    assert_eq!(K_IO_REPORT_FORMAT_HISTOGRAM, 3);
    assert_eq!(K_IO_REPORT_FORMAT_SIMPLE_ARRAY, 4);
    assert_eq!(K_IO_REPORT_CATEGORY_POWER, 1 << 1);
    assert_eq!(K_IO_REPORT_CATEGORY_TRAFFIC, 1 << 2);
    assert_eq!(K_IO_REPORT_CATEGORY_PERFORMANCE, 1 << 3);

    assert_eq!(ioreport_make_id(*b"Hi world"), 0x4869_2077_6f72_6c64);
    let mut s = IoSimpleReportValue::new(10);
    s.add(25);
    assert_eq!(s.simple_value, 35);
    s.set(-5);
    assert_eq!(s.simple_value, -5);
}

#[test]
fn ioreport_state_machine_residency_and_transitions() {
    let ids = [ioreport_make_id(*b"\0\0\0\0IDLE"), ioreport_make_id(*b"\0\0\0\0BUSY")];
    let mut sm = IoStateReportMachine::new(&ids, 0, 100).unwrap();
    assert_eq!(sm.current_state(), 0);
    assert!(sm.transition_to(1, 250));
    assert_eq!(sm.states()[0].residency_ticks, 150);
    assert_eq!(sm.states()[1].intransitions, 1);
    assert!(sm.transition_to(0, 400));
    assert_eq!(sm.states()[1].residency_ticks, 150);
    assert_eq!(sm.states()[0].intransitions, 2);
    assert!(!sm.transition_to(99, 500));
}

#[test]
fn ioreport_histogram_linear_and_log2_buckets() {
    let mut lin = IoHistogramBucketTable::linear(4, 10).unwrap();
    assert_eq!(lin.bucket_count(), 4);
    assert_eq!(lin.record(5), 0);
    assert_eq!(lin.record(12), 1);
    assert_eq!(lin.record(19), 1);
    assert_eq!(lin.record(500), 3); // clamped to top bucket
    let b1 = lin.bucket(1).unwrap();
    assert_eq!(b1.bucket_hits, 2);
    assert_eq!(b1.bucket_min, 12);
    assert_eq!(b1.bucket_max, 19);
    assert_eq!(b1.bucket_sum, 31);

    let mut l2 = IoHistogramBucketTable::log2(8).unwrap();
    assert_eq!(l2.record(1), 0);
    assert_eq!(l2.record(8), 3);
    assert_eq!(l2.record(15), 3);
    assert_eq!(l2.bucket(3).unwrap().bucket_hits, 2);
}

#[test]
fn iohibernate_signatures_states_and_bitmap_runs() {
    assert_eq!(K_IO_HIBERNATE_HEADER_SIGNATURE, 0x7369_6d65);
    assert_eq!(K_IO_HIBERNATE_HEADER_INVALID_SIGNATURE, 0x7a7a_7a7a);
    assert_eq!(K_IO_HIBERNATE_HEADER_OPEN_SIGNATURE, 0xf1e0_be9d);
    assert_eq!(K_IO_HIBERNATE_STATE_INACTIVE, 0);
    assert_eq!(K_IO_HIBERNATE_STATE_HIBERNATING, 1);
    assert_eq!(K_IO_HIBERNATE_STATE_WAKING_FROM_HIBERNATE, 2);

    let mut bm = IoHibernateBitmap::new(100, 163).unwrap();
    assert!(bm.set_page(100, true));
    assert!(bm.set_page(101, true));
    assert!(bm.set_page(102, true));
    assert!(bm.set_page(150, true));
    assert!(!bm.set_page(200, true));
    let runs = bm.encode_dirty_runs();
    assert_eq!(runs, vec![(100, 3), (150, 1)]);
    let decoded = IoHibernateBitmap::decode_dirty_runs(100, 163, &runs).unwrap();
    assert_eq!(decoded, bm);
}

#[test]
fn iorange_allocator_alignment_fixed_and_coalescing() {
    let mut alloc = IoRangeAllocator::new(0x1000, 0x100);
    assert_eq!(alloc.get_fragment_count(), 1);
    assert_eq!(alloc.get_free_count(), 0x1000);

    let a = alloc.allocate(0x200, 0).unwrap();
    assert_eq!(a, 0x000);
    let b = alloc.allocate(0x100, 0x400).unwrap();
    assert_eq!(b, 0x400);
    assert_eq!(alloc.get_fragment_count(), 2); // [0x200..0x400], [0x500..0x1000]
    assert!(alloc.allocate_fixed(0x200, 0x200));
    assert!(!alloc.allocate_fixed(0x200, 0x100));
    assert_eq!(alloc.get_fragment_count(), 1);

    assert!(alloc.deallocate(0x200, 0x200));
    assert!(!alloc.deallocate(0x250, 0x100)); // overlap rejected
    assert!(alloc.deallocate(0x000, 0x200));
    assert!(alloc.deallocate(0x400, 0x100));
    assert_eq!(alloc.get_fragment_count(), 1);
    assert_eq!(alloc.get_free_count(), 0x1000);
}

#[test]
fn iointerrupt_accounting_indices_channel_ids_and_record() {
    assert_eq!(IA_NUM_INTERRUPT_ACCOUNTING_STATISTICS, 10);
    assert_eq!(K_INTERRUPT_ACCOUNTING_FIRST_LEVEL_COUNT_INDEX, 0);
    assert_eq!(K_INTERRUPT_ACCOUNTING_IDLE_EXITS_INDEX, 9);
    assert_eq!(K_INTERRUPT_ACCOUNTING_INVALID_STATISTIC_INDEX, 10);
    assert_eq!(K_INTERRUPT_ACCOUNTING_GROUP_NAME, "Interrupt Statistics (by index)");

    let ch = ia_get_channel_id(7, K_INTERRUPT_ACCOUNTING_TOTAL_THREAD_WAKEUPS_INDEX as u64);
    assert_eq!(ia_get_interrupt_index(ch), 7);
    assert_eq!(
        ia_get_statistic_index(ch),
        K_INTERRUPT_ACCOUNTING_TOTAL_THREAD_WAKEUPS_INDEX as u64
    );

    let mut rec = IoInterruptAccountingRecord::default();
    assert!(rec.record_stat(K_INTERRUPT_ACCOUNTING_FIRST_LEVEL_COUNT_INDEX, 42));
    assert!(rec.record_stat(K_INTERRUPT_ACCOUNTING_IDLE_EXITS_INDEX, 3));
    assert!(!rec.record_stat(K_INTERRUPT_ACCOUNTING_INVALID_STATISTIC_INDEX, 1));
    assert_eq!(rec.get_stat(K_INTERRUPT_ACCOUNTING_FIRST_LEVEL_COUNT_INDEX), Some(42));
    assert_eq!(rec.get_stat(K_INTERRUPT_ACCOUNTING_IDLE_EXITS_INDEX), Some(3));
}
