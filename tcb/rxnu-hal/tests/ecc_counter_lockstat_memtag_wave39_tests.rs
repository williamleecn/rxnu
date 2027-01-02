#![forbid(unsafe_code)]

use rxnu_hal::ecc_counter_lockstat_memtag_darwin25::*;
use std::sync::Arc;
use std::thread;

#[test]
fn ecc_wire_sizes_and_constants() {
    assert_eq!(core::mem::size_of::<EccEventWire>(), 10 * core::mem::size_of::<u32>());
    assert_eq!(core::mem::size_of::<LlcEventWire>(), 10 * core::mem::size_of::<u32>());
    assert_eq!(ECC_EVENT_INFO_DATA_ENTRIES, 8);
    assert_eq!(VM_ECC_PAGE_POISON_GRANULE, 128);
    assert_eq!(ECC_IS_CORRECTABLE, 0x01);
    assert_eq!(ECC_DB_CORRUPTED, 0x02);
    assert_eq!(ECC_REMOVE_ADDR, 0x10);
}

#[test]
fn ecc_fifo_eviction_and_pfn_retirement() {
    let mut ring = EccTelemetryRing::new(2);
    ring.record_event(LegacyEccEvent::new(1, &[10, 20]));
    ring.record_event(LegacyEccEvent::new(2, &[30]));
    ring.record_event(LegacyEccEvent::new(3, &[40]));
    assert_eq!(ring.dropped_events(), 1);
    assert_eq!(ring.next_event().unwrap().id, 2);
    assert_eq!(ring.next_event().unwrap().id, 3);
    assert!(ring.next_event().is_none());

    // Correctable error increments CE counter without retiring PFN.
    ring.log_memory_error(0x0020_1000, ECC_IS_CORRECTABLE, 3);
    assert_eq!(ring.correction_count(), 3);
    assert!(!ring.is_pfn_retired(0x201));

    // Uncorrectable error retires PFN and records DB corruption flag if set.
    ring.log_memory_error(0x0020_1000, ECC_DB_CORRUPTED, 0);
    assert!(ring.is_db_corrupted());
    assert_eq!(ring.uncorrectable_count(), 1);
    assert!(ring.is_pfn_retired(0x201));

    // Duplicate retirement is idempotent.
    ring.log_memory_error(0x0020_1000, ECC_NONE, 0);
    assert_eq!(ring.retired_pfns().len(), 1);

    // ECC_REMOVE_ADDR unretires the PFN.
    ring.log_memory_error(0x0020_1000, ECC_REMOVE_ADDR, 0);
    assert!(!ring.is_pfn_retired(0x201));
}

#[test]
fn llc_error_telemetry_recording() {
    let mut ring = EccTelemetryRing::new(4);
    let ev = LlcEventWire {
        version: LLC_EVENT_V1,
        sts: 0xDEAD_BEEF,
        inf: 0x1122,
        adr: 0x0001_0000,
        syn: 0x42,
        way: 7,
    };
    ring.log_llc_error(ev);
    assert_eq!(ring.llc_error_count(), 1);
    assert_eq!(ring.last_llc_event(), Some(ev));
}

#[test]
fn scalable_per_cpu_counter_cacheline_alignment_and_8_thread_sum() {
    assert_eq!(core::mem::align_of::<CacheAlignedCounterSlot>(), 64);
    assert!(core::mem::size_of::<CacheAlignedCounterSlot>() >= 64);

    let counter = Arc::new(ScalablePerCpuCounter::<8>::new());
    let mut handles = Vec::new();
    for cpu in 0..8usize {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            for _ in 0..1_000 {
                c.inc(cpu);
            }
            c.add(cpu, 250);
            for _ in 0..50 {
                c.dec(cpu);
            }
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
    }
    // Each thread: +1000 + 250 - 50 = +1200; 8 * 1200 = 9600
    assert_eq!(counter.load(), 9_600);
}

#[test]
fn lock_group_stat_aggregation_and_formatting() {
    assert_eq!(LOCKGROUP_MAX_NAME, 64);
    let mut a = LockGroupStatEntry::new("vm_map");
    let mut b = LockGroupStatEntry::new("vm_map");
    a.record_direct(75);
    b.record_miss(25, 500);
    a.merge_from(&b);
    assert_eq!(a.held, 100);
    assert_eq!(a.direct, 75);
    assert_eq!(a.miss, 25);
    assert_eq!(a.wait_ticks, 500);
    assert_eq!(a.contention_permille(), 250);

    let s = a.format_summary();
    assert!(s.contains("lockgrp=vm_map"));
    assert!(s.contains("contention_pm=250"));
}

#[test]
fn vm_memtag_insert_extract_and_canonicalize() {
    let kaddr: u64 = 0xFFFF_FF80_0012_3456;
    let tagged_k = vm_memtag_assign_tag(kaddr, 0x0A);
    assert_eq!(vm_memtag_extract_tag(tagged_k), 0x0A);
    assert!(vm_memtag_verify_match(tagged_k, 0x0A));
    assert!(!vm_memtag_verify_match(tagged_k, 0x0B));
    assert_eq!(vm_memtag_extract_tag(vm_memtag_canonicalize_kernel(tagged_k)), 0x0F);

    let uaddr: u64 = 0x0000_0001_00AB_CDEF;
    let tagged_u = vm_memtag_insert_tag(uaddr, 0x05);
    assert_eq!(vm_memtag_extract_tag(tagged_u), 0x05);
    assert_eq!(vm_memtag_canonicalize_user(tagged_u), uaddr);
}

#[test]
fn vm_memtag_preserves_upper_4_and_lower_56_bits() {
    let orig: u64 = 0xA5A5_1234_5678_9ABC;
    let retagged = vm_memtag_assign_tag(orig, 0x0C);
    assert_eq!(retagged & !VM_MEMTAG_MASK, orig & !VM_MEMTAG_MASK);
    assert_eq!(vm_memtag_extract_tag(retagged), 0x0C);
}
