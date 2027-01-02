#![forbid(unsafe_code)]

use rio_kit::iobuffer_cmdpool_filter_debug_darwin25::*;

#[test]
fn test_iobuffer_physical_mask_valid_and_rw() {
    let opts = K_IO_MEMORY_PHYSICALLY_CONTIGUOUS | K_IO_MEMORY_KERNEL_USER_SHARED;
    let mut desc = IoBufferMemoryDescriptor::init_with_physical_mask(
        opts,
        4096,
        4096,
        0x0000_0000_FFFF_FFFF,
        0x0010_0000,
    )
    .expect("valid contiguous descriptor");
    assert!(desc.is_physically_contiguous());
    assert_eq!(desc.sharing_type(), K_IO_MEMORY_KERNEL_USER_SHARED);
    assert_eq!(desc.get_physical_segment(0), Some((0x0010_0000, 4096)));
    assert_eq!(desc.get_physical_segment(1024), Some((0x0010_0400, 3072)));
    assert_eq!(desc.get_physical_segment(4096), None);

    desc.write_bytes(16, b"RXNU-W41").unwrap();
    assert_eq!(desc.read_bytes(16, 8).unwrap(), b"RXNU-W41");
}

#[test]
fn test_iobuffer_rejects_invalid_configs() {
    assert_eq!(
        IoBufferMemoryDescriptor::init_with_physical_mask(0, 0, 4096, u64::MAX, 0).unwrap_err(),
        IoBufferError::ZeroCapacity
    );
    assert_eq!(
        IoBufferMemoryDescriptor::init_with_physical_mask(0, 64, 3, u64::MAX, 0).unwrap_err(),
        IoBufferError::InvalidAlignment
    );
    assert_eq!(
        IoBufferMemoryDescriptor::init_with_physical_mask(
            K_IO_MEMORY_PHYSICALLY_CONTIGUOUS | K_IO_MEMORY_PAGEABLE,
            64,
            64,
            u64::MAX,
            0x1000,
        )
        .unwrap_err(),
        IoBufferError::IncompatibleOptions
    );
    assert_eq!(
        IoBufferMemoryDescriptor::init_with_physical_mask(
            0,
            4096,
            4096,
            0xFFFF_FFFF,
            0x1_0000_0000,
        )
        .unwrap_err(),
        IoBufferError::AddressOutsideMask
    );
}

#[test]
fn test_interleaved_descriptor_segments_and_clear() {
    let mut desc = IoInterleavedMemoryDescriptor::init_with_capacity(1024, 1);
    desc.set_memory_descriptor(10, 64, 256, 0x2000).unwrap();
    desc.set_memory_descriptor(20, 0, 512, 0x8000).unwrap();
    assert_eq!(desc.total_length(), 768);
    assert_eq!(desc.slice_count(), 2);

    assert_eq!(desc.get_physical_segment(0), Some((10, 0x2040, 256)));
    assert_eq!(desc.get_physical_segment(200), Some((10, 0x2108, 56)));
    assert_eq!(desc.get_physical_segment(256), Some((20, 0x8000, 512)));
    assert_eq!(desc.get_physical_segment(768), None);

    assert_eq!(
        desc.set_memory_descriptor(30, 0, 300, 0xC000).unwrap_err(),
        InterleavedError::CapacityExceeded
    );

    desc.clear_memory_descriptors(2);
    assert_eq!(desc.direction(), 2);
    assert_eq!(desc.total_length(), 0);
    assert_eq!(desc.slice_count(), 0);
}

#[test]
fn test_command_pool_growth_exhaustion_and_double_return() {
    let pool = IoCommandPool::with_default_size(3);
    assert_eq!(pool.free_count(), K_IO_COMMAND_POOL_DEFAULT_SIZE);

    let c1 = pool.get_command(false).unwrap();
    let c2 = pool.get_command(false).unwrap();
    let c3 = pool.get_command(false).unwrap();
    assert_eq!(pool.in_use_count(), 3);
    assert_eq!(pool.high_water_in_use(), 3);

    assert_eq!(pool.get_command(true).unwrap_err(), CommandPoolError::WouldBlock);
    assert_eq!(pool.blocked_requests(), 1);

    pool.return_command(c2).unwrap();
    assert_eq!(
        pool.return_command(c2).unwrap_err(),
        CommandPoolError::DoubleReturn
    );
    assert_eq!(pool.free_count(), 1);
    pool.return_command(c1).unwrap();
    pool.return_command(c3).unwrap();
    assert_eq!(pool.in_use_count(), 0);
    assert_eq!(pool.free_count(), 3);
}

fn shared_line_filter(ctx: u64, _vec: u32) -> bool {
    // Only claim odd-numbered hardware status payloads.
    (ctx & 1) == 1
}

#[test]
fn test_filter_interrupt_event_source_suppresses_spurious() {
    let src = IoFilterInterruptEventSource::new(42, shared_line_filter, true);
    assert_eq!(src.irq_vector(), 42);

    assert!(!src.primary_interrupt_occurred(0));
    assert!(src.primary_interrupt_occurred(1));
    assert!(!src.primary_interrupt_occurred(2));
    assert!(src.primary_interrupt_occurred(3));

    let st = src.stats();
    assert_eq!(st.primary_hits, 4);
    assert_eq!(st.filtered_suppressed, 2);
    assert_eq!(st.secondary_dispatched, 2);
    assert_eq!(st.pending_signals, 2);

    assert_eq!(src.drain_secondary_actions(), 2);
    assert_eq!(src.drain_secondary_actions(), 0);

    src.set_enabled(false);
    assert!(!src.primary_interrupt_occurred(5));
    assert_eq!(src.stats().primary_hits, 4);
}

#[test]
fn test_iokit_debug_boot_arg_parser() {
    let args = "-v io=0x104400001 iotrace=0x80025 dk=0x1f keepsyms=1";
    let flags = parse_io_boot_arg(args).expect("valid boot args");
    assert_eq!(
        flags.io_log,
        K_IO_LOG_EXCLAVES | K_IO_STATISTICS | K_IO_TRACKING | K_IO_LOG_ATTACH
    );
    assert_eq!(
        flags.io_trace,
        K_IO_TRACE_IO_SERVICE | K_IO_TRACE_TIMERS | K_IO_TRACE_EVENT_SOURCES | K_IO_TRACE_INTERRUPTS
    );
    assert_eq!(
        flags.driverkit_flags,
        K_IO_DK_ENABLE | K_IO_DK_LOG_SETUP | K_IO_DK_LOG_IPC | K_IO_DK_LOG_PM | K_IO_DK_LOG_MESSAGES
    );
    assert_eq!(
        parse_io_boot_arg("io=not_a_number").unwrap_err(),
        IoDebugParseError::InvalidInteger
    );
}

#[test]
fn test_iokit_object_leak_tracker() {
    let tracker = IoObjectLeakTracker::new();
    tracker.record_alloc("IOBufferMemoryDescriptor");
    tracker.record_alloc("IOBufferMemoryDescriptor");
    tracker.record_alloc("IOCommandPool");
    tracker.record_free("IOCommandPool");
    tracker.record_free("IOBufferMemoryDescriptor");

    assert_eq!(tracker.live_count("IOBufferMemoryDescriptor"), 1);
    assert_eq!(tracker.live_count("IOCommandPool"), 0);
    assert_eq!(tracker.total_live(), 1);

    let leaked = tracker.leaked_classes();
    assert_eq!(leaked.len(), 1);
    assert_eq!(leaked[0].0, "IOBufferMemoryDescriptor");
    assert_eq!(leaked[0].1, 1);
}
