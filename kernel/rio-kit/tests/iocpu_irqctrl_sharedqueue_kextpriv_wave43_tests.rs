#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rio_kit::iocpu_irqctrl_sharedqueue_kextpriv_darwin25::{
    merge_provider_properties, resolve_kext_dependency_order, DataQueueError, DeviceMemoryError,
    InitElement, IoCpuError, IoCpuInterruptController, IoCpuState, IoDeviceMemory,
    IoInterruptController, IoSharedDataQueue, IoSharedInterruptController, IrqCtrlError,
    KextGraphError, OsKextLoadedKextSummary, OsKextLoadedKextSummaryHeader, PropertyMergeError,
    DATA_QUEUE_ENTRY_HEADER_SIZE, K_IO_CPU_STATE_COUNT, K_IO_CPU_STATE_RUNNING,
    K_IO_CPU_STATE_STOPPED, K_IO_CPU_STATE_UNINITALIZED, K_IO_CPU_STATE_UNREGISTERED,
    K_IO_INTERRUPT_TYPE_EDGE, K_IO_INTERRUPT_TYPE_LEVEL, K_IO_PROVIDER_MERGE_PROPERTIES_KEY,
    K_IO_PROVIDER_PARENT_MERGE_PROPERTIES_KEY, K_KC_TYPE_AUXILIARY, K_KC_TYPE_PRIMARY,
    K_OS_BUNDLE_DEPENDENCIES_KEY, K_OS_BUNDLE_LOAD_TAG_KEY, K_OS_KEXT_CODELESS_KEXT_LOAD_ADDR,
    K_OS_KEXT_EXCLUDE_ALL, K_OS_KEXT_LOADED_KEXT_SUMMARY_VERSION,
};

#[test]
fn iocpu_lifecycle_and_root_dispatch() {
    assert_eq!(K_IO_CPU_STATE_UNREGISTERED, 0);
    assert_eq!(K_IO_CPU_STATE_UNINITALIZED, 1);
    assert_eq!(K_IO_CPU_STATE_STOPPED, 2);
    assert_eq!(K_IO_CPU_STATE_RUNNING, 3);
    assert_eq!(K_IO_CPU_STATE_COUNT, 4);

    let ic = IoCpuInterruptController::new(32, 8);
    ic.register_cpu_interrupt_controller();
    assert!(ic.is_root_registered());

    ic.register_cpu(0, "CPU0").unwrap();
    assert_eq!(ic.get_cpu(0).unwrap().state, IoCpuState::Uninitalized);
    assert_eq!(ic.register_cpu(0, "DUP"), Err(IoCpuError::AlreadyRegistered(0)));

    assert_eq!(ic.init_cpu(0, true).unwrap(), IoCpuState::Running);
    ic.enable_cpu_time_base(0, true).unwrap();
    assert_eq!(ic.enable_cpu_interrupt(0).unwrap(), 1);
    ic.signal_cpu(0).unwrap();
    ic.signal_cpu_deferred(0).unwrap();
    assert!(ic.get_cpu(0).unwrap().pending_deferred_ipi);
    ic.signal_cpu_cancel(0).unwrap();
    assert!(!ic.get_cpu(0).unwrap().pending_deferred_ipi);

    ic.register_interrupt(5, 0xABCD, K_IO_INTERRUPT_TYPE_LEVEL).unwrap();
    assert_eq!(ic.handle_interrupt(5, 0).unwrap(), None);
    ic.enable_interrupt(5).unwrap();
    ic.cause_interrupt(5).unwrap();
    assert_eq!(ic.handle_interrupt(5, 0).unwrap(), Some(0xABCD));
    assert_eq!(ic.dispatch_log(), vec![(5, 0)]);

    ic.quiesce_cpu(0).unwrap();
    assert_eq!(ic.get_cpu(0).unwrap().state, IoCpuState::Stopped);
    ic.start_cpu(0, 0x1000, 0x2000).unwrap();
    assert_eq!(ic.get_cpu(0).unwrap().state, IoCpuState::Running);
    ic.detach_cpu(0).unwrap();
    assert_eq!(ic.enabled_cpu_count(), 0);
    assert_eq!(ic.cpu_group_size(), 0);
}

#[test]
fn iointerrupt_controller_edge_level_eoi_and_cascade() {
    let parent = IoInterruptController::new(16);
    parent.register_vector(2, K_IO_INTERRUPT_TYPE_EDGE, false, 0x200, 1).unwrap();
    parent.register_vector(3, K_IO_INTERRUPT_TYPE_LEVEL, false, 0x300, 2).unwrap();
    assert_eq!(
        parent.register_vector(2, K_IO_INTERRUPT_TYPE_EDGE, false, 0x201, 0),
        Err(IrqCtrlError::AlreadyRegistered(2))
    );
    assert_eq!(parent.handle_interrupt(2).unwrap(), None);
    assert_eq!(parent.spurious_count(), 1);

    parent.enable_vector(2).unwrap();
    parent.enable_vector(3).unwrap();
    assert_eq!(parent.handle_interrupt(2).unwrap(), Some(0x200));
    assert_eq!(parent.handle_interrupt(3).unwrap(), Some(0x300));

    let trace = parent.eoi_trace();
    let edge_steps: Vec<&str> = trace.iter().filter(|e| e.vector == 2).map(|e| e.step).collect();
    let level_steps: Vec<&str> = trace.iter().filter(|e| e.vector == 3).map(|e| e.step).collect();
    assert_eq!(edge_steps, vec!["eoi", "dispatch"]);
    assert_eq!(level_steps, vec!["mask_hard", "dispatch", "eoi", "unmask_hard"]);

    let shared = IoSharedInterruptController::init_interrupt_controller(&parent, 7, true).unwrap();
    shared.register_child(0, 0xC0).unwrap();
    shared.register_child(1, 0xC1).unwrap();
    shared.enable_child(&parent, 0).unwrap();
    shared.enable_child(&parent, 1).unwrap();
    assert_eq!(shared.demux_from_parent(&parent).unwrap(), vec![0xC0, 0xC1]);

    shared.disable_child(&parent, 0).unwrap();
    shared.disable_child(&parent, 1).unwrap();
    assert!(parent.vector_info(7).unwrap().interrupt_disabled_soft);
    assert!(shared.demux_from_parent(&parent).unwrap().is_empty());
}

#[test]
fn iodevice_memory_array_and_subrange_bounds() {
    let bars = IoDeviceMemory::array_from_list(&[
        InitElement { start: 0xF000_0000, length: 0x4000, tag: 0x10 },
        InitElement { start: 0xF010_0000, length: 0x10000, tag: 0x14 },
    ])
    .unwrap();
    assert_eq!(bars.len(), 2);
    assert_eq!(bars[0].end_exclusive(), Some(0xF000_4000));

    let sub = bars[1].with_sub_range(0x2000, 0x1000).unwrap();
    assert_eq!(sub.start, 0xF010_2000);
    assert_eq!(sub.length, 0x1000);
    assert_eq!(sub.parent_start, Some(0xF010_0000));
    assert_eq!(sub.tag, 0x14);

    assert_eq!(
        bars[1].with_sub_range(0xF800, 0x1000),
        Err(DeviceMemoryError::SubRangeOutOfBounds {
            offset: 0xF800,
            length: 0x1000,
            parent_length: 0x10000,
        })
    );
    assert_eq!(IoDeviceMemory::with_range(u64::MAX - 8, 16), Err(DeviceMemoryError::AddressOverflow));
    assert_eq!(IoDeviceMemory::with_range(0x1000, 0), Err(DeviceMemoryError::ZeroLength));
}

#[test]
fn ioshared_data_queue_wrap_and_notification() {
    let q = IoSharedDataQueue::with_capacity(24).unwrap();
    assert_eq!(q.get_queue_size(), 24);
    assert!(q.is_empty());

    assert_eq!(q.enqueue(b"123456").unwrap(), true);
    assert_eq!(q.enqueue(b"abcd").unwrap(), false);
    assert_eq!(q.notification_count(), 1);
    assert_eq!(q.peek(), Some(b"123456".to_vec()));

    let mut small = [0u8; 2];
    assert_eq!(
        q.dequeue(Some(&mut small)),
        Err(DataQueueError::BufferTooSmall { required: 6, provided: 2 })
    );
    let mut buf = [0u8; 8];
    assert_eq!(q.dequeue(Some(&mut buf)).unwrap(), 6);
    assert_eq!(&buf[..6], b"123456");

    assert_eq!(q.enqueue(b"WRAP!").unwrap(), false);
    assert_eq!(q.dequeue(None).unwrap(), 4);
    assert_eq!(q.dequeue(Some(&mut buf)).unwrap(), 5);
    assert_eq!(&buf[..5], b"WRAP!");
    assert!(q.is_empty());
    assert_eq!(DATA_QUEUE_ENTRY_HEADER_SIZE, 4);

    assert_eq!(q.enqueue(b"Z").unwrap(), true);
    assert_eq!(q.notification_count(), 2);
}

#[test]
fn ioshared_data_queue_with_entries_and_errors() {
    let q = IoSharedDataQueue::with_entries(2, 4).unwrap();
    assert_eq!(q.get_queue_size(), 16);
    assert_eq!(q.dequeue(None), Err(DataQueueError::QueueEmpty));
    assert_eq!(
        q.enqueue(&[0u8; 20]),
        Err(DataQueueError::EntryTooLarge { size: 24, capacity: 16 })
    );
    assert!(matches!(IoSharedDataQueue::with_capacity(4), Err(DataQueueError::InvalidCapacity)));
}

#[test]
fn ioprovider_property_merger_security_rules() {
    assert_eq!(K_IO_PROVIDER_MERGE_PROPERTIES_KEY, "IOProviderMergeProperties");
    assert_eq!(K_IO_PROVIDER_PARENT_MERGE_PROPERTIES_KEY, "IOProviderParentMergeProperties");

    let mut target = BTreeMap::new();
    target.insert("Existing".to_string(), "keep".to_string());

    let mut incoming = BTreeMap::new();
    incoming.insert("Existing".to_string(), "override".to_string());
    incoming.insert("NewKey".to_string(), "val".to_string());
    assert_eq!(merge_provider_properties(&mut target, &incoming, false, 8).unwrap(), 1);
    assert_eq!(target.get("Existing").unwrap(), "keep");
    assert_eq!(target.get("NewKey").unwrap(), "val");

    let mut bad = BTreeMap::new();
    bad.insert("IOClass".to_string(), "FakeRoot".to_string());
    assert_eq!(
        merge_provider_properties(&mut target, &bad, true, 8),
        Err(PropertyMergeError::ProtectedKeyDenied("IOClass".to_string()))
    );

    let mut too_many = BTreeMap::new();
    too_many.insert("A".to_string(), "1".to_string());
    too_many.insert("B".to_string(), "2".to_string());
    assert_eq!(
        merge_provider_properties(&mut target, &too_many, true, 3),
        Err(PropertyMergeError::TooManyKeys { count: 4, max: 3 })
    );
}

#[test]
fn oskext_private_summary_and_topo_resolver() {
    assert_eq!(K_OS_KEXT_EXCLUDE_ALL, 2);
    assert_eq!(K_OS_KEXT_CODELESS_KEXT_LOAD_ADDR, 0x7FFF_FFFF_FFFF_FFFF);
    assert_eq!(K_OS_KEXT_LOADED_KEXT_SUMMARY_VERSION, 2);
    assert_eq!(K_OS_BUNDLE_LOAD_TAG_KEY, "OSBundleLoadTag");
    assert_eq!(K_OS_BUNDLE_DEPENDENCIES_KEY, "OSBundleDependencies");
    assert_eq!(K_KC_TYPE_PRIMARY, "Primary");
    assert_eq!(K_KC_TYPE_AUXILIARY, "Auxiliary");

    let mut hdr = OsKextLoadedKextSummaryHeader::new(128);
    hdr.summaries.push(OsKextLoadedKextSummary {
        name: "com.apple.iokit.IONetworkingFamily".to_string(),
        uuid: [1u8; 16],
        address: 0xFFFF_FF80_0010_0000,
        size: 0x4000,
        version: 1,
        load_tag: 42,
        flags: 0,
        reference_list: 0,
        text_exec_address: 0xFFFF_FF80_0010_0000,
        text_exec_size: 0x2000,
    });
    assert_eq!(hdr.num_summaries(), 1);
    assert_eq!(hdr.find_for_address(0xFFFF_FF80_0010_1234).unwrap().load_tag, 42);
    assert!(hdr.find_for_address(0xFFFF_FF80_0020_0000).is_none());

    let mut graph = BTreeMap::new();
    graph.insert("app".to_string(), vec!["net".to_string(), "kpi".to_string()]);
    graph.insert("net".to_string(), vec!["kpi".to_string()]);
    graph.insert("kpi".to_string(), vec![]);
    let order = resolve_kext_dependency_order(&graph).unwrap();
    assert_eq!(order, vec!["kpi", "net", "app"]);

    let mut missing = BTreeMap::new();
    missing.insert("app".to_string(), vec!["ghost".to_string()]);
    assert_eq!(
        resolve_kext_dependency_order(&missing),
        Err(KextGraphError::MissingDependency {
            kext: "app".to_string(),
            dependency: "ghost".to_string(),
        })
    );

    let mut cyclic = BTreeMap::new();
    cyclic.insert("a".to_string(), vec!["b".to_string()]);
    cyclic.insert("b".to_string(), vec!["a".to_string()]);
    assert!(matches!(resolve_kext_dependency_order(&cyclic), Err(KextGraphError::CycleDetected(_))));
}
