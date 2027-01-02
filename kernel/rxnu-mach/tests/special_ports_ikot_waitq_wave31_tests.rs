#![forbid(unsafe_code)]

use rxnu_mach::special_ports_ikot_waitq_darwin25::*;

#[test]
fn host_special_ports_kernel_and_range_constants_match_xnu() {
    assert_eq!(HOST_SECURITY_PORT, 0);
    assert_eq!(HOST_MIN_SPECIAL_PORT, 0);
    assert_eq!(HOST_PORT, 1);
    assert_eq!(HOST_PRIV_PORT, 2);
    assert_eq!(HOST_IO_MAIN_PORT, 3);
    assert_eq!(HOST_LAST_SPECIAL_KERNEL_PORT, 3);
    assert_eq!(HOST_MAX_SPECIAL_KERNEL_PORT, 7);
    assert_eq!(HOST_MAX_SPECIAL_PORT, 35);
    assert_eq!(HOST_LOCAL_NODE, -1);

    assert!(!is_kernel_owned_host_special_port(HOST_SECURITY_PORT));
    assert!(is_kernel_owned_host_special_port(HOST_PORT));
    assert!(is_kernel_owned_host_special_port(HOST_PRIV_PORT));
    assert!(is_kernel_owned_host_special_port(HOST_IO_MAIN_PORT));
    for gap in 4..=7 {
        assert!(!is_kernel_owned_host_special_port(gap));
        assert!(!is_user_settable_host_special_port(gap));
        assert_eq!(host_special_port_name(gap), None);
    }
}

#[test]
fn host_special_ports_all_daemon_slots_match_xnu() {
    let expected: &[(i32, &str)] = &[
        (HOST_DYNAMIC_PAGER_PORT, "HOST_DYNAMIC_PAGER_PORT"),
        (HOST_AUDIT_CONTROL_PORT, "HOST_AUDIT_CONTROL_PORT"),
        (HOST_USER_NOTIFICATION_PORT, "HOST_USER_NOTIFICATION_PORT"),
        (HOST_AUTOMOUNTD_PORT, "HOST_AUTOMOUNTD_PORT"),
        (HOST_LOCKD_PORT, "HOST_LOCKD_PORT"),
        (HOST_KTRACE_BACKGROUND_PORT, "HOST_KTRACE_BACKGROUND_PORT"),
        (HOST_SEATBELT_PORT, "HOST_SEATBELT_PORT"),
        (HOST_KEXTD_PORT, "HOST_KEXTD_PORT"),
        (HOST_LAUNCHCTL_PORT, "HOST_LAUNCHCTL_PORT"),
        (HOST_UNFREED_PORT, "HOST_UNFREED_PORT"),
        (HOST_AMFID_PORT, "HOST_AMFID_PORT"),
        (HOST_GSSD_PORT, "HOST_GSSD_PORT"),
        (HOST_TELEMETRY_PORT, "HOST_TELEMETRY_PORT"),
        (HOST_ATM_NOTIFICATION_PORT, "HOST_ATM_NOTIFICATION_PORT"),
        (HOST_COALITION_PORT, "HOST_COALITION_PORT"),
        (HOST_SYSDIAGNOSE_PORT, "HOST_SYSDIAGNOSE_PORT"),
        (HOST_XPC_EXCEPTION_PORT, "HOST_XPC_EXCEPTION_PORT"),
        (HOST_CONTAINERD_PORT, "HOST_CONTAINERD_PORT"),
        (HOST_NODE_PORT, "HOST_NODE_PORT"),
        (HOST_RESOURCE_NOTIFY_PORT, "HOST_RESOURCE_NOTIFY_PORT"),
        (HOST_CLOSURED_PORT, "HOST_CLOSURED_PORT"),
        (HOST_SYSPOLICYD_PORT, "HOST_SYSPOLICYD_PORT"),
        (HOST_FILECOORDINATIOND_PORT, "HOST_FILECOORDINATIOND_PORT"),
        (HOST_FAIRPLAYD_PORT, "HOST_FAIRPLAYD_PORT"),
        (HOST_IOCOMPRESSIONSTATS_PORT, "HOST_IOCOMPRESSIONSTATS_PORT"),
        (HOST_MEMORY_ERROR_PORT, "HOST_MEMORY_ERROR_PORT"),
        (HOST_MANAGEDAPPDISTD_PORT, "HOST_MANAGEDAPPDISTD_PORT"),
        (HOST_DOUBLEAGENTD_PORT, "HOST_DOUBLEAGENTD_PORT"),
    ];
    assert_eq!(expected.len(), 28);
    assert_eq!(HOST_CHUD_PORT, HOST_LAUNCHCTL_PORT);
    for (idx, &(slot, name)) in expected.iter().enumerate() {
        assert_eq!(slot, 8 + idx as i32);
        assert_eq!(host_special_port_name(slot), Some(name));
        assert!(is_user_settable_host_special_port(slot));
        assert!(!is_kernel_owned_host_special_port(slot));
    }
    assert_eq!(host_special_port_name(HOST_MAX_SPECIAL_PORT + 1), None);
    assert!(!is_user_settable_host_special_port(HOST_MAX_SPECIAL_PORT + 1));
}

#[test]
fn task_special_ports_matrix_and_gaps_match_xnu() {
    assert_eq!(TASK_KERNEL_PORT, 1);
    assert_eq!(TASK_HOST_PORT, 2);
    assert_eq!(TASK_NAME_PORT, 3);
    assert_eq!(TASK_BOOTSTRAP_PORT, 4);
    assert_eq!(TASK_INSPECT_PORT, 5);
    assert_eq!(TASK_READ_PORT, 6);
    assert_eq!(TASK_ACCESS_PORT, 9);
    assert_eq!(TASK_DEBUG_CONTROL_PORT, 10);
    assert_eq!(TASK_RESOURCE_NOTIFY_PORT, 11);
    assert_eq!(TASK_MAX_SPECIAL_PORT, 11);
    assert_eq!(DEBUG_PORT_ENTITLEMENT, "com.apple.private.debug_port");

    assert_eq!(task_special_port_name(1), Some("TASK_KERNEL_PORT"));
    assert_eq!(task_special_port_name(6), Some("TASK_READ_PORT"));
    assert_eq!(task_special_port_name(7), None);
    assert_eq!(task_special_port_name(8), None);
    assert_eq!(task_special_port_name(9), Some("TASK_ACCESS_PORT"));
    assert_eq!(task_special_port_name(10), Some("TASK_DEBUG_CONTROL_PORT"));
    assert_eq!(task_special_port_name(11), Some("TASK_RESOURCE_NOTIFY_PORT"));
    assert_eq!(task_special_port_name(12), None);
}

#[test]
fn thread_special_ports_match_xnu() {
    assert_eq!(THREAD_KERNEL_PORT, 1);
    assert_eq!(THREAD_INSPECT_PORT, 2);
    assert_eq!(THREAD_READ_PORT, 3);
    assert_eq!(THREAD_MAX_SPECIAL_PORT, 3);
    assert_eq!(thread_special_port_name(1), Some("THREAD_KERNEL_PORT"));
    assert_eq!(thread_special_port_name(2), Some("THREAD_INSPECT_PORT"));
    assert_eq!(thread_special_port_name(3), Some("THREAD_READ_PORT"));
    assert_eq!(thread_special_port_name(4), None);
}

#[test]
fn ipc_otype_stable_table_covers_0_through_54_and_unknown() {
    assert_eq!(IPC_OTYPE_NONE, 0);
    assert_eq!(IPC_OTYPE_THREAD_CONTROL, 1);
    assert_eq!(IPC_OTYPE_TASK_CONTROL, 2);
    assert_eq!(IPC_OTYPE_HOST, 3);
    assert_eq!(IPC_OTYPE_HOST_PRIV, 4);
    assert_eq!(IPC_OTYPE_SEMAPHORE, 23);
    assert_eq!(IPC_OTYPE_VOUCHER, 37);
    assert_eq!(IPC_OTYPE_EVENTLINK, 43);
    assert_eq!(IPC_OTYPE_TASK_INSPECT, 44);
    assert_eq!(IPC_OTYPE_TASK_READ, 45);
    assert_eq!(IPC_OTYPE_THREAD_INSPECT, 46);
    assert_eq!(IPC_OTYPE_THREAD_READ, 47);
    assert_eq!(IPC_OTYPE_HYPERVISOR, 49);
    assert_eq!(IPC_OTYPE_TASK_ID_TOKEN, 50);
    assert_eq!(IPC_OTYPE_TASK_FATAL, 51);
    assert_eq!(IPC_OTYPE_KCDATA, 52);
    assert_eq!(IPC_OTYPE_EXCLAVES_RESOURCE, 53);
    assert_eq!(IPC_OTYPE_THREAD_RESUME, 54);
    assert_eq!(IPC_OTYPE_MAX_DEFINED, 54);
    assert_eq!(IPC_OTYPE_UNKNOWN, u32::MAX);

    for v in 0..=IPC_OTYPE_MAX_DEFINED {
        let name = ikot_type_name(v);
        assert!(name.is_some(), "missing IPC_OTYPE name for {v}");
        assert!(name.unwrap().starts_with("IPC_OTYPE_"));
    }
    assert_eq!(ikot_type_name(IPC_OTYPE_UNKNOWN), Some("IPC_OTYPE_UNKNOWN"));
    assert_eq!(ikot_type_name(55), None);
}

#[test]
fn internal_ipc_object_type_enum_matches_ipc_types_h() {
    assert_eq!(IOT_PORT_SET, 0);
    assert_eq!(IOT_PORT, 1);
    assert_eq!(IOT_WEAK_REPLY_PORT, 12);
    assert_eq!(__IKOT_FIRST, 13);
    assert_eq!(IKOT_THREAD_CONTROL, 13);
    assert_eq!(IKOT_TASK_CONTROL, 17);
    assert_eq!(IKOT_HOST, 24);
    assert_eq!(IKOT_HOST_PRIV, 25);
    assert_eq!(IKOT_UX_HANDLER, 48);
    assert_eq!(IOT_UNKNOWN, 49);
    assert_eq!(IOT_ANY, 0xFF);
    assert_eq!(IPC_KOBJECT_ALLOC_NONE, 0);
    assert_eq!(IPC_KOBJECT_ALLOC_MAKE_SEND, 1);
    assert_eq!(IPC_KOBJECT_NO_MSCOUNT, u64::MAX);

    for v in 0..=IOT_UNKNOWN {
        assert!(
            ipc_object_type_name(v).is_some(),
            "missing ipc_object_type_t name for {v}"
        );
    }
    assert_eq!(ipc_object_type_name(IOT_ANY), Some("IOT_ANY"));
    assert_eq!(ipc_object_type_name(50), None);
}

#[test]
fn waitq_types_flags_and_classification_helpers_match_xnu() {
    assert_eq!(WAITQ_WAKEUP_DEFAULT, 0x0000);
    assert_eq!(WAITQ_UPDATE_INHERITOR, 0x0001);
    assert_eq!(WAITQ_PROMOTE_PRIORITY, 0x0002);
    assert_eq!(WAITQ_UNLOCK, 0x0004);
    assert_eq!(WAITQ_KEEP_LOCKED, 0x0000);
    assert_eq!(WAITQ_HANDOFF, 0x0008);
    assert_eq!(WAITQ_ENABLE_INTERRUPTS, 0x0010);
    assert_eq!(WAITQ_CHECK_HAS_MORE, 0x0020);
    assert_eq!(WAITQ_FLAGS_BITS, 5);
    assert_eq!(WQ_OPAQUE_SIZE_X86_64, 48);
    assert_eq!(WQ_OPAQUE_ALIGN_X86_64, 8);
    assert_eq!(WQ_OPAQUE_SIZE_ARM64, 40);
    assert_eq!(WQ_OPAQUE_SIZE_ARM, 32);
    assert_eq!(WQS_PREPOST_PEEK, 0x1);
    assert_eq!(WQS_PREPOST_LOCK, 0x2);

    assert_eq!(waitq_type_name(WQT_INVALID), Some("WQT_INVALID"));
    assert_eq!(waitq_type_name(WQT_QUEUE), Some("WQT_QUEUE"));
    assert_eq!(waitq_type_name(WQT_TURNSTILE), Some("WQT_TURNSTILE"));
    assert_eq!(waitq_type_name(WQT_PORT), Some("WQT_PORT"));
    assert_eq!(waitq_type_name(WQT_SELECT), Some("WQT_SELECT"));
    assert_eq!(waitq_type_name(WQT_PORT_SET), Some("WQT_PORT_SET"));
    assert_eq!(waitq_type_name(WQT_SELECT_SET), Some("WQT_SELECT_SET"));
    assert_eq!(waitq_type_name(7), None);

    assert!(waitq_is_irq_safe_type(WQT_QUEUE));
    assert!(waitq_is_irq_safe_type(WQT_TURNSTILE));
    assert!(!waitq_is_irq_safe_type(WQT_PORT));
    assert!(waitq_preposts_type(WQT_PORT));
    assert!(waitq_preposts_type(WQT_SELECT));
    assert!(!waitq_preposts_type(WQT_QUEUE));
    assert!(waitq_is_set_type(WQT_PORT_SET));
    assert!(waitq_is_set_type(WQT_SELECT_SET));
    assert!(!waitq_is_set_type(WQT_PORT));
}

#[test]
fn waitq_fifo_lifo_policy_helpers_match_sync_policy() {
    assert_eq!(WAITQ_FIFO, SYNC_POLICY_FIFO);
    assert_eq!(WAITQ_LIFO, SYNC_POLICY_LIFO);
    assert_eq!(WAITQ_FIFO, 0x0);
    assert_eq!(WAITQ_LIFO, 0x2);
    assert!(waitq_is_fifo_policy(WAITQ_FIFO));
    assert!(!waitq_is_lifo_policy(WAITQ_FIFO));
    assert!(waitq_is_lifo_policy(WAITQ_LIFO));
    assert!(!waitq_is_fifo_policy(WAITQ_LIFO));
    assert!(waitq_is_fifo_policy(WAITQ_FIFO | SYNC_POLICY_PREPOST));
    assert!(waitq_is_lifo_policy(WAITQ_LIFO | SYNC_POLICY_PREPOST));
    assert!(!waitq_is_fifo_policy(SYNC_POLICY_FIXED_PRIORITY));
    assert!(!waitq_is_lifo_policy(SYNC_POLICY_FIXED_PRIORITY));
}
