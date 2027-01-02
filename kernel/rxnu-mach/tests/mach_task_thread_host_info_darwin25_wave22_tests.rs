//! Wave 22 Track 1 (Phase 126) integration tests:
//! Darwin 25 `osfmk/mach/{task_info.h, thread_info.h, host_info.h, task_policy.h}` parity
//! against `xnu-12377.121.6`.

use rxnu_mach::*;

#[test]
fn darwin25_task_info_flavors_and_counts() {
    assert_eq!(TASK_INFO_MAX, 1024);
    assert_eq!(TASK_ABSOLUTETIME_INFO, 1);
    assert_eq!(TASK_EVENTS_INFO, 2);
    assert_eq!(TASK_THREAD_TIMES_INFO, 3);
    assert_eq!(TASK_BASIC_INFO_32, 4);
    assert_eq!(TASK_BASIC_INFO_64, 5);
    assert_eq!(TASK_BASIC2_INFO_32, 6);
    assert_eq!(TASK_KERNELMEMORY_INFO, 7);
    assert_eq!(TASK_BASIC_INFO, TASK_BASIC_INFO_64);
    assert_eq!(TASK_SCHED_TIMESHARE_INFO, 10);
    assert_eq!(TASK_SCHED_RR_INFO, 11);
    assert_eq!(TASK_SCHED_FIFO_INFO, 12);
    assert_eq!(TASK_SECURITY_TOKEN, 13);
    assert_eq!(TASK_SCHED_INFO, 14);
    assert_eq!(TASK_AUDIT_TOKEN, 15);
    assert_eq!(TASK_AFFINITY_TAG_INFO, 16);
    assert_eq!(TASK_DYLD_INFO, 17);
    assert_eq!(TASK_BASIC_INFO_64_2, 18);
    assert_eq!(TASK_EXTMOD_INFO, 19);
    assert_eq!(MACH_TASK_BASIC_INFO, 20);
    assert_eq!(TASK_POWER_INFO, 21);
    assert_eq!(TASK_VM_INFO, 22);
    assert_eq!(TASK_VM_INFO_PURGEABLE, 23);
    assert_eq!(TASK_TRACE_MEMORY_INFO, 24);
    assert_eq!(TASK_WAIT_STATE_INFO, 25);
    assert_eq!(TASK_POWER_INFO_V2, 26);
    assert_eq!(TASK_VM_INFO_PURGEABLE_ACCOUNT, 27);
    assert_eq!(TASK_FLAGS_INFO, 28);
    assert_eq!(TASK_DEBUG_INFO_INTERNAL, 29);
    assert_eq!(TASK_SUSPEND_STATS_INFO, 30);
    assert_eq!(TASK_SUSPEND_SOURCES_INFO, 31);
    assert_eq!(TASK_SECURITY_CONFIG_INFO, 32);
    assert_eq!(TASK_IPC_SPACE_POLICY_INFO, 33);

    assert_eq!(TASK_BASIC_INFO_32_COUNT, 8);
    assert_eq!(TASK_BASIC_INFO_64_COUNT, 10);
    assert_eq!(TASK_BASIC_INFO_COUNT, 10);
    assert_eq!(TASK_EVENTS_INFO_COUNT, 8);
    assert_eq!(TASK_THREAD_TIMES_INFO_COUNT, 4);
    assert_eq!(TASK_ABSOLUTETIME_INFO_COUNT, 8);
    assert_eq!(TASK_KERNELMEMORY_INFO_COUNT, 8);
    assert_eq!(TASK_SECURITY_TOKEN_COUNT, 2);
    assert_eq!(TASK_AUDIT_TOKEN_COUNT, 8);
    assert_eq!(TASK_AFFINITY_TAG_INFO_COUNT, 4);
    assert_eq!(TASK_DYLD_INFO_COUNT, 5);
    assert_eq!(TASK_EXTMOD_INFO_COUNT, 16);
    assert_eq!(MACH_TASK_BASIC_INFO_COUNT, 12);
    assert_eq!(TASK_POWER_INFO_COUNT, 12);
    assert_eq!(TASK_TRACE_MEMORY_INFO_COUNT, 6);
    assert_eq!(TASK_WAIT_STATE_INFO_COUNT, 8);
    assert_eq!(TASK_POWER_INFO_V2_COUNT, 24);
    assert_eq!(TASK_FLAGS_INFO_COUNT, 1);
    assert_eq!(TASK_DEBUG_INFO_INTERNAL_COUNT, 3);
    assert_eq!(TASK_SUSPEND_SOURCES_MAX, 4);
    assert_eq!(TASK_SECURITY_CONFIG_INFO_COUNT, 1);
    assert_eq!(TASK_IPC_SPACE_POLICY_INFO_COUNT, 1);
}

#[test]
fn darwin25_task_vm_info_revisions_and_flags() {
    assert_eq!(TASK_VM_INFO_COUNT, 93);
    assert_eq!(TASK_VM_INFO_REV7_COUNT, 93);
    assert_eq!(TASK_VM_INFO_REV6_COUNT, 89);
    assert_eq!(TASK_VM_INFO_REV5_COUNT, 87);
    assert_eq!(TASK_VM_INFO_REV4_COUNT, 86);
    assert_eq!(TASK_VM_INFO_REV3_COUNT, 84);
    assert_eq!(TASK_VM_INFO_REV2_COUNT, 42);
    assert_eq!(TASK_VM_INFO_REV1_COUNT, 38);
    assert_eq!(TASK_VM_INFO_REV0_COUNT, 36);

    assert_eq!(TASK_DYLD_ALL_IMAGE_INFO_32, 0);
    assert_eq!(TASK_DYLD_ALL_IMAGE_INFO_64, 1);
    assert_eq!(TF_LP64, 0x1);
    assert_eq!(TF_64B_DATA, 0x2);

    assert_eq!(TASK_EXC_GUARD_NONE, 0x00);
    assert_eq!(TASK_EXC_GUARD_VM_ALL, 0x0F);
    assert_eq!(TASK_EXC_GUARD_MP_ALL, 0xF0);
    assert_eq!(TASK_EXC_GUARD_ALL, 0xFF);
}

#[test]
fn darwin25_thread_info_flavors_counts_states_and_flags() {
    assert_eq!(THREAD_INFO_MAX, 32);
    assert_eq!(THREAD_BASIC_INFO, 3);
    assert_eq!(THREAD_IDENTIFIER_INFO, 4);
    assert_eq!(THREAD_EXTENDED_INFO, 5);
    assert_eq!(THREAD_DEBUG_INFO_INTERNAL, 6);
    assert_eq!(THREAD_SCHED_TIMESHARE_INFO, 10);
    assert_eq!(THREAD_SCHED_RR_INFO, 11);
    assert_eq!(THREAD_SCHED_FIFO_INFO, 12);

    assert_eq!(THREAD_BASIC_INFO_COUNT, 10);
    assert_eq!(THREAD_IDENTIFIER_INFO_COUNT, 6);
    assert_eq!(THREAD_EXTENDED_INFO_COUNT, 28);
    assert_eq!(THREAD_DEBUG_INFO_INTERNAL_COUNT, 2);

    assert_eq!(TH_USAGE_SCALE, 1000);
    assert_eq!(TH_STATE_RUNNING, 1);
    assert_eq!(TH_STATE_STOPPED, 2);
    assert_eq!(TH_STATE_WAITING, 3);
    assert_eq!(TH_STATE_UNINTERRUPTIBLE, 4);
    assert_eq!(TH_STATE_HALTED, 5);

    assert_eq!(TH_FLAGS_SWAPPED, 0x1);
    assert_eq!(TH_FLAGS_IDLE, 0x2);
    assert_eq!(TH_FLAGS_GLOBAL_FORCED_IDLE, 0x4);
    assert_eq!(MAXTHREADNAMESIZE, 64);
    assert_eq!(IO_NUM_PRIORITIES, 4);
}

#[test]
fn darwin25_host_info_flavors_and_counts() {
    assert_eq!(HOST_INFO_MAX, 1024);
    assert_eq!(KERNEL_VERSION_MAX, 512);
    assert_eq!(KERNEL_BOOT_INFO_MAX, 4096);

    assert_eq!(HOST_BASIC_INFO, 1);
    assert_eq!(HOST_SCHED_INFO, 3);
    assert_eq!(HOST_RESOURCE_SIZES, 4);
    assert_eq!(HOST_PRIORITY_INFO, 5);
    assert_eq!(HOST_SEMAPHORE_TRAPS, 7);
    assert_eq!(HOST_MACH_MSG_TRAP, 8);
    assert_eq!(HOST_VM_PURGABLE, 9);
    assert_eq!(HOST_DEBUG_INFO_INTERNAL, 10);
    assert_eq!(HOST_CAN_HAS_DEBUGGER, 11);
    assert_eq!(HOST_PREFERRED_USER_ARCH, 12);

    assert_eq!(HOST_LOAD_INFO, 1);
    assert_eq!(HOST_VM_INFO, 2);
    assert_eq!(HOST_CPU_LOAD_INFO, 3);
    assert_eq!(HOST_VM_INFO64, 4);
    assert_eq!(HOST_EXTMOD_INFO64, 5);
    assert_eq!(HOST_EXPIRED_TASK_INFO, 6);
    assert_eq!(HOST_VM_COMPRESSOR_Q_LENS, 7);

    assert_eq!(HOST_CAN_HAS_DEBUGGER_COUNT, 1);
    assert_eq!(HOST_BASIC_INFO_COUNT, 12);
    assert_eq!(HOST_SCHED_INFO_COUNT, 2);
    assert_eq!(HOST_RESOURCE_SIZES_COUNT, 5);
    assert_eq!(HOST_PRIORITY_INFO_COUNT, 8);
    assert_eq!(HOST_LOAD_INFO_COUNT, 6);
    assert_eq!(HOST_VM_PURGABLE_COUNT, 68);
    assert_eq!(HOST_VM_INFO_COUNT, 15);
    assert_eq!(HOST_VM_INFO_REV2_COUNT, 15);
    assert_eq!(HOST_VM_INFO_REV1_COUNT, 14);
    assert_eq!(HOST_VM_INFO_REV0_COUNT, 12);
    assert_eq!(HOST_VM_INFO64_COUNT, 62);
    assert_eq!(HOST_VM_INFO64_LATEST_COUNT, 62);
    assert_eq!(HOST_EXTMOD_INFO64_COUNT, 12);
    assert_eq!(HOST_CPU_LOAD_INFO_COUNT, 4);
    assert_eq!(HOST_PREFERRED_USER_ARCH_COUNT, 2);
    assert_eq!(HOST_DEBUG_INFO_INTERNAL_COUNT, 2);

    assert_eq!(CPU_STATE_USER, 0);
    assert_eq!(CPU_STATE_SYSTEM, 1);
    assert_eq!(CPU_STATE_IDLE, 2);
    assert_eq!(CPU_STATE_NICE, 3);
    assert_eq!(CPU_STATE_MAX, 4);
}

#[test]
fn darwin25_task_policy_flavors_roles_and_qos_tiers() {
    assert_eq!(TASK_CATEGORY_POLICY, 1);
    assert_eq!(TASK_SUPPRESSION_POLICY, 3);
    assert_eq!(TASK_POLICY_STATE, 4);
    assert_eq!(TASK_BASE_QOS_POLICY, 8);
    assert_eq!(TASK_OVERRIDE_QOS_POLICY, 9);
    assert_eq!(TASK_BASE_LATENCY_QOS_POLICY, 10);
    assert_eq!(TASK_BASE_THROUGHPUT_QOS_POLICY, 11);

    assert_eq!(TASK_RENICED, -1);
    assert_eq!(TASK_UNSPECIFIED, 0);
    assert_eq!(TASK_FOREGROUND_APPLICATION, 1);
    assert_eq!(TASK_BACKGROUND_APPLICATION, 2);
    assert_eq!(TASK_CONTROL_APPLICATION, 3);
    assert_eq!(TASK_GRAPHICS_SERVER, 4);
    assert_eq!(TASK_THROTTLE_APPLICATION, 5);
    assert_eq!(TASK_NONUI_APPLICATION, 6);
    assert_eq!(TASK_DEFAULT_APPLICATION, 7);
    assert_eq!(TASK_DARWINBG_APPLICATION, 8);
    assert_eq!(TASK_USER_INIT_APPLICATION, 9);

    assert_eq!(TASK_CATEGORY_POLICY_COUNT, 1);
    assert_eq!(TASK_QOS_POLICY_COUNT, 2);

    assert_eq!(LATENCY_QOS_TIER_UNSPECIFIED, 0x0);
    assert_eq!(LATENCY_QOS_TIER_0, 0x00FF_0001);
    assert_eq!(LATENCY_QOS_TIER_1, 0x00FF_0002);
    assert_eq!(LATENCY_QOS_TIER_2, 0x00FF_0003);
    assert_eq!(LATENCY_QOS_TIER_3, 0x00FF_0004);
    assert_eq!(LATENCY_QOS_TIER_4, 0x00FF_0005);
    assert_eq!(LATENCY_QOS_TIER_5, 0x00FF_0006);
    assert_eq!(LATENCY_QOS_LAUNCH_DEFAULT_TIER, LATENCY_QOS_TIER_3);

    assert_eq!(THROUGHPUT_QOS_TIER_UNSPECIFIED, 0x0);
    assert_eq!(THROUGHPUT_QOS_TIER_0, 0x00FE_0001);
    assert_eq!(THROUGHPUT_QOS_TIER_1, 0x00FE_0002);
    assert_eq!(THROUGHPUT_QOS_TIER_2, 0x00FE_0003);
    assert_eq!(THROUGHPUT_QOS_TIER_3, 0x00FE_0004);
    assert_eq!(THROUGHPUT_QOS_TIER_4, 0x00FE_0005);
    assert_eq!(THROUGHPUT_QOS_TIER_5, 0x00FE_0006);
    assert_eq!(THROUGHPUT_QOS_LAUNCH_DEFAULT_TIER, THROUGHPUT_QOS_TIER_3);
}

#[test]
fn darwin25_validators_accept_valid_and_reject_invalid() {
    for &flavor in &[
        TASK_ABSOLUTETIME_INFO,
        TASK_EVENTS_INFO,
        TASK_THREAD_TIMES_INFO,
        TASK_BASIC_INFO_32,
        TASK_BASIC_INFO_64,
        TASK_BASIC2_INFO_32,
        TASK_KERNELMEMORY_INFO,
        TASK_SECURITY_TOKEN,
        TASK_AUDIT_TOKEN,
        TASK_AFFINITY_TAG_INFO,
        TASK_DYLD_INFO,
        TASK_BASIC_INFO_64_2,
        TASK_EXTMOD_INFO,
        MACH_TASK_BASIC_INFO,
        TASK_POWER_INFO,
        TASK_VM_INFO,
        TASK_VM_INFO_PURGEABLE,
        TASK_TRACE_MEMORY_INFO,
        TASK_WAIT_STATE_INFO,
        TASK_POWER_INFO_V2,
        TASK_VM_INFO_PURGEABLE_ACCOUNT,
        TASK_FLAGS_INFO,
        TASK_DEBUG_INFO_INTERNAL,
        TASK_SUSPEND_STATS_INFO,
        TASK_SUSPEND_SOURCES_INFO,
        TASK_SECURITY_CONFIG_INFO,
        TASK_IPC_SPACE_POLICY_INFO,
    ] {
        assert!(is_valid_darwin_task_info_flavor(flavor));
    }

    for &invalid in &[0, 8, 9, 10, 11, 12, 14, 34, 1024, u32::MAX] {
        assert!(!is_valid_darwin_task_info_flavor(invalid));
    }

    for state in TH_STATE_RUNNING..=TH_STATE_HALTED {
        assert!(is_valid_darwin_thread_state(state));
    }
    assert!(!is_valid_darwin_thread_state(0));
    assert!(!is_valid_darwin_thread_state(6));
    assert!(!is_valid_darwin_thread_state(-1));
}
