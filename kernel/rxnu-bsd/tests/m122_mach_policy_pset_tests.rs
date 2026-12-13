//! Stage M122 (`v23.2.0`, Phase XXV) — External Host Integration Tests for Darwin Mach Task
//! Policy (`MIG 3420 task_policy_set`, `MIG 3421 task_policy_get`), Purgable VM Info (`MIG 3437`),
//! Processor-Set Task Flavor Access (`MIG 4010 processor_set_tasks_with_flavor`), Extended Mach
//! Traps (`#17 _kernelrpc_mach_port_get_set_status_trap`, `#51 thread_destruct_special_reply_port`,
//! `#62 clock_sleep_trap`), and `sysctl kern.mach_policy_pset_summary` (`[1, 203]`) Telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::mach_policy_pset::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::vm::VmProt;
use rxnu_mach::{
    KernReturn, PortName, MACH_PORT_NULL, MACH_PORT_RIGHT_SEND, MACH_PORT_TYPE_PORT_SET,
};

const NON_ROOT_EUID: u32 = 501;

fn mach_frame(raw_rax: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax,
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn read_u32_le(proc: &BsdProcess, va: u64) -> u32 {
    let mut vm = proc.task.vm.lock();
    let bytes = vm.read_user_bytes(va, MACH_U32_WIRE_LEN).unwrap();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[test]
fn test_m122_01_constants_and_mig_trap_identifiers() {
    assert_eq!(MACH_TRAP_PORT_GET_SET_STATUS_RAW, 0x0100_0011);
    assert_eq!(MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_RAW, 0x0100_0033);
    assert_eq!(MACH_TRAP_CLOCK_SLEEP_RAW, 0x0100_003E);
    assert_eq!(
        (
            MACH_TRAP_PORT_GET_SET_STATUS_NUM,
            MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_NUM,
            MACH_TRAP_CLOCK_SLEEP_NUM,
        ),
        (17, 51, 62)
    );
    assert_eq!(KERN_MACH_POLICY_PSET_SUMMARY_OID, 203);
    assert_eq!(CTL_KERN_MACH_POLICY_PSET_SUMMARY, 203);
    assert_eq!(MIG_TASK_POLICY_SET, 3420);
    assert_eq!(MIG_TASK_POLICY_GET, 3421);
    assert_eq!(MIG_TASK_PURGABLE_INFO, 3437);
    assert_eq!(MIG_PSET_TASKS_WITH_FLAVOR, 4010);
    assert_eq!(TASK_CATEGORY_POLICY, 1);
    assert_eq!(TASK_SUPPRESSION_POLICY, 3);
    assert_eq!(TASK_POLICY_STATE, 4);
    assert_eq!(TASK_BASE_QOS_POLICY, 8);
    assert_eq!(TASK_OVERRIDE_QOS_POLICY, 9);
    assert_eq!(TASK_LATENCY_QOS_POLICY, 10);
    assert_eq!(TASK_THROUGHPUT_QOS_POLICY, 11);
    assert_eq!((TASK_FLAVOR_CONTROL, TASK_FLAVOR_READ, TASK_FLAVOR_INSPECT, TASK_FLAVOR_NAME), (0, 1, 2, 3));
    assert_eq!((TIME_ABSOLUTE, TIME_RELATIVE, MACH_TIMESPEC_WIRE_LEN), (0, 1, 8));
}

#[test]
fn test_m122_02_task_policy_set_get_composite_state_and_readonly_rejection() {
    let subsys = MachPolicyPsetSubsystem::new();
    let pid = 12202u32;

    // Empty words, unknown flavors, and read-only `TASK_POLICY_STATE (4)` are rejected.
    assert_eq!(subsys.set_task_policy_raw(pid, TASK_CATEGORY_POLICY, &[]), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.set_task_policy_raw(pid, TASK_POLICY_STATE, &[1, 0, 0, 0]), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.set_task_policy_raw(pid, 999, &[1]), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.get_task_policy_raw(pid, 999, false), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.policy_set_calls_count(), 0);

    // Unset task returns zeroed defaults (`4` words for `TASK_POLICY_STATE`, `1` word otherwise).
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_POLICY_STATE, false), Ok(vec![0, 0, 0, 0]));
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_CATEGORY_POLICY, false), Ok(vec![0]));

    // Populate `CATEGORY`, `SUPPRESSION`, `BASE_QOS`, `LATENCY_QOS`, and `THROUGHPUT_QOS`.
    subsys.set_task_policy_raw(pid, TASK_CATEGORY_POLICY, &[TASK_FOREGROUND_APPLICATION]).unwrap();
    subsys.set_task_policy_raw(pid, TASK_SUPPRESSION_POLICY, &[1, 7]).unwrap();
    subsys.set_task_policy_raw(pid, TASK_BASE_QOS_POLICY, &[21]).unwrap();
    subsys.set_task_policy_raw(pid, TASK_LATENCY_QOS_POLICY, &[LATENCY_QOS_TIER_2]).unwrap();
    subsys.set_task_policy_raw(pid, TASK_THROUGHPUT_QOS_POLICY, &[THROUGHPUT_QOS_TIER_3]).unwrap();

    assert_eq!(subsys.get_task_policy_raw(pid, TASK_CATEGORY_POLICY, false), Ok(vec![TASK_FOREGROUND_APPLICATION]));
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_SUPPRESSION_POLICY, false), Ok(vec![1, 7]));
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_BASE_QOS_POLICY, false), Ok(vec![21]));
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_LATENCY_QOS_POLICY, false), Ok(vec![LATENCY_QOS_TIER_2]));
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_THROUGHPUT_QOS_POLICY, false), Ok(vec![THROUGHPUT_QOS_TIER_3]));

    // 4-word `TASK_POLICY_STATE` composite readback & `policy_record_for_pid` verification.
    assert_eq!(
        subsys.get_task_policy_raw(pid, TASK_POLICY_STATE, false),
        Ok(vec![TASK_FOREGROUND_APPLICATION, 1, LATENCY_QOS_TIER_2, THROUGHPUT_QOS_TIER_3])
    );
    assert_eq!(subsys.get_task_policy_raw(pid, TASK_POLICY_STATE, true), Ok(vec![0, 0, 0, 0]));
    assert_eq!(
        subsys.policy_record_for_pid(pid),
        TaskPolicyRecord {
            category_role: TASK_FOREGROUND_APPLICATION,
            suppressed: true,
            base_qos: 21,
            latency_qos: LATENCY_QOS_TIER_2,
            throughput_qos: THROUGHPUT_QOS_TIER_3,
        }
    );

    // `TASK_OVERRIDE_QOS_POLICY` overrides effective `record.base_qos` until cleared back to `0`.
    subsys.set_task_policy_raw(pid, TASK_OVERRIDE_QOS_POLICY, &[33]).unwrap();
    assert_eq!(subsys.policy_record_for_pid(pid).base_qos, 33);
    subsys.set_task_policy_raw(pid, TASK_OVERRIDE_QOS_POLICY, &[0]).unwrap();
    assert_eq!(subsys.policy_record_for_pid(pid).base_qos, 21);
}

#[test]
fn test_m122_03_build_task_purgable_info_words_and_validate_pset_flavor_raw() {
    let subsys = MachPolicyPsetSubsystem::new();

    let zero_words = subsys.build_task_purgable_info_words(0);
    assert_eq!(zero_words.len(), TASK_PURGABLE_INFO_WORDS);
    assert!(zero_words.iter().all(|&w| w == 0));

    let sample_bytes: u64 = 0x0000_0002_0001_4000;
    let info_words = subsys.build_task_purgable_info_words(sample_bytes);
    assert_eq!((info_words[0], info_words[2], info_words[3]), (1, sample_bytes as u32, (sample_bytes >> 32) as u32));

    for flavor in [TASK_FLAVOR_CONTROL, TASK_FLAVOR_READ, TASK_FLAVOR_INSPECT, TASK_FLAVOR_NAME] {
        assert_eq!(subsys.validate_pset_flavor_raw(true, flavor), Ok(flavor));
        assert_eq!(subsys.validate_pset_flavor_raw(false, flavor), Err(KernReturn::NoAccess));
    }
    assert_eq!(subsys.pset_queries_count(), 4);

    assert_eq!(subsys.validate_pset_flavor_raw(true, TASK_FLAVOR_NAME + 1), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.validate_pset_flavor_raw(false, 99), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.pset_queries_count(), 4);
}

#[test]
fn test_m122_04_mach_timespec_wire_codec_and_evaluate_clock_sleep_raw() {
    let ts = MachTimespecWire::new(42, 123_456_789);
    let encoded = ts.encode();
    assert_eq!(encoded.len(), MACH_TIMESPEC_WIRE_LEN);
    assert_eq!(MachTimespecWire::decode(&encoded), Some(ts));
    assert_eq!(MachTimespecWire::decode(&encoded[..7]), None);
    assert_eq!(MachTimespecWire::from_nanos(7_654_321_987), MachTimespecWire::new(7, 654_321_987));

    let neg_ts = MachTimespecWire::new(1, -5);
    assert_eq!(MachTimespecWire::decode(&neg_ts.encode()), Some(neg_ts));

    let subsys = MachPolicyPsetSubsystem::new();
    let now_ns = 5_000_000_000u64;

    assert_eq!(subsys.evaluate_clock_sleep_raw(TIME_RELATIVE, MachTimespecWire::new(2, 500_000), now_ns), Ok(7_000_500_000));
    assert_eq!(subsys.evaluate_clock_sleep_raw(TIME_ABSOLUTE, MachTimespecWire::new(9, 250), now_ns), Ok(9_000_000_250));
    assert_eq!(subsys.evaluate_clock_sleep_raw(TIME_ABSOLUTE, MachTimespecWire::new(1, 0), now_ns), Ok(now_ns));

    assert_eq!(subsys.evaluate_clock_sleep_raw(2, MachTimespecWire::new(0, 100), now_ns), Err(KernReturn::InvalidArgument));
    assert_eq!(subsys.evaluate_clock_sleep_raw(TIME_RELATIVE, neg_ts, now_ns), Err(KernReturn::InvalidArgument));
    assert_eq!(
        subsys.evaluate_clock_sleep_raw(TIME_ABSOLUTE, MachTimespecWire::new(0, MACH_TIMESPEC_NSEC_MAX), now_ns),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(subsys.clock_sleep_calls_count(), 3);
}

#[test]
fn test_m122_05_trap_port_get_set_status_members_truncation_and_errors() {
    let vfs = RamFs::new(false);
    let subsys = MachPolicyPsetSubsystem::new();
    let proc = BsdProcess::spawn_new(12205, NON_ROOT_EUID, Arc::clone(&vfs), false);

    let base_va = map_user_rw(&proc, 0x5200_0000, 4096);
    let (members_va, count_va) = (base_va, base_va + 0x80);
    let (pset, p1, p2) = {
        let mut ipc = proc.task.ipc.lock();
        let ps = ipc.allocate_port_set();
        assert_eq!(ipc.port_type_mask(ps), Ok(MACH_PORT_TYPE_PORT_SET));
        let (a, b) = (ipc.allocate_receive_port(), ipc.allocate_receive_port());
        ipc.insert_pset_member(a, ps).unwrap();
        ipc.insert_pset_member(b, ps).unwrap();
        (ps, a, b)
    };
    let tr = proc.task_self_port.raw() as u64;

    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, tr, pset.raw() as u64, members_va, 0, 0)),
        KernReturn::InvalidArgument.code() as i64
    );

    proc.task.vm.lock().write_user_bytes(count_va, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, tr, p1.raw() as u64, members_va, count_va, 0)),
        KernReturn::InvalidRight.code() as i64
    );
    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, tr, 0xDEAD_BEEF, members_va, count_va, 0)),
        KernReturn::InvalidName.code() as i64
    );
    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, tr, pset.raw() as u64, 0, count_va, 0)),
        KernReturn::InvalidAddress.code() as i64
    );

    // Caller capacity `1` copies first member while reporting `actual_count == 2`.
    proc.task.vm.lock().write_user_bytes(count_va, &1u32.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, tr, pset.raw() as u64, members_va, count_va, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!((read_u32_le(&proc, count_va), read_u32_le(&proc, members_va)), (2, p1.raw()));

    // Full capacity `4` copies both members `[p1, p2]` and writes `*count_va = 2`.
    proc.task.vm.lock().write_user_bytes(count_va, &4u32.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, tr, pset.raw() as u64, members_va, count_va, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(read_u32_le(&proc, count_va), 2);
    assert_eq!((read_u32_le(&proc, members_va), read_u32_le(&proc, members_va + 4)), (p1.raw(), p2.raw()));
    assert_eq!(subsys.port_set_queries_count(), 2);
}

#[test]
fn test_m122_06_trap_destruct_special_reply_port_dispositions_and_self_port_protection() {
    let vfs = RamFs::new(false);
    let subsys = MachPolicyPsetSubsystem::new();
    let proc = BsdProcess::spawn_new(12206, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let raw_op = MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_RAW;

    assert_eq!(
        subsys.handle_trap_destruct_special_reply_port(&proc, &mach_frame(raw_op, 0, 4, 0, 0, 0)),
        KernReturn::InvalidArgument.code() as i64
    );

    for protected in [MACH_PORT_NULL, proc.task_self_port.raw(), proc.thread_self_port.raw(), proc.host_self_port.raw()] {
        let f = mach_frame(raw_op, protected as u64, THREAD_SPECIAL_REPLY_PORT_ALL as u64, 0, 0, 0);
        assert_eq!(subsys.handle_trap_destruct_special_reply_port(&proc, &f), KernReturn::Success.code() as i64);
    }
    assert!(proc.task.ipc.lock().lookup_send(proc.task_self_port).is_ok());
    assert!(proc.task.ipc.lock().lookup_send(proc.thread_self_port).is_ok());

    let (p_ro, p_all) = {
        let mut ipc = proc.task.ipc.lock();
        let (a, b) = (ipc.allocate_receive_port(), ipc.allocate_receive_port());
        ipc.make_send_from_receive(a).unwrap();
        ipc.make_send_from_receive(b).unwrap();
        (a, b)
    };

    let f_ro = mach_frame(raw_op, p_ro.raw() as u64, THREAD_SPECIAL_REPLY_PORT_RECEIVE_ONLY as u64, 0, 0, 0);
    assert_eq!(subsys.handle_trap_destruct_special_reply_port(&proc, &f_ro), KernReturn::Success.code() as i64);
    assert!(!proc.task.ipc.lock().is_active_receive_or_pset(p_ro));

    let f_so = mach_frame(raw_op, p_ro.raw() as u64, THREAD_SPECIAL_REPLY_PORT_SEND_ONLY as u64, 0, 0, 0);
    assert_eq!(subsys.handle_trap_destruct_special_reply_port(&proc, &f_so), KernReturn::Success.code() as i64);
    assert_eq!(proc.task.ipc.lock().mod_refs(p_ro, MACH_PORT_RIGHT_SEND, -1), Err(KernReturn::InvalidName));

    let f_all = mach_frame(raw_op, p_all.raw() as u64, THREAD_SPECIAL_REPLY_PORT_ALL as u64, 0, 0, 0);
    assert_eq!(subsys.handle_trap_destruct_special_reply_port(&proc, &f_all), KernReturn::Success.code() as i64);
    assert_eq!(proc.task.ipc.lock().port_type_mask(p_all), Err(KernReturn::InvalidName));
    assert_eq!(subsys.special_reply_destructs_count(), 7);
}

#[test]
fn test_m122_07_trap_clock_sleep_user_vm_wakeup_writeback_and_fault_checks() {
    let vfs = RamFs::new(false);
    let subsys = MachPolicyPsetSubsystem::new();
    let proc = BsdProcess::spawn_new(12207, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let wake_va = map_user_rw(&proc, 0x5210_0000, 4096);

    assert_eq!(
        subsys.handle_trap_clock_sleep(
            &proc,
            &mach_frame(MACH_TRAP_CLOCK_SLEEP_RAW, 0, TIME_RELATIVE as u64, 0, MACH_TIMESPEC_NSEC_MAX as u64, wake_va),
        ),
        KernReturn::InvalidArgument.code() as i64
    );
    assert_eq!(
        subsys.handle_trap_clock_sleep(
            &proc,
            &mach_frame(MACH_TRAP_CLOCK_SLEEP_RAW, 0, TIME_RELATIVE as u64, 0, 1_000, 0xDEAD_0000),
        ),
        KernReturn::InvalidAddress.code() as i64
    );

    assert_eq!(
        subsys.handle_trap_clock_sleep(&proc, &mach_frame(MACH_TRAP_CLOCK_SLEEP_RAW, 0, TIME_RELATIVE as u64, 0, 5_000, wake_va)),
        KernReturn::Success.code() as i64
    );
    let wake_bytes = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(wake_va, MACH_TIMESPEC_WIRE_LEN).unwrap()
    };
    let decoded = MachTimespecWire::decode(&wake_bytes).unwrap();
    assert!((0..MACH_TIMESPEC_NSEC_MAX).contains(&decoded.tv_nsec));
    assert!(decoded.tv_sec > 0 || decoded.tv_nsec > 0);

    assert_eq!(
        subsys.handle_trap_clock_sleep(&proc, &mach_frame(MACH_TRAP_CLOCK_SLEEP_RAW, 0, TIME_ABSOLUTE as u64, 0, 0, 0)),
        KernReturn::Success.code() as i64
    );
    assert_eq!(subsys.clock_sleep_calls_count(), 3);
}

#[test]
fn test_m122_08_on_process_exit_reclamation_and_format_summary_telemetry() {
    let subsys = MachPolicyPsetSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "active_policies=0 policy_sets=0 policy_gets=0 pset_queries=0 portset_status_calls=0 special_reply_destructs=0 clock_sleeps=0"
    );

    let vfs = RamFs::new(false);
    let proc_a = BsdProcess::spawn_new(12280, 0, Arc::clone(&vfs), false);
    let proc_b = BsdProcess::spawn_new(12281, NON_ROOT_EUID, Arc::clone(&vfs), false);

    subsys.set_task_policy_raw(proc_a.pid, TASK_CATEGORY_POLICY, &[TASK_GRAPHICS_SERVER]).unwrap();
    subsys.set_task_policy_raw(proc_b.pid, TASK_CATEGORY_POLICY, &[TASK_BACKGROUND_APPLICATION]).unwrap();
    assert_eq!(subsys.active_policies_count(), 2);

    let _ = subsys.get_task_policy_raw(proc_b.pid, TASK_POLICY_STATE, false).unwrap();
    assert_eq!(subsys.validate_pset_flavor_raw(true, TASK_FLAVOR_INSPECT), Ok(TASK_FLAVOR_INSPECT));
    let _ = subsys.evaluate_clock_sleep_raw(TIME_RELATIVE, MachTimespecWire::new(0, 2_500), 1_000_000).unwrap();

    let count_va = map_user_rw(&proc_b, 0x5220_0000, 4096);
    let empty_pset = proc_b.task.ipc.lock().allocate_port_set();
    proc_b.task.vm.lock().write_user_bytes(count_va, &0u32.to_le_bytes()).unwrap();
    assert_eq!(
        subsys.handle_trap_port_get_set_status(&proc_b, &mach_frame(MACH_TRAP_PORT_GET_SET_STATUS_RAW, 0, empty_pset.raw() as u64, 0, count_va, 0)),
        KernReturn::Success.code() as i64
    );
    let f_null = mach_frame(
        MACH_TRAP_THREAD_DESTRUCT_SPECIAL_REPLY_PORT_RAW,
        PortName::NULL.raw() as u64,
        THREAD_SPECIAL_REPLY_PORT_ALL as u64,
        0,
        0,
        0,
    );
    assert_eq!(subsys.handle_trap_destruct_special_reply_port(&proc_a, &f_null), KernReturn::Success.code() as i64);

    subsys.on_process_exit(proc_a.pid);
    assert_eq!(subsys.active_policies_count(), 1);
    assert_eq!(subsys.policy_record_for_pid(proc_a.pid), TaskPolicyRecord::default());
    assert_eq!(subsys.policy_record_for_pid(proc_b.pid).category_role, TASK_BACKGROUND_APPLICATION);

    let expected = "active_policies=1 policy_sets=2 policy_gets=1 pset_queries=1 portset_status_calls=1 special_reply_destructs=1 clock_sleeps=1";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}
