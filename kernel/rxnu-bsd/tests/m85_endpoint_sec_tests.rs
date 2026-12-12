//! Stage M85 (`v16.0.0` GA) — Host Integration Tests for Darwin `#538 task_inspect_for_pid` &
//! `#539 task_read_for_pid` Graded Read-Only Task Ports, `#552 sys_record_system_event`
//! Boot/Lifecycle Ring, `/dev/es` `EndpointSecurity` MAC Authorization & `IrqRwLock` Cache,
//! and `sysctl kern.endpoint_sec_summary` (`[1, 166]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::endpoint_sec_consts::{
    es_event_bit, EsEventWire, EsPathRuleWire, DEV_ENDPOINT_SEC_PATH, ES_AUTH_RESULT_DENY,
    ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_WIRE_LEN, ES_IOC_CLEAR_RULES, ES_IOC_POP_EVENT,
    ES_IOC_SET_PATH_RULE, ES_IOC_SUBSCRIBE, ES_PATH_RULE_WIRE_LEN, KERN_ENDPOINT_SEC_SUMMARY_OID,
    SYS_TASK_INSPECT_FOR_PID_NUM, SYS_TASK_READ_FOR_PID_NUM,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_RECORD_SYSTEM_EVENT,
    SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_TASK_INSPECT_FOR_PID: u32 = SYS_TASK_INSPECT_FOR_PID_NUM;
const SYS_TASK_READ_FOR_PID: u32 = SYS_TASK_READ_FOR_PID_NUM;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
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

fn read_u32_le(proc: &Arc<BsdProcess>, va: u64) -> u32 {
    let b = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[test]
fn test_m85_graded_task_ports_record_system_event_endpoint_sec_dev_es_and_sysctl() {
    assert_eq!(SYS_TASK_INSPECT_FOR_PID, 538);
    assert_eq!(SYS_TASK_READ_FOR_PID, 539);
    assert_eq!(SYS_RECORD_SYSTEM_EVENT, 552);
    assert_eq!(ES_IOC_SUBSCRIBE, 0x8004_4501);
    assert_eq!(ES_IOC_SET_PATH_RULE, 0x8048_4502);
    assert_eq!(ES_IOC_CLEAR_RULES, 0x2000_4503);
    assert_eq!(ES_IOC_POP_EVENT, 0x4050_4504);
    assert_eq!(ES_PATH_RULE_WIRE_LEN, 72);
    assert_eq!(ES_EVENT_WIRE_LEN, 80);
    assert_eq!(ES_EVENT_TYPE_AUTH_OPEN, 1);
    assert_eq!(KERN_ENDPOINT_SEC_SUMMARY_OID, 166);
    assert_eq!(Errno::Eperm.code(), 1);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);

    // Keep PID 1 (`uid = 0`) registered in `vfs.proc_signals` so non-root probes on `pid = 1`
    // evaluate the UID/PID-1 MAC boundary (`EPERM = 1`).
    let init_proc = BsdProcess::spawn_new(1, 0, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(8501, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(8502, 501, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3B00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3B10_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // 1. `#538` (`task_inspect_for_pid`) & `#539` (`task_read_for_pid`):
    //    root gets valid Mach send-right port names (`> 0`), non-root (`euid = 501`)
    //    targeting `pid = 1` returns `EPERM (1)`.
    let (insp_port_va, read_port_va) = (va, va + 0x10);
    let root_tport = u64::from(root_proc.task_self_port.raw());
    let user_tport = u64::from(user_proc.task_self_port.raw());
    let pid1 = u64::from(init_proc.pid);

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_TASK_INSPECT_FOR_PID, root_tport, pid1, insp_port_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let insp_port = read_u32_le(&root_proc, insp_port_va);
    assert!(insp_port > 0);

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_TASK_READ_FOR_PID, root_tport, pid1, read_port_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let read_port = read_u32_le(&root_proc, read_port_va);
    assert!(read_port > 0);
    assert_ne!(insp_port, read_port);

    for sysno in [SYS_TASK_INSPECT_FOR_PID, SYS_TASK_READ_FOR_PID] {
        assert!(matches!(
            router.dispatch(
                &user_proc,
                &bsd_frame(sysno, user_tport, 1, user_va, 0, 0, 0),
                &mut stats,
            ),
            SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
        ));
    }

    // 2. `#552` (`SYS_RECORD_SYSTEM_EVENT = 552`): non-root returns `EPERM (1)`, root succeeds (`0`).
    let (ev_name_va, ev_payload_va) = (va + 0x40, va + 0x80);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(ev_name_va, b"rxnu.m85.boot_ready\0").unwrap();
        vm.write_user_bytes(ev_payload_va, b"{\"stage\":\"M85\"}\0").unwrap();
    }
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x40, b"unpriv.event\0")
        .unwrap();

    assert!(matches!(
        router.dispatch(
            &user_proc,
            &bsd_frame(SYS_RECORD_SYSTEM_EVENT, 1, 2, user_va + 0x40, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
    ));
    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_RECORD_SYSTEM_EVENT, 1, 2, ev_name_va, ev_payload_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 3. Open `"/dev/es"` (`O_RDWR`), subscribe (`ES_IOC_SUBSCRIBE`), install 72-byte `EsPathRuleWire`
    //    denying `ES_EVENT_TYPE_AUTH_OPEN (1)` on `"/tmp/m85_secret"` (`cacheable = 1`), verify
    //    `SYS_OPEN` returns `EPERM (1)` twice (cache miss + cache hit), pop 80-byte `EsEventWire`s,
    //    and clear rules (`ES_IOC_CLEAR_RULES`).
    let (dev_es_va, sub_va, rule_va, secret_path_va, pop_ev_va) =
        (va + 0x100, va + 0x140, va + 0x180, va + 0x200, va + 0x280);
    let rule_wire = EsPathRuleWire::from_prefix(
        ES_EVENT_TYPE_AUTH_OPEN,
        ES_AUTH_RESULT_DENY,
        1,
        "/tmp/m85_secret",
    );
    {
        let mut vm = root_proc.task.vm.lock();
        let mut dev_bytes = DEV_ENDPOINT_SEC_PATH.as_bytes().to_vec();
        dev_bytes.push(0);
        vm.write_user_bytes(dev_es_va, &dev_bytes).unwrap();
        vm.write_user_bytes(sub_va, &es_event_bit(ES_EVENT_TYPE_AUTH_OPEN).to_le_bytes())
            .unwrap();
        let encoded_rule = rule_wire.encode();
        assert_eq!(encoded_rule.len(), 72);
        vm.write_user_bytes(rule_va, &encoded_rule).unwrap();
        vm.write_user_bytes(secret_path_va, b"/tmp/m85_secret\0").unwrap();
    }

    let es_fd = match router.dispatch(
        &root_proc,
        &bsd_frame(SYS_OPEN, dev_es_va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/es, O_RDWR) failed: {:?}", other),
    };

    for (cmd, arg) in [(ES_IOC_SUBSCRIBE, sub_va), (ES_IOC_SET_PATH_RULE, rule_va)] {
        assert!(matches!(
            router.dispatch(&root_proc, &bsd_frame(SYS_IOCTL, es_fd, cmd, arg, 0, 0, 0), &mut stats),
            SyscallAction::ReturnToUser(0)
        ));
    }

    let open_flags = (O_CREAT | O_RDWR) as u64;
    for _ in 0..2 {
        assert!(matches!(
            router.dispatch(
                &root_proc,
                &bsd_frame(SYS_OPEN, secret_path_va, open_flags, 0o600, 0, 0, 0),
                &mut stats,
            ),
            SyscallAction::ReturnBsdError(c) if c == Errno::Eperm.code()
        ));
    }

    for expected_cached in [0u32, 1u32] {
        assert!(matches!(
            router.dispatch(
                &root_proc,
                &bsd_frame(SYS_IOCTL, es_fd, ES_IOC_POP_EVENT, pop_ev_va, 0, 0, 0),
                &mut stats,
            ),
            SyscallAction::ReturnToUser(0)
        ));
        let ev_raw = root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(pop_ev_va, ES_EVENT_WIRE_LEN)
            .unwrap();
        let ev = EsEventWire::decode(&ev_raw).expect("80-byte EsEventWire decode");
        assert_eq!(ev.event_type, ES_EVENT_TYPE_AUTH_OPEN);
        assert_eq!(ev.auth_result, ES_AUTH_RESULT_DENY);
        assert_eq!(ev.cached_hit, expected_cached);
        assert_eq!(ev.target_path_str(), "/tmp/m85_secret");
    }

    assert!(matches!(
        router.dispatch(
            &root_proc,
            &bsd_frame(SYS_IOCTL, es_fd, ES_IOC_CLEAR_RULES, 0, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));

    // 4. Verify `sysctl` `[1, 166]` (`kern.endpoint_sec_summary`) contains
    //    `inspect_ports=1`, `read_ports=1`, `sys_events=1`, `es_denials=2`, `cache_hits=1`.
    let (mib_va, len_va, sum_va) = (va + 0x400, va + 0x410, va + 0x440);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_ENDPOINT_SEC_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        root_proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap(),
    ) as usize;
    let sraw = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "inspect_ports=1",
        "read_ports=1",
        "sys_events=1",
        "es_denials=2",
        "cache_hits=1",
    ] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }

    assert!(matches!(
        router.dispatch(&root_proc, &bsd_frame(SYS_CLOSE, es_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
