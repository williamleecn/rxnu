#![forbid(unsafe_code)]

//! Wave 2 Track 9: Darwin 25 Wave 1-2 ABI, Lock & Security Integration Test Suite.

use rio_kit::IoRegistry;
use rxnu_bsd::amfi::{evaluate_mac_syscall, record_trusted_cdhash};
use rxnu_bsd::amfi_consts::AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE;
use rxnu_bsd::commpage::{
    build_commpage64_bytes, COMM_PAGE_APPROX_TIME_SUPPORTED_OFFSET,
    COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET, COMM_PAGE_MEMORY_PRESSURE_OFFSET,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::kqueue::{
    KeventQosWire, KqueueInstance, EVFILT_USER, EV_ADD, EV_ENABLE, EV_ONESHOT, NOTE_TRIGGER,
};
use rxnu_bsd::mach_clock_rpc::{MachClockRpcSubsystem, SYSTEM_CLOCK};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::psynch::PsynchTable;
use rxnu_bsd::psynch_consts::{PTHRW_COUNT_MASK, PTH_RWL_EBIT, PTH_RWL_KBIT};
use rxnu_bsd::sched::proc_rusage::{
    get_proc_cpu_accounting, record_proc_sys_slice, record_proc_user_slice,
};
use rxnu_bsd::syscall::consts::{
    SYS_GETRUSAGE, SYS_GETSOCKOPT, SYS_KEVENT_ID, SYS_KEVENT_QOS, SYS_KQUEUE, SYS_MAC_SYSCALL,
    SYS_SETSOCKOPT, SYS_SOCKET,
};
use rxnu_bsd::syscall::rlimit_rusage_p66::RUSAGE_SELF;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_MACH_MSG2, SYSCALL_CLASS_MACH,
    SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, PortName};
use rxnu_mig_iokit::consts::{MIG_HOST_GET_CLOCK_CONTROL, MIG_TASK_INFO, MIG_TASK_POLICY_GET};
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOL_SOCKET: u64 = 0xFFFF;
const SO_LINGER: u64 = 0x0080;
const SO_RCVTIMEO: u64 = 0x1006;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0200,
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

fn mach_frame(trap: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, trap),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0300,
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

fn new_env(pid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 501, vfs, false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3E00_0000, false, true, 0x10000, 0, VmProt::RW)
        .unwrap();
    (router, proc, va)
}

fn build_mig_req(msgh_id: i32, dest: PortName, reply: PortName, words: &[u32]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + words.len() * 4);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: dest,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut pkt);
    pkt.extend_from_slice(&NDR_RECORD_X86_64);
    for &w in words {
        pkt.extend_from_slice(&w.to_le_bytes());
    }
    let sz = pkt.len() as u32;
    pkt[4..8].copy_from_slice(&sz.to_le_bytes());
    pkt
}

#[test]
fn w2_amfi_cdhash_trustcache_and_null_policy_efault() {
    let (router, proc, va) = new_env(9101);
    let mut st = SyscallStats::default();

    assert_eq!(
        evaluate_mac_syscall(&proc, 0, AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE, 0),
        Err(Errno::Efault)
    );

    let pol_va = va + 0x100;
    let tc_va = va + 0x200;
    let mut cdh = [0u8; 20];
    cdh[0] = 0x5A;
    cdh[19] = 0x91;
    let mut arg = [0u8; 32];
    arg[..20].copy_from_slice(&cdh);
    proc.task.vm.lock().write_user_bytes(pol_va, b"AMFI\0").unwrap();
    proc.task.vm.lock().write_user_bytes(tc_va, &arg).unwrap();

    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE as u64,
                tc_va,
                0,
                0,
                0
            ),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let before = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(tc_va + 24, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(before, 0, "unregistered non-zero cdhash must not bypass trust cache");

    record_trusted_cdhash(cdh);
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                pol_va,
                AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE as u64,
                tc_va,
                0,
                0,
                0
            ),
            &mut st,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let after = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(tc_va + 24, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(after, 1);
}

#[test]
fn w2_mig_3421_3405_unknown_flavor_and_408_clock_control() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let proc = BsdProcess::spawn_new(9102, 501, vfs, false);
    let host_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Host))
        .unwrap();
    let task_port = proc
        .task
        .ipc
        .lock()
        .insert_send_right(rxnu_mach::IpcPort::new_kobject(rxnu_mach::KernelObject::Task { pid: 9102, uid: 501 }))
        .unwrap();
    let reply_port = proc.task.ipc.lock().allocate_receive_port();

    // MIG 3421 (task_policy_get) unknown flavor 999 -> KernReturn::InvalidArgument
    let req_3421 = build_mig_req(MIG_TASK_POLICY_GET, task_port, reply_port, &[999, 4, 0]);
    let rep_3421 = mig.handle_request_packet(&proc.task, &req_3421);
    let rc_3421 = i32::from_le_bytes(rep_3421[32..36].try_into().unwrap());
    assert_eq!(rc_3421, KernReturn::InvalidArgument.code());

    // MIG 3405 (task_info) unknown flavor 999 -> KernReturn::InvalidArgument
    let req_3405 = build_mig_req(MIG_TASK_INFO, task_port, reply_port, &[999, 8]);
    let rep_3405 = mig.handle_request_packet(&proc.task, &req_3405);
    let rc_3405 = i32::from_le_bytes(rep_3405[32..36].try_into().unwrap());
    assert_eq!(rc_3405, KernReturn::InvalidArgument.code());

    // MIG 408 (host_get_clock_control) currently returns a Host send-right reply (rxnu-mig-iokit/launchd_mach_dispatch_p63.rs:40);
    // unknown clock ID / flavor rejection is enforced on MachClockRpcSubsystem.
    let req_408 = build_mig_req(MIG_HOST_GET_CLOCK_CONTROL, host_port, reply_port, &[999]);
    let rep_408 = mig.handle_request_packet(&proc.task, &req_408);
    let rc_408 = i32::from_le_bytes(rep_408[32..36].try_into().unwrap());
    assert_eq!(rc_408, KernReturn::MigBadId.code());
    let clk = MachClockRpcSubsystem::new();
    assert_eq!(clk.get_clock_service_port_raw(9102, 999), Err(Errno::Einval));
    assert_eq!(clk.clock_get_attributes_raw(SYSTEM_CLOCK, 999), Err(Errno::Einval));
}

#[test]
fn w2_commpage_atm_memory_pressure_and_approx_time_supported() {
    rxnu_hal::mm::set_atm_diagnostic_config(0x0200_0001);
    let page = build_commpage64_bytes(4 * 1024 * 1024 * 1024, 4, 0);
    rxnu_hal::mm::set_atm_diagnostic_config(0);

    let atm = u32::from_le_bytes(
        page[COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET..COMM_PAGE_ATM_DIAGNOSTIC_CONFIG_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    let pressure = u32::from_le_bytes(
        page[COMM_PAGE_MEMORY_PRESSURE_OFFSET..COMM_PAGE_MEMORY_PRESSURE_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    let approx_ok = page[COMM_PAGE_APPROX_TIME_SUPPORTED_OFFSET];
    assert_eq!(atm, 0x0200_0001);
    assert_eq!(pressure, 0);
    assert_eq!(approx_ok, 1);
}

#[test]
fn w2_kevent_qos_id_negative_counts_and_oneshot_evfilt_user() {
    let (router, proc, va) = new_env(9104);
    let mut st = SyscallStats::default();
    let kq_fd = match router.dispatch(&proc, &bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut st) {
        SyscallAction::ReturnToUser(fd) => fd as u64,
        other => panic!("kqueue failed: {other:?}"),
    };
    let neg1 = (-1i32) as u64;
    let einval_rc = Errno::Einval.code();
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_KEVENT_QOS, kq_fd, va, neg1, va, 4, 0), &mut st), SyscallAction::ReturnBsdError(e) if e == einval_rc));
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_KEVENT_QOS, kq_fd, va, 0, va, neg1, 0), &mut st), SyscallAction::ReturnBsdError(e) if e == einval_rc));
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_KEVENT_ID, 0x1000, va, neg1, va, 4, 0), &mut st), SyscallAction::ReturnBsdError(e) if e == einval_rc));
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_KEVENT_ID, 0x1000, va, 0, va, neg1, 0), &mut st), SyscallAction::ReturnBsdError(e) if e == einval_rc));

    let kq = KqueueInstance::new();
    let ch = KeventQosWire {
        ident: 0xBEEF,
        filter: EVFILT_USER,
        flags: EV_ADD | EV_ENABLE | EV_ONESHOT,
        qos: 0,
        udata: 0x42,
        fflags: NOTE_TRIGGER,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let evs1 = kq.process_qos_snapshot_for_tid(None, None, None, None, None, &[ch], 4, false, None);
    assert_eq!(evs1.len(), 1);
    assert_eq!(evs1[0].ident, 0xBEEF);
    assert!(kq.is_empty());
    let evs2 = kq.process_qos_snapshot_for_tid(None, None, None, None, None, &[], 4, false, None);
    assert!(evs2.is_empty());
}

#[test]
fn w2_psynch_rw_downgrade_and_sockopt_linger_rcvtimeo_enoprotoopt() {
    let ps = PsynchTable::new();
    let rw_addr = 0x7FFF_0001_0000u64;
    let wr_ret = ps.rw_lock(rw_addr, 0x100, true, 42);
    assert_eq!(wr_ret, (0x100 & PTHRW_COUNT_MASK) | PTH_RWL_KBIT | PTH_RWL_EBIT);
    let dg_ret = ps.rw_downgrade(rw_addr, 0x200, 42);
    assert_eq!(dg_ret, (0x200 & PTHRW_COUNT_MASK) | PTH_RWL_KBIT);
    assert_eq!(dg_ret & PTH_RWL_EBIT, 0);
    let _ = ps.rw_unlock(rw_addr, 0x300);

    let (router, proc, va) = new_env(9105);
    let mut st = SyscallStats::default();
    let sfd = match router.dispatch(&proc, &bsd_frame(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0), &mut st) {
        SyscallAction::ReturnToUser(fd) => fd as u64,
        other => panic!("socket failed: {other:?}"),
    };

    // SO_LINGER (8B: l_onoff=1, l_linger=5)
    let mut linger = [0u8; 8];
    linger[0..4].copy_from_slice(&1i32.to_le_bytes());
    linger[4..8].copy_from_slice(&5i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 0x100, &linger).unwrap();
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_SETSOCKOPT, sfd, SOL_SOCKET, SO_LINGER, va + 0x100, 8, 0), &mut st), SyscallAction::ReturnToUser(v) if v == 0));
    proc.task.vm.lock().write_user_bytes(va + 0x140, &8u32.to_le_bytes()).unwrap();
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_GETSOCKOPT, sfd, SOL_SOCKET, SO_LINGER, va + 0x120, va + 0x140, 0), &mut st), SyscallAction::ReturnToUser(v) if v == 0));
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 0x120, 8).unwrap(), linger);

    // SO_RCVTIMEO (16B: tv_sec=2, tv_usec=500_000)
    let mut tv = [0u8; 16];
    tv[0..8].copy_from_slice(&2i64.to_le_bytes());
    tv[8..12].copy_from_slice(&500_000i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(va + 0x200, &tv).unwrap();
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_SETSOCKOPT, sfd, SOL_SOCKET, SO_RCVTIMEO, va + 0x200, 16, 0), &mut st), SyscallAction::ReturnToUser(v) if v == 0));
    proc.task.vm.lock().write_user_bytes(va + 0x240, &16u32.to_le_bytes()).unwrap();
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_GETSOCKOPT, sfd, SOL_SOCKET, SO_RCVTIMEO, va + 0x220, va + 0x240, 0), &mut st), SyscallAction::ReturnToUser(v) if v == 0));
    assert_eq!(proc.task.vm.lock().read_user_bytes(va + 0x220, 16).unwrap(), tv);

    // Unknown option (SOL_SOCKET, 0x7FFE) -> ENOPROTOOPT (42)
    let enoproto_rc = Errno::Enoprotoopt.code();
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_SETSOCKOPT, sfd, SOL_SOCKET, 0x7FFE, va + 0x100, 4, 0), &mut st), SyscallAction::ReturnBsdError(e) if e == enoproto_rc));
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_GETSOCKOPT, sfd, SOL_SOCKET, 0x7FFE, va + 0x120, va + 0x140, 0), &mut st), SyscallAction::ReturnBsdError(e) if e == enoproto_rc));
}

#[test]
fn w2_mach_msg2_trap_roundtrip_and_proc_rusage_cpu_accounting() {
    let (router, proc, va) = new_env(9106);
    let mut st = SyscallStats::default();
    let rcv_port = proc.task.ipc.lock().allocate_receive_port();

    // Send 24-byte scalar Mach message via mach_msg2_trap (-47)
    let mut send_buf = Vec::with_capacity(24);
    MachMsgHeaderWire {
        msgh_bits: 0x13, // MACH_MSG_TYPE_COPY_SEND
        msgh_size: 24,
        msgh_remote_port: rcv_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 0x1234,
    }
    .encode(&mut send_buf);
    proc.task.vm.lock().write_user_bytes(va + 0x300, &send_buf).unwrap();
    let send_rc = router.dispatch(
        &proc,
        &mach_frame(MACH_TRAP_MACH_MSG2, va + 0x300, 0x1, 24, 0, 0, 0),
        &mut st,
    );
    assert!(matches!(send_rc, SyscallAction::ReturnToUser(0)));

    // Receive it back via mach_msg2_trap (-47)
    let rcv_rc = router.dispatch(
        &proc,
        &mach_frame(MACH_TRAP_MACH_MSG2, va + 0x380, 0x2, 0, 64, rcv_port.raw() as u64, 0),
        &mut st,
    );
    assert!(matches!(rcv_rc, SyscallAction::ReturnToUser(0)));
    let got_hdr = proc.task.vm.lock().read_user_bytes(va + 0x380, 24).unwrap();
    assert_eq!(i32::from_le_bytes(got_hdr[20..24].try_into().unwrap()), 0x1234);

    // proc_rusage accounting reflected in SYS_GETRUSAGE (RUSAGE_SELF)
    record_proc_user_slice(9106, 2_500_000);
    record_proc_sys_slice(9106, 1_500_000);
    let (u_ns, s_ns, _, _) = get_proc_cpu_accounting(9106).expect("expected accounting");
    assert!(u_ns >= 2_500_000 && s_ns >= 1_500_000);
    assert!(matches!(        router.dispatch(&proc, &bsd_frame(SYS_GETRUSAGE, RUSAGE_SELF as u64, va + 0x400, 0, 0, 0, 0), &mut st), SyscallAction::ReturnToUser(v) if v == 0));
    let ru = proc.task.vm.lock().read_user_bytes(va + 0x400, 32).unwrap();
    let ru_utime_us = i64::from_le_bytes(ru[0..8].try_into().unwrap()) * 1_000_000
        + i32::from_le_bytes(ru[8..12].try_into().unwrap()) as i64;
    let ru_stime_us = i64::from_le_bytes(ru[16..24].try_into().unwrap()) * 1_000_000
        + i32::from_le_bytes(ru[24..28].try_into().unwrap()) as i64;
    assert!(ru_utime_us > 0 && ru_stime_us > 0);
}

#[test]
fn w2_intra_process_send_once_preserves_receive_slot_coalescing() {
    let (_router, proc, _va) = new_env(9107);
    let mut ipc = proc.task.ipc.lock();
    let recv_name = ipc.allocate_receive_port();
    let port_arc = ipc.lookup_receive_or_send(recv_name).unwrap();

    // Intra-process MAKE_SEND_ONCE copyout allocates a distinct SEND_ONCE PortName
    // and must NOT overwrite `kuid_to_slot` away from `recv_name`.
    let sonce_name = ipc.adopt_inflight_send_once(Arc::clone(&port_arc));
    assert_ne!(sonce_name, recv_name);

    // Subsequent `insert_send_right` must coalesce into `recv_name`, never `sonce_name`!
    let send_name = ipc.insert_send_right(Arc::clone(&port_arc)).unwrap();
    assert_eq!(send_name, recv_name);
}
