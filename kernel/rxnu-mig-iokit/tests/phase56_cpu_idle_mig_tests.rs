#![forbid(unsafe_code)]

//! Phase LVI (`M278`, `v55.0.0` GA) — Live `>= 80% Idle` CPU Load Telemetry Integration Tests
//! across `MIG 216`/`219` (`HOST_CPU_LOAD_INFO = 3` for `/usr/bin/top -l 1 -n 5 -s 0`) and
//! `MIG 204` (`PROCESSOR_CPU_LOAD_INFO = 2` RW OOL for `Activity Monitor.app` `v10.14`).

use std::sync::Arc;
use std::time::Duration;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MACH_MSG_VIRTUAL_COPY, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_HOST_PROCESSOR_INFO, MIG_HOST_STATISTICS, MIG_HOST_STATISTICS64,
};

const HOST_CPU_LOAD_INFO: u32 = 3;
const PROCESSOR_CPU_LOAD_INFO: u32 = 2;

#[inline]
fn rd_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn build_mig_req(msgh_id: i32, remote_port: PortName, reply_port: PortName, words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + words.len() * 4);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !words.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        for &w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
    }
    finalize_mach_msg_size(&mut out);
    out
}

fn setup_host_mig_fixture() -> (Arc<IokitMigServer>, Arc<MachTaskContext>, PortName, PortName) {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(2780, 0, false);
    srv.register_task(&task);
    let (host_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, rp)
    };
    (srv, task, host_port, reply_port)
}

fn query_host_cpu_ticks(
    srv: &IokitMigServer,
    task: &Arc<MachTaskContext>,
    msgh_id: i32,
    host_port: PortName,
    reply_port: PortName,
) -> [u32; 4] {
    let req = build_mig_req(msgh_id, host_port, reply_port, &[HOST_CPU_LOAD_INFO, 4]);
    let rep = srv.handle_request_packet(task, &req);
    let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
    assert_eq!(hdr.msgh_id, msgh_id + 100);
    assert_eq!(rd_i32(&rep, 32), 0);
    assert_eq!(rd_u32(&rep, 36), 4);
    [
        rd_u32(&rep, 40),
        rd_u32(&rep, 44),
        rd_u32(&rep, 48),
        rd_u32(&rep, 52),
    ]
}

fn query_per_cpu_ticks_204(
    srv: &IokitMigServer,
    task: &Arc<MachTaskContext>,
    host_port: PortName,
    reply_port: PortName,
) -> (u32, Vec<[u32; 4]>) {
    let req = build_mig_req(
        MIG_HOST_PROCESSOR_INFO,
        host_port,
        reply_port,
        &[PROCESSOR_CPU_LOAD_INFO],
    );
    let rep = srv.handle_request_packet(task, &req);
    assert_eq!(rep.len(), 60);
    let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
    assert_ne!(hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
    assert_eq!(hdr.msgh_id, MIG_HOST_PROCESSOR_INFO + 100);

    let ool = MachOolDescriptor64Wire::decode(&rep[28..44]).unwrap();
    assert_eq!(ool.copy_options, MACH_MSG_VIRTUAL_COPY);
    assert!(!ool.deallocate);
    assert_eq!(
        task.vm.lock().query_vm_region(ool.address).map(|(_, _, p)| p),
        Some(VmProt::RW)
    );

    let ncpus = rd_u32(&rep, 52);
    let word_cnt = rd_u32(&rep, 56);
    assert!(ncpus >= 1);
    assert_eq!(word_cnt, ncpus * 4);
    assert_eq!(ool.size, word_cnt * 4);

    let raw = task
        .vm
        .lock()
        .read_user_bytes(ool.address, ool.size as usize)
        .unwrap();
    // Simulate Activity Monitor in-place buffer mutation before unmapping.
    task.vm
        .lock()
        .write_user_bytes(ool.address, &0xCAFE_BABEu32.to_le_bytes())
        .unwrap();
    task.vm
        .lock()
        .unmap_range(ool.address, ool.size as usize)
        .unwrap();

    let mut cores = Vec::with_capacity(ncpus as usize);
    for slot in 0..(ncpus as usize) {
        let base = slot * 16;
        cores.push([
            rd_u32(&raw, base),
            rd_u32(&raw, base + 4),
            rd_u32(&raw, base + 8),
            rd_u32(&raw, base + 12),
        ]);
    }
    (ncpus, cores)
}

#[test]
fn test_m278_back_to_back_zero_delay_mig_219_and_216_top_yields_ge_80_pct_idle() {
    let (srv, task, host_port, reply_port) = setup_host_mig_fixture();

    let s0 = query_host_cpu_ticks(&srv, &task, MIG_HOST_STATISTICS64, host_port, reply_port);
    assert!(s0[0] >= 60 && s0[2] >= 12_000);

    // Simulate `/usr/bin/top -l 1 -n 5 -s 0` scanning processes with a heavy burst of syscalls
    // and 0 ms sleep before sampling `HOST_CPU_LOAD_INFO` a second time.
    for _ in 0..2_048 {
        rxnu_hal::smp_tlb::record_cpu_preempt_syscall(0);
    }
    let s1 = query_host_cpu_ticks(&srv, &task, MIG_HOST_STATISTICS64, host_port, reply_port);

    let d_user = (s1[0] - s0[0]) as u64;
    let d_sys = (s1[1] - s0[1]) as u64;
    let d_idle = (s1[2] - s0[2]) as u64;
    let d_nice = (s1[3] - s0[3]) as u64;
    let d_total = d_user + d_sys + d_idle + d_nice;
    assert!(d_idle > 0, "back-to-back zero-delay poll must advance idle ticks");
    assert!(
        d_idle * 100 / d_total >= 80,
        "back-to-back MIG 219 idle share must be >= 80% (d_user={d_user}, d_sys={d_sys}, d_idle={d_idle})"
    );

    // Verify `MIG 216` (`host_statistics`) shares the exact same monotonic tracker.
    for _ in 0..1_024 {
        rxnu_hal::smp_tlb::record_cpu_preempt_syscall(0);
    }
    let s2 = query_host_cpu_ticks(&srv, &task, MIG_HOST_STATISTICS, host_port, reply_port);
    let d2_idle = (s2[2] - s1[2]) as u64;
    let d2_tot = ((s2[0] - s1[0]) + (s2[1] - s1[1]) + (s2[2] - s1[2]) + (s2[3] - s1[3])) as u64;
    assert!(d2_idle > 0 && d2_idle * 100 / d2_tot >= 80);
}

#[test]
fn test_m278_mig_204_ool_rw_activity_monitor_dwell_yields_ge_80_pct_idle_every_core() {
    let (srv, task, host_port, reply_port) = setup_host_mig_fixture();

    let (ncpus0, cores0) = query_per_cpu_ticks_204(&srv, &task, host_port, reply_port);
    for c in &cores0 {
        assert!(c[0] >= 60 && c[2] >= 12_000);
    }

    for slot in 0..(ncpus0 as usize) {
        for _ in 0..1_024 {
            rxnu_hal::smp_tlb::record_cpu_preempt_syscall(slot);
        }
    }
    std::thread::sleep(Duration::from_millis(35));

    let (ncpus1, cores1) = query_per_cpu_ticks_204(&srv, &task, host_port, reply_port);
    assert_eq!(ncpus0, ncpus1);

    for slot in 0..(ncpus1 as usize) {
        let (c0, c1) = (cores0[slot], cores1[slot]);
        assert!(c1[0] >= c0[0] && c1[1] >= c0[1] && c1[2] > c0[2]);
        let d_user = (c1[0] - c0[0]) as u64;
        let d_sys = (c1[1] - c0[1]) as u64;
        let d_idle = (c1[2] - c0[2]) as u64;
        let d_nice = (c1[3] - c0[3]) as u64;
        let d_total = d_user + d_sys + d_idle + d_nice;
        assert!(
            d_idle * 100 / d_total >= 80,
            "CPU slot {slot} MIG 204 idle share must be >= 80% (d_user={d_user}, d_sys={d_sys}, d_idle={d_idle})"
        );
    }
}
