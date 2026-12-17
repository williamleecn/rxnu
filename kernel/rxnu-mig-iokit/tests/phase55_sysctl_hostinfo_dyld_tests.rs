#![forbid(unsafe_code)]

//! Phase LV (`M273-A`, `v54.0.0`) — Darwin 25 (`macOS 26.7.3`) `/usr/bin/hostinfo`
//! Full Mach RPC Sequence (`MIG 201`, `MIG 200`, `MIG 213`, `MIG 4009`, `MIG 4000`, `MIG 204`)
//! & `MIG 204`/`407`/`419` RW OOL Mutability + `mach_vm_deallocate` (`MIG 4801`) Integration Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_OOL_PORTS_DESCRIPTOR,
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_VIRTUAL_COPY,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::*;

fn build_simple_req(
    msgh_id: i32,
    remote: PortName,
    reply: PortName,
    payload_after_ndr: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload_after_ndr.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !payload_after_ndr.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(payload_after_ndr);
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[inline]
fn rd_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn new_hostinfo_fixture() -> (
    Arc<IokitMigServer>,
    Arc<MachTaskContext>,
    PortName,
    PortName,
    PortName,
) {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(273, 0, false);
    srv.register_task(&task);
    let (host_port, task_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        let hp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 273, uid: 0 }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (hp, tp, rp)
    };
    (srv, task, host_port, task_port, reply_port)
}

fn deallocate_via_mig_4801(
    srv: &IokitMigServer,
    task: &Arc<MachTaskContext>,
    task_port: PortName,
    reply_port: PortName,
    addr: u64,
    size: u64,
) {
    let mut payload = [0u8; 16];
    payload[0..8].copy_from_slice(&addr.to_le_bytes());
    payload[8..16].copy_from_slice(&size.to_le_bytes());
    let rep = srv.handle_request_packet(
        task,
        &build_simple_req(4801, task_port, reply_port, &payload),
    );
    assert_eq!(rep.len(), 36);
    assert_eq!(rd_i32(&rep, 32), KernReturn::Success.code());
    assert_eq!(
        task.vm.lock().read_user_bytes(addr, 4),
        Err(KernReturn::InvalidAddress)
    );
}

#[test]
fn test_phase55_mig_204_host_processor_info_rw_ool_mutability_and_vm_deallocate() {
    let (srv, task, host_port, task_port, reply_port) = new_hostinfo_fixture();

    // Invalid flavor returns `KernReturn::InvalidArgument` (`4`).
    let rep_bad = srv.handle_request_packet(
        &task,
        &build_simple_req(204, host_port, reply_port, &99u32.to_le_bytes()),
    );
    assert_eq!(
        (rep_bad.len(), rd_i32(&rep_bad, 32)),
        (36, KernReturn::InvalidArgument.code())
    );

    // Verify both `PROCESSOR_BASIC_INFO` (1: 5 words/CPU) and `PROCESSOR_CPU_LOAD_INFO` (2: 4 words/CPU).
    for (flavor, words_per_cpu) in [(1u32, 5u32), (2u32, 4u32)] {
        let rep = srv.handle_request_packet(
            &task,
            &build_simple_req(204, host_port, reply_port, &flavor.to_le_bytes()),
        );
        assert_eq!(rep.len(), 60, "MIG 204 complex 1-OOL reply must be 60 bytes");

        let hdr = MachMsgHeaderWire::decode(&rep).unwrap();
        assert_ne!(hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
        assert_eq!(hdr.msgh_id, 304);
        assert_eq!(rd_u32(&rep, 24), 1);

        let ool = MachOolDescriptor64Wire::decode(&rep[28..44]).unwrap();
        assert_eq!(ool.copy_options, MACH_MSG_VIRTUAL_COPY);
        assert!(!ool.deallocate);
        assert_eq!(ool.address & 0xFFF, 0);

        let ncpus = rd_u32(&rep, 52);
        let word_cnt = rd_u32(&rep, 56);
        assert!(ncpus >= 1);
        assert_eq!(word_cnt, ncpus * words_per_cpu);
        assert_eq!(ool.size, word_cnt * 4);

        let raw = task
            .vm
            .lock()
            .read_user_bytes(ool.address, ool.size as usize)
            .expect("read MIG 204 OOL buffer");
        if flavor == 1 {
            // `PROCESSOR_BASIC_INFO`: `cpu_type == CPU_TYPE_X86_64 (0x0100_0007)`, `running == 1` at `+0x08`
            assert_eq!(rd_u32(&raw, 0), 0x0100_0007);
            assert_eq!(rd_u32(&raw, 8), 1);
        } else {
            assert!(rd_u32(&raw, 0) >= 60);
            assert!(rd_u32(&raw, 8) >= 1_000);
        }

        // Verify `VmProt::RW` (`map_ool_copy_rw`): user-space writes succeed without `ProtectionFailure`.
        task.vm
            .lock()
            .write_user_bytes(ool.address, &0xA55A_5AA5u32.to_le_bytes())
            .expect("MIG 204 OOL buffer must be mapped RW");
        let check = task.vm.lock().read_user_bytes(ool.address, 4).unwrap();
        assert_eq!(rd_u32(&check, 0), 0xA55A_5AA5);

        // Verify clean unmapping via `MIG 4801` (`mach_vm_deallocate`).
        deallocate_via_mig_4801(&srv, &task, task_port, reply_port, ool.address, ool.size as u64);
    }
}

#[test]
fn test_phase55_darwin25_hostinfo_full_rpc_sequence_201_200_213_4009_4000_204() {
    let (srv, task, host_port, task_port, reply_port) = new_hostinfo_fixture();

    // 1. `MIG 201` (`host_kernel_version`): NUL-terminated kernel version banner.
    let rep_201 = srv.handle_request_packet(
        &task,
        &build_simple_req(201, host_port, reply_port, &[]),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_201).unwrap().msgh_id, 301);
    assert_eq!(rd_i32(&rep_201, 32), KernReturn::Success.code());
    let str_len = rd_u32(&rep_201, 40) as usize;
    let banner = core::str::from_utf8(&rep_201[44..44 + str_len - 1]).unwrap();
    assert!(banner.contains("RXNU"));

    // 2. `MIG 200` (`host_info`, `HOST_BASIC_INFO = 1`, `count = 12`).
    let mut p200 = [0u8; 8];
    p200[0..4].copy_from_slice(&1u32.to_le_bytes());
    p200[4..8].copy_from_slice(&12u32.to_le_bytes());
    let rep_200 = srv.handle_request_packet(
        &task,
        &build_simple_req(200, host_port, reply_port, &p200),
    );
    assert_eq!(rd_i32(&rep_200, 32), 0);
    assert_eq!(rd_u32(&rep_200, 36), 12);
    assert!(rd_u32(&rep_200, 40) >= 1); // max_cpus
    assert_eq!(rd_u32(&rep_200, 52), 0x0100_0007); // CPU_TYPE_X86_64

    // 3. `MIG 213` (`processor_set_default`) -> complex 1-port reply (`default_set_name`).
    let rep_213 = srv.handle_request_packet(
        &task,
        &build_simple_req(213, host_port, reply_port, &[]),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_213).unwrap().msgh_id, 313);
    assert_eq!(rd_u32(&rep_213, 24), 1);
    let pset_port = MachPortDescriptorWire::decode(&rep_213[28..40]).unwrap().name;
    assert_ne!(pset_port, PortName::NULL);

    // 4. `MIG 4009` (`processor_set_info`, `PROCESSOR_SET_BASIC_INFO = 5`, `count = 2`).
    let mut p4009 = [0u8; 8];
    p4009[0..4].copy_from_slice(&5u32.to_le_bytes());
    p4009[4..8].copy_from_slice(&2u32.to_le_bytes());
    let rep_4009 = srv.handle_request_packet(
        &task,
        &build_simple_req(4009, pset_port, reply_port, &p4009),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_4009).unwrap().msgh_id, 4109);
    assert_eq!(rd_u32(&rep_4009, 24), 1);
    let out_host = MachPortDescriptorWire::decode(&rep_4009[28..40]).unwrap().name;
    assert_ne!(out_host, PortName::NULL);
    assert_eq!(rd_u32(&rep_4009, 48), 2);
    assert!(rd_u32(&rep_4009, 52) >= 1); // processor_count

    // 5. `MIG 4000` (`processor_set_statistics`, `PROCESSOR_SET_LOAD_INFO = 4`, `count = 4`).
    let mut p4000 = [0u8; 8];
    p4000[0..4].copy_from_slice(&4u32.to_le_bytes());
    p4000[4..8].copy_from_slice(&4u32.to_le_bytes());
    let rep_4000 = srv.handle_request_packet(
        &task,
        &build_simple_req(4000, pset_port, reply_port, &p4000),
    );
    assert_eq!(rd_i32(&rep_4000, 32), 0);
    assert_eq!(rd_u32(&rep_4000, 36), 4);
    assert!(rd_u32(&rep_4000, 40) >= 1); // task_count
    assert!(rd_u32(&rep_4000, 44) >= 2); // thread_count

    // 6. `MIG 204` (`host_processor_info`, `PROCESSOR_BASIC_INFO = 1`) + `MIG 407`/`419` OOL ports RW.
    let rep_204 = srv.handle_request_packet(
        &task,
        &build_simple_req(204, host_port, reply_port, &1u32.to_le_bytes()),
    );
    let ool_204 = MachOolDescriptor64Wire::decode(&rep_204[28..44]).unwrap();
    deallocate_via_mig_4801(&srv, &task, task_port, reply_port, ool_204.address, ool_204.size as u64);

    for mig_id in [407, 419] {
        let rep_ports = srv.handle_request_packet(
            &task,
            &build_simple_req(mig_id, host_port, reply_port, &[]),
        );
        assert_eq!(rep_ports.len(), 56);
        assert_eq!(rep_ports[39], MACH_MSG_OOL_PORTS_DESCRIPTOR);
        let ool_addr = rd_u64(&rep_ports, 28);
        let ool_cnt = rd_u32(&rep_ports, 40);
        assert!(ool_cnt >= 1);
        task.vm
            .lock()
            .write_user_bytes(ool_addr, &0x1234_5678u32.to_le_bytes())
            .expect("OOL ports array must be mapped RW");
        deallocate_via_mig_4801(
            &srv,
            &task,
            task_port,
            reply_port,
            ool_addr,
            (ool_cnt as u64) * 4,
        );
    }
}
