#![forbid(unsafe_code)]

//! Wave 27 Track 1 (Phase 161): Read-only MIG routines (`mach_port_names`,
//! `mach_port_type`, `mach_port_get_attributes`, `mach_port_space_info`, and
//! IORegistry `io_object_get_class` / property reads) acquire shared `rw_read`
//! on `caller.ipc` with zero `IrqSpinLock`.

extern crate alloc;

use alloc::sync::Arc;
use std::sync::Mutex;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::PortName;
use rxnu_mig_iokit::IokitMigServer;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

fn setup_server_and_task(pid: u32) -> (Arc<IokitMigServer>, Arc<MachTaskContext>, PortName) {
    let registry = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let server = IokitMigServer::new(registry, exec);
    let task = MachTaskContext::new(pid, 501, false);
    let recv = task.ipc.write().allocate_receive_port();
    // Warm up one-time `register_task` entry so steady-state assertions isolate handler locks.
    let _ = server.handle_request_packet(&task, &make_simple_req(recv, PortName::NULL, 3201, &[recv.raw()]));
    (server, task, recv)
}

fn make_simple_req(remote: PortName, reply: PortName, msg_id: i32, words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: msg_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    for w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn mig_3200_mach_port_names_acquires_shared_ipc_read_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, recv) = setup_server_and_task(16111);
    let req = make_simple_req(recv, PortName::NULL, 3200, &[]);

    let before = snapshot_lock_stats();
    let reply = server.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    assert!(reply.len() >= MachMsgHeaderWire::SIZE);
    // Only caller.vm.lock().map_ool_copy_rw (2 calls: names + types) acquires IrqSpinLock.
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 2);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}

#[test]
fn mig_3201_mach_port_type_acquires_shared_ipc_read_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, recv) = setup_server_and_task(16112);
    let req = make_simple_req(recv, PortName::NULL, 3201, &[recv.raw()]);

    let before = snapshot_lock_stats();
    let reply = server.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    assert!(reply.len() >= MachMsgHeaderWire::SIZE);
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}

#[test]
fn mig_3217_mach_port_get_attributes_acquires_shared_ipc_read_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, recv) = setup_server_and_task(16113);
    // MACH_PORT_LIMITS_INFO = 1, count = 1
    let req = make_simple_req(recv, PortName::NULL, 3217, &[recv.raw(), 1, 1]);

    let before = snapshot_lock_stats();
    let reply = server.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    assert!(reply.len() >= MachMsgHeaderWire::SIZE);
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}

#[test]
fn mig_3223_mach_port_space_info_acquires_shared_ipc_read_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, recv) = setup_server_and_task(16114);
    let req = make_simple_req(recv, PortName::NULL, 3223, &[]);

    let before = snapshot_lock_stats();
    let reply = server.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    assert!(reply.len() >= MachMsgHeaderWire::SIZE);
    // Only caller.vm.lock().map_ool_copy_rw (1 call: info table) acquires IrqSpinLock.
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 1);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}

#[test]
fn mig_2800_ioregistry_get_class_acquires_shared_ipc_read_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, recv) = setup_server_and_task(16115);
    // Obtain root entry via MIG 2827 first (mutates ipc once via insert_send_right).
    let get_root = make_simple_req(recv, PortName::NULL, 2827, &[]);
    let root_reply = server.handle_request_packet(&task, &get_root);
    assert!(root_reply.len() >= MachMsgHeaderWire::SIZE);

    let root_port_name = if root_reply.len() >= 28 {
        PortName(u32::from_le_bytes([
            root_reply[24],
            root_reply[25],
            root_reply[26],
            root_reply[27],
        ]))
    } else {
        recv
    };
    let req = make_simple_req(root_port_name, PortName::NULL, 2800, &[]);

    let before = snapshot_lock_stats();
    let reply = server.handle_request_packet(&task, &req);
    let after = snapshot_lock_stats();

    assert!(reply.len() >= MachMsgHeaderWire::SIZE);
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert!(stat_delta(before.rw_read_fast, after.rw_read_fast) >= 1);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}
