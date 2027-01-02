#![forbid(unsafe_code)]

//! Wave 41 Track 9 (Phase 297): Zero-write-lock multi-core shared-read verification
//! for `DiskImages2` (`DI2_HOOKS.read()`) and `IokitMigServer` (`tasks_by_pid`,
//! `host_exception_ports`, `mach_port_get_refs` `3207`, and read-only `task.ipc` lookups).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use std::fs;
use std::path::Path;
use std::sync::{Barrier, Mutex};
use std::thread;

use rio_kit::{
    clear_diskimages2_hooks, diskimages2_hooks, has_diskimages2_hooks, register_diskimages2_hooks,
    DiskImages2AttachResult, DiskImages2ConnectRequest, DiskImages2Hooks, DiskImages2Session,
    IoRegistry, RegistryEntry,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::IokitMigServer;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

fn di2_noop_connect(
    _req: DiskImages2ConnectRequest,
) -> Result<DiskImages2AttachResult, KernReturn> {
    Err(KernReturn::NotSupported)
}

fn di2_noop_probe(
    _reg: &Arc<IoRegistry>,
    _dev: &Arc<RegistryEntry>,
    _unit: u32,
    _sess: &Arc<DiskImages2Session>,
) -> Result<(), KernReturn> {
    Ok(())
}

fn di2_noop_close(_reg: &Arc<IoRegistry>, _dev: &Arc<RegistryEntry>, _unit: u32) {}

fn setup_server_and_task() -> (Arc<IokitMigServer>, Arc<MachTaskContext>, PortName, PortName) {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let server = IokitMigServer::new(reg, exec);
    let task = MachTaskContext::new(77, 0, false);
    server.register_task(&task);

    let host_port = task
        .ipc
        .write()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
        .expect("insert host port");
    let task_port = task
        .ipc
        .write()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: task.pid,
            uid: task.uid,
        }))
        .expect("insert task port");
    (server, task, host_port, task_port)
}

fn build_mach_port_get_refs_req(task_port: PortName, target_name: PortName, right: u32) -> Vec<u8> {
    let hdr = MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: task_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 3207, // MIG_MACH_PORT_GET_REFS
    };
    let mut buf = Vec::with_capacity(40);
    hdr.encode(&mut buf);
    buf.extend_from_slice(&NDR_RECORD_X86_64);
    buf.extend_from_slice(&target_name.0.to_le_bytes());
    buf.extend_from_slice(&right.to_le_bytes());
    finalize_mach_msg_size(&mut buf);
    buf
}

fn build_host_get_exception_ports_req(host_port: PortName, mask: u32) -> Vec<u8> {
    let hdr = MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: host_port,
        msgh_local_port: PortName::NULL,
        msgh_voucher_port: 0,
        msgh_id: 415, // host_get_exception_ports
    };
    let mut buf = Vec::with_capacity(36);
    hdr.encode(&mut buf);
    buf.extend_from_slice(&NDR_RECORD_X86_64);
    buf.extend_from_slice(&mask.to_le_bytes());
    finalize_mach_msg_size(&mut buf);
    buf
}

#[test]
fn w41_t9_diskimages2_zero_di2_hooks_lock_source_audit() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("kernel dir")
        .join("rio-kit/src/diskimages2");
    assert!(dir.is_dir(), "missing diskimages2 dir: {}", dir.display());
    let needle = concat!("DI2_HOOKS", ".lock(");
    let mut files_checked = 0usize;
    let mut hits = Vec::new();
    for entry in fs::read_dir(&dir).expect("read_dir diskimages2") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        files_checked += 1;
        let text = fs::read_to_string(&path).expect("read rs file");
        for (idx, line) in text.lines().enumerate() {
            if line.contains(needle) {
                hits.push(format!("{}:{}", path.display(), idx + 1));
            }
        }
    }
    assert!(files_checked >= 3, "expected >=3 diskimages2 rs files, got {files_checked}");
    assert!(hits.is_empty(), "found forbidden DI2_HOOKS.lock(): {hits:?}");
}

#[test]
fn w41_t9_mig_lookup_and_register_fast_path_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, _host_port, _task_port) = setup_server_and_task();

    let before = snapshot_lock_stats();
    for _ in 0..32 {
        let found = server.lookup_task_by_pid(task.pid);
        assert!(found.is_some());
        server.register_task(&task);
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    assert!(reads >= 32, "expected >=32 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
}

#[test]
fn w41_t9_host_get_exception_ports_415_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, host_port, _task_port) = setup_server_and_task();
    let req = build_host_get_exception_ports_req(host_port, 0xFFFF_FFFF);

    let before = snapshot_lock_stats();
    for _ in 0..16 {
        let reply = server.handle_request_packet(&task, &req);
        assert!(reply.len() >= MachMsgHeaderWire::SIZE);
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    assert!(reads >= 16, "expected >=16 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
}

#[test]
fn w41_t9_mach_port_get_refs_3207_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, host_port, task_port) = setup_server_and_task();
    // MACH_PORT_RIGHT_SEND == 0
    let req = build_mach_port_get_refs_req(task_port, host_port, 0);

    let before = snapshot_lock_stats();
    for _ in 0..16 {
        let reply = server.handle_request_packet(&task, &req);
        assert!(reply.len() >= MachMsgHeaderWire::SIZE + 12);
        let rc = i32::from_le_bytes(reply[32..36].try_into().unwrap());
        assert_eq!(rc, 0);
        let refs = u32::from_le_bytes(reply[36..40].try_into().unwrap());
        assert!(refs >= 1);
    }
    let after = snapshot_lock_stats();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    assert!(reads >= 16, "expected >=16 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
}

#[test]
fn w41_t9_diskimages2_hooks_read_only_query_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    register_diskimages2_hooks(DiskImages2Hooks {
        on_connect: di2_noop_connect,
        on_probe: di2_noop_probe,
        on_close: di2_noop_close,
    });
    assert!(has_diskimages2_hooks());

    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(diskimages2_hooks().is_some());
    }
    let after = snapshot_lock_stats();
    clear_diskimages2_hooks();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    assert!(reads >= 64, "expected >=64 rw_read acquires, got {reads}");
    assert_eq!(writes, 0, "expected 0 rw_write acquires, got {writes}");
}

#[test]
fn w41_t9_8thread_combined_mig_and_di2_shared_read_zero_write_locks() {
    let _guard = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (server, task, host_port, task_port) = setup_server_and_task();
    register_diskimages2_hooks(DiskImages2Hooks {
        on_connect: di2_noop_connect,
        on_probe: di2_noop_probe,
        on_close: di2_noop_close,
    });

    let exc_req = Arc::new(build_host_get_exception_ports_req(host_port, 0xFFFF_FFFF));
    let refs_req = Arc::new(build_mach_port_get_refs_req(task_port, host_port, 0));
    let barrier = Arc::new(Barrier::new(8));

    let before = snapshot_lock_stats();
    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let srv = Arc::clone(&server);
        let t = Arc::clone(&task);
        let ereq = Arc::clone(&exc_req);
        let rreq = Arc::clone(&refs_req);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..64 {
                assert!(srv.lookup_task_by_pid(t.pid).is_some());
                srv.register_task(&t);
                let _ = srv.handle_request_packet(&t, &ereq);
                let _ = srv.handle_request_packet(&t, &rreq);
                assert!(diskimages2_hooks().is_some());
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();
    clear_diskimages2_hooks();

    let reads = stat_delta(
        before.rw_read_fast + before.rw_read_contended,
        after.rw_read_fast + after.rw_read_contended,
    );
    let writes = stat_delta(
        before.rw_write_fast + before.rw_write_contended,
        after.rw_write_fast + after.rw_write_contended,
    );
    assert!(
        reads >= 8 * 64 * 4,
        "expected >=2048 combined rw_read acquires, got {reads}"
    );
    assert_eq!(writes, 0, "expected 0 rw_write acquires under 8-thread stress, got {writes}");
}
