#![forbid(unsafe_code)]

//! Wave 11 Track 10: 16-shard 64B-aligned `IrqRwLock` tables, `AtomicBool` hook presence flags,
//! and `AtomicUsize` 0-lock empty fast-paths for `launchd_mach_mig_ext.rs` and `vm_mig.rs`.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::PortName;
use rxnu_mig_iokit::IokitMigServer;

static VM_EVENT_COUNT: AtomicUsize = AtomicUsize::new(0);
static VM_EVENT_LAST_MIG_ID: AtomicU32 = AtomicU32::new(0);
static VM_EVENT_LAST_VA: AtomicU64 = AtomicU64::new(0);

fn test_vm_mig_event_hook(mig_id: u32, _pid: u32, va: u64, _size: usize) {
    VM_EVENT_COUNT.fetch_add(1, Ordering::Relaxed);
    VM_EVENT_LAST_MIG_ID.store(mig_id, Ordering::Relaxed);
    VM_EVENT_LAST_VA.store(va, Ordering::Relaxed);
}

fn encode_vm_allocate_req(
    remote: PortName,
    reply: PortName,
    addr: u64,
    size: u64,
    flags: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: 4800,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

fn encode_vm_deallocate_req(remote: PortName, reply: PortName, addr: u64, size: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: 4801,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

fn rd_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn rd_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

#[test]
fn test_launchd_and_vm_mig_shard_alignment_64b() {
    for (idx, addr) in IokitMigServer::live_thread_regs_shard_addrs()
        .into_iter()
        .enumerate()
    {
        assert_eq!(addr % 64, 0, "live_thread_regs shard {idx} unaligned: {addr:#x}");
    }
    for (idx, addr) in IokitMigServer::dyld_notify_shard_addrs()
        .into_iter()
        .enumerate()
    {
        assert_eq!(addr % 64, 0, "dyld_notify shard {idx} unaligned: {addr:#x}");
    }
    for (idx, addr) in IokitMigServer::vm_mig_tag_shard_addrs()
        .into_iter()
        .enumerate()
    {
        assert_eq!(addr % 64, 0, "vm_mig_tag shard {idx} unaligned: {addr:#x}");
    }
}

#[test]
fn test_live_thread_regs_sharded_concurrent_record_and_clear() {
    let base_pid = 91_000u32;
    assert!(!IokitMigServer::has_live_thread_rip_rsp_rbp(base_pid, 1));

    let mut handles = Vec::new();
    for t in 0..8u32 {
        let pid = base_pid + t;
        handles.push(thread::spawn(move || {
            for tid in 1..=12u64 {
                IokitMigServer::record_live_thread_rip_rsp_rbp(
                    pid,
                    tid,
                    0x0000_0001_0000_1000 + tid * 0x10,
                    0x0000_7FFF_5FBF_0000 + tid * 0x100,
                    0x0000_7FFF_5FBF_0020 + tid * 0x100,
                );
                assert!(IokitMigServer::has_live_thread_rip_rsp_rbp(pid, tid));
            }
            IokitMigServer::clear_live_thread_rip_rsp_rbp_for_pid(pid);
            assert!(!IokitMigServer::has_live_thread_rip_rsp_rbp(pid, 1));
        }));
    }
    for h in handles {
        h.join().expect("worker panicked");
    }
}

#[test]
fn test_dyld_notify_keepalive_empty_fastpath_and_cleanup() {
    IokitMigServer::clear_dyld_notify_keepalive_ring();
    assert_eq!(IokitMigServer::dyld_notify_keepalive_count(), 0);
    // Repeated clear on empty table hits 0-lock fast-path.
    IokitMigServer::clear_dyld_notify_keepalive_ring();
    assert_eq!(IokitMigServer::dyld_notify_keepalive_count(), 0);
}

#[test]
fn test_vm_mig_allocate_tag_tracking_and_event_hook() {
    let reg = IoRegistry::new();
    let exec = Arc::new(KernelExecutor::new());
    let server = IokitMigServer::new(reg, exec);
    let task = MachTaskContext::new(92_042, 0, false);
    let task_port = task.ipc.lock().allocate_receive_port();
    let reply_port = task.ipc.lock().allocate_receive_port();

    IokitMigServer::clear_vm_mig_user_tags_for_pid(92_042);
    assert_eq!(IokitMigServer::lookup_vm_mig_user_tag(92_042, 0x1_0000_0000), None);

    IokitMigServer::register_vm_mig_event_hook(test_vm_mig_event_hook);
    assert!(IokitMigServer::vm_mig_event_hook_present());

    let before_events = VM_EVENT_COUNT.load(Ordering::Relaxed);
    let tag: u8 = 0x2A;
    let flags = ((tag as u32) << 24) | 0x0001; // VM_MAKE_TAG(0x2A) | VM_FLAGS_ANYWHERE
    let alloc_req = encode_vm_allocate_req(task_port, reply_port, 0, 0x4000, flags);
    let alloc_rep = server.handle_request_packet(&task, &alloc_req);
    assert_eq!(rd_i32(&alloc_rep, 32), 0);
    let out_va = rd_u64(&alloc_rep, 36);
    assert_ne!(out_va, 0);
    assert_eq!(IokitMigServer::lookup_vm_mig_user_tag(92_042, out_va), Some(tag));
    assert!(VM_EVENT_COUNT.load(Ordering::Relaxed) > before_events);
    assert_eq!(VM_EVENT_LAST_MIG_ID.load(Ordering::Relaxed), 4800);
    assert_eq!(VM_EVENT_LAST_VA.load(Ordering::Relaxed), out_va);

    let dealloc_req = encode_vm_deallocate_req(task_port, reply_port, out_va, 0x4000);
    let dealloc_rep = server.handle_request_packet(&task, &dealloc_req);
    assert_eq!(rd_i32(&dealloc_rep, 32), 0);
    assert_eq!(IokitMigServer::lookup_vm_mig_user_tag(92_042, out_va), None);
    assert_eq!(VM_EVENT_LAST_MIG_ID.load(Ordering::Relaxed), 4801);
}
