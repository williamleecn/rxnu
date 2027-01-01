#![forbid(unsafe_code)]

//! Wave 6 Track 7: Lock-free `AtomicBool`+`IrqRwLock` MIG thread-policy/debug hooks and
//! 16-shard 64B-aligned `SUSPEND_TOKENS` / `SAVED_LIVE_THREAD_REGS` concurrent integration tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::{
    mig_thread_policy_ops_count, register_thread_policy_hooks, IokitMigServer,
    LiveThreadState64, MIG_TASK_THREADS, MIG_THREAD_GET_STATE, MIG_THREAD_POLICY_GET,
    MIG_THREAD_POLICY_SET,
};

const MIG_TASK_SUSPEND2: i32 = 3436;
const MIG_TASK_RESUME2: i32 = 3437;
const X86_THREAD_STATE64_FLAVOR: u32 = 4;
const X86_THREAD_STATE64_WORDS: usize = 42;

static POLICY_SET_CALLS: AtomicUsize = AtomicUsize::new(0);
static POLICY_GET_CALLS: AtomicUsize = AtomicUsize::new(0);
static DEBUG_TASK_THREADS_CALLS: AtomicUsize = AtomicUsize::new(0);
static DEBUG_FULL_STATE_GET_CALLS: AtomicUsize = AtomicUsize::new(0);

fn test_policy_set_hook(_tid: u64, flavor: u32, info: &[i32]) -> Result<(), KernReturn> {
    assert_eq!(flavor, 3);
    assert!(!info.is_empty());
    POLICY_SET_CALLS.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn test_policy_get_hook(
    tid: u64,
    flavor: u32,
    req_cnt: usize,
    _get_default: bool,
) -> Result<Vec<i32>, KernReturn> {
    assert_eq!(flavor, 3);
    POLICY_GET_CALLS.fetch_add(1, Ordering::Relaxed);
    let mut out = vec![0i32; req_cnt];
    if !out.is_empty() {
        out[0] = (tid & 0x7FFF) as i32;
    }
    Ok(out)
}

fn test_list_task_threads_hook(pid: u32) -> Vec<u64> {
    DEBUG_TASK_THREADS_CALLS.fetch_add(1, Ordering::Relaxed);
    let base = (pid as u64) << 16;
    vec![base | 1, base | 2, base | 3]
}

fn test_get_full_state_hook(pid: u32, tid: u64) -> Option<LiveThreadState64> {
    DEBUG_FULL_STATE_GET_CALLS.fetch_add(1, Ordering::Relaxed);
    if pid != 6020 {
        return None;
    }
    Some(LiveThreadState64 {
        rax: 0x1111_0000 | (tid & 0xFF),
        rip: 0x0000_0001_0002_3000 + (tid & 0xF) * 0x10,
        rsp: 0x0000_7FFF_5FBF_EE00,
        rbp: 0x0000_7FFF_5FBF_EE20,
        rflags: 0x0202,
        cs: 0x2B,
        ..LiveThreadState64::default()
    })
}

fn test_set_full_state_hook(_pid: u32, _tid: u64, _st: &LiveThreadState64) -> bool {
    true
}

#[inline]
fn rd_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline]
fn rd_u64_from_words(buf: &[u8], off: usize) -> u64 {
    let lo = rd_u32(buf, off) as u64;
    let hi = rd_u32(buf, off + 4) as u64;
    lo | (hi << 32)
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

#[test]
fn wave6_concurrent_thread_policy_hooks_8_threads() {
    let srv = Arc::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new())));
    let ops_before = mig_thread_policy_ops_count();
    POLICY_SET_CALLS.store(0, Ordering::Release);
    POLICY_GET_CALLS.store(0, Ordering::Release);
    register_thread_policy_hooks(Some(test_policy_set_hook), Some(test_policy_get_hook));

    let threads = 8usize;
    let iters = 100usize;
    let mut handles = Vec::with_capacity(threads);
    for t_idx in 0..threads {
        let srv_c = Arc::clone(&srv);
        handles.push(thread::spawn(move || {
            let pid = 6100 + t_idx as u32;
            let tid = ((pid as u64) << 16) | 7;
            let task = MachTaskContext::new(pid, 0, false);
            srv_c.register_task(&task);
            let (th_port, reply_port) = {
                let mut ipc = task.ipc.lock();
                (
                    ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Thread { pid, tid }))
                        .unwrap(),
                    ipc.allocate_receive_port(),
                )
            };
            let set_req = build_mig_req(MIG_THREAD_POLICY_SET, th_port, reply_port, &[3, 1, 12]);
            let get_req = build_mig_req(MIG_THREAD_POLICY_GET, th_port, reply_port, &[3, 2, 0]);
            for _ in 0..iters {
                let rep_set = srv_c.handle_request_packet(&task, &set_req);
                assert_eq!(rd_i32(&rep_set, 32), 0);
                let rep_get = srv_c.handle_request_packet(&task, &get_req);
                assert_eq!(rd_i32(&rep_get, 32), 0);
                assert_eq!(rd_u32(&rep_get, 36), 2);
                assert_eq!(rd_i32(&rep_get, 40), (tid & 0x7FFF) as i32);
            }
        }));
    }
    for h in handles {
        h.join().expect("thread_policy worker panicked");
    }
    assert_eq!(POLICY_SET_CALLS.load(Ordering::Acquire), threads * iters);
    assert_eq!(POLICY_GET_CALLS.load(Ordering::Acquire), threads * iters);
    assert!(mig_thread_policy_ops_count() - ops_before >= (threads * iters * 2) as u64);
    register_thread_policy_hooks(None, None);
}

#[test]
fn wave6_task_suspend2_resume2_across_16_shards() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let caller = MachTaskContext::new(6002, 0, false);
    srv.register_task(&caller);
    let reply_port = caller.ipc.lock().allocate_receive_port();

    let mut tokens = Vec::new();
    for i in 0..24u32 {
        let target = MachTaskContext::new(6200 + i, 0, false);
        srv.register_task(&target);
        let target_port = caller
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: target.pid,
                uid: 0,
            }))
            .unwrap();

        let susp_req = build_mig_req(MIG_TASK_SUSPEND2, target_port, reply_port, &[]);
        let rep1 = srv.handle_request_packet(&caller, &susp_req);
        assert!(target.is_suspended());
        let pd1 = MachPortDescriptorWire::decode(&rep1[28..40]).expect("token 1 descriptor");
        let rep2 = srv.handle_request_packet(&caller, &susp_req);
        let pd2 = MachPortDescriptorWire::decode(&rep2[28..40]).expect("token 2 descriptor");
        tokens.push((target, pd1.name, pd2.name));
    }

    for (target, tok1, tok2) in tokens {
        let r1 = srv.handle_request_packet(&caller, &build_mig_req(MIG_TASK_RESUME2, tok1, reply_port, &[]));
        assert_eq!(rd_i32(&r1, 32), 0);
        assert!(
            target.is_suspended(),
            "pid {} should stay suspended while second token is active",
            target.pid
        );
        let r2 = srv.handle_request_packet(&caller, &build_mig_req(MIG_TASK_RESUME2, tok2, reply_port, &[]));
        assert_eq!(rd_i32(&r2, 32), 0);
        assert!(
            !target.is_suspended(),
            "pid {} should resume once last token is consumed",
            target.pid
        );
    }
}

#[test]
fn wave6_saved_live_thread_regs_16_shards_lookup_and_clear() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid = 6035u32;
    let task = MachTaskContext::new(pid, 0, false);
    srv.register_task(&task);
    let reply_port = task.ipc.lock().allocate_receive_port();

    for t in 1..=20u64 {
        let tid = ((pid as u64) << 16) | t;
        IokitMigServer::record_live_thread_rip_rsp_rbp(
            pid,
            tid,
            0x0000_0001_0004_0000 + t * 0x100,
            0x0000_7FFF_5FBF_D000 + t * 0x10,
            0x0000_7FFF_5FBF_D020 + t * 0x10,
        );
    }

    let target_tid = ((pid as u64) << 16) | 17;
    let th_port = task
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
            pid,
            tid: target_tid,
        }))
        .unwrap();
    let get_req = build_mig_req(
        MIG_THREAD_GET_STATE,
        th_port,
        reply_port,
        &[X86_THREAD_STATE64_FLAVOR, X86_THREAD_STATE64_WORDS as u32],
    );
    let rep = srv.handle_request_packet(&task, &get_req);
    assert_eq!(rd_i32(&rep, 32), 0);
    assert_eq!(rd_u32(&rep, 36), X86_THREAD_STATE64_WORDS as u32);
    assert_eq!(rd_u64_from_words(&rep, 40 + 32 * 4), 0x0000_0001_0004_1100);
    assert_eq!(rd_u64_from_words(&rep, 40 + 14 * 4), 0x0000_7FFF_5FBF_D110);

    IokitMigServer::clear_live_thread_rip_rsp_rbp_for_pid(pid);
    let rep_after = srv.handle_request_packet(&task, &get_req);
    assert_eq!(rd_i32(&rep_after, 32), 0);
    assert_ne!(rd_u64_from_words(&rep_after, 40 + 32 * 4), 0x0000_0001_0004_1100);
}

#[test]
fn wave6_thread_debug_hooks_concurrent_read_dispatch() {
    let srv = Arc::new(IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new())));
    DEBUG_TASK_THREADS_CALLS.store(0, Ordering::Release);
    DEBUG_FULL_STATE_GET_CALLS.store(0, Ordering::Release);
    IokitMigServer::register_live_task_threads_hook(test_list_task_threads_hook);
    IokitMigServer::register_live_full_thread_state_hooks(
        test_get_full_state_hook,
        test_set_full_state_hook,
    );

    let pid = 6020u32;
    let task = Arc::new(MachTaskContext::new(pid, 0, false));
    srv.register_task(&task);
    let (task_port, th_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid, uid: 0 }))
                .unwrap(),
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Thread {
                pid,
                tid: ((pid as u64) << 16) | 2,
            }))
            .unwrap(),
            ipc.allocate_receive_port(),
        )
    };

    let threads = 8usize;
    let iters = 64usize;
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let srv_c = Arc::clone(&srv);
        let task_c = Arc::clone(&task);
        handles.push(thread::spawn(move || {
            let tt_req = build_mig_req(MIG_TASK_THREADS, task_port, reply_port, &[]);
            let gs_req = build_mig_req(
                MIG_THREAD_GET_STATE,
                th_port,
                reply_port,
                &[X86_THREAD_STATE64_FLAVOR, X86_THREAD_STATE64_WORDS as u32],
            );
            for _ in 0..iters {
                let rep_tt = srv_c.handle_request_packet(&task_c, &tt_req);
                assert_eq!(rd_u32(&rep_tt, 52), 3);
                let rep_gs = srv_c.handle_request_packet(&task_c, &gs_req);
                assert_eq!(rd_i32(&rep_gs, 32), 0);
                assert_eq!(rd_u64_from_words(&rep_gs, 40 + 32 * 4), 0x0000_0001_0002_3020);
            }
        }));
    }
    for h in handles {
        h.join().expect("debug hook reader panicked");
    }
    assert_eq!(DEBUG_TASK_THREADS_CALLS.load(Ordering::Acquire), threads * iters);
    assert_eq!(DEBUG_FULL_STATE_GET_CALLS.load(Ordering::Acquire), threads * iters);
}
