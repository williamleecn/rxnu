#![forbid(unsafe_code)]

//! Wave 5 Track 9: Hotpath event/wake hook `AtomicBool` + `IrqRwLock` re-entrancy safety
//! and lock-free 64B-aligned atomic `CPU_LOAD_SLOTS` concurrent `MIG 204` tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use rio_kit::{register_mach_port_wake_hook, wake_mach_port, IoRegistry};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::{
    encode_live_per_cpu_load_words, IokitMigServer, MIG_HOST_PROCESSOR_INFO, MIG_HOST_STATISTICS,
};

const HOST_CPU_LOAD_INFO: u32 = 3;
const PROCESSOR_CPU_LOAD_INFO: u32 = 2;

static WAKE_CALLS: AtomicUsize = AtomicUsize::new(0);
static REENTER_STATE: AtomicUsize = AtomicUsize::new(0);

fn reentrant_wake_hook(port: &Arc<IpcPort>) {
    WAKE_CALLS.fetch_add(1, Ordering::Relaxed);
    if REENTER_STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // Acquiring write lock inside the callback proves the `.read()` guard was dropped first.
        register_mach_port_wake_hook(secondary_wake_hook);
        wake_mach_port(port);
    }
}

fn secondary_wake_hook(_port: &Arc<IpcPort>) {
    WAKE_CALLS.fetch_add(1, Ordering::Relaxed);
}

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

#[test]
fn wave5_mach_port_wake_hook_reentrant_and_concurrent() {
    WAKE_CALLS.store(0, Ordering::Release);
    REENTER_STATE.store(0, Ordering::Release);
    register_mach_port_wake_hook(reentrant_wake_hook);

    let port = IpcPort::new_kobject(KernelObject::Host);
    // Triggers re-entrant write registration + nested read invocation without deadlocking.
    wake_mach_port(&port);
    assert!(
        WAKE_CALLS.load(Ordering::Acquire) >= 2,
        "expected initial + re-entrant wake callbacks to run"
    );

    let base_calls = WAKE_CALLS.load(Ordering::Acquire);
    let threads = 8usize;
    let iters = 200usize;
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let p = Arc::clone(&port);
        handles.push(thread::spawn(move || {
            for _ in 0..iters {
                wake_mach_port(&p);
            }
        }));
    }
    for h in handles {
        h.join().expect("wake thread panicked");
    }
    assert_eq!(
        WAKE_CALLS.load(Ordering::Acquire) - base_calls,
        threads * iters
    );
}

#[test]
fn wave5_cpu_load_slots_concurrent_and_mig_204_accuracy() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let task = MachTaskContext::new(5090, 0, false);
    srv.register_task(&task);
    let (host_port, reply_port) = {
        let mut ipc = task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap(),
            ipc.allocate_receive_port(),
        )
    };

    let (ncpus0, per0, tot0) = encode_live_per_cpu_load_words();
    assert!(ncpus0 >= 1);
    assert_eq!(per0.len(), ncpus0 as usize * 4);
    assert!(tot0[2] >= 12_000 * ncpus0);

    let threads = 8usize;
    let iters = 64usize;
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        handles.push(thread::spawn(move || {
            let mut last_idle = 0u32;
            for _ in 0..iters {
                let (ncpus, per_cpu, tot) = encode_live_per_cpu_load_words();
                assert_eq!(ncpus, ncpus0);
                assert_eq!(per_cpu.len(), ncpus as usize * 4);
                assert!(tot[2] >= last_idle, "idle ticks regressed under concurrency");
                last_idle = tot[2];
                assert_eq!(tot[3], 0, "nice ticks should stay 0 when unset");
            }
            last_idle
        }));
    }
    let mut max_thread_idle = 0u32;
    for h in handles {
        let idle = h.join().expect("cpu load poller panicked");
        max_thread_idle = max_thread_idle.max(idle);
    }

    let req204 = build_mig_req(
        MIG_HOST_PROCESSOR_INFO,
        host_port,
        reply_port,
        &[PROCESSOR_CPU_LOAD_INFO],
    );
    let rep204 = srv.handle_request_packet(&task, &req204);
    assert_eq!(rep204.len(), 60);
    let hdr = MachMsgHeaderWire::decode(&rep204).expect("valid MIG 204 header");
    assert_ne!(hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX, 0);
    assert_eq!(hdr.msgh_id, MIG_HOST_PROCESSOR_INFO + 100);
    let ool = MachOolDescriptor64Wire::decode(&rep204[28..44])
        .expect("valid OOL descriptor");
    let ret_ncpus = rd_u32(&rep204, 52);
    let ret_words = rd_u32(&rep204, 56);
    assert_eq!(ret_ncpus, ncpus0);
    assert_eq!(ret_words, ncpus0 * 4);
    assert_eq!(ool.size, ret_words * 4);

    let req216 = build_mig_req(
        MIG_HOST_STATISTICS,
        host_port,
        reply_port,
        &[HOST_CPU_LOAD_INFO, 4],
    );
    let rep216 = srv.handle_request_packet(&task, &req216);
    assert_eq!(rd_i32(&rep216, 32), 0);
    assert_eq!(rd_u32(&rep216, 36), 4);
    let final_idle = rd_u32(&rep216, 48);
    assert!(
        final_idle >= max_thread_idle && final_idle > tot0[2],
        "expected MIG 216 idle ticks ({final_idle}) >= max_thread_idle ({max_thread_idle}) and > initial ({})",
        tot0[2]
    );
}
