#![forbid(unsafe_code)]

//! Phase LXIX — Frida Darwin x86_64 & Native Debugger MIG Primitives Wire Tests:
//! - `MIG 3402` (`task_threads`): multi-thread enumeration via live scheduler hook
//! - `MIG 3603` / `MIG 3604` (`thread_get_state` / `thread_set_state`): full 16-GPR + RIP/RFLAGS
//! - `MIG 3411` / `MIG 3412` (`thread_create` / `thread_create_running`): remote thread creation
//! - `MIG 4806` (`mach_vm_write`): cross-task & self-task OOL memory write

use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MACH_MSG_VIRTUAL_COPY, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::thread_debug_hooks::{
    X86_THREAD_STATE64_FLAVOR, X86_THREAD_STATE64_WORDS, X86_THREAD_STATE_FLAVOR,
    X86_THREAD_STATE_WORDS,
};
use rxnu_mig_iokit::*;

static MOCK_STATE: Mutex<LiveThreadState64> = Mutex::new(LiveThreadState64 {
    rax: 0x1111_0001,
    rbx: 0x2222_0002,
    rcx: 0x3333_0003,
    rdx: 0x4444_0004,
    rdi: 0x5555_0005,
    rsi: 0x6666_0006,
    rbp: 0x7FFF_5FBF_F100,
    rsp: 0x7FFF_5FBF_F080,
    r8: 0x8888_0008,
    r9: 0x9999_0009,
    r10: 0xAAAA_000A,
    r11: 0xBBBB_000B,
    r12: 0xCCCC_000C,
    r13: 0xDDDD_000D,
    r14: 0xEEEE_000E,
    r15: 0xFFFF_000F,
    rip: 0x0001_0000_1234,
    rflags: 0x0246,
    cs: 0x2B,
    fs: 0,
    gs: 0,
});

fn mock_list_threads(pid: u32) -> Vec<u64> {
    if pid == 420 {
        vec![(420u64 << 16) | 1, (420u64 << 16) | 2, (420u64 << 16) | 3]
    } else {
        vec![((pid as u64) << 16) | 1]
    }
}

fn mock_get_state(pid: u32, _tid: u64) -> Option<LiveThreadState64> {
    (pid == 420).then(|| *MOCK_STATE.lock().unwrap())
}

fn mock_set_state(pid: u32, _tid: u64, st: &LiveThreadState64) -> bool {
    if pid == 420 {
        *MOCK_STATE.lock().unwrap() = *st;
        true
    } else {
        false
    }
}

fn mock_create_thread(pid: u32, st_opt: Option<&LiveThreadState64>, start_running: bool) -> Option<u64> {
    if pid != 420 {
        return None;
    }
    if let Some(st) = st_opt {
        *MOCK_STATE.lock().unwrap() = *st;
    }
    Some(((pid as u64) << 16) | if start_running { 9 } else { 8 })
}

fn build_simple_req(msgh_id: i32, remote: PortName, reply: PortName, after_ndr: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + after_ndr.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !after_ndr.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(after_ndr);
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn test_phase69_frida_mig_threads_full_state_create_and_vm_write() {
    IokitMigServer::register_live_task_threads_hook(mock_list_threads);
    IokitMigServer::register_live_full_thread_state_hooks(mock_get_state, mock_set_state);
    IokitMigServer::register_remote_thread_create_hook(mock_create_thread);

    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let target = MachTaskContext::new(420, 501, false);
    let caller = MachTaskContext::new(500, 0, false);
    srv.register_task(&target);
    srv.register_task(&caller);

    let (target_port, reply_port) = {
        let mut ipc = caller.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 420, uid: 501 }))
            .unwrap();
        (tp, ipc.allocate_receive_port())
    };

    // 1. MIG 3402 (task_threads): returns all 3 threads.
    let rep_3402 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_TASK_THREADS, target_port, reply_port, &[]),
    );
    assert_eq!(u32::from_le_bytes(rep_3402[52..56].try_into().unwrap()), 3);
    let ool_va = u64::from_le_bytes(rep_3402[28..36].try_into().unwrap());
    let raw_ports = caller.vm.lock().read_user_bytes(ool_va, 12).unwrap();
    let th0 = PortName(u32::from_le_bytes(raw_ports[0..4].try_into().unwrap()));

    // 2. MIG 3603 (thread_get_state): full 16 GPRs for X86_THREAD_STATE64 (4) & X86_THREAD_STATE (7).
    let mut get_pay = Vec::new();
    get_pay.extend_from_slice(&X86_THREAD_STATE64_FLAVOR.to_le_bytes());
    get_pay.extend_from_slice(&(X86_THREAD_STATE64_WORDS as u32).to_le_bytes());
    let rep_3603 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_THREAD_GET_STATE, th0, reply_port, &get_pay),
    );
    assert_eq!(u32::from_le_bytes(rep_3603[36..40].try_into().unwrap()) as usize, 42);
    let decoded = LiveThreadState64::from_bytes(&rep_3603[40..40 + 42 * 4]).unwrap();
    assert_eq!(decoded.rax, 0x1111_0001);
    assert_eq!(decoded.r15, 0xFFFF_000F);
    assert_eq!(decoded.rip, 0x0001_0000_1234);

    let mut get_pay7 = Vec::new();
    get_pay7.extend_from_slice(&X86_THREAD_STATE_FLAVOR.to_le_bytes());
    get_pay7.extend_from_slice(&(X86_THREAD_STATE_WORDS as u32).to_le_bytes());
    let rep_3603_f7 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_THREAD_GET_STATE, th0, reply_port, &get_pay7),
    );
    assert_eq!(u32::from_le_bytes(rep_3603_f7[36..40].try_into().unwrap()) as usize, 44);
    assert_eq!(u32::from_le_bytes(rep_3603_f7[40..44].try_into().unwrap()), 4);
    let decoded7 = LiveThreadState64::from_bytes(&rep_3603_f7[48..48 + 42 * 4]).unwrap();
    assert_eq!(decoded7.r12, 0xCCCC_000C);

    // 3. MIG 3604 (thread_set_state): mutate full state and verify roundtrip.
    let mut new_st = decoded;
    new_st.rdi = 0xDEAD_BEEF_CAFE_0001;
    new_st.rip = 0x0001_0000_9999;
    let mut set_pay = Vec::new();
    set_pay.extend_from_slice(&X86_THREAD_STATE64_FLAVOR.to_le_bytes());
    set_pay.extend_from_slice(&(X86_THREAD_STATE64_WORDS as u32).to_le_bytes());
    for w in new_st.to_words42() {
        set_pay.extend_from_slice(&w.to_le_bytes());
    }
    let rep_3604 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_THREAD_SET_STATE, th0, reply_port, &set_pay),
    );
    assert_eq!(i32::from_le_bytes(rep_3604[32..36].try_into().unwrap()), 0);
    assert_eq!(MOCK_STATE.lock().unwrap().rdi, 0xDEAD_BEEF_CAFE_0001);

    // 4. MIG 3411 (thread_create) & MIG 3412 (thread_create_running).
    let rep_3411 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_THREAD_CREATE, target_port, reply_port, &[]),
    );
    assert!(MachMsgHeaderWire::decode(&rep_3411).unwrap().is_complex());
    let th_susp = PortName(u32::from_le_bytes(rep_3411[28..32].try_into().unwrap()));
    assert!(matches!(
        *caller.ipc.lock().lookup_send(th_susp).unwrap().kobject(),
        KernelObject::Thread { pid: 420, tid } if (tid & 0xFFFF) == 8
    ));

    let rep_3412 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_THREAD_CREATE_RUNNING, target_port, reply_port, &set_pay),
    );
    let th_run = PortName(u32::from_le_bytes(rep_3412[28..32].try_into().unwrap()));
    assert!(matches!(
        *caller.ipc.lock().lookup_send(th_run).unwrap().kobject(),
        KernelObject::Thread { pid: 420, tid } if (tid & 0xFFFF) == 9
    ));

    // 5. MIG 4806 (mach_vm_write): cross-task OOL write into RW page succeeds, RO fails.
    let src_va = caller.vm.lock().map_anonymous_or_file(0x2000_0000, 4096, &[], VmProt::RW).unwrap();
    let dst_va = target.vm.lock().map_anonymous_or_file(0x3000_0000, 4096, &[], VmProt::RW).unwrap();
    let ro_va = target.vm.lock().map_anonymous_or_file(0x3001_0000, 4096, &[], VmProt::RO).unwrap();
    let payload = b"FRIDA_INJECT_PAYLOAD_X86_64!";
    caller.vm.lock().write_user_bytes(src_va, payload).unwrap();

    let build_vm_write = |dst: u64| -> Vec<u8> {
        let mut req = Vec::with_capacity(64);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX
                | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: target_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: MIG_MACH_VM_WRITE,
        }
        .encode(&mut req);
        req.extend_from_slice(&1u32.to_le_bytes());
        MachOolDescriptor64Wire {
            address: src_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: payload.len() as u32,
        }
        .encode(&mut req);
        req.extend_from_slice(&NDR_RECORD_X86_64);
        req.extend_from_slice(&dst.to_le_bytes());
        req.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        finalize_mach_msg_size(&mut req);
        req
    };

    let rep_wr_ok = srv.handle_request_packet(&caller, &build_vm_write(dst_va));
    assert_eq!(i32::from_le_bytes(rep_wr_ok[32..36].try_into().unwrap()), 0);
    assert_eq!(target.vm.lock().read_user_bytes(dst_va, payload.len()).unwrap(), payload);

    let rep_wr_ro = srv.handle_request_packet(&caller, &build_vm_write(ro_va));
    assert_eq!(
        i32::from_le_bytes(rep_wr_ro[32..36].try_into().unwrap()),
        KernReturn::ProtectionFailure.code()
    );

    // 6. MIG 3628 (thread_convert_thread_state): identity copy on x86_64.
    let mut conv_pay = Vec::new();
    conv_pay.extend_from_slice(&1u32.to_le_bytes()); // direction
    conv_pay.extend_from_slice(&X86_THREAD_STATE64_FLAVOR.to_le_bytes());
    conv_pay.extend_from_slice(&(X86_THREAD_STATE64_WORDS as u32).to_le_bytes());
    for w in new_st.to_words42() {
        conv_pay.extend_from_slice(&w.to_le_bytes());
    }
    conv_pay.extend_from_slice(&(X86_THREAD_STATE64_WORDS as u32).to_le_bytes()); // max_out
    let rep_3628 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_THREAD_CONVERT_THREAD_STATE, th0, reply_port, &conv_pay),
    );
    assert_eq!(u32::from_le_bytes(rep_3628[36..40].try_into().unwrap()) as usize, 42);
    let conv_st = LiveThreadState64::from_bytes(&rep_3628[40..40 + 42 * 4]).unwrap();
    assert_eq!(conv_st.rdi, 0xDEAD_BEEF_CAFE_0001);
    assert_eq!(conv_st.rip, 0x0001_0000_9999);

    // 7. MIG 4819 (mach_vm_page_info): reports mapped page disposition & ref_count=1.
    let mut pi_pay = Vec::new();
    pi_pay.extend_from_slice(&dst_va.to_le_bytes());
    pi_pay.extend_from_slice(&1u32.to_le_bytes()); // VM_PAGE_INFO_BASIC
    pi_pay.extend_from_slice(&8u32.to_le_bytes()); // VM_PAGE_INFO_BASIC_COUNT
    let rep_4819 = srv.handle_request_packet(
        &caller,
        &build_simple_req(MIG_MACH_VM_PAGE_INFO, target_port, reply_port, &pi_pay),
    );
    assert_eq!(u32::from_le_bytes(rep_4819[36..40].try_into().unwrap()), 8);
    assert_eq!(u32::from_le_bytes(rep_4819[40..44].try_into().unwrap()), 0x9);
    assert_eq!(u32::from_le_bytes(rep_4819[44..48].try_into().unwrap()), 1);
}
