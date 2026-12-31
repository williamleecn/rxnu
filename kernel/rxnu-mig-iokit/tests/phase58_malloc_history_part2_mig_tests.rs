#![forbid(unsafe_code)]

//! Phase LVIII (`M289a`) — Darwin 25 (`macOS 26.7.3`) `/usr/bin/malloc_history` &
//! `MallocStackLoggingDT` MIG Wire Tests (Part 2: Nested `task_suspension_token_t` RAII Auto-Resume
//! on Dealloc/Exit, `MIG 4817`/`4811` `NamedMemoryEntry`, and Inline-`src_task` `MIG 4821` Remap).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    MACH_MSG_TYPE_MOVE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::*;

const MIG_TASK_SUSPEND2: i32 = 3436;
const MIG_TASK_RESUME2: i32 = 3437;
const MIG_MACH_MAKE_MEMORY_ENTRY_64: i32 = 4817;
const MIG_MACH_VM_REMAP_NEW: i32 = 4821;

fn build_simple_req_with_remote_disp(
    msgh_id: i32,
    remote_disp: u8,
    remote: PortName,
    reply: PortName,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(remote_disp, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    if !payload.is_empty() {
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(payload);
    }
    finalize_mach_msg_size(&mut out);
    out
}

fn build_simple_req(msgh_id: i32, remote: PortName, reply: PortName, payload: &[u8]) -> Vec<u8> {
    build_simple_req_with_remote_disp(msgh_id, MACH_MSG_TYPE_COPY_SEND, remote, reply, payload)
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

#[test]
fn test_phase58_suspend2_nested_tokens_and_raii_auto_resume_on_dealloc_or_exit() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let target = MachTaskContext::new(630, 501, false);
    let inspector = MachTaskContext::new(631, 0, false);
    srv.register_task(&target);
    srv.register_task(&inspector);

    let (self_port, target_port, reply_port) = {
        let mut ipc = inspector.ipc.lock();
        let sp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 631, uid: 0 }))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 630, uid: 501 }))
            .unwrap();
        (sp, tp, ipc.allocate_receive_port())
    };

    // 1. Nested `MIG 3436` tokens: `target` stays suspended until the last token is resumed.
    let rep_a = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_TASK_SUSPEND2, target_port, reply_port, &[]),
    );
    let rep_b = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_TASK_SUSPEND2, target_port, reply_port, &[]),
    );
    let tok_a = MachPortDescriptorWire::decode(&rep_a[28..40]).unwrap().name;
    let tok_b = MachPortDescriptorWire::decode(&rep_b[28..40]).unwrap().name;
    assert_ne!(tok_a, tok_b);
    assert!(target.is_suspended());

    let rep_res_a = srv.handle_request_packet(
        &inspector,
        &build_simple_req_with_remote_disp(
            MIG_TASK_RESUME2,
            MACH_MSG_TYPE_MOVE_SEND_ONCE,
            tok_a,
            reply_port,
            &[],
        ),
    );
    assert_eq!(rd_i32(&rep_res_a, 32), 0);
    assert!(target.is_suspended(), "target must stay suspended while tok_b is still active");

    let rep_res_b = srv.handle_request_packet(
        &inspector,
        &build_simple_req_with_remote_disp(
            MIG_TASK_RESUME2,
            MACH_MSG_TYPE_MOVE_SEND_ONCE,
            tok_b,
            reply_port,
            &[],
        ),
    );
    assert_eq!(rd_i32(&rep_res_b, 32), 0);
    assert!(!target.is_suspended());

    // 2. Deallocating `suspend_token` (`MIG 3206` `mach_port_deallocate`) auto-resumes `target`!
    let rep_c = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_TASK_SUSPEND2, target_port, reply_port, &[]),
    );
    let tok_c = MachPortDescriptorWire::decode(&rep_c[28..40]).unwrap().name;
    assert!(target.is_suspended());
    let rep_dealloc = srv.handle_request_packet(
        &inspector,
        &build_simple_req(
            MIG_MACH_PORT_DEALLOCATE,
            self_port,
            reply_port,
            &tok_c.raw().to_le_bytes(),
        ),
    );
    assert_eq!(rd_i32(&rep_dealloc, 32), 0);
    assert!(
        !target.is_suspended(),
        "deallocating task_suspension_token_t must auto-resume target"
    );

    // 3. Abrupt exit / `Drop` of an ephemeral `malloc_history` task holding `suspend_token` auto-resumes `target`!
    {
        let ephem = MachTaskContext::new(632, 0, false);
        srv.register_task(&ephem);
        let (ephem_tport, ephem_reply) = {
            let mut ipc = ephem.ipc.lock();
            let tp = ipc
                .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 630, uid: 501 }))
                .unwrap();
            (tp, ipc.allocate_receive_port())
        };
        let _ = srv.handle_request_packet(
            &ephem,
            &build_simple_req(MIG_TASK_SUSPEND2, ephem_tport, ephem_reply, &[]),
        );
        assert!(target.is_suspended());
    }
    assert!(
        !target.is_suspended(),
        "process exit teardown of suspend_token holder must never leave target suspended"
    );
}

#[test]
fn test_phase58_named_memory_entry_4817_4811_and_inline_src_task_4821_remap() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let target = MachTaskContext::new(640, 501, false);
    let inspector = MachTaskContext::new(641, 0, false);
    srv.register_task(&target);
    srv.register_task(&inspector);

    let (t_self, t_reply) = {
        let mut ipc = target.ipc.lock();
        let sp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 640, uid: 501 }))
            .unwrap();
        (sp, ipc.allocate_receive_port())
    };

    // Create an 8 KiB shared `NamedMemoryEntry` in `target` via `MIG 4817` and map it via `MIG 4811`.
    let mut mk_args = Vec::with_capacity(20);
    mk_args.extend_from_slice(&8192u64.to_le_bytes());
    mk_args.extend_from_slice(&0u64.to_le_bytes());
    mk_args.extend_from_slice(&0x0002_0003u32.to_le_bytes()); // MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT
    let rep_4817 = srv.handle_request_packet(
        &target,
        &build_simple_req(MIG_MACH_MAKE_MEMORY_ENTRY_64, t_self, t_reply, &mk_args),
    );
    let mem_port = MachPortDescriptorWire::decode(&rep_4817[28..40]).unwrap().name;
    assert_ne!(mem_port, PortName::NULL);

    let mut map_req = Vec::with_capacity(88);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: t_self,
        msgh_local_port: t_reply,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_MAP,
    }
    .encode(&mut map_req);
    map_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: mem_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut map_req);
    map_req.extend_from_slice(&NDR_RECORD_X86_64);
    map_req.extend_from_slice(&0u64.to_le_bytes());
    map_req.extend_from_slice(&8192u64.to_le_bytes());
    map_req.extend_from_slice(&0xFFFu64.to_le_bytes());
    map_req.extend_from_slice(&1u32.to_le_bytes()); // VM_FLAGS_ANYWHERE
    map_req.extend_from_slice(&0u64.to_le_bytes());
    map_req.extend_from_slice(&0u32.to_le_bytes()); // copy = FALSE
    map_req.extend_from_slice(&3u32.to_le_bytes()); // cur_prot = VM_PROT_DEFAULT (RW)
    map_req.extend_from_slice(&3u32.to_le_bytes()); // max_prot = VM_PROT_DEFAULT (matches named_entry RW)
    finalize_mach_msg_size(&mut map_req);
    let rep_map = srv.handle_request_packet(&target, &map_req);
    assert_eq!(rd_i32(&rep_map, 32), 0);
    let target_sh_va = rd_u64(&rep_map, 36);

    let seed_bytes = b"NAMED_SHM_STACK_RECORDS_PAGE1!";
    target
        .vm
        .lock()
        .write_user_bytes(target_sh_va + 4096 + 0x40, seed_bytes)
        .unwrap();

    let (i_self, i_tport, i_reply) = {
        let mut ipc = inspector.ipc.lock();
        let sp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 641, uid: 0 }))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 640, uid: 501 }))
            .unwrap();
        (sp, tp, ipc.allocate_receive_port())
    };

    // Exercise non-complex `MIG 4821` packet carrying inline `src_task` + `(cur_prot, inheritance = VM_INHERIT_NONE)`.
    let mut inline_payload = Vec::with_capacity(52);
    inline_payload.extend_from_slice(&0u64.to_le_bytes()); // target_address
    inline_payload.extend_from_slice(&8192u64.to_le_bytes()); // size
    inline_payload.extend_from_slice(&0u64.to_le_bytes()); // mask
    inline_payload.extend_from_slice(&1u32.to_le_bytes()); // VM_FLAGS_ANYWHERE
    inline_payload.extend_from_slice(&i_tport.raw().to_le_bytes()); // inline src_task
    inline_payload.extend_from_slice(&target_sh_va.to_le_bytes()); // src_address
    inline_payload.extend_from_slice(&0u32.to_le_bytes()); // copy = FALSE
    inline_payload.extend_from_slice(&1u32.to_le_bytes()); // cur_protection = VM_PROT_READ
    inline_payload.extend_from_slice(&2u32.to_le_bytes()); // inheritance = VM_INHERIT_NONE (out max_protection omitted)
    let rep_inline = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_MACH_VM_REMAP_NEW, i_self, i_reply, &inline_payload),
    );
    assert_eq!((rep_inline.len(), rd_i32(&rep_inline, 20), rd_i32(&rep_inline, 32)), (52, 4921, 0));
    let mapped_va = rd_u64(&rep_inline, 36);
    assert_eq!((rd_u32(&rep_inline, 44), rd_u32(&rep_inline, 48)), (1, 3));
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(mapped_va + 4096 + 0x40, seed_bytes.len())
            .unwrap()
            .as_slice(),
        seed_bytes
    );
}
