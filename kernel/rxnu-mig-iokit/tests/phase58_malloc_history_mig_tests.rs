#![forbid(unsafe_code)]

//! Phase LVIII (`M289a`) — Darwin 25 (`macOS 26.7.3`) `/usr/bin/malloc_history` &
//! `MallocStackLoggingDT` MIG Wire Tests:
//! - `MIG 3436` (`task_suspend2`) send-once `task_suspension_token_t` allocation & target suspension
//! - `MIG 3437` (`task_resume2`) token resolution, right consumption, nested tokens, and RAII auto-resume
//! - Cross-task `MIG 4804` (`mach_vm_read`), `MIG 4813` (`mach_vm_remap`), and `MIG 4821`
//!   (`mach_vm_remap_new`) zero-copy shared-memory & copy remapping of `MallocStackLogging=lite`
//!   uniquing tables and `malloc` metadata regions.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::{MachTaskContext, VmProt};
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, MACH_MSG_TYPE_MOVE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};
use rxnu_mig_iokit::*;

const MIG_TASK_SUSPEND2: i32 = 3436;
const MIG_TASK_RESUME2: i32 = 3437;
const MIG_MACH_VM_READ: i32 = 4804;
const MIG_MACH_VM_REMAP: i32 = 4813;
const MIG_MACH_MAKE_MEMORY_ENTRY_64: i32 = 4817;
const MIG_MACH_VM_REMAP_NEW: i32 = 4821;
const MACH_PORT_TYPE_SEND_ONCE: u32 = 0x0004_0000;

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

#[allow(clippy::too_many_arguments)]
fn build_remap_4813_req(
    target_port: PortName,
    reply_port: PortName,
    src_task_port: PortName,
    target_addr: u64,
    size: u64,
    mask: u64,
    flags: u32,
    src_addr: u64,
    copy: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(92);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_REMAP,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: src_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&target_addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&src_addr.to_le_bytes());
    out.extend_from_slice(&u32::from(copy).to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // VM_INHERIT_NONE
    finalize_mach_msg_size(&mut out);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_remap_new_4821_req(
    target_port: PortName,
    reply_port: PortName,
    src_task_port: PortName,
    target_addr: u64,
    size: u64,
    mask: u64,
    flags: u32,
    src_addr: u64,
    copy: bool,
    cur_prot: i32,
    max_prot: i32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(100);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: target_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_REMAP_NEW,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: src_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&target_addr.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&src_addr.to_le_bytes());
    out.extend_from_slice(&u32::from(copy).to_le_bytes());
    out.extend_from_slice(&(cur_prot as u32).to_le_bytes());
    out.extend_from_slice(&(max_prot as u32).to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes()); // VM_INHERIT_NONE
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

#[test]
fn test_phase58_malloc_history_suspend2_3436_read_4804_remap_4813_4821_resume2_3437() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let target_task = MachTaskContext::new(610, 501, false);
    let inspector = MachTaskContext::new(620, 0, false);
    srv.register_task(&target_task);
    srv.register_task(&inspector);

    // 1. Allocate a 16 MiB `MallocStackLogging=lite` uniquing table (`VM_MEMORY_ANALYSIS_TOOL = 249`)
    //    and a 4 KiB `malloc` metadata region in `target_task`, seeding non-zero stack-log magic bytes.
    let table_size: usize = 16 * 1024 * 1024;
    let (target_self_port, target_reply) = {
        let mut ipc = target_task.ipc.lock();
        let sp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 610, uid: 501 }))
            .unwrap();
        (sp, ipc.allocate_receive_port())
    };
    let mut alloc_args = Vec::with_capacity(20);
    alloc_args.extend_from_slice(&0u64.to_le_bytes());
    alloc_args.extend_from_slice(&(table_size as u64).to_le_bytes());
    alloc_args.extend_from_slice(&((249u32 << 24) | 1u32).to_le_bytes()); // VM_MAKE_TAG(249) | VM_FLAGS_ANYWHERE
    let rep_alloc = srv.handle_request_packet(
        &target_task,
        &build_simple_req(MIG_MACH_VM_ALLOCATE, target_self_port, target_reply, &alloc_args),
    );
    assert_eq!(rd_i32(&rep_alloc, 32), 0);
    let table_va = rd_u64(&rep_alloc, 36);

    let meta_page = target_task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 4096, 0xFFF, VmProt::RW)
        .unwrap();
    let meta_va = meta_page + 0x260;

    let hdr_magic = b"MSLLITE_DARWIN25_UNIQUING_HDR_v1";
    let tail_off: usize = 15 * 1024 * 1024 + 0x340;
    let tail_frames: [u8; 24] = [
        0x53, 0x54, 0x4B, 0x4C, 0x4F, 0x47, 0x25, 0x26, // magic
        0x10, 0x24, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // frame 0: 0x1_0001_2410
        0x88, 0x9A, 0x38, 0x00, 0xF8, 0x7F, 0x00, 0x00, // frame 1: 0x7FF8_0038_9A88
    ];
    let mut meta_record = [0u8; 32];
    meta_record[0..8].copy_from_slice(&0x4D53_4C32_3547_3334u64.to_le_bytes()); // "MSL25G34"
    meta_record[8..16].copy_from_slice(&table_va.to_le_bytes());
    meta_record[16..24].copy_from_slice(&(table_size as u64).to_le_bytes());
    meta_record[24..32].copy_from_slice(&0x0000_0001_0000_BEEFu64.to_le_bytes());
    {
        let mut tvm = target_task.vm.lock();
        tvm.write_user_bytes(table_va, hdr_magic).unwrap();
        tvm.write_user_bytes(table_va + (tail_off as u64), &tail_frames)
            .unwrap();
        tvm.write_user_bytes(meta_va, &meta_record).unwrap();
    }

    let (inspector_self_port, target_port, reply_port) = {
        let mut ipc = inspector.ipc.lock();
        let sp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 620, uid: 0 }))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 610, uid: 501 }))
            .unwrap();
        (sp, tp, ipc.allocate_receive_port())
    };

    // 2. `MIG 3436` (`task_suspend2`): suspends `target_task` and mints a `MOVE_SEND_ONCE` token.
    assert!(!target_task.is_suspended());
    let rep_3436 = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_TASK_SUSPEND2, target_port, reply_port, &[]),
    );
    let hdr_3436 = MachMsgHeaderWire::decode(&rep_3436).unwrap();
    assert!(hdr_3436.is_complex());
    assert_eq!((hdr_3436.msgh_id, rep_3436.len(), rd_u32(&rep_3436, 24)), (3536, 40, 1));
    let tok_desc = MachPortDescriptorWire::decode(&rep_3436[28..40]).unwrap();
    assert_ne!(tok_desc.name, PortName::NULL);
    assert_eq!(tok_desc.disposition, MACH_MSG_TYPE_MOVE_SEND_ONCE);
    assert_eq!(
        inspector.ipc.lock().port_type_mask(tok_desc.name).unwrap(),
        MACH_PORT_TYPE_SEND_ONCE
    );
    assert!(target_task.is_suspended());

    // 3. Cross-task `MIG 4804` (`mach_vm_read`) reading `meta_record` from suspended `target_task`.
    let mut read_args = [0u8; 16];
    read_args[0..8].copy_from_slice(&meta_va.to_le_bytes());
    read_args[8..16].copy_from_slice(&(meta_record.len() as u64).to_le_bytes());
    let rep_4804 = srv.handle_request_packet(
        &inspector,
        &build_simple_req(MIG_MACH_VM_READ, target_port, reply_port, &read_args),
    );
    let hdr_4804 = MachMsgHeaderWire::decode(&rep_4804).unwrap();
    assert!(hdr_4804.is_complex());
    assert_eq!((hdr_4804.msgh_id, rep_4804.len(), rd_u32(&rep_4804, 52)), (4904, 56, 32));
    let ool_4804 = MachOolDescriptor64Wire::decode(&rep_4804[28..44]).unwrap();
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(ool_4804.address, 32)
            .unwrap()
            .as_slice(),
        &meta_record
    );

    // 4. Cross-task `MIG 4813` (`mach_vm_remap`, `copy = false`) on the 16 MiB uniquing table:
    //    verify non-zero magic bytes AND live zero-copy shared-memory updates!
    let rep_4813 = srv.handle_request_packet(
        &inspector,
        &build_remap_4813_req(
            inspector_self_port,
            reply_port,
            target_port,
            0x0000_0000_0000_2000, // uninitialized non-zero hint ignored under VM_FLAGS_ANYWHERE
            table_size as u64,
            0,
            1, // VM_FLAGS_ANYWHERE
            table_va,
            false,
        ),
    );
    assert_eq!((rep_4813.len(), rd_i32(&rep_4813, 20), rd_i32(&rep_4813, 32)), (52, 4913, 0));
    let remapped_table_va = rd_u64(&rep_4813, 36);
    assert!(remapped_table_va >= 0x0000_0001_0000_0000);
    assert_eq!((rd_u32(&rep_4813, 44), rd_u32(&rep_4813, 48)), (3, 3));
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(remapped_table_va, hdr_magic.len())
            .unwrap()
            .as_slice(),
        hdr_magic
    );
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(remapped_table_va + (tail_off as u64), tail_frames.len())
            .unwrap()
            .as_slice(),
        &tail_frames
    );

    // Mutate a slot in `target_task` and confirm live zero-copy visibility in `inspector`.
    let live_delta = b"LIVE_ALLOC_SLOT_77";
    target_task
        .vm
        .lock()
        .write_user_bytes(table_va + 0x4000, live_delta)
        .unwrap();
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(remapped_table_va + 0x4000, live_delta.len())
            .unwrap()
            .as_slice(),
        live_delta
    );

    // 5. Cross-task `MIG 4821` (`mach_vm_remap_new`):
    //    (a) `copy = false` with `cur_prot = VM_PROT_READ (1), max_prot = VM_PROT_ALL (7)` clamps to `(1, 3)`
    //    (b) unaligned `copy = true` at `meta_va` (`+0x260`) preserves page offset and exact payload.
    let rep_4821_sh = srv.handle_request_packet(
        &inspector,
        &build_remap_new_4821_req(
            inspector_self_port,
            reply_port,
            target_port,
            0,
            65_536,
            0,
            0x21,
            table_va,
            false,
            1, // VM_PROT_READ
            7, // VM_PROT_ALL -> clamped to source RW (3)
        ),
    );
    assert_eq!((rep_4821_sh.len(), rd_i32(&rep_4821_sh, 20), rd_i32(&rep_4821_sh, 32)), (52, 4921, 0));
    let sh_ro_va = rd_u64(&rep_4821_sh, 36);
    assert_eq!((rd_u32(&rep_4821_sh, 44), rd_u32(&rep_4821_sh, 48)), (1, 3));
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(sh_ro_va + 0x4000, live_delta.len())
            .unwrap()
            .as_slice(),
        live_delta
    );

    let rep_4821_cp = srv.handle_request_packet(
        &inspector,
        &build_remap_new_4821_req(
            inspector_self_port,
            reply_port,
            target_port,
            0,
            meta_record.len() as u64,
            0,
            0x61,
            meta_va,
            true,
            1,
            1,
        ),
    );
    assert_eq!((rep_4821_cp.len(), rd_i32(&rep_4821_cp, 32)), (52, 0));
    let cp_meta_va = rd_u64(&rep_4821_cp, 36);
    assert_eq!(cp_meta_va & 0xFFF, 0x260);
    assert_eq!(
        inspector
            .vm
            .lock()
            .read_user_bytes(cp_meta_va, meta_record.len())
            .unwrap()
            .as_slice(),
        &meta_record
    );

    // 6. `MIG 3437` (`task_resume2(suspend_token)`): resumes `target_task` and consumes send-once token.
    let rep_3437 = srv.handle_request_packet(
        &inspector,
        &build_simple_req_with_remote_disp(
            MIG_TASK_RESUME2,
            MACH_MSG_TYPE_MOVE_SEND_ONCE,
            tok_desc.name,
            reply_port,
            &[],
        ),
    );
    let hdr_3437 = MachMsgHeaderWire::decode(&rep_3437).unwrap();
    assert!(!hdr_3437.is_complex());
    assert_eq!((hdr_3437.msgh_id, rep_3437.len(), rd_i32(&rep_3437, 32)), (3537, 36, 0));
    assert!(!target_task.is_suspended());
    assert!(inspector.ipc.lock().port_type_mask(tok_desc.name).is_err());

    // Replaying a consumed `suspend_token` returns `KERN_INVALID_ARGUMENT`.
    let rep_3437_dup = srv.handle_request_packet(
        &inspector,
        &build_simple_req_with_remote_disp(
            MIG_TASK_RESUME2,
            MACH_MSG_TYPE_MOVE_SEND_ONCE,
            tok_desc.name,
            reply_port,
            &[],
        ),
    );
    assert_eq!(rd_i32(&rep_3437_dup, 32), KernReturn::InvalidArgument.code());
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
    map_req.extend_from_slice(&3u32.to_le_bytes());
    map_req.extend_from_slice(&7u32.to_le_bytes());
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
