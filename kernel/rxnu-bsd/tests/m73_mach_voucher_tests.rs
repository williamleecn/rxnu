//! Stage M73 (`v13.3.0`) — Host Integration Tests for Darwin XNU Mach `ipc_voucher`:
//! Mach Traps `#70 host_create_mach_voucher_trap` (16B Packed Recipes, Deduplication, `COPY` Composition)
//! & `#72 mach_voucher_extract_attr_recipe_trap`, MIG `5400`/`5403`/`3625..3627`, and `sysctl [1, 154]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{
    encode_xnu_syscall, SyscallAction, SyscallFrame, MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
    MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE, SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::PortName;
use rxnu_mig_iokit::IokitMigServer;

const MACH_VOUCHER_ATTR_KEY_ALL: u32 = 0xFFFF_FFFF;
const MACH_VOUCHER_ATTR_KEY_IMPORTANCE: u32 = 2;
const MACH_VOUCHER_ATTR_KEY_PTHPRIORITY: u32 = 4;
const MACH_VOUCHER_ATTR_KEY_USER_DATA: u32 = 7;

const MACH_VOUCHER_ATTR_COPY: u32 = 1;
const MACH_VOUCHER_ATTR_IMPORTANCE_SELF: u32 = 200;
const MACH_VOUCHER_ATTR_USER_DATA_STORE: u32 = 211;
const MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE: u32 = 510;
const MACH_VOUCHER_IMPORTANCE_ATTR_ADD_EXTERNAL: u32 = 1;
const MACH_VOUCHER_SELECTOR_CURRENT: u32 = 0;

fn push_packed_recipe(out: &mut Vec<u8>, key: u32, cmd: u32, prev: u32, content: &[u8]) {
    out.extend_from_slice(&key.to_le_bytes());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&prev.to_le_bytes());
    out.extend_from_slice(&(content.len() as u32).to_le_bytes());
    out.extend_from_slice(content);
}

fn make_frame(cls: u8, num: u32, a: [u64; 6]) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(cls, num),
        arg0_rdi: a[0],
        arg1_rsi: a[1],
        arg2_rdx: a[2],
        arg3_r10: a[3],
        arg4_r8: a[4],
        arg5_r9: a[5],
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn mig_req_start(complex: bool, remote: PortName, reply: PortName, id: i32) -> Vec<u8> {
    let mut bits = mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE);
    if complex {
        bits |= MACH_MSGH_BITS_COMPLEX;
    }
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: bits,
        msgh_size: 0,
        msgh_remote_port: remote,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: id,
    }
    .encode(&mut out);
    out
}

#[test]
fn test_m73_mach_voucher_traps_dedup_copy_mig_5400_5403_thread_3625_3627_and_sysctl() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(7301, 0, Arc::clone(&vfs), false);
    mig.register_task(&proc.task);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3500_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. Mach Trap `#70 host_create_mach_voucher_trap`: 16B packed headers + deduplication
    let mut base_recipes = Vec::new();
    push_packed_recipe(&mut base_recipes, MACH_VOUCHER_ATTR_KEY_IMPORTANCE, MACH_VOUCHER_ATTR_IMPORTANCE_SELF, 0, &2u32.to_le_bytes());
    push_packed_recipe(&mut base_recipes, MACH_VOUCHER_ATTR_KEY_USER_DATA, MACH_VOUCHER_ATTR_USER_DATA_STORE, 0, b"RXNU_M73");
    assert_eq!(base_recipes.len(), 44);

    let (rec1_va, out_v1_va, out_v2_va) = (va, va + 0x100, va + 0x108);
    proc.task.vm.lock().write_user_bytes(rec1_va, &base_recipes).unwrap();
    let host_raw = proc.host_self_port.raw() as u64;

    for out_va in [out_v1_va, out_v2_va] {
        assert_eq!(
            router.dispatch(
                &proc,
                &make_frame(SYSCALL_CLASS_MACH, MACH_TRAP_HOST_CREATE_MACH_VOUCHER, [host_raw, rec1_va, 44, out_va, 0, 0]),
                &mut stats,
            ),
            SyscallAction::ReturnToUser(0)
        );
    }
    let v_base = PortName(u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(out_v1_va, 4).unwrap().try_into().unwrap()));
    let v_base_dup = PortName(u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(out_v2_va, 4).unwrap().try_into().unwrap()));
    assert_ne!(v_base.raw(), 0);
    assert_eq!(v_base, v_base_dup, "identical recipes must deduplicate");

    // 2. `MACH_VOUCHER_ATTR_COPY = 1` composition from `previous_voucher` + `PTHPRIORITY` QoS
    let mut comp_recipes = Vec::new();
    push_packed_recipe(&mut comp_recipes, MACH_VOUCHER_ATTR_KEY_ALL, MACH_VOUCHER_ATTR_COPY, v_base.raw(), &[]);
    push_packed_recipe(&mut comp_recipes, MACH_VOUCHER_ATTR_KEY_PTHPRIORITY, MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE, 0, &0x2100u32.to_le_bytes());
    let (rec2_va, out_vc_va) = (va + 0x120, va + 0x180);
    proc.task.vm.lock().write_user_bytes(rec2_va, &comp_recipes).unwrap();
    assert_eq!(
        router.dispatch(
            &proc,
            &make_frame(SYSCALL_CLASS_MACH, MACH_TRAP_HOST_CREATE_MACH_VOUCHER, [host_raw, rec2_va, comp_recipes.len() as u64, out_vc_va, 0, 0]),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    );
    let v_comp = PortName(u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(out_vc_va, 4).unwrap().try_into().unwrap()));
    assert!(v_comp.raw() != 0 && v_comp != v_base);

    // 3. Mach Trap `#72 mach_voucher_extract_attr_recipe_trap`
    let (ext_rec_va, ext_sz_va) = (va + 0x200, va + 0x280);
    proc.task.vm.lock().write_user_bytes(ext_sz_va, &64u32.to_le_bytes()).unwrap();
    assert_eq!(
        router.dispatch(
            &proc,
            &make_frame(
                SYSCALL_CLASS_MACH,
                MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE,
                [v_comp.raw() as u64, MACH_VOUCHER_ATTR_KEY_USER_DATA as u64, ext_rec_va, ext_sz_va, 0, 0],
            ),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    );
    let got_rsz = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(ext_sz_va, 4).unwrap().try_into().unwrap());
    assert_eq!(got_rsz, 24);
    let raw_rec = proc.task.vm.lock().read_user_bytes(ext_rec_va, 24).unwrap();
    assert_eq!(u32::from_le_bytes(raw_rec[0..4].try_into().unwrap()), MACH_VOUCHER_ATTR_KEY_USER_DATA);
    assert_eq!(&raw_rec[16..24], b"RXNU_M73");

    // 4. `MIG 5400` (`extract_attr_content`) & `MIG 5403` (`attr_command`)
    let reply_p = proc.task.ipc.lock().allocate_receive_port();
    let mut req_5400 = mig_req_start(false, v_comp, reply_p, 5400);
    req_5400.extend_from_slice(&NDR_RECORD_X86_64);
    req_5400.extend_from_slice(&MACH_VOUCHER_ATTR_KEY_USER_DATA.to_le_bytes());
    req_5400.extend_from_slice(&64u32.to_le_bytes());
    finalize_mach_msg_size(&mut req_5400);
    let rep_5400 = mig.handle_request_packet(&proc.task, &req_5400);
    assert_eq!(i32::from_le_bytes(rep_5400[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(rep_5400[36..40].try_into().unwrap()), 8);
    assert_eq!(&rep_5400[40..48], b"RXNU_M73");

    let mut req_5403 = mig_req_start(false, v_comp, reply_p, 5403);
    req_5403.extend_from_slice(&NDR_RECORD_X86_64);
    for w in [MACH_VOUCHER_ATTR_KEY_IMPORTANCE, MACH_VOUCHER_IMPORTANCE_ATTR_ADD_EXTERNAL, 4, 3, 16] {
        req_5403.extend_from_slice(&w.to_le_bytes());
    }
    finalize_mach_msg_size(&mut req_5403);
    let rep_5403 = mig.handle_request_packet(&proc.task, &req_5403);
    assert_eq!(i32::from_le_bytes(rep_5403[32..36].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(rep_5403[40..44].try_into().unwrap()), 5);

    // 5. `MIG 3626` (`thread_set`), `MIG 3625` (`thread_get`), `MIG 3627` (`thread_swap`)
    let mut req_3626 = mig_req_start(true, proc.thread_self_port, reply_p, 3626);
    req_3626.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire { name: v_base, disposition: MACH_MSG_TYPE_COPY_SEND }.encode(&mut req_3626);
    finalize_mach_msg_size(&mut req_3626);
    let rep_3626 = mig.handle_request_packet(&proc.task, &req_3626);
    assert_eq!(i32::from_le_bytes(rep_3626[32..36].try_into().unwrap()), 0);

    let mut req_3625 = mig_req_start(false, proc.thread_self_port, reply_p, 3625);
    req_3625.extend_from_slice(&NDR_RECORD_X86_64);
    req_3625.extend_from_slice(&MACH_VOUCHER_SELECTOR_CURRENT.to_le_bytes());
    finalize_mach_msg_size(&mut req_3625);
    let rep_3625 = mig.handle_request_packet(&proc.task, &req_3625);
    assert_eq!(MachPortDescriptorWire::decode(&rep_3625[28..40]).unwrap().name, v_base);

    let mut req_3627 = mig_req_start(true, proc.thread_self_port, reply_p, 3627);
    req_3627.extend_from_slice(&2u32.to_le_bytes());
    MachPortDescriptorWire { name: v_comp, disposition: MACH_MSG_TYPE_COPY_SEND }.encode(&mut req_3627);
    MachPortDescriptorWire { name: v_base, disposition: MACH_MSG_TYPE_COPY_SEND }.encode(&mut req_3627);
    finalize_mach_msg_size(&mut req_3627);
    let rep_3627 = mig.handle_request_packet(&proc.task, &req_3627);
    assert_eq!(MachPortDescriptorWire::decode(&rep_3627[28..40]).unwrap().name, v_base);
    let rep_3625_after = mig.handle_request_packet(&proc.task, &req_3625);
    assert_eq!(MachPortDescriptorWire::decode(&rep_3625_after[28..40]).unwrap().name, v_comp);

    // 6. `sysctl kern.mach_voucher_summary` (`[1, 154]`)
    let (mib_va, len_va, sum_va) = (va + 0x300, va + 0x310, va + 0x340);
    proc.task.vm.lock().write_user_bytes(mib_va, &[1i32.to_le_bytes(), 154i32.to_le_bytes()].concat()).unwrap();
    proc.task.vm.lock().write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    assert_eq!(
        router.dispatch(&proc, &make_frame(SYSCALL_CLASS_UNIX, SYS_SYSCTL, [mib_va, 2, sum_va, len_va, 0, 0]), &mut stats),
        SyscallAction::ReturnToUser(0)
    );
    let slen = u64::from_le_bytes(proc.task.vm.lock().read_user_bytes(len_va, 8).unwrap().try_into().unwrap()) as usize;
    let sraw = proc.task.vm.lock().read_user_bytes(sum_va, slen.saturating_sub(1)).unwrap();
    let summary = core::str::from_utf8(&sraw).unwrap();
    for needle in ["created=2", "dedup_hits=1", "extract_ops=2", "attr_cmds=1", "thread_binds=1", "thread_swaps=1"] {
        assert!(summary.contains(needle), "missing {} in {}", needle, summary);
    }
}
