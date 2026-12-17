#![forbid(unsafe_code)]

//! Phase LVI (`M279`, `v55.0.0` GA) — `CoreSymbolication` (`CSSymbolicatorRef` on `pid 1`),
//! `TaskVmSpace`-Backed `#336 proc_info` (`PROC_PIDREGIONINFO`, `PROC_PIDREGIONPATHINFO`,
//! `PROC_PIDREGIONPATHINFO2`, `PROC_PIDREGIONPATHINFO3`), `MIG 4815`/`4816` `VmProt::NONE`
//! `max_protection = 0`, and Cross-Task `MIG 3603`/`3612` Target Thread State Integration Tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_INFO_CALL_PIDINFO, PROC_PIDREGIONINFO, PROC_PIDREGIONPATHINFO, PROC_PIDREGIONPATHINFO2,
    PROC_PIDREGIONPATHINFO3, SIZEOF_PROC_REGIONINFO, SIZEOF_PROC_REGIONWITHPATHINFO,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_PROC_INFO};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::consts::{
    MIG_MACH_VM_REGION, MIG_MACH_VM_REGION_RECURSE, MIG_TASK_THREADS, MIG_THREAD_GET_STATE,
    MIG_THREAD_INFO,
};
use rxnu_mig_iokit::vm_memory_entry_mig::MIG_MEMORY_ENTRY_GET_PAGE_COUNTS;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0001_1000,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn rd_u32(b: &[u8], off: usize) -> u32 { u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) }
fn rd_i32(b: &[u8], off: usize) -> i32 { i32::from_le_bytes(b[off..off + 4].try_into().unwrap()) }
fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        SyscallAction::ReturnBsdError(e) => panic!("unexpected BSD errno {}", e),
        _ => panic!("unexpected SyscallAction"),
    }
}

fn rd_u64(b: &[u8], off: usize) -> u64 { u64::from_le_bytes(b[off..off + 8].try_into().unwrap()) }

fn extract_vip_cstr(raw: &[u8]) -> String {
    let vip_path = &raw[SIZEOF_PROC_REGIONINFO + 152..SIZEOF_PROC_REGIONWITHPATHINFO];
    let end = vip_path.iter().position(|&b| b == 0).unwrap_or(vip_path.len());
    String::from_utf8_lossy(&vip_path[..end]).into_owned()
}

fn build_mig_req(msgh_id: i32, remote: PortName, reply: PortName, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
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

#[test]
fn test_phase56_pid1_regionpathinfo_dsc_dyld_anon_exclusion_and_vnode_filter() {
    let vfs = RamFs::new(false);
    vfs.insert_file("/sbin/launchd", vec![0xCFu8; 0x9_1CB0]).unwrap();
    vfs.insert_file("/usr/lib/dyld", vec![0xCFu8; 0x11_7A40]).unwrap();
    vfs.insert_file("/System/Library/dyld/dyld_shared_cache_x86_64", vec![0x64u8; 4096]).unwrap();
    vfs.insert_file("/System/Library/dyld/dyld_shared_cache_x86_64.01", vec![0x31u8; 4096]).unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();

    let pid1 = BsdProcess::spawn_new_with_ppid(1, 0, 0, Arc::clone(&vfs), false);
    *pid1.exec_path.lock() = String::from("/sbin/launchd");
    {
        let mut vm = pid1.task.vm.lock();
        vm.map_mmap_anonymous_lazy(0x1000, true, 0xFFFF_F000, VmProt::NONE).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0001_0000, true, 0x75000, VmProt::RX).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0008_5000, true, 0x0B000, VmProt::RW).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0009_0000, true, 0x15000, VmProt::RO).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_000A_5000, true, 0x04000, VmProt::RW).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0020_0000, true, 0x08000, VmProt::RW).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0800_0000, true, 0xAD000, VmProt::RX).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_080A_D000, true, 0x2F000, VmProt::RW).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_080D_C000, true, 0x60000, VmProt::RO).unwrap();
        vm.map_mmap_anonymous_lazy(0x2_0000_0000, true, 0x10_0000, VmProt::RW).unwrap();
        vm.map_mmap_anonymous_lazy(0x7FF8_0000_0000, true, 0x2071_0000, VmProt::RX).unwrap();
        vm.map_mmap_anonymous_lazy(0x7FF9_0000_0000, true, 0x0788_4000, VmProt::RX).unwrap();
        vm.map_mmap_anonymous_lazy(0x7FFF_5F40_0000, true, 0x0080_0000, VmProt::RW).unwrap();
    }
    pid1.task.set_dyld_all_image_info(0x7FF8_42E6_5880, 0x170);

    let vmmap = BsdProcess::spawn_new(388, 0, Arc::clone(&vfs), false);
    let out_va = vmmap.task.vm.lock().map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW).unwrap();

    for flv in [PROC_PIDREGIONPATHINFO, PROC_PIDREGIONPATHINFO2] {
        let act = router.dispatch(
            &vmmap,
            &bsd_frame(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 1, flv as u64, 0x7FF8_0000_0000, out_va, SIZEOF_PROC_REGIONWITHPATHINFO as u64),
            &mut stats,
        );
        assert_eq!(expect_ok(act), SIZEOF_PROC_REGIONWITHPATHINFO as i64);
        let raw = vmmap.task.vm.lock().read_user_bytes(out_va, SIZEOF_PROC_REGIONWITHPATHINFO).unwrap();
        assert_eq!((rd_u64(&raw, 80), extract_vip_cstr(&raw).as_str()), (0x7FF8_0000_0000, "/System/Library/dyld/dyld_shared_cache_x86_64"));
    }

    for anon_va in [0x1_000A_5000u64, 0x1_0020_0000, 0x2_0000_0000] {
        let act = router.dispatch(&vmmap, &bsd_frame(SYS_PROC_INFO, 2, 1, 8, anon_va, out_va, SIZEOF_PROC_REGIONWITHPATHINFO as u64), &mut stats);
        assert_eq!(expect_ok(act), SIZEOF_PROC_REGIONWITHPATHINFO as i64);
        let raw = vmmap.task.vm.lock().read_user_bytes(out_va, SIZEOF_PROC_REGIONWITHPATHINFO).unwrap();
        assert_eq!((rd_u64(&raw, 80), extract_vip_cstr(&raw).as_str()), (anon_va, ""));
    }

    let mut cursor = 0u64;
    let mut walked = Vec::new();
    while let SyscallAction::ReturnToUser(n) = router.dispatch(
        &vmmap,
        &bsd_frame(SYS_PROC_INFO, 2, 1, 22, cursor, out_va, SIZEOF_PROC_REGIONWITHPATHINFO as u64),
        &mut stats,
    ) {
        assert_eq!(n as usize, SIZEOF_PROC_REGIONWITHPATHINFO);
        let raw = vmmap.task.vm.lock().read_user_bytes(out_va, SIZEOF_PROC_REGIONWITHPATHINFO).unwrap();
        let (addr, sz, p) = (rd_u64(&raw, 80), rd_u64(&raw, 88), extract_vip_cstr(&raw));
        if walked.last().map(|(_, lp)| lp) != Some(&p) {
            walked.push((addr, p));
        }
        cursor = addr + sz;
    }
    assert_eq!(
        walked,
        vec![
            (0x1_0001_0000, String::from("/sbin/launchd")),
            (0x1_0800_0000, String::from("/usr/lib/dyld")),
            (0x7FF8_0000_0000, String::from("/System/Library/dyld/dyld_shared_cache_x86_64")),
            (0x7FF9_0000_0000, String::from("/System/Library/dyld/dyld_shared_cache_x86_64.01")),
        ]
    );
    assert_eq!(
        expect_ok(router.dispatch(&vmmap, &bsd_frame(SYS_PROC_INFO, 2, 1, PROC_PIDREGIONPATHINFO3 as u64, 0, out_va, SIZEOF_PROC_REGIONWITHPATHINFO as u64), &mut stats)),
        SIZEOF_PROC_REGIONWITHPATHINFO as i64
    );
    assert_eq!(
        expect_ok(router.dispatch(&vmmap, &bsd_frame(SYS_PROC_INFO, 2, 1, PROC_PIDREGIONINFO as u64, 0, out_va, SIZEOF_PROC_REGIONINFO as u64), &mut stats)),
        SIZEOF_PROC_REGIONINFO as i64
    );
}

#[test]
fn test_phase56_mig_4815_4816_prot_none_maxprot_zero_and_cross_task_3603_3612_thread_state() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = BsdProcess::spawn_new_with_ppid(1, 0, 0, RamFs::new(false), false);
    let inspector = BsdProcess::spawn_new(388, 0, RamFs::new(false), false);
    {
        let mut vm = pid1.task.vm.lock();
        vm.map_mmap_anonymous_lazy(0x1000, true, 0xFFFF_F000, VmProt::NONE).unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0001_0000, true, 0x75000, VmProt::RX).unwrap();
        vm.map_mmap_anonymous_lazy(0x7FFF_5F40_0000, true, 0x0080_0000, VmProt::RW).unwrap();
    }
    srv.register_task(&pid1.task);
    srv.register_task(&inspector.task);

    let (pid1_port, reply) = {
        let mut ipc = inspector.task.ipc.lock();
        let tp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 })).unwrap();
        (tp, ipc.allocate_receive_port())
    };

    let mut reg_args = [0u8; 16];
    reg_args[12..16].copy_from_slice(&19u32.to_le_bytes());
    let rep_4815 = srv.handle_request_packet(&inspector.task, &build_mig_req(MIG_MACH_VM_REGION_RECURSE, pid1_port, reply, &reg_args));
    assert_eq!((rd_i32(&rep_4815, 32), rd_u32(&rep_4815, 60), rd_u32(&rep_4815, 64)), (0, 0, 0));

    reg_args[8..12].copy_from_slice(&9u32.to_le_bytes());
    reg_args[12..16].copy_from_slice(&9u32.to_le_bytes());
    let rep_4816 = srv.handle_request_packet(&inspector.task, &build_mig_req(MIG_MACH_VM_REGION, pid1_port, reply, &reg_args));
    assert_eq!((rd_u32(&rep_4816, 68), rd_u32(&rep_4816, 72)), (0, 0));

    let rep_3402 = srv.handle_request_packet(&inspector.task, &build_mig_req(MIG_TASK_THREADS, pid1_port, reply, &[]));
    let ool_va = rd_u64(&rep_3402, 28);
    let pid1_th_port = PortName(rd_u32(&inspector.task.vm.lock().read_user_bytes(ool_va, 4).unwrap(), 0));

    let mut id_args = [0u8; 8];
    id_args[0..4].copy_from_slice(&4u32.to_le_bytes());
    id_args[4..8].copy_from_slice(&6u32.to_le_bytes());
    let rep_id = srv.handle_request_packet(&inspector.task, &build_mig_req(MIG_THREAD_INFO, pid1_th_port, reply, &id_args));
    assert_eq!(rd_u64(&rep_id, 40), (1u64 << 16) | 1);

    let mut st_args = [0u8; 8];
    st_args[0..4].copy_from_slice(&4u32.to_le_bytes());
    st_args[4..8].copy_from_slice(&42u32.to_le_bytes());
    let rep_st = srv.handle_request_packet(&inspector.task, &build_mig_req(MIG_THREAD_GET_STATE, pid1_th_port, reply, &st_args));
    assert_eq!((rd_i32(&rep_st, 32), rd_u32(&rep_st, 36)), (0, 42));
    let (rbp, rsp, rip) = (rd_u64(&rep_st, 40 + 12 * 4), rd_u64(&rep_st, 40 + 14 * 4), rd_u64(&rep_st, 40 + 32 * 4));
    assert!((0x1_0001_0000..0x1_0008_5000).contains(&rip));
    assert!((0x7FFF_5F40_0000..0x7FFF_5FC0_0000).contains(&rsp));
    assert!((0x7FFF_5F40_0000..0x7FFF_5FC0_0000).contains(&rbp));

    let (entry, _) = inspector.task.vm.lock().create_mach_named_memory_entry(16_384, 0, 0x02_0003).unwrap();
    let mem_port = inspector.task.ipc.lock().insert_send_right(IpcPort::new_kobject(KernelObject::NamedMemoryEntry(entry))).unwrap();
    let rep_4903 = srv.handle_request_packet(&inspector.task, &build_mig_req(MIG_MEMORY_ENTRY_GET_PAGE_COUNTS, mem_port, reply, &[]));
    assert_eq!((rep_4903.len(), rd_i32(&rep_4903, 32), rd_u64(&rep_4903, 36), rd_u64(&rep_4903, 44), rd_u64(&rep_4903, 52)), (60, 0, 4, 0, 0));
}

#[test]
fn test_phase56_task_flags_info_28_lp64_and_sparse_512mib_nano_copy_remap_4813() {
    use rxnu_mach::wire::{MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX};
    use rxnu_mig_iokit::consts::MIG_TASK_INFO;

    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let pid1 = BsdProcess::spawn_new_with_ppid(1, 0, 0, RamFs::new(false), false);
    let heap_cli = BsdProcess::spawn_new(490, 0, RamFs::new(false), false);
    srv.register_task(&pid1.task);
    srv.register_task(&heap_cli.task);

    // Map a 512 MiB `MALLOC_NANO` lazy anonymous VMA in `pid 1` with only 2 populated pages.
    let nano_base: u64 = 0x0000_6000_0000_0000;
    let nano_size: usize = 512 * 1024 * 1024;
    {
        let mut vm = pid1.task.vm.lock();
        vm.map_mmap_anonymous_lazy(nano_base, true, nano_size, VmProt::RW).unwrap();
        vm.write_user_bytes(nano_base + 0x10, b"NANO_ZONE_HDR_64").unwrap();
        vm.write_user_bytes(nano_base + 0x1FFF_F000, b"NANO_TAIL_BLOCK!").unwrap();
        assert_eq!(vm.resident_page_count(), 2);
    }

    let (self_port, pid1_port, reply) = {
        let mut ipc = heap_cli.task.ipc.lock();
        let sp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 490, uid: 0 })).unwrap();
        let tp = ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: 1, uid: 0 })).unwrap();
        (sp, tp, ipc.allocate_receive_port())
    };

    // 1. `CoreSymbolication` `0x7ff813d87d0e`: `task_info(pid1, TASK_FLAGS_INFO = 28, &flags, &1)` -> `TF_LP64 | TF_64B_DATA = 0x3`.
    let mut tf_args = [0u8; 8];
    tf_args[0..4].copy_from_slice(&28u32.to_le_bytes());
    tf_args[4..8].copy_from_slice(&1u32.to_le_bytes());
    let rep_tf = srv.handle_request_packet(&heap_cli.task, &build_mig_req(MIG_TASK_INFO, pid1_port, reply, &tf_args));
    assert_eq!((rep_tf.len(), rd_i32(&rep_tf, 20), rd_i32(&rep_tf, 32), rd_u32(&rep_tf, 36), rd_u32(&rep_tf, 40)), (44, 3505, 0, 1, 0x3));

    // 2. `CSCppTaskMemory` `0x7ff813d75814`: `mach_vm_remap` (`MIG 4813`, `copy = TRUE`) of full 512 MiB Nano VMA.
    let mut req = Vec::with_capacity(96);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: self_port,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: 4813,
    }
    .encode(&mut req);
    req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire { name: pid1_port, disposition: MACH_MSG_TYPE_COPY_SEND }.encode(&mut req);
    req.extend_from_slice(&NDR_RECORD_X86_64);
    req.extend_from_slice(&0u64.to_le_bytes()); // target_address = 0
    req.extend_from_slice(&(nano_size as u64).to_le_bytes()); // size = 512 MiB
    req.extend_from_slice(&0u64.to_le_bytes()); // mask = 0
    req.extend_from_slice(&0x21u32.to_le_bytes()); // VM_FLAGS_ANYWHERE | VM_FLAGS_RESILIENT_CODESIGN
    req.extend_from_slice(&nano_base.to_le_bytes()); // src_address
    req.extend_from_slice(&1u32.to_le_bytes()); // copy = TRUE
    req.extend_from_slice(&1u32.to_le_bytes()); // VM_INHERIT_COPY
    finalize_mach_msg_size(&mut req);

    let rep_remap = srv.handle_request_packet(&heap_cli.task, &req);
    assert_eq!((rep_remap.len(), rd_i32(&rep_remap, 20), rd_i32(&rep_remap, 32)), (52, 4913, 0));
    let mapped_va = rd_u64(&rep_remap, 36);
    assert_eq!((rd_u32(&rep_remap, 44), rd_u32(&rep_remap, 48)), (3, 7));

    // Verify sparse copy touched ONLY the 2 populated pages (zero page-storm across 131,072 pages!).
    assert_eq!(pid1.task.vm.lock().resident_page_count(), 2);
    assert_eq!(heap_cli.task.vm.lock().resident_page_count(), 2);
    assert_eq!(heap_cli.task.vm.lock().read_user_bytes(mapped_va + 0x10, 16).unwrap(), b"NANO_ZONE_HDR_64");
    assert_eq!(heap_cli.task.vm.lock().read_user_bytes(mapped_va + 0x1FFF_F000, 16).unwrap(), b"NANO_TAIL_BLOCK!");

    // 3. `Symbolication` (`VMUTaskMemoryCache`): `mach_vm_remap` (`MIG 4813`, `copy = FALSE`) on 512 MiB Nano VMA.
    req[84..88].copy_from_slice(&0u32.to_le_bytes()); // copy = FALSE
    let rep_nocopy = srv.handle_request_packet(&heap_cli.task, &req);
    assert_eq!((rep_nocopy.len(), rd_i32(&rep_nocopy, 20), rd_i32(&rep_nocopy, 32)), (52, 4913, 0));
    let mapped_nc = rd_u64(&rep_nocopy, 36);
    assert_eq!((rd_u32(&rep_nocopy, 44), rd_u32(&rep_nocopy, 48)), (3, 3));
    assert_eq!(pid1.task.vm.lock().resident_page_count(), 2);
    assert_eq!(heap_cli.task.vm.lock().read_user_bytes(mapped_nc + 0x10, 16).unwrap(), b"NANO_ZONE_HDR_64");
}
