#![forbid(unsafe_code)]

//! Phase LVII (`M282b`, `v56.0.0` GA — macOS 26.7.3 Tahoe Parity) — `MIG 3405` `TASK_VM_INFO (22)` /
//! `TASK_VM_INFO_PURGEABLE (23)`, `TASK_KERNELMEMORY_INFO (7)`, and `TASK_POWER_INFO_V2 (21)`
//! Integration Tests (Part 1).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::macos_cli_top_ps::encode_task_vm_info_words;
use rxnu_bsd::macos_cli_top_ps_consts::{
    SIZEOF_TASK_KERNELMEMORY_INFO, SIZEOF_TASK_POWER_INFO_V2, SIZEOF_TASK_VM_INFO,
    TASK_KERNELMEMORY_INFO, TASK_KERNELMEMORY_INFO_COUNT, TASK_POWER_INFO_V2,
    TASK_POWER_INFO_V2_COUNT, TASK_VM_INFO, TASK_VM_INFO_COUNT, TASK_VM_INFO_PURGEABLE,
    TVMI_WORD_COMPRESSED_LO, TVMI_WORD_EXTERNAL_LO, TVMI_WORD_EXTERNAL_PEAK_LO,
    TVMI_WORD_INTERNAL_LO, TVMI_WORD_INTERNAL_PEAK_LO, TVMI_WORD_PAGE_SIZE,
    TVMI_WORD_PHYS_FOOTPRINT_LO, TVMI_WORD_PHYS_FOOTPRINT_PEAK_LO,
    TVMI_WORD_PURGEABLE_VOLATILE_RESIDENT_LO,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::consts::MIG_TASK_INFO;
use rxnu_mig_iokit::IokitMigServer;

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn rd_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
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
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(payload);
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn test_phase57_mig_3405_task_vm_info_phys_footprint_120_kernelmemory_and_power_v2() {
    assert_eq!(TASK_VM_INFO_COUNT, 93);
    assert_eq!(SIZEOF_TASK_VM_INFO, 372);
    assert_eq!(TVMI_WORD_INTERNAL_LO * 4, 48);
    assert_eq!(TVMI_WORD_INTERNAL_PEAK_LO * 4, 56);
    assert_eq!(TVMI_WORD_EXTERNAL_LO * 4, 64);
    assert_eq!(TVMI_WORD_EXTERNAL_PEAK_LO * 4, 72);
    assert_eq!(TVMI_WORD_PURGEABLE_VOLATILE_RESIDENT_LO * 4, 104);
    assert_eq!(TVMI_WORD_PHYS_FOOTPRINT_LO, 30);
    assert_eq!(TVMI_WORD_PHYS_FOOTPRINT_LO * 4, 120);
    assert_eq!(TVMI_WORD_COMPRESSED_LO * 4, 144);
    assert_eq!(SIZEOF_TASK_KERNELMEMORY_INFO, 32);
    assert_eq!(SIZEOF_TASK_POWER_INFO_V2, 48);

    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let top_proc = BsdProcess::spawn_new(5701, 0, RamFs::new(false), false);
    let lazy_daemon = BsdProcess::spawn_new(5702, 0, RamFs::new(false), false);
    srv.register_task(&top_proc.task);
    srv.register_task(&lazy_daemon.task);

    // Populate 12 actual resident pages (48 KiB) in `top_proc`, while `lazy_daemon` has only lazy VMAs (0 faulted pages).
    {
        let mut vm = top_proc.task.vm.lock();
        let base = vm
            .map_mmap_anonymous_lazy(0, false, 64 * 1024, VmProt::RW)
            .unwrap();
        for p in 0..12u64 {
            vm.write_user_bytes(base + p * 4096, b"TOP_LIVE_PAGE").unwrap();
        }
        assert_eq!(vm.resident_page_count(), 12);
    }
    {
        let mut vm = lazy_daemon.task.vm.lock();
        vm.map_mmap_anonymous_lazy(0x1_0000_0000, true, 0x40000, VmProt::RX)
            .unwrap();
        vm.map_mmap_anonymous_lazy(0x1_0004_0000, true, 0x10000, VmProt::RW)
            .unwrap();
        vm.map_mmap_anonymous_lazy(0x6000_0000_0000, true, 512 * 1024 * 1024, VmProt::RW)
            .unwrap();
        assert_eq!(vm.resident_page_count(), 0);
    }

    // Verify `rxnu-bsd` `encode_task_vm_info_words` places `phys_footprint` at `w[30..31]` (`+120`).
    let bsd_words = encode_task_vm_info_words(&top_proc.task, TASK_VM_INFO_COUNT);
    assert_eq!(bsd_words.len(), 93);
    let bsd_fp = (bsd_words[TVMI_WORD_PHYS_FOOTPRINT_LO] as u64)
        | ((bsd_words[TVMI_WORD_PHYS_FOOTPRINT_LO + 1] as u64) << 32);
    assert_eq!(bsd_fp, 12 * 4096);

    let (top_port, daemon_port, reply) = {
        let mut ipc = top_proc.task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 5701,
                uid: 0,
            }))
            .unwrap();
        let dp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 5702,
                uid: 0,
            }))
            .unwrap();
        (tp, dp, ipc.allocate_receive_port())
    };

    // 1. `MIG 3405` `TASK_VM_INFO (22)` & `TASK_VM_INFO_PURGEABLE (23)` with `cnt = 93` (`372` B, exact `/usr/bin/top` call):
    for flavor in [TASK_VM_INFO, TASK_VM_INFO_PURGEABLE] {
        for (port, is_populated) in [(top_port, true), (daemon_port, false)] {
            let mut args = [0u8; 8];
            args[0..4].copy_from_slice(&flavor.to_le_bytes());
            args[4..8].copy_from_slice(&(TASK_VM_INFO_COUNT as u32).to_le_bytes());
            let rep = srv.handle_request_packet(
                &top_proc.task,
                &build_mig_req(MIG_TASK_INFO, port, reply, &args),
            );
            assert_eq!(rd_i32(&rep, 32), 0);
            assert_eq!(rd_u32(&rep, 36) as usize, TASK_VM_INFO_COUNT);
            let w64 = |widx: usize| -> u64 { rd_u64(&rep, 40 + widx * 4) };
            assert_eq!(rd_u32(&rep, 40 + TVMI_WORD_PAGE_SIZE * 4), 4096);
            let internal = w64(TVMI_WORD_INTERNAL_LO);
            let internal_peak = w64(TVMI_WORD_INTERNAL_PEAK_LO);
            let external = w64(TVMI_WORD_EXTERNAL_LO);
            let external_peak = w64(TVMI_WORD_EXTERNAL_PEAK_LO);
            let purg = w64(TVMI_WORD_PURGEABLE_VOLATILE_RESIDENT_LO);
            let mem_footprint = w64(TVMI_WORD_PHYS_FOOTPRINT_LO);
            let cmprs = w64(TVMI_WORD_COMPRESSED_LO);
            let fp_peak = w64(TVMI_WORD_PHYS_FOOTPRINT_PEAK_LO);

            assert!(internal >= 4096 && internal_peak == internal);
            assert!(external >= 4096 && external_peak == external);
            assert_eq!(purg, 0, "PURG (+104) must be 0 for non-purgeable tasks");
            assert_eq!(cmprs, 0, "CMPRS (+144) must be 0 when uncompressed");
            assert_eq!(mem_footprint, internal, "MEM (+120) must equal internal footprint");
            assert_eq!(fp_peak, mem_footprint);
            if is_populated {
                assert_eq!(internal + external, 12 * 4096);
            } else {
                // Lazy daemon with 512 MiB sparse MALLOC_NANO must get bounded non-zero footprint (<= 512 KiB).
                assert!((32 * 1024..=512 * 1024).contains(&mem_footprint));
            }
        }
    }

    // 2. `MIG 3405` `TASK_KERNELMEMORY_INFO (7)` (`8` words = `32` B) & `TASK_POWER_INFO_V2 (21)` (`12` words = `48` B):
    let mut km_args = [0u8; 8];
    km_args[0..4].copy_from_slice(&TASK_KERNELMEMORY_INFO.to_le_bytes());
    km_args[4..8].copy_from_slice(&(TASK_KERNELMEMORY_INFO_COUNT as u32).to_le_bytes());
    let rep_km = srv.handle_request_packet(
        &top_proc.task,
        &build_mig_req(MIG_TASK_INFO, top_port, reply, &km_args),
    );
    assert_eq!((rd_i32(&rep_km, 32), rd_u32(&rep_km, 36)), (0, 8));
    let (palloc, pfree, salloc, sfree) = (
        rd_u64(&rep_km, 40),
        rd_u64(&rep_km, 48),
        rd_u64(&rep_km, 56),
        rd_u64(&rep_km, 64),
    );
    assert!(palloc > pfree && salloc > sfree);

    let mut pw_args = [0u8; 8];
    pw_args[0..4].copy_from_slice(&TASK_POWER_INFO_V2.to_le_bytes());
    pw_args[4..8].copy_from_slice(&(TASK_POWER_INFO_V2_COUNT as u32).to_le_bytes());
    let rep_pw = srv.handle_request_packet(
        &top_proc.task,
        &build_mig_req(MIG_TASK_INFO, top_port, reply, &pw_args),
    );
    assert_eq!((rd_i32(&rep_pw, 32), rd_u32(&rep_pw, 36)), (0, 12));
    assert!(rd_u64(&rep_pw, 40) > 0);
}
