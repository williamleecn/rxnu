#![forbid(unsafe_code)]

//! Phase LVII (`M282b`, `v56.0.0` GA — macOS 26.7.3 Tahoe Parity) — Externalized Unit &
//! Integration Test Suite covering:
//! 1. `MIG 3405` `TASK_VM_INFO (22)` / `TASK_VM_INFO_PURGEABLE (23)` `#pragma pack(4)` offsets
//!    (`phys_footprint` at `+120` / `w[30..31]`, `internal` at `+48` / `w[12..13]`, `external` at
//!    `+64` / `w[16..17]`, `PURG` at `+104` / `w[26..27]`, `CMPRS` at `+144` / `w[36..37]`),
//!    `TASK_KERNELMEMORY_INFO (7)` (`32` B), and `TASK_POWER_INFO_V2 (21)` (`48` B).
//! 2. `MIG 4800` / `4811` `VM_MAKE_TAG` `user_tag` extraction + VMA split preservation,
//!    `TaskVmSpace::count_resident_pages_in_range` (`O(resident)` on sparse `512 MiB` `MALLOC_NANO`),
//!    `MIG 4815` (`user_tag` at `w[5]`, `real_resident_pages` at `w[6]`, `ref_count=1` at `w[10]`,
//!    `share_mode << 24` at `w[11]`/`+47`, non-zero `obj_id` at `w[14]` & `w[17..18]`), and
//!    `MIG 4816` (`BASIC_INFO_64=9`/`BASIC_INFO=10` `9`w, `EXTENDED_INFO=11` `8`w, `TOP_INFO=12` `5`w).
//! 3. `IODTNVRAM` EFI `8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder` (`[0x80, 0x00]`) and
//!    `8BE4DF61-93CA-11D2-AA0D-00E098032B8C:Boot0080` (`70`-byte UEFI `EFI_LOAD_OPTION`) seeding
//!    and `RXNV` load backfill for `/usr/sbin/bless`.

use std::sync::Arc;

use rio_kit::{IoRegistry, TaskCredentials};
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
use rxnu_bsd::nvram::{
    encode_rxnv_disk_block, get_kernel_nvram_data, import_persisted_nvram_image,
    register_iodtnvram_service,
};
use rxnu_bsd::nvram_consts::{
    DEFAULT_EFI_BOOT0080_LOAD_OPTION, DEFAULT_EFI_BOOT_DEVICE_DATA, DEFAULT_EFI_BOOT_ORDER,
    IONVRAM_DELETE_PROPERTY_KEY, NVRAM_EFI_BOOT0080_KEY, NVRAM_EFI_BOOT_ORDER_KEY,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mig_iokit::consts::{
    MIG_MACH_VM_ALLOCATE, MIG_MACH_VM_MAP, MIG_MACH_VM_PROTECT, MIG_MACH_VM_REGION,
    MIG_MACH_VM_REGION_RECURSE, MIG_TASK_INFO,
};
use rxnu_mig_iokit::vm_memory_entry_mig::{
    SM_EMPTY_MODE, SM_PRIVATE_MODE, SM_SHARED_MODE, VM_REGION_BASIC_INFO, VM_REGION_BASIC_INFO_64,
    VM_REGION_EXTENDED_INFO, VM_REGION_TOP_INFO,
};
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{OsValue, PropMap};

const MIG_MACH_MAKE_MEMORY_ENTRY_64_ID: i32 = 4817;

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

#[test]
fn test_phase57_mig_4800_4811_user_tag_sparse_resident_pages_and_4815_4816_share_mode() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let target = BsdProcess::spawn_new(5710, 501, RamFs::new(false), false);
    srv.register_task(&target.task);

    let (task_port, reply) = {
        let mut ipc = target.task.ipc.lock();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 5710,
                uid: 501,
            }))
            .unwrap();
        (tp, ipc.allocate_receive_port())
    };

    // 1. `MIG 4800` (`mach_vm_allocate`) with `VM_MAKE_TAG(VM_MEMORY_MALLOC_TINY = 7) | VM_FLAGS_ANYWHERE (1)`:
    let mut alloc_payload = Vec::new();
    alloc_payload.extend_from_slice(&0u64.to_le_bytes());
    alloc_payload.extend_from_slice(&(64 * 1024u64).to_le_bytes());
    alloc_payload.extend_from_slice(&((7u32 << 24) | 1u32).to_le_bytes());
    let rep_4800 = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_ALLOCATE, task_port, reply, &alloc_payload),
    );
    assert_eq!(rd_i32(&rep_4800, 32), 0);
    let tiny_va = rd_u64(&rep_4800, 36);
    target
        .task
        .vm
        .lock()
        .write_user_bytes(tiny_va + 0x2000, b"TINY_HEAP_CHUNK")
        .unwrap();

    // Split `tiny_va` via `MIG 4802` (`mach_vm_protect`) on its last 4 KiB guard page and verify `user_tag == 7` survives!
    let mut prot_payload = Vec::new();
    prot_payload.extend_from_slice(&(tiny_va + 60 * 1024).to_le_bytes());
    prot_payload.extend_from_slice(&4096u64.to_le_bytes());
    prot_payload.extend_from_slice(&0u32.to_le_bytes());
    prot_payload.extend_from_slice(&0u32.to_le_bytes()); // VM_PROT_NONE guard
    let rep_4802 = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_PROTECT, task_port, reply, &prot_payload),
    );
    assert_eq!(rd_i32(&rep_4802, 32), 0);
    assert_eq!(target.task.vm.lock().vma_user_tag(tiny_va), Some(7));
    assert_eq!(target.task.vm.lock().vma_user_tag(tiny_va + 60 * 1024), Some(7));

    // 2. `MIG 4811` (`mach_vm_map`) 512 MiB `MALLOC_NANO` (`tag = 11`) at `0x6000_0000_0000` with only 3 resident pages:
    let nano_hint: u64 = 0x0000_6000_0000_0000;
    let nano_size: usize = 512 * 1024 * 1024;
    let mut map_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: task_port,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_MAP,
    }
    .encode(&mut map_req);
    map_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: PortName::NULL,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut map_req);
    map_req.extend_from_slice(&NDR_RECORD_X86_64);
    map_req.extend_from_slice(&nano_hint.to_le_bytes());
    map_req.extend_from_slice(&(nano_size as u64).to_le_bytes());
    map_req.extend_from_slice(&0xFFFu64.to_le_bytes());
    map_req.extend_from_slice(&(11u32 << 24).to_le_bytes()); // fixed at 0x6000_0000_0000, VM_MEMORY_MALLOC_NANO = 11
    map_req.extend_from_slice(&0u64.to_le_bytes());
    map_req.extend_from_slice(&0u32.to_le_bytes());
    map_req.extend_from_slice(&3u32.to_le_bytes()); // VM_PROT_DEFAULT (RW)
    map_req.extend_from_slice(&7u32.to_le_bytes()); // VM_PROT_ALL
    finalize_mach_msg_size(&mut map_req);

    let rep_4811 = srv.handle_request_packet(&target.task, &map_req);
    assert_eq!(rd_i32(&rep_4811, 32), 0);
    let nano_va = rd_u64(&rep_4811, 36);
    assert_eq!(nano_va, nano_hint);
    {
        let mut vm = target.task.vm.lock();
        vm.write_user_bytes(nano_va, b"NANO_P0").unwrap();
        vm.write_user_bytes(nano_va + 0x0010_0000, b"NANO_P1").unwrap();
        vm.write_user_bytes(nano_va + 0x1FFF_F000, b"NANO_P2").unwrap();
        assert_eq!(vm.count_resident_pages_in_range(nano_va, nano_size), 3);
    }

    // 3. `MIG 4815` (`mach_vm_region_recurse`, `19` words = `76` B) on `nano_va` (`0x6000_0000_0000`):
    let mut rec_args = [0u8; 16];
    rec_args[0..8].copy_from_slice(&nano_va.to_le_bytes());
    rec_args[8..12].copy_from_slice(&1u32.to_le_bytes());
    rec_args[12..16].copy_from_slice(&19u32.to_le_bytes());
    let rep_4815 = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_REGION_RECURSE, task_port, reply, &rec_args),
    );
    assert_eq!(rd_i32(&rep_4815, 32), 0);
    assert_eq!(rd_u64(&rep_4815, 36), nano_va);
    assert_eq!(rd_u64(&rep_4815, 44), nano_size as u64);
    assert_eq!(rd_u32(&rep_4815, 56), 19);
    let rec_w = |idx: usize| -> u32 { rd_u32(&rep_4815, 60 + idx * 4) };
    assert_eq!(rec_w(0), 3); // RW
    assert_eq!(rec_w(1), 7); // max_prot
    assert_eq!(rec_w(5), 11, "words[5] (+20) must carry VM_MEMORY_MALLOC_NANO (11)");
    assert_eq!(rec_w(6), 3, "words[6] (+24) must report 3 real resident pages, not 131072");
    assert_eq!(rec_w(10), 1, "words[10] (+40) ref_count must be 1");
    assert_eq!(rec_w(11), SM_PRIVATE_MODE << 24, "words[11] (+47) must hold share_mode << 24");
    assert_eq!(rep_4815[60 + 47], SM_PRIVATE_MODE as u8);
    assert_eq!(rec_w(12), 0, "is_submap must be 0");
    assert_eq!(rec_w(13), 0, "words[13] (+52) is behavior (0), NOT share_mode");
    let obj_id = rec_w(14);
    assert_ne!(obj_id, 0, "4 GiB-aligned VMA must still have non-zero folded obj_id");
    assert_eq!(rd_u64(&rep_4815, 60 + 17 * 4), obj_id as u64);

    // Verify `PROT_NONE` guard page reports `SM_EMPTY (3)` at `+47`, `0` resident pages, and `user_tag == 7`:
    let mut guard_args = [0u8; 16];
    guard_args[0..8].copy_from_slice(&(tiny_va + 60 * 1024).to_le_bytes());
    guard_args[12..16].copy_from_slice(&19u32.to_le_bytes());
    let rep_guard = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_REGION_RECURSE, task_port, reply, &guard_args),
    );
    assert_eq!(rd_u32(&rep_guard, 60 + 5 * 4), 7);
    assert_eq!(rd_u32(&rep_guard, 60 + 6 * 4), 0);
    assert_eq!(rd_u32(&rep_guard, 60 + 11 * 4), SM_EMPTY_MODE << 24);

    // 4. `MIG 4816` (`mach_vm_region`):
    // (a) `VM_REGION_BASIC_INFO_64 (9)` & `VM_REGION_BASIC_INFO (10)` -> `9` words (`36` B):
    for basic_flv in [VM_REGION_BASIC_INFO_64, VM_REGION_BASIC_INFO] {
        let mut args = [0u8; 16];
        args[0..8].copy_from_slice(&nano_va.to_le_bytes());
        args[8..12].copy_from_slice(&basic_flv.to_le_bytes());
        args[12..16].copy_from_slice(&16u32.to_le_bytes());
        let rep = srv.handle_request_packet(
            &target.task,
            &build_mig_req(MIG_MACH_VM_REGION, task_port, reply, &args),
        );
        assert_eq!(rd_u32(&rep, 64), 9, "BASIC_INFO flavors 9 & 10 must return 9 words (36 B)");
        assert_eq!((rd_u32(&rep, 68), rd_u32(&rep, 72), rd_u32(&rep, 76), rd_u32(&rep, 80)), (3, 7, 1, 0));
    }

    // (b) `VM_REGION_EXTENDED_INFO (11)` -> `8` words (`32` B):
    let mut ext_args = [0u8; 16];
    ext_args[0..8].copy_from_slice(&nano_va.to_le_bytes());
    ext_args[8..12].copy_from_slice(&VM_REGION_EXTENDED_INFO.to_le_bytes());
    ext_args[12..16].copy_from_slice(&16u32.to_le_bytes());
    let rep_ext = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_REGION, task_port, reply, &ext_args),
    );
    assert_eq!(rd_u32(&rep_ext, 64), 8, "VM_REGION_EXTENDED_INFO (11) must return 8 words (32 B)");
    let ext_w = |idx: usize| -> u32 { rd_u32(&rep_ext, 68 + idx * 4) };
    assert_eq!(
        (ext_w(0), ext_w(1), ext_w(2), ext_w(3), ext_w(4), ext_w(5), ext_w(6), ext_w(7)),
        (3, 11, 3, 0, 0, 3, 1, SM_PRIVATE_MODE << 24)
    );
    assert_eq!(rep_ext[68 + 31], SM_PRIVATE_MODE as u8);

    // (c) `VM_REGION_TOP_INFO (12)` -> `5` words (`20` B) on private `MALLOC_NANO` vs shared `NamedMemoryEntry`:
    let mut top_args = [0u8; 16];
    top_args[0..8].copy_from_slice(&nano_va.to_le_bytes());
    top_args[8..12].copy_from_slice(&VM_REGION_TOP_INFO.to_le_bytes());
    top_args[12..16].copy_from_slice(&16u32.to_le_bytes());
    let rep_top = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_REGION, task_port, reply, &top_args),
    );
    assert_eq!(rd_u32(&rep_top, 64), 5);
    assert_eq!(
        (rd_u32(&rep_top, 68), rd_u32(&rep_top, 72), rd_u32(&rep_top, 76), rd_u32(&rep_top, 80), rd_u32(&rep_top, 84)),
        (obj_id, 1, 3, 0, SM_PRIVATE_MODE)
    );

    // Create a 2-page shared `NamedMemoryEntry` via `MIG 4817` (`MAP_MEM_NAMED_CREATE | VM_PROT_DEFAULT`)
    // and map it shared (`copy = 0`, `VM_MAKE_TAG(240)`) via `MIG 4811`:
    let mut mk_payload = Vec::new();
    mk_payload.extend_from_slice(&8192u64.to_le_bytes());
    mk_payload.extend_from_slice(&0u64.to_le_bytes());
    mk_payload.extend_from_slice(&0x0002_0003u32.to_le_bytes());
    let rep_4817 = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_MAKE_MEMORY_ENTRY_64_ID, task_port, reply, &mk_payload),
    );
    let mem_port = PortName(rd_u32(&rep_4817, 28));
    assert_ne!(mem_port, PortName::NULL);

    let mut sh_map_req = Vec::new();
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: task_port,
        msgh_local_port: reply,
        msgh_voucher_port: 0,
        msgh_id: MIG_MACH_VM_MAP,
    }
    .encode(&mut sh_map_req);
    sh_map_req.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: mem_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut sh_map_req);
    sh_map_req.extend_from_slice(&NDR_RECORD_X86_64);
    sh_map_req.extend_from_slice(&0u64.to_le_bytes());
    sh_map_req.extend_from_slice(&8192u64.to_le_bytes());
    sh_map_req.extend_from_slice(&0xFFFu64.to_le_bytes());
    sh_map_req.extend_from_slice(&((240u32 << 24) | 1u32).to_le_bytes()); // VM_FLAGS_ANYWHERE | VM_MAKE_TAG(240)
    sh_map_req.extend_from_slice(&0u64.to_le_bytes());
    sh_map_req.extend_from_slice(&0u32.to_le_bytes()); // copy = FALSE
    sh_map_req.extend_from_slice(&3u32.to_le_bytes());
    sh_map_req.extend_from_slice(&7u32.to_le_bytes());
    finalize_mach_msg_size(&mut sh_map_req);

    let rep_sh_map = srv.handle_request_packet(&target.task, &sh_map_req);
    assert_eq!(rd_i32(&rep_sh_map, 32), 0);
    let shared_va = rd_u64(&rep_sh_map, 36);

    let mut sh_top_args = [0u8; 16];
    sh_top_args[0..8].copy_from_slice(&shared_va.to_le_bytes());
    sh_top_args[8..12].copy_from_slice(&VM_REGION_TOP_INFO.to_le_bytes());
    sh_top_args[12..16].copy_from_slice(&5u32.to_le_bytes());
    let rep_sh_top = srv.handle_request_packet(
        &target.task,
        &build_mig_req(MIG_MACH_VM_REGION, task_port, reply, &sh_top_args),
    );
    assert_eq!(
        (rd_u32(&rep_sh_top, 76), rd_u32(&rep_sh_top, 80), rd_u32(&rep_sh_top, 84)),
        (0, 2, SM_SHARED_MODE)
    );
    assert_eq!(target.task.vm.lock().vma_user_tag(shared_va), Some(240));
}

#[test]
fn test_phase57_nvram_efi_boot_order_boot0080_seed_and_rxnv_backfill_for_bless() {
    assert_eq!(DEFAULT_EFI_BOOT_ORDER, [0x80, 0x00]);
    assert_eq!(DEFAULT_EFI_BOOT0080_LOAD_OPTION.len(), 70);
    // Attributes = 0x0000_0001u32 LE, FilePathListLength = 0x002eu16 (46) LE:
    assert_eq!(rd_u32(&DEFAULT_EFI_BOOT0080_LOAD_OPTION, 0), 0x0000_0001);
    assert_eq!(
        u16::from_le_bytes([
            DEFAULT_EFI_BOOT0080_LOAD_OPTION[4],
            DEFAULT_EFI_BOOT0080_LOAD_OPTION[5]
        ]),
        46
    );
    // UTF-16LE "Mac OS X\0" (18 B at 6..24):
    let utf16_units: Vec<u16> = DEFAULT_EFI_BOOT0080_LOAD_OPTION[6..24]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(utf16_units.last().copied(), Some(0));
    let desc = String::from_utf16(&utf16_units[..utf16_units.len() - 1]).unwrap();
    assert_eq!(desc, "Mac OS X");
    // Trailing 46-byte HardDrive device path matches `DEFAULT_EFI_BOOT_DEVICE_DATA`:
    assert_eq!(&DEFAULT_EFI_BOOT0080_LOAD_OPTION[24..70], &DEFAULT_EFI_BOOT_DEVICE_DATA[..]);

    // 1. Cold boot seeding via `register_iodtnvram_service(&reg, None)`:
    let reg = IoRegistry::new();
    let nvram_node = register_iodtnvram_service(&reg, None);
    assert_eq!(
        nvram_node.lookup_service_property(NVRAM_EFI_BOOT_ORDER_KEY),
        Some(OsValue::Data(vec![0x80, 0x00]))
    );
    assert_eq!(
        nvram_node.lookup_service_property("8be4df61-93ca-11d2-aa0d-00e098032b8c:Boot0080"),
        Some(OsValue::Data(DEFAULT_EFI_BOOT0080_LOAD_OPTION.to_vec()))
    );

    // 2. Delete both keys as root and verify `import_persisted_nvram_image` from an older `RXNV`
    //    snapshot (missing `BootOrder` and `Boot0080`) backfills both automatically!
    let root_creds = TaskCredentials {
        pid: 1,
        uid: 0,
        is_root: true,
    };
    for key in [NVRAM_EFI_BOOT_ORDER_KEY, NVRAM_EFI_BOOT0080_KEY] {
        let mut del = PropMap::new();
        del.insert(IONVRAM_DELETE_PROPERTY_KEY, OsValue::string(key));
        nvram_node
            .set_properties(&root_creds, &del.into_os_value())
            .unwrap();
    }
    assert!(get_kernel_nvram_data(NVRAM_EFI_BOOT_ORDER_KEY).is_none());
    assert!(get_kernel_nvram_data(NVRAM_EFI_BOOT0080_KEY).is_none());

    let mut legacy_map = PropMap::new();
    legacy_map.insert("boot-args", OsValue::string("dyld_flags=0x00000008 -v"));
    let (legacy_rxnv, _) = encode_rxnv_disk_block(&legacy_map);
    assert_eq!(import_persisted_nvram_image(&legacy_rxnv), Ok(1));

    assert_eq!(
        get_kernel_nvram_data(NVRAM_EFI_BOOT_ORDER_KEY).as_deref(),
        Some(&DEFAULT_EFI_BOOT_ORDER[..])
    );
    assert_eq!(
        get_kernel_nvram_data(NVRAM_EFI_BOOT0080_KEY).as_deref(),
        Some(&DEFAULT_EFI_BOOT0080_LOAD_OPTION[..])
    );
}
