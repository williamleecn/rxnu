#![forbid(unsafe_code)]

//! Phase LIV (`M268`, `v53.0.0`) — Darwin 25 Kernel Zone & Wired-Memory Introspection
//! (`MIG 227` `mach_memory_info`, `MIG 425` `kext_request`, `MIG 2836`/`2847` `io_catalog_send_data`,
//! and `MIG 2838`/`2852` `io_catalog_get_data`) powering unmodified Apple `/usr/bin/zprint`
//! and `IOKit.framework` `_OSKextCopyLoadedKextInfo` / `_IOCatalogueGetData`.

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;

pub const MIG_MACH_MEMORY_INFO: i32 = 227;
pub const MIG_HOST_KEXT_REQUEST: i32 = 425;
pub const MIG_IO_CATALOG_SEND_DATA: i32 = 2836;
pub const MIG_IO_CATALOG_GET_DATA: i32 = 2838;
pub const MIG_IO_CATALOG_SEND_DATA_LEGACY: i32 = 2847;
pub const MIG_IO_CATALOG_GET_DATA_LEGACY: i32 = 2852;

pub const MACH_ZONE_NAME_BYTES: usize = 80;
pub const MACH_ZONE_INFO_BYTES: usize = 64;
pub const MACH_MEMORY_INFO_BYTES: usize = 176;

pub const MIG_227_REPLY_BYTES: usize = 96;
pub const MIG_425_REPLY_BYTES: usize = 80;
pub const MIG_IO_CATALOG_SEND_REPLY_BYTES: usize = 40;
pub const MIG_IO_CATALOG_GET_REPLY_BYTES: usize = 56;

/// Empty `OSSerialize` XML dictionary (`43` bytes including NUL terminator) consumed by
/// `IOKit.framework` `_IOCFUnserialize` (`_OSKextCopyLoadedKextInfo` & `_IOCatalogueGetData`).
const EMPTY_OSSERIALIZE_XML_DICT_NUL: &[u8] = b"<plist version=\"1.0\"><dict></dict></plist>\0";

const VM_KERN_SITE_TAG: u64 = 0x0000_0000;
const VM_KERN_SITE_COUNTER: u64 = 0x0000_0003;
const VM_KERN_SITE_WIRED: u64 = 0x0000_0100;
const VM_KERN_SITE_NAMED: u64 = 0x0000_0400;

fn encode_zone_name_80(name: &str, dst: &mut Vec<u8>) {
    let mut rec = [0u8; MACH_ZONE_NAME_BYTES];
    let bytes = name.as_bytes();
    let take = bytes.len().min(MACH_ZONE_NAME_BYTES - 1);
    rec[..take].copy_from_slice(&bytes[..take]);
    dst.extend_from_slice(&rec);
}

fn encode_zone_info_64(
    count: u64,
    elem_size: u64,
    alloc_size: u64,
    max_size: u64,
    sum_extra: u64,
    collectable: bool,
    dst: &mut Vec<u8>,
) -> u64 {
    let elem_sz = elem_size.max(1);
    let alloc_sz = alloc_size.max(4096);
    let used_bytes = count.saturating_mul(elem_sz);
    let chunks = used_bytes.saturating_add(alloc_sz - 1) / alloc_sz;
    let cur_size = chunks.max(1).saturating_mul(alloc_sz);
    let max_sz = max_size.max(cur_size);
    let sum_size = count.saturating_add(sum_extra);
    // Bit 0 (`& 1`) is the `COLLECTABLE` boolean flag; bits `63..1` (`>> 1`) hold free collectable bytes.
    let collectable_word = u64::from(collectable);

    let mut rec = [0u8; MACH_ZONE_INFO_BYTES];
    rec[0..8].copy_from_slice(&count.to_le_bytes());
    rec[8..16].copy_from_slice(&cur_size.to_le_bytes());
    rec[16..24].copy_from_slice(&max_sz.to_le_bytes());
    rec[24..32].copy_from_slice(&elem_sz.to_le_bytes());
    rec[32..40].copy_from_slice(&alloc_sz.to_le_bytes());
    rec[40..48].copy_from_slice(&sum_size.to_le_bytes());
    rec[56..64].copy_from_slice(&collectable_word.to_le_bytes());
    dst.extend_from_slice(&rec);
    cur_size
}

fn encode_memory_info_176(
    flags: u64,
    site: u64,
    size: u64,
    tag: u16,
    name: Option<&str>,
    dst: &mut Vec<u8>,
) {
    let mut rec = [0u8; MACH_MEMORY_INFO_BYTES];
    rec[0..8].copy_from_slice(&flags.to_le_bytes());
    rec[8..16].copy_from_slice(&site.to_le_bytes());
    rec[16..24].copy_from_slice(&size.to_le_bytes());
    rec[56..64].copy_from_slice(&size.to_le_bytes());
    rec[64..66].copy_from_slice(&tag.to_le_bytes());
    if let Some(nm) = name {
        let nb = nm.as_bytes();
        let take = nb.len().min(79);
        rec[96..96 + take].copy_from_slice(&nb[..take]);
    }
    dst.extend_from_slice(&rec);
}

fn consume_optional_complex_ool_input(
    task: &MachTaskContext,
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) {
    if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 4 + MachOolDescriptor64Wire::SIZE {
        let dcnt = u32::from_le_bytes([body[24], body[25], body[26], body[27]]);
        if dcnt >= 1 && body[28 + 11] == 1 {
            if let Ok(ool) = MachOolDescriptor64Wire::decode(&body[28..44]) {
                if ool.address != 0 && ool.size > 0 {
                    let _ = task.vm.lock().acquire_ool_input(ool.address, ool.size as usize);
                }
            }
        }
    }
}

impl IokitMigServer {
    /// `MIG 227`: `mach_memory_info(host_priv, out names, out info, out memory_info)`
    /// (`libsystem_kernel.dylib` `_mach_memory_info @ 0x7ff80075644a`: exact `96`-byte complex 3-OOL reply).
    pub(crate) fn srv_227_mach_memory_info(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let is_task_port = caller
            .ipc
            .lock()
            .lookup_receive_or_send(req_hdr.msgh_remote_port)
            .ok()
            .is_some_and(|p| matches!(*p.kobject(), KernelObject::Task { .. }));
        if is_task_port {
            return Err(KernReturn::NotSupported);
        }

        let total_frames = (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288);
        let alloc_frames = (rxnu_hal::mm::allocated_frame_count() as u64).max(16_384);
        let (demand_faults, cow_faults, _pageins) = rxnu_mach::vm::global_vm_fault_stats();
        let (cached_raw, _hits, _misses) = rxnu_mach::vm::global_page_cache_stats();
        let cached_pages = cached_raw as u64;
        let live_tasks = {
            let g = self.tasks_by_pid.lock();
            (g.values().filter(|w| w.strong_count() > 0).count().max(1)) as u64
        };

        let mb64 = 64 * 1024 * 1024u64;
        let zones: [(&str, u64, u64, u64, u64, u64, bool); 8] = [
            ("kalloc.16", 512 + live_tasks * 16, 16, 4096, mb64, 1024 + demand_faults, true),
            ("kalloc.64", 384 + live_tasks * 12, 64, 4096, mb64, 768 + demand_faults, true),
            ("kalloc.256", 192 + live_tasks * 8, 256, 16384, mb64, 512 + cow_faults, true),
            ("kalloc.1024", 96 + live_tasks * 4, 1024, 16384, mb64, 256, true),
            ("ipc.ports", 128 + live_tasks * 24, 168, 16384, mb64, 512, true),
            ("ipc.vouchers", 32 + live_tasks * 4, 128, 4096, mb64 / 2, 128, true),
            ("vm.pages", (alloc_frames / 16).max(1024) + cached_pages.min(16_384), 64, 16384, mb64 * 4, demand_faults.max(256), false),
            ("vfs.vnodes", 256 + cached_pages.min(4096), 256, 16384, mb64, 512, true),
        ];

        let zone_cnt = zones.len() as u32;
        let mut names_raw = Vec::with_capacity(zones.len() * MACH_ZONE_NAME_BYTES);
        let mut info_raw = Vec::with_capacity(zones.len() * MACH_ZONE_INFO_BYTES);
        let mut total_zone_bytes = 0u64;
        for &(nm, cnt, esz, asz, msz, extra, coll) in &zones {
            encode_zone_name_80(nm, &mut names_raw);
            let cur = encode_zone_info_64(cnt, esz, asz, msz, extra, coll, &mut info_raw);
            total_zone_bytes = total_zone_bytes.saturating_add(cur);
        }

        let mem_cnt = 3u32;
        let mut mem_raw = Vec::with_capacity((mem_cnt as usize) * MACH_MEMORY_INFO_BYTES);
        let osfmk_wired = (alloc_frames / 4).max(1024).saturating_mul(4096);
        encode_memory_info_176(VM_KERN_SITE_TAG | VM_KERN_SITE_WIRED, 1, osfmk_wired, 1, None, &mut mem_raw);
        encode_memory_info_176(
            VM_KERN_SITE_TAG | VM_KERN_SITE_WIRED | VM_KERN_SITE_NAMED,
            7,
            total_zone_bytes,
            7,
            Some("VM_KERN_MEMORY_ZONE"),
            &mut mem_raw,
        );
        encode_memory_info_176(VM_KERN_SITE_COUNTER, 2, total_frames.saturating_mul(4096), 0, None, &mut mem_raw);

        let names_byte_len = names_raw.len() as u32;
        let info_byte_len = info_raw.len() as u32;
        let mem_byte_len = mem_raw.len() as u32;
        let (names_va, info_va, mem_va) = {
            let mut vm = caller.vm.lock();
            (
                vm.map_ool_copy_rw(Arc::new(names_raw))?,
                vm.map_ool_copy_rw(Arc::new(info_raw))?,
                vm.map_ool_copy_rw(Arc::new(mem_raw))?,
            )
        };

        let mut out = Vec::with_capacity(MIG_227_REPLY_BYTES);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&3u32.to_le_bytes());
        for (addr, byte_sz) in [
            (names_va, names_byte_len),
            (info_va, info_byte_len),
            (mem_va, mem_byte_len),
        ] {
            MachOolDescriptor64Wire {
                address: addr,
                deallocate: false,
                copy_options: MACH_MSG_VIRTUAL_COPY,
                size: byte_sz,
            }
            .encode(&mut out);
        }
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&zone_cnt.to_le_bytes());
        out.extend_from_slice(&zone_cnt.to_le_bytes());
        out.extend_from_slice(&mem_cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 425`: `kext_request` (`80`-byte complex 2-OOL reply invoked by `_OSKextCopyLoadedKextInfo`).
    pub(crate) fn srv_425_kext_request(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        consume_optional_complex_ool_input(caller, req_hdr, body);
        let resp_bytes = EMPTY_OSSERIALIZE_XML_DICT_NUL.to_vec();
        let resp_len = resp_bytes.len() as u32;
        let resp_va = caller.vm.lock().map_ool_copy_rw(Arc::new(resp_bytes))?;

        let mut out = Vec::with_capacity(MIG_425_REPLY_BYTES);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&2u32.to_le_bytes());
        MachOolDescriptor64Wire {
            address: resp_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: resp_len,
        }
        .encode(&mut out);
        MachOolDescriptor64Wire {
            address: 0,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: 0,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&resp_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 2836` (`_io_catalog_send_data @ 0x7ff8043499f6`) & `MIG 2847`: `40`-byte `[RetCode=0, result=0]`.
    pub(crate) fn srv_io_catalog_send_data(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        consume_optional_complex_ool_input(task, req_hdr, body);
        let mut out = Vec::with_capacity(MIG_IO_CATALOG_SEND_REPLY_BYTES);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 2838` (`_io_catalog_get_data @ 0x7ff804349ce5`) & `MIG 2852`: `56`-byte complex 1-OOL RW reply.
    pub(crate) fn srv_io_catalog_get_data(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let payload = EMPTY_OSSERIALIZE_XML_DICT_NUL.to_vec();
        let len = payload.len() as u32;
        let ool_va = task.vm.lock().map_ool_copy_rw(Arc::new(payload))?;
        Ok(registry_mig::encode_apple_ool_only_reply(req_hdr, ool_va, len))
    }
}
