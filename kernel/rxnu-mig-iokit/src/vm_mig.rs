#![forbid(unsafe_code)]

//! Darwin `mach_vm` (`4800..4821`) MIG KernelServer Handlers:
//! - `4800`: `mach_vm_allocate` (`VM_MAKE_TAG` `user_tag` extraction)
//! - `4801`: `mach_vm_deallocate`
//! - `4802`: `mach_vm_protect` (`MAP_JIT` `W+X`-aware via `TaskVmSpace::mprotect_region_raw`)
//! - `4811`: `mach_vm_map` (`VM_MAKE_TAG` `user_tag` + `VM_PROT_IS_MASK`-aware zero-copy `NamedEntryBacking::SharedPages` + `align_mask` + `VM_FLAGS_RETURN_DATA_ADDR` / `4K`)
//! - `4813` / `4821`: `mach_vm_remap` / `mach_vm_remap_new` (deadlock-safe two-phase zero-copy physical page sharing)
//!
//! `mach_vm_read` / `mach_vm_copy` / `mach_vm_read_overwrite` / `mach_vm_page_*query` (`4804`/`4807`/`4808`/`4814`/`4820`)
//! live in `crate::vm_read_query_mig`; `mach_vm_region*` (`4815`/`4816`), `mach_make_memory_entry*` (`203`/`215`/`4817`),
//! and `mach_memory_entry_*` (`4900..=4902`) live in `crate::vm_memory_entry_mig` and are re-exported here.

use super::*;
use rxnu_hal::arch::USER_CANONICAL_LIMIT;
use rxnu_hal::sync::IrqSpinLock;

pub use crate::vm_memory_entry_mig::*;

/// `xnu/osfmk/mach/vm_statistics.h`: return exact `mapped_page + (offset & 0xFFF)` data address.
pub const VM_FLAGS_RETURN_DATA_ADDR: i32 = 0x0010_0000;
/// `xnu/osfmk/mach/vm_statistics.h`: 4K data-address return flag (`0x0080_0000`).
pub const VM_FLAGS_RETURN_4K_DATA_ADDR: i32 = 0x0080_0000;
const VM_RETURN_DATA_ADDR_MASK: i32 = VM_FLAGS_RETURN_DATA_ADDR | VM_FLAGS_RETURN_4K_DATA_ADDR;
/// `xnu/osfmk/mach/vm_prot.h`: `VM_PROT_IS_MASK = 0x40`.
pub(crate) const VM_PROT_IS_MASK_FLAG: i32 = 0x40;

fn validate_shared_overwrite_precheck(
    uses_hw: bool,
    dst_page_va: u64,
    size_bytes: usize,
    file_offset: u64,
    phys_addrs: &[u64],
    sim_rw_pages: &Option<Arc<Vec<Arc<IrqSpinLock<[u8; 4096]>>>>>,
) -> Result<(), KernReturn> {
    if size_bytes == 0 || (file_offset & 0xFFFu64) != 0 {
        return Err(KernReturn::InvalidArgument);
    }
    let aligned_size =
        (size_bytes.checked_add(4095).ok_or(KernReturn::InvalidArgument)?) & !4095usize;
    if dst_page_va == 0
        || dst_page_va
            .checked_add(aligned_size as u64)
            .map_or(true, |end| end > USER_CANONICAL_LIMIT)
    {
        return Err(KernReturn::InvalidAddress);
    }
    let base_idx = (file_offset as usize) / 4096;
    let needed_pages = aligned_size / 4096;
    let avail_pages = if uses_hw {
        phys_addrs.len()
    } else {
        sim_rw_pages.as_ref().map_or(phys_addrs.len(), |v| v.len())
    };
    if base_idx.saturating_add(needed_pages) > avail_pages {
        return Err(KernReturn::InvalidArgument);
    }
    Ok(())
}

fn compute_remap_protections(
    src_prot: rxnu_mach::vm::VmProt,
    copy: bool,
    is_remap_new: bool,
    req_cur_raw: Option<i32>,
    req_max_raw: Option<i32>,
) -> Result<(rxnu_mach::vm::VmProt, u32), KernReturn> {
    let src_bits = src_prot.to_mach_prot() & 0x07;
    if !is_remap_new {
        let mut cur_bits = src_bits;
        if (cur_bits & 0x06) == 0x06 {
            cur_bits &= 0x03;
        }
        let cur_prot = rxnu_mach::vm::VmProt::from_mach_prot(cur_bits)?;
        let cur_out = cur_prot.to_mach_prot() as u32;
        let max_out = if copy {
            7u32
        } else {
            (src_bits as u32).max(cur_out)
        };
        return Ok((cur_prot, max_out));
    }

    let avail_max = if copy { 0x07 } else { src_bits };
    let m_raw = req_max_raw.unwrap_or(0);
    let m_low = m_raw & 0x07;
    let max_bits = if (m_raw & VM_PROT_IS_MASK_FLAG) != 0 {
        (if m_low == 0 { 0x07 } else { m_low }) & avail_max
    } else if m_low == 0 {
        avail_max
    } else {
        m_low & avail_max
    };

    let c_raw = req_cur_raw.unwrap_or(0);
    let c_low = c_raw & 0x07;
    let mut cur_bits = if (c_raw & VM_PROT_IS_MASK_FLAG) != 0 {
        (if c_low == 0 { 0x07 } else { c_low }) & src_bits & max_bits
    } else if c_low == 0 {
        src_bits & max_bits
    } else {
        if (c_low & !max_bits) != 0 {
            return Err(KernReturn::ProtectionFailure);
        }
        c_low
    };
    if (cur_bits & 0x06) == 0x06 {
        cur_bits &= 0x03;
    }
    let cur_prot = rxnu_mach::vm::VmProt::from_mach_prot(cur_bits)?;
    let cur_out = cur_prot.to_mach_prot() as u32;
    let max_out = if copy {
        if (m_raw & 0x47) == 0 {
            7u32
        } else {
            (max_bits as u32).max(cur_out)
        }
    } else if (m_raw & 0x47) == 0 {
        (src_bits as u32).max(cur_out)
    } else {
        (max_bits as u32).max(cur_out)
    };
    Ok((cur_prot, max_out))
}

impl IokitMigServer {
    fn resolve_remap_src_task(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        pname: PortName,
    ) -> Result<Arc<MachTaskContext>, KernReturn> {
        if pname.raw() == 0 {
            return Ok(Arc::clone(target));
        }
        let port_opt = caller.ipc.lock().lookup_receive_or_send(pname).ok();
        if let Some(p) = port_opt {
            match *p.kobject() {
                KernelObject::Task { pid, .. } => {
                    if pid == caller.pid {
                        return Ok(Arc::clone(caller));
                    }
                    if pid == target.pid {
                        return Ok(Arc::clone(target));
                    }
                    return self.lookup_task_by_pid(pid).ok_or(KernReturn::Failure);
                }
                KernelObject::IoMemoryEntry(_) => {
                    if let Some(found) = self.resolve_suspension_token_target(&p) {
                        return Ok(found);
                    }
                    return Err(KernReturn::InvalidArgument);
                }
                _ => return Err(KernReturn::InvalidArgument),
            }
        }
        if pname == req_hdr.msgh_remote_port {
            Ok(Arc::clone(target))
        } else {
            Err(KernReturn::Failure)
        }
    }

    pub(crate) fn srv_4800_mach_vm_allocate(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let raw_flags = r.read_u32()?;
        let flags = raw_flags as i32;
        let user_tag = ((raw_flags >> 24) & 0xff) as u8;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy_tagged(
            addr_in,
            anywhere,
            overwrite,
            size.max(4096),
            0xFFF,
            rxnu_mach::vm::VmProt::RW,
            user_tag,
        )?;
        Ok(Self::encode_single_u64_reply(req_hdr, out_va))
    }

    pub(crate) fn srv_4801_mach_vm_deallocate(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64()?;
        let size = r.read_u64()? as usize;
        if size > 0 {
            let page_va = addr & !0xFFFu64;
            let span = size.saturating_add((addr & 0xFFF) as usize);
            let _ = task.vm.lock().unmap_range(page_va, span);
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(crate) fn srv_4802_mach_vm_protect(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let _set_max = r.read_u32()?;
        let new_prot_raw = (r.read_u32()? as i32) & 0x07;
        if size > 0 {
            let start_page = addr & !0xFFFu64;
            let aligned_len = size.saturating_add((addr & 0xFFF) as usize);
            task.vm
                .lock()
                .mprotect_region_raw(start_page, aligned_len, new_prot_raw)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(crate) fn srv_4811_mach_vm_map(
        &self,
        task: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut obj_port = PortName::NULL;
        let start = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            if let Ok(pd) = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            ) {
                obj_port = pd.name;
            }
            MachMsgHeaderWire::SIZE + 4 + MachPortDescriptorWire::SIZE
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let mask = r.read_u64()?;
        let raw_flags = r.read_u32()?;
        let flags = raw_flags as i32;
        let user_tag = ((raw_flags >> 24) & 0xff) as u8;
        let offset = r.read_u64()?;
        let copy = r.read_u32()?;
        let cur_prot_raw = r.read_u32()? as i32;
        let max_prot_raw = r.read_u32().unwrap_or(7) as i32;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let ret_data_addr = (flags & VM_RETURN_DATA_ADDR_MASK) != 0;

        let named_entry = if obj_port.raw() != 0 {
            caller
                .ipc
                .lock()
                .lookup_receive_or_send(obj_port)
                .ok()
                .and_then(|p| match *p.kobject() {
                    KernelObject::NamedMemoryEntry(ref e) => Some(Arc::clone(e)),
                    _ => None,
                })
        } else {
            None
        };

        let out_va = if let Some(entry) = named_entry {
            let avail_prot = if copy != 0 { 0x07 } else { entry.protection & 0x07 };
            if (cur_prot_raw & VM_PROT_IS_MASK_FLAG) == 0
                && ((cur_prot_raw & 0x07) & !avail_prot) != 0
            {
                return Err(KernReturn::ProtectionFailure);
            }
            let max_req = if (max_prot_raw & 0x07) == 0 {
                0x07
            } else {
                max_prot_raw & 0x07
            };
            let eff_max = max_req & avail_prot;
            let cur_req = if (cur_prot_raw & VM_PROT_IS_MASK_FLAG) != 0 && (cur_prot_raw & 0x07) == 0
            {
                0x07
            } else {
                cur_prot_raw & 0x07
            };
            let mut eff_cur = cur_req & eff_max;
            if (eff_cur & 0x06) == 0x06 {
                eff_cur &= 0x03;
            }
            let prot = rxnu_mach::vm::VmProt::from_mach_prot(eff_cur)?;
            let eff_offset = offset.saturating_add(entry.data_offset as u64);
            let sub_off = eff_offset & 0xFFFu64;
            let file_off = eff_offset & !0xFFFu64;
            let base_len = if size == 0 {
                entry.byte_len.saturating_sub(eff_offset as usize)
            } else {
                size
            };
            let req_size = base_len.saturating_add(sub_off as usize).max(4096);
            match (&entry.backing, copy != 0) {
                (
                    rxnu_mach::NamedEntryBacking::SharedPages {
                        phys_addrs,
                        keep_alive_frames,
                        sim_rw_pages,
                    },
                    false,
                ) => {
                    let hint_va = addr_in & !0xFFFu64;
                    let mapped_va = {
                        let mut tvm = task.vm.lock();
                        if !anywhere && overwrite && hint_va != 0 {
                            validate_shared_overwrite_precheck(
                                tvm.uses_hardware_pmap(),
                                hint_va,
                                req_size,
                                file_off,
                                phys_addrs,
                                sim_rw_pages,
                            )?;
                            let _ = tvm.unmap_range(hint_va, req_size);
                        }
                        let va = tvm.map_shared_pages_aligned(
                            hint_va,
                            anywhere,
                            mask,
                            req_size,
                            prot,
                            file_off,
                            Arc::clone(phys_addrs),
                            keep_alive_frames.clone(),
                            sim_rw_pages.clone(),
                        )?;
                        if user_tag != 0 {
                            tvm.set_vma_user_tag(va, user_tag);
                        }
                        va
                    };
                    if ret_data_addr {
                        mapped_va + sub_off
                    } else {
                        mapped_va
                    }
                }
                _ => {
                    let copy_off = file_off as usize;
                    let slice = entry.read_copy_slice(copy_off, req_size);
                    let mut tvm = task.vm.lock();
                    let va = tvm.map_mach_vm_anonymous_lazy_tagged(
                        addr_in & !0xFFFu64,
                        anywhere,
                        overwrite,
                        req_size,
                        mask,
                        rxnu_mach::vm::VmProt::RW,
                        user_tag,
                    )?;
                    if !slice.is_empty() {
                        let _ = tvm.write_user_bytes(va, &slice);
                    }
                    if prot != rxnu_mach::vm::VmProt::RW {
                        let _ = tvm.mprotect_region(va, req_size, prot);
                    }
                    if ret_data_addr {
                        va + sub_off
                    } else {
                        va
                    }
                }
            }
        } else {
            let prot = rxnu_mach::vm::VmProt::from_mach_prot(cur_prot_raw & 0x07)?;
            task.vm.lock().map_mach_vm_anonymous_lazy_tagged(
                addr_in,
                anywhere,
                overwrite,
                size.max(4096),
                mask,
                prot,
                user_tag,
            )?
        };
        Ok(Self::encode_single_u64_reply(req_hdr, out_va))
    }

    pub(crate) fn srv_4813_mach_vm_remap(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let is_remap_new = req_hdr.msgh_id == 4821;
        let mut src_task = Arc::clone(target);
        let start = if req_hdr.is_complex() {
            if body.len() < MachMsgHeaderWire::SIZE + 16 {
                return Err(KernReturn::MigBadArguments);
            }
            let desc_cnt = u32::from_le_bytes(
                body[MachMsgHeaderWire::SIZE..MachMsgHeaderWire::SIZE + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            if desc_cnt == 0 {
                return Err(KernReturn::MigTypeError);
            }
            let desc_bytes = desc_cnt
                .checked_mul(MachPortDescriptorWire::SIZE)
                .ok_or(KernReturn::MigBadArguments)?;
            let post_desc = MachMsgHeaderWire::SIZE + 4 + desc_bytes;
            if body.len() < post_desc {
                return Err(KernReturn::MigBadArguments);
            }
            let pd = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            )?;
            src_task = self.resolve_remap_src_task(target, caller, req_hdr, pd.name)?;
            post_desc
        } else {
            MachMsgHeaderWire::SIZE
        };

        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let target_addr_in = r.read_u64()?;
        let size_u64 = r.read_u64()?;
        let mask = r.read_u64()?;
        let raw_flags = r.read_u32()?;
        let flags = raw_flags as i32;
        let remap_tag = ((raw_flags >> 24) & 0xff) as u8;

        if !req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 36 {
            let tail = &body[MachMsgHeaderWire::SIZE + 36..];
            let force_inline =
                (!is_remap_new && tail.len() >= 20) || (is_remap_new && tail.len() >= 28);
            let looks_inline = if !force_inline && tail.len() >= 16 {
                let cand = PortName(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
                let copy_after =
                    u32::from_le_bytes([tail[12], tail[13], tail[14], tail[15]]);
                cand.slot_index().is_some()
                    && copy_after <= 1
                    && caller.ipc.lock().lookup_receive_or_send(cand).is_ok()
            } else {
                false
            };
            if force_inline || looks_inline {
                let inline_pn = PortName(r.read_u32()?);
                src_task = self.resolve_remap_src_task(target, caller, req_hdr, inline_pn)?;
            }
        }

        let src_addr = r.read_u64()?;
        let copy = r.read_u32()? != 0;
        let (req_cur_raw, req_max_raw) = if is_remap_new {
            if r.remaining() >= 12 {
                let c = r.read_u32()? as i32;
                let m = r.read_u32()? as i32;
                let _inherit = r.read_u32()?;
                (Some(c), Some(m))
            } else if r.remaining() == 8 {
                let c = r.read_u32()? as i32;
                let second = r.read_u32()? as i32;
                let m_opt = if (second & 0x47) == 0x02 && (c & 0x01) != 0 {
                    None
                } else {
                    Some(second)
                };
                (Some(c), m_opt)
            } else if r.remaining() >= 4 {
                (Some(r.read_u32()? as i32), None)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        if size_u64 == 0 || size_u64 > (USER_CANONICAL_LIMIT / 2) {
            return Err(KernReturn::InvalidArgument);
        }
        let size = size_u64 as usize;
        let src_off = (src_addr & 0xFFF) as usize;
        let span = size.checked_add(src_off).ok_or(KernReturn::InvalidArgument)?;
        let src_page = src_addr & !0xFFFu64;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let dst_page_hint = if anywhere { 0 } else { target_addr_in & !0xFFFu64 };

        // Live shared-memory tables (`MallocStackLogging=lite` 4..32 MiB uniquing tables and
        // `DriverSharedPhys` / `NamedMemoryEntry` regions) pin/share physical pages directly when
        // `copy == false`, while huge sparse anonymous reservations (`MALLOC_NANO` 512 MiB,
        // `dyld_shared_cache` 544 MiB) use O(resident) sparse snapshots.
        const SPARSE_REMAP_SPAN_THRESHOLD: usize = 32 * 1024 * 1024;
        let src_already_shared = !copy && src_task.vm.lock().shared_region_info(src_page).is_some();
        let use_sparse_snapshot =
            copy || (!src_already_shared && span > SPARSE_REMAP_SPAN_THRESHOLD);

        let (out_page, cur_prot, max_prot_out) = if !use_sparse_snapshot {
            let export_res = {
                let mut svm = src_task.vm.lock();
                match svm.export_or_pin_shared_range(src_page, span, false) {
                    Ok(pinned) => Ok(Some(pinned)),
                    Err(KernReturn::ProtectionFailure) => {
                        let is_none_vma = svm
                            .query_vm_region(src_page)
                            .filter(|&(vs, vsz, pr)| {
                                src_page >= vs && src_page < vs.saturating_add(vsz) && pr.is_none()
                            })
                            .is_some();
                        if is_none_vma {
                            Ok(None)
                        } else {
                            Err(KernReturn::ProtectionFailure)
                        }
                    }
                    Err(e) => Err(e),
                }
            }?;

            if let Some((src_prot, phys_addrs, keep_alive, sim_rw)) = export_res {
                let (cur_prot, max_out) = compute_remap_protections(
                    src_prot,
                    false,
                    is_remap_new,
                    req_cur_raw,
                    req_max_raw,
                )?;
                let mapped_page = {
                    let mut tvm = target.vm.lock();
                    if !anywhere && overwrite && dst_page_hint != 0 {
                        validate_shared_overwrite_precheck(
                            tvm.uses_hardware_pmap(),
                            dst_page_hint,
                            span,
                            0,
                            &phys_addrs,
                            &sim_rw,
                        )?;
                        let _ = tvm.unmap_range(dst_page_hint, span);
                    }
                    let va = tvm.map_shared_pages_aligned(
                        dst_page_hint,
                        anywhere,
                        mask,
                        span,
                        cur_prot,
                        0,
                        phys_addrs,
                        keep_alive,
                        sim_rw,
                    )?;
                    if remap_tag != 0 {
                        tvm.set_vma_user_tag(va, remap_tag);
                    }
                    va
                };
                (mapped_page, cur_prot, max_out)
            } else {
                let (cur_prot, max_out) = compute_remap_protections(
                    rxnu_mach::vm::VmProt::NONE,
                    false,
                    is_remap_new,
                    req_cur_raw,
                    req_max_raw,
                )?;
                let mapped_page = target.vm.lock().map_mach_vm_anonymous_lazy_tagged(
                    dst_page_hint,
                    anywhere,
                    overwrite,
                    span,
                    mask,
                    cur_prot,
                    remap_tag,
                )?;
                (mapped_page, cur_prot, max_out)
            }
        } else {
            let (src_prot, snapshot) = src_task
                .vm
                .lock()
                .export_sparse_copy_snapshot(src_page, span)?;
            let (cur_prot, max_out) = compute_remap_protections(
                src_prot,
                copy,
                is_remap_new,
                req_cur_raw,
                req_max_raw,
            )?;
            let mapped_page = {
                let mut tvm = target.vm.lock();
                let va = tvm.import_sparse_copy_snapshot(
                    dst_page_hint,
                    anywhere,
                    overwrite,
                    mask,
                    cur_prot,
                    snapshot,
                )?;
                if remap_tag != 0 {
                    tvm.set_vma_user_tag(va, remap_tag);
                }
                va
            };
            (mapped_page, cur_prot, max_out)
        };

        let out_va = out_page + (src_off as u64);
        let mut out = Vec::with_capacity(52);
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
        out.extend_from_slice(&out_va.to_le_bytes());
        out.extend_from_slice(&(cur_prot.to_mach_prot() as u32).to_le_bytes());
        out.extend_from_slice(&max_prot_out.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
