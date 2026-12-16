//! Darwin `mach_vm` (`4800..4821`) and `memory_entry` (`4900..=4902`) MIG KernelServer Handlers:
//! - `4800`: `mach_vm_allocate`
//! - `4801`: `mach_vm_deallocate`
//! - `4802`: `mach_vm_protect` (`MAP_JIT` `W+X`-aware via `TaskVmSpace::mprotect_region_raw`)
//! - `4811`: `mach_vm_map` (`VM_PROT_IS_MASK`-aware zero-copy `NamedEntryBacking::SharedPages` + `align_mask` + `VM_FLAGS_RETURN_DATA_ADDR` / `4K`)
//! - `4813` / `4821`: `mach_vm_remap` / `mach_vm_remap_new` (deadlock-safe two-phase zero-copy physical page sharing)
//! - `4815`: `mach_vm_region_recurse`
//! - `4816`: `mach_vm_region`
//! - `203` / `215` / `4817`: `mach_make_memory_entry` / `mach_make_memory_entry_64` (zero-copy sub-range slicing)
//! - `4900..=4902`: `mach_memory_entry_{purgable_control, access_tracking, ownership}`

use super::*;
use rxnu_hal::arch::USER_CANONICAL_LIMIT;
use rxnu_hal::sync::IrqSpinLock;

/// `xnu/osfmk/mach/vm_statistics.h`: return exact `mapped_page + (offset & 0xFFF)` data address.
pub const VM_FLAGS_RETURN_DATA_ADDR: i32 = 0x0010_0000;
/// `xnu/osfmk/mach/vm_statistics.h`: 4K data-address return flag (`0x0080_0000`).
pub const VM_FLAGS_RETURN_4K_DATA_ADDR: i32 = 0x0080_0000;
const VM_RETURN_DATA_ADDR_MASK: i32 = VM_FLAGS_RETURN_DATA_ADDR | VM_FLAGS_RETURN_4K_DATA_ADDR;

/// `xnu/osfmk/mach/memory_object_types.h`: `MAP_MEM_VM_COPY = 0x0020_0000` (`0x0004_0000` is `MAP_MEM_PURGABLE`!).
pub const MAP_MEM_VM_COPY_MASK: i32 = 0x0020_0000;
/// `MAP_MEM_NAMED_CREATE` flags (`0x0002_0000` XNU / `0x0200_0000` dyld extension).
const MAP_MEM_NAMED_CREATE_MASK: i32 = 0x0002_0000 | 0x0200_0000;
/// `xnu/osfmk/mach/vm_prot.h`: `VM_PROT_IS_MASK = 0x40`.
const VM_PROT_IS_MASK_FLAG: i32 = 0x40;
/// `xnu/osfmk/mach/vm_purgable.h`: `VM_PURGABLE_NONVOLATILE = 0`.
pub const VM_PURGABLE_NONVOLATILE: u32 = 0;

/// `xnu/osfmk/mach/memory_entry.defs` routine IDs (`4900..=4902`).
pub const MIG_MEMORY_ENTRY_PURGABLE_CONTROL: i32 = 4900;
pub const MIG_MEMORY_ENTRY_ACCESS_TRACKING: i32 = 4901;
pub const MIG_MEMORY_ENTRY_OWNERSHIP: i32 = 4902;

fn validate_memory_entry_or_task_port(
    caller: &MachTaskContext,
    remote_port: PortName,
) -> Result<(), KernReturn> {
    if remote_port == PortName::NULL {
        return Ok(());
    }
    if let Ok(port) = caller.ipc.lock().lookup_receive_or_send(remote_port) {
        if matches!(
            *port.kobject(),
            KernelObject::NamedMemoryEntry(_)
                | KernelObject::IoMemoryEntry(_)
                | KernelObject::Task { .. }
                | KernelObject::Host
                | KernelObject::None
        ) {
            return Ok(());
        }
        return Err(KernReturn::InvalidRight);
    }
    if remote_port.slot_index().is_none() {
        return Ok(());
    }
    Err(KernReturn::InvalidRight)
}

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
    let aligned_size = (size_bytes.checked_add(4095).ok_or(KernReturn::InvalidArgument)?) & !4095usize;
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
        if !copy && (m_low & !avail_max) != 0 {
            return Err(KernReturn::ProtectionFailure);
        }
        m_low & avail_max
    };

    let c_raw = req_cur_raw.unwrap_or(0);
    let c_low = c_raw & 0x07;
    let mut cur_bits = if (c_raw & VM_PROT_IS_MASK_FLAG) != 0 {
        c_low & src_bits & max_bits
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
        let flags = r.read_u32()? as i32;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy(
            addr_in,
            anywhere,
            overwrite,
            size.max(4096),
            0xFFF,
            rxnu_mach::vm::VmProt::RW,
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
        let flags = r.read_u32()? as i32;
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
            let max_req = if (max_prot_raw & 0x07) == 0 { 0x07 } else { max_prot_raw & 0x07 };
            let eff_max = max_req & avail_prot;
            let cur_req = if (cur_prot_raw & VM_PROT_IS_MASK_FLAG) != 0 && (cur_prot_raw & 0x07) == 0 {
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
                        tvm.map_shared_pages_aligned(
                            hint_va,
                            anywhere,
                            mask,
                            req_size,
                            prot,
                            file_off,
                            Arc::clone(phys_addrs),
                            keep_alive_frames.clone(),
                            sim_rw_pages.clone(),
                        )?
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
                    let va = tvm.map_mach_vm_anonymous_lazy(
                        addr_in & !0xFFFu64,
                        anywhere,
                        overwrite,
                        req_size,
                        mask,
                        rxnu_mach::vm::VmProt::RW,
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
            task.vm.lock().map_mach_vm_anonymous_lazy(
                addr_in,
                anywhere,
                overwrite,
                size.max(4096),
                mask,
                prot,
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
        let mut src_task = Arc::clone(target);
        let start = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            if let Ok(pd) = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            ) {
                if pd.name.raw() != 0 {
                    if let Ok(p) = caller.ipc.lock().lookup_receive_or_send(pd.name) {
                        if let KernelObject::Task { pid, .. } = *p.kobject() {
                            if pid == caller.pid {
                                src_task = Arc::clone(caller);
                            } else if pid == target.pid {
                                src_task = Arc::clone(target);
                            } else if let Some(t) =
                                self.tasks_by_pid.lock().get(&pid).and_then(|w| w.upgrade())
                            {
                                src_task = t;
                            }
                        }
                    }
                }
            }
            MachMsgHeaderWire::SIZE + 16
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let target_addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let mask = r.read_u64()?;
        let flags = r.read_u32()? as i32;
        let src_addr = r.read_u64()?;
        let copy = r.read_u32()? != 0;
        let is_remap_new = req_hdr.msgh_id == 4821;
        let (req_cur_raw, req_max_raw) = if is_remap_new {
            (
                r.read_u32().ok().map(|v| v as i32),
                r.read_u32().ok().map(|v| v as i32),
            )
        } else {
            (None, None)
        };
        if size == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let src_off = (src_addr & 0xFFF) as usize;
        let span = size.saturating_add(src_off);
        let src_page = src_addr & !0xFFFu64;
        let dst_page_hint = target_addr_in & !0xFFFu64;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;

        let (out_page, cur_prot, max_prot_out) = if !copy {
            // Step A: export/pin live physical pages from `src_task` and drop `src_task.vm` lock
            // before locking `target.vm` (preventing self-deadlock when `Arc::ptr_eq(target, &src_task)`).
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
                    tvm.map_shared_pages_aligned(
                        dst_page_hint,
                        anywhere,
                        mask,
                        span,
                        cur_prot,
                        0,
                        phys_addrs,
                        keep_alive,
                        sim_rw,
                    )?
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
                let mapped_page = target.vm.lock().map_mach_vm_anonymous_lazy(
                    dst_page_hint,
                    anywhere,
                    overwrite,
                    span,
                    mask,
                    cur_prot,
                )?;
                (mapped_page, cur_prot, max_out)
            }
        } else {
            let (src_prot, copied) = {
                let mut svm = src_task.vm.lock();
                let p = svm
                    .query_vm_region(src_page)
                    .filter(|&(vma_s, vma_sz, _)| {
                        src_page >= vma_s && src_page < vma_s.saturating_add(vma_sz)
                    })
                    .map(|(_, _, pr)| pr)
                    .ok_or(KernReturn::InvalidAddress)?;
                let bytes = svm.read_user_bytes(src_page, span).unwrap_or_default();
                (p, bytes)
            };
            let (cur_prot, max_out) = compute_remap_protections(
                src_prot,
                true,
                is_remap_new,
                req_cur_raw,
                req_max_raw,
            )?;
            let mapped_page = {
                let mut tvm = target.vm.lock();
                let va = tvm.map_mach_vm_anonymous_lazy(
                    dst_page_hint,
                    anywhere,
                    overwrite,
                    span,
                    mask,
                    rxnu_mach::vm::VmProt::RW,
                )?;
                if !copied.is_empty() {
                    let _ = tvm.write_user_bytes(va, &copied);
                }
                if cur_prot != rxnu_mach::vm::VmProt::RW {
                    let _ = tvm.mprotect_region(va, span, cur_prot);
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

    pub(crate) fn srv_4817_mach_make_memory_entry(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut parent_port = PortName::NULL;
        let start = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            if let Ok(pd) = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            ) {
                parent_port = pd.name;
            }
            MachMsgHeaderWire::SIZE + 16
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let (req_size, offset_va, permission) = if req_hdr.msgh_id == 203 {
            let _internal = r.read_u32()?;
            let sz = r.read_u32()? as usize;
            let perm = r.read_u32()? as i32;
            (sz, 0u64, perm | 0x0002_0000)
        } else if req_hdr.msgh_id == 215 {
            let _internal = r.read_u32()?;
            let sz = r.read_u64()? as usize;
            let perm = r.read_u32()? as i32;
            (sz, 0u64, perm | 0x0002_0000)
        } else {
            let sz = r.read_u64()? as usize;
            let off = r.read_u64()?;
            let perm = r.read_u32()? as i32;
            (sz, off, perm)
        };

        let parent_entry_opt = if parent_port != PortName::NULL {
            caller
                .ipc
                .lock()
                .lookup_receive_or_send(parent_port)
                .ok()
                .and_then(|p| match *p.kobject() {
                    KernelObject::NamedMemoryEntry(ref pe) => Some(Arc::clone(pe)),
                    _ => None,
                })
        } else {
            None
        };

        if parent_port != PortName::NULL
            && parent_entry_opt.is_none()
            && offset_va == 0
            && (permission & MAP_MEM_NAMED_CREATE_MASK) == 0
        {
            return Err(KernReturn::InvalidRight);
        }

        let (entry, out_size) = if let Some(pe) = parent_entry_opt {
            let off_usize = usize::try_from(offset_va).map_err(|_| KernReturn::InvalidArgument)?;
            let pe_prot = pe.protection & 0x07;
            let req_prot = permission & 0x07;
            if (permission & VM_PROT_IS_MASK_FLAG) == 0 && (req_prot & !pe_prot) != 0 {
                return Err(KernReturn::ProtectionFailure);
            }
            let prot_bits = if (permission & VM_PROT_IS_MASK_FLAG) != 0 {
                req_prot & pe_prot
            } else if req_prot != 0 {
                req_prot
            } else {
                pe_prot
            };
            let total_off = (pe.data_offset as usize).saturating_add(off_usize);
            if (permission & MAP_MEM_VM_COPY_MASK) == 0 {
                if let rxnu_mach::NamedEntryBacking::SharedPages {
                    ref phys_addrs,
                    ref keep_alive_frames,
                    ref sim_rw_pages,
                } = pe.backing
                {
                    if total_off >= pe.byte_len {
                        return Err(KernReturn::InvalidArgument);
                    }
                    let eff_bytes = if req_size == 0 {
                        pe.byte_len - total_off
                    } else {
                        req_size.min(pe.byte_len - total_off)
                    };
                    if eff_bytes == 0 {
                        return Err(KernReturn::InvalidArgument);
                    }
                    let start_idx = total_off / 4096;
                    let sub_doff = total_off & 0xFFF;
                    let page_cnt = (eff_bytes + sub_doff).div_ceil(4096).max(1);
                    let total_pages = if !phys_addrs.is_empty() {
                        phys_addrs.len()
                    } else {
                        sim_rw_pages.as_ref().map_or(0, |v| v.len())
                    };
                    if start_idx >= total_pages {
                        return Err(KernReturn::InvalidArgument);
                    }
                    let end_idx = (start_idx + page_cnt).min(total_pages);
                    let sliced_phys = if phys_addrs.is_empty() {
                        Vec::new()
                    } else {
                        phys_addrs[start_idx..end_idx.min(phys_addrs.len())].to_vec()
                    };
                    let sliced_sim = sim_rw_pages.as_ref().map(|sv| {
                        Arc::new(sv[start_idx..end_idx.min(sv.len())].to_vec())
                    });
                    let actual_len = (end_idx - start_idx) * 4096;
                    let e = Arc::new(rxnu_mach::MachNamedMemoryEntry {
                        byte_len: actual_len,
                        protection: prot_bits,
                        data_offset: sub_doff as u16,
                        backing: rxnu_mach::NamedEntryBacking::SharedPages {
                            phys_addrs: Arc::new(sliced_phys),
                            keep_alive_frames: keep_alive_frames.clone(),
                            sim_rw_pages: sliced_sim,
                        },
                    });
                    (e, actual_len as u64)
                } else {
                    let sub = pe.read_copy_slice(total_off, req_size);
                    let len = sub.len();
                    let e = Arc::new(rxnu_mach::MachNamedMemoryEntry {
                        byte_len: len,
                        protection: prot_bits,
                        data_offset: 0,
                        backing: rxnu_mach::NamedEntryBacking::CopyBytes(Arc::new(sub)),
                    });
                    (e, len as u64)
                }
            } else {
                let sub = pe.read_copy_slice(total_off, req_size);
                let len = sub.len();
                let e = Arc::new(rxnu_mach::MachNamedMemoryEntry {
                    byte_len: len,
                    protection: prot_bits,
                    data_offset: 0,
                    backing: rxnu_mach::NamedEntryBacking::CopyBytes(Arc::new(sub)),
                });
                (e, len as u64)
            }
        } else {
            target
                .vm
                .lock()
                .create_mach_named_memory_entry(req_size, offset_va, permission)?
        };

        let port_name = caller
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::NamedMemoryEntry(entry)))?;
        if req_hdr.msgh_id == 203 || req_hdr.msgh_id == 215 {
            return Ok(Self::encode_single_port_complex_reply(req_hdr, port_name, None));
        }
        let mut out = Vec::with_capacity(56);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: port_name,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(crate) fn srv_4815_mach_vm_region_recurse(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let query_addr = r.read_u64()?;
        let _depth = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(19);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
        let pages = ((vma_sz / 4096).max(1)).min(u32::MAX as u64) as u32;
        let mut words = alloc::vec![0u32; req_cnt];
        if !words.is_empty() {
            words[0] = vma_prot.to_mach_prot() as u32;
        }
        if words.len() > 1 {
            words[1] = 7; // max_protection
        }
        if words.len() > 2 {
            words[2] = 1; // VM_INHERIT_COPY
        }
        if words.len() > 6 {
            words[6] = pages; // pages_resident
        }
        if words.len() > 13 {
            words[13] = 2; // share_mode = SM_PRIVATE (2) at byte +52, is_submap = 0 at byte +53
        }
        let mut out = Vec::with_capacity(60 + words.len() * 4);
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
        out.extend_from_slice(&vma_start.to_le_bytes());
        out.extend_from_slice(&vma_sz.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // nesting_depth = 0
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(crate) fn srv_4816_mach_vm_region(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let query_addr = r.read_u64()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(16);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
        let pages = ((vma_sz / 4096).max(1)).min(u32::MAX as u64) as u32;
        let out_cnt = match flavor {
            12 => req_cnt.min(5),
            10 | 11 | 13 => req_cnt.min(11),
            _ => req_cnt.min(10),
        };
        let mut words = alloc::vec![0u32; out_cnt];
        match flavor {
            12 => {
                if !words.is_empty() {
                    words[0] = ((vma_start >> 12) as u32).max(1);
                }
                if words.len() > 1 {
                    words[1] = 1;
                }
                if words.len() > 2 {
                    words[2] = pages;
                }
                if words.len() > 3 {
                    words[3] = 0;
                }
                if words.len() > 4 {
                    words[4] = 2; // SM_PRIVATE = 2
                }
            }
            10 | 11 | 13 => {
                if !words.is_empty() {
                    words[0] = vma_prot.to_mach_prot() as u32;
                }
                if words.len() > 1 {
                    words[1] = 0;
                }
                if words.len() > 2 {
                    words[2] = pages;
                }
                if words.len() > 7 {
                    words[7] = 2; // SM_PRIVATE = 2
                }
                if words.len() > 8 {
                    words[8] = 1;
                }
            }
            _ => {
                if !words.is_empty() {
                    words[0] = vma_prot.to_mach_prot() as u32;
                }
                if words.len() > 1 {
                    words[1] = 7; // max_protection
                }
                if words.len() > 2 {
                    words[2] = 1; // VM_INHERIT_COPY
                }
            }
        }
        let mut out = Vec::with_capacity(68 + words.len() * 4);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: PortName::NULL,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&vma_start.to_le_bytes());
        out.extend_from_slice(&vma_sz.to_le_bytes());
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 4900`: `mach_memory_entry_purgable_control(mem_entry, control, inout state)` (`40`-byte reply).
    pub(crate) fn srv_4900_memory_entry_purgable_control(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        _body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        validate_memory_entry_or_task_port(caller, req_hdr.msgh_remote_port)?;
        Ok(Self::encode_single_u32_reply(req_hdr, VM_PURGABLE_NONVOLATILE))
    }

    /// `MIG 4901`: `mach_memory_entry_access_tracking(mem_entry, inout access_tracking, out reads, out writes)`
    /// (`48`-byte reply verified in macOS 15.2 `libsystem_kernel.dylib` `0x29c60`: `cmp $0x30, %eax`).
    pub(crate) fn srv_4901_memory_entry_access_tracking(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        validate_memory_entry_or_task_port(caller, req_hdr.msgh_remote_port)?;
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let tracking_state = if r.skip_ndr().is_ok() {
            r.read_u32().unwrap_or(0)
        } else {
            0
        };
        let reads: u32 = 0;
        let writes: u32 = 0;
        let mut out = Vec::with_capacity(48);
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
        out.extend_from_slice(&tracking_state.to_le_bytes());
        out.extend_from_slice(&reads.to_le_bytes());
        out.extend_from_slice(&writes.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 4902`: `mach_memory_entry_ownership(...)` (`36`-byte `RetCode = KERN_SUCCESS` reply).
    pub(crate) fn srv_4902_memory_entry_ownership(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        _body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        validate_memory_entry_or_task_port(caller, req_hdr.msgh_remote_port)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }
}
