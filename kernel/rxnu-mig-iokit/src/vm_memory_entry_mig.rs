#![forbid(unsafe_code)]

//! Darwin `mach_vm_region*` (`4815`/`4816`), `mach_make_memory_entry*` (`203`/`215`/`4817`),
//! and `memory_entry` (`4900..=4902`) MIG KernelServer Handlers.

use super::vm_mig::VM_PROT_IS_MASK_FLAG;
use super::*;

/// `xnu/osfmk/mach/memory_object_types.h`: `MAP_MEM_VM_COPY = 0x0020_0000` (`0x0004_0000` is `MAP_MEM_PURGABLE`!).
pub const MAP_MEM_VM_COPY_MASK: i32 = 0x0020_0000;
/// `MAP_MEM_NAMED_CREATE` flags (`0x0002_0000` XNU / `0x0200_0000` dyld extension).
const MAP_MEM_NAMED_CREATE_MASK: i32 = 0x0002_0000 | 0x0200_0000;
/// `xnu/osfmk/mach/vm_purgable.h`: `VM_PURGABLE_NONVOLATILE = 0`.
pub const VM_PURGABLE_NONVOLATILE: u32 = 0;

/// `xnu/osfmk/mach/memory_entry.defs` routine IDs (`4900..=4902`).
pub const MIG_MEMORY_ENTRY_PURGABLE_CONTROL: i32 = 4900;
pub const MIG_MEMORY_ENTRY_ACCESS_TRACKING: i32 = 4901;
pub const MIG_MEMORY_ENTRY_OWNERSHIP: i32 = 4902;
pub const MIG_MEMORY_ENTRY_GET_PAGE_COUNTS: i32 = 4903;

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

impl IokitMigServer {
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
        let is_none = vma_prot.is_none();
        let max_prot = if is_none { 0u32 } else { 7u32 };
        let pages = if is_none {
            0u32
        } else {
            ((vma_sz / 4096).max(1)).min(u32::MAX as u64) as u32
        };
        let share_mode = if is_none { 3u32 } else { 2u32 }; // SM_EMPTY (3) vs SM_PRIVATE (2)
        let mut words = alloc::vec![0u32; req_cnt];
        if !words.is_empty() {
            words[0] = vma_prot.to_mach_prot() as u32;
        }
        if words.len() > 1 {
            words[1] = max_prot;
        }
        if words.len() > 2 {
            words[2] = 1; // VM_INHERIT_COPY
        }
        if words.len() > 6 {
            words[6] = pages; // pages_resident
        }
        if words.len() > 13 {
            words[13] = share_mode; // share_mode at byte +52, is_submap = 0 at byte +53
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
        let is_none = vma_prot.is_none();
        let max_prot = if is_none { 0u32 } else { 7u32 };
        let pages = if is_none {
            0u32
        } else {
            ((vma_sz / 4096).max(1)).min(u32::MAX as u64) as u32
        };
        let share_mode = if is_none { 3u32 } else { 2u32 }; // SM_EMPTY (3) vs SM_PRIVATE (2)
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
                    words[1] = if is_none { 0 } else { 1 };
                }
                if words.len() > 2 {
                    words[2] = pages;
                }
                if words.len() > 3 {
                    words[3] = 0;
                }
                if words.len() > 4 {
                    words[4] = share_mode;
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
                    words[7] = share_mode;
                }
                if words.len() > 8 {
                    words[8] = if is_none { 0 } else { 1 };
                }
            }
            _ => {
                if !words.is_empty() {
                    words[0] = vma_prot.to_mach_prot() as u32;
                }
                if words.len() > 1 {
                    words[1] = max_prot;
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

    /// `MIG 4903`: `mach_memory_entry_get_page_counts(mem_entry, out resident, out dirty, out swapped)` (`60`-byte reply).
    pub(crate) fn srv_4903_memory_entry_get_page_counts(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        _body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        validate_memory_entry_or_task_port(caller, req_hdr.msgh_remote_port)?;
        let pages: u64 = caller
            .ipc
            .lock()
            .lookup_receive_or_send(req_hdr.msgh_remote_port)
            .ok()
            .and_then(|p| match *p.kobject() {
                KernelObject::NamedMemoryEntry(ref e) => Some((e.byte_len.div_ceil(4096)).max(1) as u64),
                _ => None,
            })
            .unwrap_or(1);
        let mut out = Vec::with_capacity(60);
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
        out.extend_from_slice(&pages.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
