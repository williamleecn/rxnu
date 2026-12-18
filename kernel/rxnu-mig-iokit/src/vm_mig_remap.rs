#![forbid(unsafe_code)]

//! Darwin `mach_vm_remap` (`4813`) & `mach_vm_remap_new` (`4821`) Cross-Task Zero-Copy
//! Physical Page Sharing and O(Resident) Sparse Copy Snapshot Handlers.

use super::super::*;
use super::{validate_shared_overwrite_precheck, VM_PROT_IS_MASK_FLAG};
use rxnu_hal::arch::USER_CANONICAL_LIMIT;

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
