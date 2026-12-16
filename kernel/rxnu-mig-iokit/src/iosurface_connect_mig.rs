//! `IOSurfaceRootUserClient` MIG `2865`/`2872` Auto-Map VA Cache, `sel=34` Mach-Port Lookup Reuse,
//! `IoSurfaceMachPortKObject` (`on_no_senders` -> `release_mach_port_token`), and Process-Exit VA Eviction.

use super::*;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};
use rio_kit::{SharedMemDescriptor, UserClient};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KObjectOps;

pub(crate) const K_IO_MAP_ANYWHERE: u32 = 0x0000_0001;
pub(crate) const K_IO_MAP_READ_ONLY: u32 = 0x0000_0100;
pub(crate) const K_IOSURFACE_MIN_CLIENT_DATA_BYTES: usize = 0xE8;
pub(crate) const K_IOSURFACE_FULL_CLIENT_DATA_BYTES: usize = 0xC68;

const K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT: u32 = 0x8000_0000;
const K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT: u32 = 0x4000_0000;
const K_IOSURFACE_SEL_CREATE: u32 = 0;
const K_IOSURFACE_SEL_RELEASE: u32 = 1;
const K_IOSURFACE_SEL_LOOKUP: u32 = 4;
const K_IOSURFACE_SEL_CREATE_FAST_PATH: u32 = 6;
const K_IOSURFACE_SEL_WRAP_CLIENT_MEM: u32 = 7;
const K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT: u32 = 13;
const K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT: u32 = 34;
const K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT: u32 = 35;
const K_IOSURFACE_SEL_CREATE_OR_ACCEL_EXT: u32 = 45;
const MAX_IOSURFACE_VA_CACHE_ENTRIES: usize = 8192;

type IoSurfaceVaCacheEntry = (u64, u64, u64, usize);

/// Per-`(pid, surface_id)` Ring-3 VA cache `(pix_va, state_va, ts_va, alloc_size)` avoiding duplicate mappings.
static IOSURFACE_TASK_VA_CACHE: IrqSpinLock<BTreeMap<(u32, u32), IoSurfaceVaCacheEntry>> =
    IrqSpinLock::new(BTreeMap::new());

/// Evicts all cached `((entry_pid, _), _)` `IOSurface` VA entries belonging to `pid` on process exit.
/// Does not unmap `WindowServer`'s active VAs on other PIDs so `WindowServer` never faults mid-composite.
pub fn cleanup_iosurface_va_cache_for_pid(pid: u32) {
    IOSURFACE_TASK_VA_CACHE
        .lock()
        .retain(|&(entry_pid, _), _| entry_pid != pid);
}

/// Returns the number of cached `(pid, surface_id)` VA entries currently recorded for `pid`.
pub fn iosurface_va_cache_count_for_pid(pid: u32) -> usize {
    IOSURFACE_TASK_VA_CACHE
        .lock()
        .keys()
        .filter(|&&(entry_pid, _)| entry_pid == pid)
        .count()
}

pub(crate) fn evict_iosurface_task_va(pid: u32, sid: u32) {
    if sid != 0 {
        IOSURFACE_TASK_VA_CACHE.lock().remove(&(pid, sid));
    }
}

fn evict_iosurface_recycled_sid(sid: u32) {
    if sid != 0 {
        IOSURFACE_TASK_VA_CACHE.lock().retain(|&(_, s), _| s != sid);
    }
}

pub(crate) fn evict_iosurface_task_va_by_addr(pid: u32, vaddr: u64) {
    let page_va = vaddr & !0xFFFu64;
    if page_va != 0 {
        IOSURFACE_TASK_VA_CACHE
            .lock()
            .retain(|&(p, _), &mut (pix_va, st_va, ts_va, _)| {
                p != pid
                    || ((pix_va & !0xFFFu64) != page_va
                        && (st_va & !0xFFFu64) != page_va
                        && (ts_va & !0xFFFu64) != page_va)
            });
    }
}

#[inline]
fn read_le_u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn read_le_u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

pub(crate) fn extract_request_sid_hint(scalars_in: &[u64], struct_in: &[u8]) -> Option<u32> {
    scalars_in
        .first()
        .copied()
        .map(|v| v as u32)
        .or_else(|| (struct_in.len() >= 4).then(|| read_le_u32_at(struct_in, 0)))
        .filter(|&id| id != 0)
}

fn is_cached_desc_mapping_valid(
    vm: &rxnu_mach::vm::TaskVmSpace,
    va: u64,
    desc: &SharedMemDescriptor,
) -> bool {
    if va == 0 || desc.phys_frames.is_empty() {
        return false;
    }
    let page_va = va & !0xFFFu64;
    if ((va & 0xFFFu64) as usize) != (desc.byte_offset & 0xFFF) {
        return false;
    }
    let req_span = (desc.phys_frames.len() * 4096) as u64;
    let Some((reg_start, reg_size, prot)) = vm.query_vm_region(page_va) else {
        return false;
    };
    let reg_end = reg_start.saturating_add(reg_size);
    if page_va < reg_start || page_va >= reg_end || reg_end.saturating_sub(page_va) < req_span {
        return false;
    }
    if !prot.readable || prot.writable != desc.writable {
        return false;
    }
    if vm.uses_hardware_pmap() {
        if let Some(&first_pa) = desc.phys_frames.first() {
            if vm.translate_vaddr(page_va).map(|pa| pa & !0xFFFu64) != Some(first_pa & !0xFFFu64) {
                return false;
            }
        }
    }
    true
}

fn validate_cached_iosurface_entry(
    task: &MachTaskContext,
    entry: IoSurfaceVaCacheEntry,
    alloc_size: usize,
    pix_desc: &SharedMemDescriptor,
    st_desc: Option<&SharedMemDescriptor>,
    ts_desc: Option<&SharedMemDescriptor>,
) -> bool {
    let (pix_va, st_va, ts_va, cached_sz) = entry;
    if alloc_size != 0 && cached_sz != 0 && cached_sz != alloc_size {
        return false;
    }
    if st_desc.is_some() != (st_va != 0) || ts_desc.is_some() != (ts_va != 0) {
        return false;
    }
    let vm = task.vm.lock();
    if !is_cached_desc_mapping_valid(&vm, pix_va, pix_desc) {
        return false;
    }
    if let Some(sd) = st_desc {
        if !is_cached_desc_mapping_valid(&vm, st_va, sd) {
            return false;
        }
    }
    if let Some(td) = ts_desc {
        if !is_cached_desc_mapping_valid(&vm, ts_va, td) {
            return false;
        }
    }
    true
}

/// Kernel-object payload attached to send-only Mach ports minted by `IOSurfaceCreateMachPort*` (`sel=35/13`).
/// When all send rights across all tasks are destroyed (`on_no_senders`), invokes
/// `self.uc.release_mach_port_token(self.token)` so exported surface references are reclaimed!
struct IoSurfaceMachPortKObject {
    uc: Arc<dyn UserClient>,
    token: u64,
    released: AtomicBool,
}

impl KObjectOps for IoSurfaceMachPortKObject {
    fn type_name(&self) -> &'static str {
        "IOSurfaceSendRight"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn on_no_senders(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.uc.release_mach_port_token(self.token);
        }
    }
}

fn extract_iosurface_port_token(port: &IpcPort) -> Option<u64> {
    if let KernelObject::IoMemoryEntry(ref kobj) = *port.kobject() {
        if let Some(ios) = kobj.as_any().downcast_ref::<IoSurfaceMachPortKObject>() {
            return Some(ios.token);
        }
    }
    let ctx = port.context();
    (ctx != 0).then_some(ctx)
}

pub(crate) fn resolve_iosurface_lookup_inputs(
    task: &MachTaskContext,
    uc: &dyn UserClient,
    selector: u32,
    first_port_desc: Option<PortName>,
    scalars_in: &mut Vec<u64>,
    struct_in_bytes: &[u8],
) {
    if !uc.client_class_name().starts_with("IOSurface")
        || selector != K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT
    {
        return;
    }
    let cand_port = if let Some(pn) = first_port_desc.filter(|p| p.raw() != 0) {
        Some(pn)
    } else if let Some(&raw_sc) = scalars_in.first() {
        u32::try_from(raw_sc).ok().filter(|&v| v != 0).map(PortName)
    } else if struct_in_bytes.len() >= 4
        && (struct_in_bytes.len() < 8 || read_le_u32_at(struct_in_bytes, 4) == 0)
    {
        let raw_u32 = read_le_u32_at(struct_in_bytes, 0);
        (raw_u32 != 0).then_some(PortName(raw_u32))
    } else {
        None
    };

    if let Some(pn) = cand_port {
        if let Ok(port_obj) = task.ipc.lock().lookup_receive_or_send(pn) {
            if let Some(tok) = extract_iosurface_port_token(&port_obj) {
                if scalars_in.is_empty() {
                    scalars_in.push(tok);
                } else {
                    scalars_in[0] = tok;
                }
                return;
            }
        }
        if scalars_in.is_empty() && first_port_desc.is_some() {
            scalars_in.push(pn.raw() as u64);
        }
    }
}

pub(crate) fn clamp_iosurface_scalars_with_struct(
    uc: &dyn UserClient,
    struct_out: &[u8],
    scalars_out: &mut Vec<u64>,
    scalar_out_max: usize,
) -> Result<(), KernReturn> {
    if uc.client_class_name().starts_with("IOSurface")
        && !struct_out.is_empty()
        && scalars_out.len() > scalar_out_max
    {
        scalars_out.truncate(scalar_out_max);
    }
    if scalars_out.len() > scalar_out_max {
        return Err(KernReturn::NoSpace);
    }
    Ok(())
}

pub(crate) fn normalize_iosurface_client_data_size(
    uc: &dyn UserClient,
    struct_out: &mut Vec<u8>,
    ool_output_addr: u64,
    ool_output_max: usize,
    inband_out_max: usize,
    is_var_output: bool,
) {
    if !uc.client_class_name().starts_with("IOSurface")
        || struct_out.len() < K_IOSURFACE_MIN_CLIENT_DATA_BYTES
    {
        return;
    }
    if is_var_output {
        if struct_out.len() < K_IOSURFACE_FULL_CLIENT_DATA_BYTES {
            struct_out.resize(K_IOSURFACE_FULL_CLIENT_DATA_BYTES, 0);
        }
    } else if ool_output_addr != 0 {
        if struct_out.len() < ool_output_max && ool_output_max <= K_IOSURFACE_FULL_CLIENT_DATA_BYTES
        {
            struct_out.resize(ool_output_max, 0);
        }
    } else if struct_out.len() < inband_out_max
        && inband_out_max <= K_IOSURFACE_FULL_CLIENT_DATA_BYTES
    {
        struct_out.resize(inband_out_max, 0);
    } else if struct_out.len() > inband_out_max
        && inband_out_max >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES
    {
        struct_out.truncate(inband_out_max);
    }
}

pub(crate) fn finalize_iosurface_method_outputs(
    task: &MachTaskContext,
    uc: &Arc<dyn UserClient>,
    selector: u32,
    had_inputs: bool,
    req_sid_hint: Option<u32>,
    scalars_out: &mut [u64],
    struct_out: &mut [u8],
) -> Result<(), KernReturn> {
    if !uc.client_class_name().starts_with("IOSurface") {
        return Ok(());
    }
    if selector == K_IOSURFACE_SEL_RELEASE {
        if let Some(rel_sid) = req_sid_hint {
            evict_iosurface_task_va(task.pid, rel_sid);
        }
        return Ok(());
    }

    if (selector == K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT
        || (selector == K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT && had_inputs))
        && !scalars_out.is_empty()
        && scalars_out[0] != 0
    {
        let tok = scalars_out[0];
        let kobj = Arc::new(IoSurfaceMachPortKObject {
            uc: Arc::clone(uc),
            token: tok,
            released: AtomicBool::new(false),
        });
        let port = IpcPort::new_kobject(KernelObject::IoMemoryEntry(kobj));
        port.set_context(tok);
        match task.ipc.lock().insert_send_right(port) {
            Ok(pname) => {
                scalars_out[0] = pname.raw() as u64;
            }
            Err(e) => {
                uc.release_mach_port_token(tok);
                return Err(e);
            }
        }
    }

    if struct_out.len() >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES {
        let cur_user_addr = read_le_u64_at(struct_out, 0x00);
        let sid = read_le_u32_at(struct_out, 0x18);
        let alloc_size = read_le_u64_at(struct_out, 0x20) as usize;
        let is_create = matches!(
            selector,
            K_IOSURFACE_SEL_CREATE
                | K_IOSURFACE_SEL_CREATE_FAST_PATH
                | K_IOSURFACE_SEL_WRAP_CLIENT_MEM
                | K_IOSURFACE_SEL_CREATE_OR_ACCEL_EXT
        );
        let is_lookup = matches!(
            selector,
            K_IOSURFACE_SEL_LOOKUP | K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT
        );
        if is_create && sid != 0 {
            evict_iosurface_recycled_sid(sid);
        }

        if cur_user_addr == 0 && sid != 0 && (sid & 0xC000_0000) == 0 {
            if let Ok(pix_desc) = uc.client_memory_descriptor(sid, K_IO_MAP_ANYWHERE) {
                let st_desc_opt = uc
                    .client_memory_descriptor(
                        K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT | sid,
                        K_IO_MAP_ANYWHERE,
                    )
                    .ok();
                let ts_desc_opt = uc
                    .client_memory_descriptor(
                        K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT | sid,
                        K_IO_MAP_ANYWHERE,
                    )
                    .ok();

                if is_lookup {
                    let cached = IOSURFACE_TASK_VA_CACHE.lock().get(&(task.pid, sid)).copied();
                    if let Some(entry) = cached {
                        if validate_cached_iosurface_entry(
                            task,
                            entry,
                            alloc_size,
                            &pix_desc,
                            st_desc_opt.as_ref(),
                            ts_desc_opt.as_ref(),
                        ) {
                            let (pix_va, st_va, ts_va, _) = entry;
                            struct_out[0x00..0x08].copy_from_slice(&pix_va.to_le_bytes());
                            if st_va != 0 {
                                struct_out[0x08..0x10].copy_from_slice(&st_va.to_le_bytes());
                            }
                            if ts_va != 0 {
                                struct_out[0x10..0x18].copy_from_slice(&ts_va.to_le_bytes());
                            }
                            return Ok(());
                        }
                        evict_iosurface_task_va(task.pid, sid);
                    }
                }

                let (pix_va, mapped_pix_sz) = task
                    .vm
                    .lock()
                    .map_driver_shared_pages(pix_desc.phys_frames, pix_desc.writable)?;
                let out_pix_va = pix_va.saturating_add(pix_desc.byte_offset as u64);
                struct_out[0x00..0x08].copy_from_slice(&out_pix_va.to_le_bytes());

                let mut out_st_va = 0u64;
                if let Some(st_desc) = st_desc_opt {
                    if let Ok((st_va, _)) = task
                        .vm
                        .lock()
                        .map_driver_shared_pages(st_desc.phys_frames, st_desc.writable)
                    {
                        out_st_va = st_va;
                        struct_out[0x08..0x10].copy_from_slice(&st_va.to_le_bytes());
                    }
                }

                let mut out_ts_va = 0u64;
                if let Some(ts_desc) = ts_desc_opt {
                    if let Ok((ts_va, _)) = task
                        .vm
                        .lock()
                        .map_driver_shared_pages(ts_desc.phys_frames, ts_desc.writable)
                    {
                        out_ts_va = ts_va;
                        struct_out[0x10..0x18].copy_from_slice(&ts_va.to_le_bytes());
                    }
                }

                if is_create || is_lookup {
                    let eff_sz = if alloc_size != 0 { alloc_size } else { mapped_pix_sz };
                    let mut cache = IOSURFACE_TASK_VA_CACHE.lock();
                    if !cache.contains_key(&(task.pid, sid))
                        && cache.len() >= MAX_IOSURFACE_VA_CACHE_ENTRIES
                    {
                        if let Some(&first_k) = cache.keys().next() {
                            cache.remove(&first_k);
                        }
                    }
                    cache.insert((task.pid, sid), (out_pix_va, out_st_va, out_ts_va, eff_sz));
                }
            }
        }
    }
    Ok(())
}
