//! Darwin IOKit UserClient & Registry Relationship MIG Handlers (`2815`, `2817`, `2820`, `2840`,
//! `2862`, `2863`, `2864`, `2865`, `2867`, `2871`, `2872`) with Apple `#pragma pack(4)` wire compatibility.

use super::*;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::any::Any;
use rio_kit::{dispatch_sync_checked, MethodArgs, SharedMemDescriptor, UserClient};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KObjectOps;
use rxnu_osserialize::OsValue;

const K_IO_MAP_ANYWHERE: u32 = 0x0000_0001;
const K_IO_MAP_READ_ONLY: u32 = 0x0000_0100;
const K_IOSURFACE_MIN_CLIENT_DATA_BYTES: usize = 0xE8;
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

fn evict_iosurface_task_va_by_addr(pid: u32, vaddr: u64) {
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
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

fn extract_request_sid_hint(scalars_in: &[u64], struct_in: &[u8]) -> Option<u32> {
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

/// Kernel-object payload attached to send-only Mach ports minted by `IOSurfaceCreateMachPort*`.
struct IoSurfaceMachPortKObject {
    token: u64,
}

impl KObjectOps for IoSurfaceMachPortKObject {
    fn type_name(&self) -> &'static str {
        "IOSurfaceSendRight"
    }
    fn as_any(&self) -> &dyn Any {
        self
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

fn parse_optional_complex_prefix(
    req_hdr: &MachMsgHeaderWire,
    body: &[u8],
) -> Result<(usize, Option<PortName>), KernReturn> {
    if !req_hdr.is_complex() {
        return Ok((MachMsgHeaderWire::SIZE, None));
    }
    let mut r0 = WireReader::new(body, MachMsgHeaderWire::SIZE);
    let dc = r0.read_u32()? as usize;
    if dc > 64 {
        return Err(KernReturn::MigTypeError);
    }
    let mut pos = MachMsgHeaderWire::SIZE + 4;
    let mut first_port = None;
    for _ in 0..dc {
        if pos + 12 > body.len() {
            return Err(KernReturn::MigTypeError);
        }
        match body[pos + 11] {
            0 => {
                let pd = MachPortDescriptorWire::decode(&body[pos..pos + 12])?;
                if first_port.is_none() {
                    first_port = Some(pd.name);
                }
                pos += 12;
            }
            1..=4 if pos + 16 <= body.len() => pos += 16,
            _ => return Err(KernReturn::MigTypeError),
        }
    }
    Ok((pos, first_port))
}

fn resolve_iosurface_lookup_inputs(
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

fn finalize_iosurface_method_outputs(
    task: &MachTaskContext,
    uc: &dyn UserClient,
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
        let kobj = Arc::new(IoSurfaceMachPortKObject { token: tok });
        let port = IpcPort::new_kobject(KernelObject::IoMemoryEntry(kobj));
        port.set_context(tok);
        scalars_out[0] = task.ipc.lock().insert_send_right(port)?.raw() as u64;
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
        let is_id_lookup = selector == K_IOSURFACE_SEL_LOOKUP;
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

                if is_id_lookup {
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

                if is_create || is_id_lookup {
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

fn lookup_user_client_kobj(
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<(Arc<dyn UserClient>, Option<Arc<RegistryEntry>>), KernReturn> {
    let port = task.ipc.lock().lookup_send(port_name)?;
    let KernelObject::IoUserClient(ref k_uc) = *port.kobject() else {
        return Err(KernReturn::InvalidRight);
    };
    let uc_kobj = k_uc
        .as_any()
        .downcast_ref::<UserClientKObject>()
        .ok_or(KernReturn::InvalidRight)?;
    Ok((Arc::clone(uc_kobj.client()), uc_kobj.service_entry()))
}

fn lookup_service_entry(
    task: &MachTaskContext,
    port_name: PortName,
) -> Result<Arc<RegistryEntry>, KernReturn> {
    let port = task.ipc.lock().lookup_send(port_name)?;
    let KernelObject::IoService(ref k_svc) = *port.kobject() else {
        return Err(KernReturn::InvalidRight);
    };
    k_svc
        .as_any()
        .downcast_ref::<RegistryEntry>()
        .ok_or(KernReturn::InvalidRight)?
        .upgrade_self()
        .ok_or(KernReturn::InvalidRight)
}

fn open_user_client_for_task(
    task: &MachTaskContext,
    service_port: PortName,
    connect_type: u32,
    init_props: Option<&OsValue>,
) -> Result<PortName, KernReturn> {
    let entry = lookup_service_entry(task, service_port)?;
    let eff_uid = task.effective_uid();
    let creds = TaskCredentials {
        pid: task.pid,
        uid: eff_uid,
        is_root: eff_uid == 0,
    };
    let client_port = entry.open_user_client(&creds, connect_type, init_props)?;
    task.ipc.lock().insert_send_right(client_port)
}

impl IokitMigServer {
    /// `2815`: `io_service_open(service, owningTask, connect_type, out connection)`.
    pub(crate) fn srv_2815_service_open(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if req_hdr.is_complex() {
            let desc_count = r.read_u32()?;
            if desc_count < 1 {
                return Err(KernReturn::MigTypeError);
            }
            let _ = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
            for _ in 1..desc_count {
                let _ = r.read_bytes(MachPortDescriptorWire::SIZE)?;
            }
        }
        let connect_type = if r.remaining() >= 12 {
            r.skip_ndr()?;
            r.read_u32()?
        } else {
            0
        };
        let conn_name =
            open_user_client_for_task(task, req_hdr.msgh_remote_port, connect_type, None)?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, conn_name, None))
    }

    /// `2817`: `io_connect_get_service(connection, out service)`.
    pub(crate) fn srv_2817_connect_get_service(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let (_uc, entry_opt) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        let entry = entry_opt.ok_or(KernReturn::IoNotFound)?;
        let svc_name = task.ipc.lock().insert_send_right(entry.into_service_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, svc_name, None))
    }

    /// `2820`: `io_connect_add_client(connection, connect_to)`.
    pub(crate) fn srv_2820_connect_add_client(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.read_u32()? < 1 {
            return Err(KernReturn::MigTypeError);
        }
        let peer_desc =
            MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        let (peer_uc, _) = lookup_user_client_kobj(task, peer_desc.name)?;
        uc.add_client(&peer_uc)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2840`: `io_registry_entry_get_parent_entry(registry_entry, in plane, out parent)`.
    pub(crate) fn srv_2840_get_parent_entry(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_service_entry(task, req_hdr.msgh_remote_port)?;
        if body.len() > MachMsgHeaderWire::SIZE {
            let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
            if r.skip_ndr().is_ok() && r.remaining() >= 8 {
                let _off = r.read_u32()?;
                let len = r.read_u32()? as usize;
                if len <= 128 && r.remaining() >= len {
                    let _ = r.read_bytes(len)?;
                }
            }
        }
        let parent = entry.parent().ok_or(KernReturn::IoNotFound)?;
        let parent_name = task.ipc.lock().insert_send_right(parent.into_service_port())?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, parent_name, None))
    }

    /// `2862`: `io_service_open_extended(service, owningTask, connect_type, ndr, properties, out result, out connection)`.
    pub(crate) fn srv_2862_service_open(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let desc_count = r.read_u32()?;
        if desc_count < 1 {
            return Err(KernReturn::MigTypeError);
        }
        let _ = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        let mut init_props = None;
        if desc_count >= 2 {
            let prop_ool =
                MachOolDescriptor64Wire::decode(r.read_bytes(MachOolDescriptor64Wire::SIZE)?)?;
            if prop_ool.address != 0 && prop_ool.size > 0 {
                let raw = task
                    .vm
                    .lock()
                    .acquire_ool_input(prop_ool.address, prop_ool.size as usize)?;
                init_props = Some(decode_auto(&raw).map_err(|_| KernReturn::IoBadArgument)?);
            }
        }
        r.skip_ndr()?;
        let connect_type = r.read_u32()?;
        let conn_name = open_user_client_for_task(
            task,
            req_hdr.msgh_remote_port,
            connect_type,
            init_props.as_ref(),
        )?;
        Ok(Self::encode_single_port_complex_reply(
            req_hdr,
            conn_name,
            Some(KernReturn::Success),
        ))
    }

    /// `2863`: `io_connect_map_memory_into_task`.
    pub(crate) fn srv_2863_map_memory_into_task(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, into_port_opt) = parse_optional_complex_prefix(req_hdr, body)?;
        let target_task = match into_port_opt {
            Some(pn) if pn != PortName::NULL => self.resolve_target_task(task, pn),
            _ => Arc::clone(task),
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let memory_type = r.read_u32()?;
        if r.remaining() >= MIG_2863_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2863_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let req_addr = r.read_u64()?;
        let _req_size = r.read_u64()?;
        let flags = r.read_u32()?;

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        let desc = uc.client_memory_descriptor(memory_type, flags)?;
        let writable = desc.writable && (flags & K_IO_MAP_READ_ONLY) == 0;
        let fixed_va = ((flags & K_IO_MAP_ANYWHERE) == 0 && req_addr != 0).then_some(req_addr);
        let (mapped_va, mapped_size) = target_task
            .vm
            .lock()
            .map_driver_shared_pages_at(desc.phys_frames, writable, fixed_va)?;

        let byte_off = desc.byte_offset.min(mapped_size);
        let out_va = mapped_va.saturating_add(byte_off as u64);
        let avail = mapped_size.saturating_sub(byte_off);
        let out_size = (if desc.byte_len == 0 { avail } else { desc.byte_len.min(avail) }) as u64;

        let mut out = Vec::with_capacity(MIG_2863_REPLY_PACKED_BYTES);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&out_va.to_le_bytes());
        out.extend_from_slice(&out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2864`: `io_connect_unmap_memory_from_task`.
    pub(crate) fn srv_2864_unmap_memory_from_task(
        &self,
        task: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, from_port_opt) = parse_optional_complex_prefix(req_hdr, body)?;
        let target_task = match from_port_opt {
            Some(pn) if pn != PortName::NULL => self.resolve_target_task(task, pn),
            _ => Arc::clone(task),
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let _memory_type = r.read_u32()?;
        if r.remaining() >= MIG_2864_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2864_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let address = r.read_u64()?;
        target_task.vm.lock().unmap_region(address)?;
        evict_iosurface_task_va_by_addr(target_task.pid, address);
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2865`: `io_connect_method` — supports optional complex port descriptors, `IOSurfaceClientData`
    /// (`>= 0xE8`B) Ring 3 auto-mapping (`+0x00`, `+0x08`, `+0x10`) with physical-frame-verified VA reuse, and `IOSurface` ports.
    pub(crate) fn srv_2865_connect_method(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, first_port_desc) = parse_optional_complex_prefix(req_hdr, body)?;
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt.max(1));
        for _ in 0..scalar_in_cnt {
            scalars_in.push(r.read_u64()?);
        }
        let inband_in_len = r.read_u32()? as usize;
        if inband_in_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let inband_in_slice = r.read_bytes(inband_in_len)?;
        r.align4();

        let ool_input_addr = r.read_u64()?;
        let ool_input_size = r.read_u64()? as usize;
        let inband_out_max = r.read_u32()? as usize;
        let scalar_out_max = r.read_u32()? as usize;
        let ool_output_addr = r.read_u64()?;
        let ool_output_max = r.read_u64()? as usize;

        if ool_input_addr != 0 && (ool_input_size == 0 || inband_in_len != 0) {
            return Err(KernReturn::IoBadArgument);
        }
        if ool_output_addr != 0 && (ool_output_max == 0 || inband_out_max != 0) {
            return Err(KernReturn::IoBadArgument);
        }
        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = ool_guard.as_ref().map_or(inband_in_slice, |v| v.as_slice());

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        resolve_iosurface_lookup_inputs(
            task,
            uc.as_ref(),
            selector,
            first_port_desc,
            &mut scalars_in,
            struct_in_bytes,
        );
        let had_inputs = !scalars_in.is_empty() || !struct_in_bytes.is_empty();
        let req_sid_hint = extract_request_sid_hint(&scalars_in, struct_in_bytes);

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: struct_in_bytes,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        if uc.client_class_name().starts_with("IOSurface")
            && !struct_out.is_empty()
            && scalars_out.len() > scalar_out_max
        {
            scalars_out.truncate(scalar_out_max);
        }
        if scalars_out.len() > scalar_out_max {
            return Err(KernReturn::NoSpace);
        }

        finalize_iosurface_method_outputs(
            task,
            uc.as_ref(),
            selector,
            had_inputs,
            req_sid_hint,
            &mut scalars_out,
            &mut struct_out,
        )?;

        if uc.client_class_name().starts_with("IOSurface")
            && struct_out.len() >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES
        {
            if ool_output_addr != 0 {
                if struct_out.len() < ool_output_max && ool_output_max <= 0xC68 {
                    struct_out.resize(ool_output_max, 0);
                }
            } else if struct_out.len() < inband_out_max && inband_out_max <= 0xC68 {
                struct_out.resize(inband_out_max, 0);
            } else if struct_out.len() > inband_out_max
                && inband_out_max >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES
            {
                struct_out.truncate(inband_out_max);
            }
        }

        let mut actual_inband_out: &[u8] = &[];
        let mut actual_ool_out_size: u64 = 0;
        if ool_output_addr != 0 {
            if struct_out.len() > ool_output_max {
                return Err(KernReturn::NoSpace);
            }
            task.vm.lock().write_user_bytes(ool_output_addr, &struct_out)?;
            actual_ool_out_size = struct_out.len() as u64;
        } else {
            if struct_out.len() > inband_out_max || struct_out.len() > IO_STRUCT_INBAND_MAX {
                return Err(KernReturn::NoSpace);
            }
            actual_inband_out = &struct_out;
        }

        let mut out = Vec::with_capacity(64 + actual_inband_out.len() + scalars_out.len() * 8);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&(actual_inband_out.len() as u32).to_le_bytes());
        out.extend_from_slice(actual_inband_out);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&actual_ool_out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2872`: `io_connect_method_var_output` — encodes exact Apple complex OOL reply (`no RetCode`).
    pub(crate) fn srv_2872_connect_method_var_output(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, first_port_desc) = parse_optional_complex_prefix(req_hdr, body)?;
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt.max(1));
        for _ in 0..scalar_in_cnt {
            scalars_in.push(r.read_u64()?);
        }
        let inband_in_len = r.read_u32()? as usize;
        if inband_in_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let inband_in_slice = r.read_bytes(inband_in_len)?;
        r.align4();
        let ool_input_addr = r.read_u64()?;
        let ool_input_size = r.read_u64()? as usize;
        let (_inband_out_max, scalar_out_max) = if r.remaining() >= 8 {
            (r.read_u32()? as usize, r.read_u32()? as usize)
        } else {
            (IO_STRUCT_INBAND_MAX, IO_SCALAR_INBAND_MAX)
        };

        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            if inband_in_len != 0 {
                return Err(KernReturn::IoBadArgument);
            }
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = ool_guard.as_ref().map_or(inband_in_slice, |v| v.as_slice());

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        resolve_iosurface_lookup_inputs(
            task,
            uc.as_ref(),
            selector,
            first_port_desc,
            &mut scalars_in,
            struct_in_bytes,
        );
        let had_inputs = !scalars_in.is_empty() || !struct_in_bytes.is_empty();
        let req_sid_hint = extract_request_sid_hint(&scalars_in, struct_in_bytes);

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: struct_in_bytes,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        if uc.client_class_name().starts_with("IOSurface")
            && !struct_out.is_empty()
            && scalars_out.len() > scalar_out_max
        {
            scalars_out.truncate(scalar_out_max);
        }
        if scalars_out.len() > scalar_out_max {
            return Err(KernReturn::NoSpace);
        }

        finalize_iosurface_method_outputs(
            task,
            uc.as_ref(),
            selector,
            had_inputs,
            req_sid_hint,
            &mut scalars_out,
            &mut struct_out,
        )?;

        if uc.client_class_name().starts_with("IOSurface")
            && struct_out.len() >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES
            && struct_out.len() < 0xC68
        {
            struct_out.resize(0xC68, 0);
        }

        let len = struct_out.len() as u32;
        let ool_va = if len == 0 {
            0
        } else {
            task.vm.lock().map_ool_readonly(Arc::new(struct_out))?
        };

        let mut out = Vec::with_capacity(64 + scalars_out.len() * 8);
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
        MachOolDescriptor64Wire {
            address: ool_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: len,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&len.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2867`: `io_connect_set_notification_port_64`.
    pub(crate) fn srv_2867_set_notification_port(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return Err(KernReturn::MigTypeError);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.read_u32()? != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let port_desc =
            MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        r.skip_ndr()?;
        let notification_type = r.read_u32()?;
        if r.remaining() >= MIG_2867_TAIL_PADDED_BYTES {
            let _pad = r.read_u32()?;
        } else if r.remaining() < MIG_2867_TAIL_PACKED_BYTES {
            return Err(KernReturn::MigBadArguments);
        }
        let reference = r.read_u64()?;

        let (uc, _) = lookup_user_client_kobj(task, req_hdr.msgh_remote_port)?;
        uc.register_notification_port(notification_type, port_desc.name, reference)?;
        if port_desc.name != PortName::NULL {
            let notify_port = task.ipc.lock().lookup_receive_or_send(port_desc.name)?;
            uc.register_notification_port_arc(notification_type, notify_port, reference)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `2871`: `io_registry_entry_get_registry_entry_id` — exact Apple `#pragma pack(4)` 44B reply.
    pub(crate) fn srv_2871_get_entry_id(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let entry = lookup_service_entry(task, req_hdr.msgh_remote_port)?;
        let mut out = Vec::with_capacity(MIG_2871_REPLY_PACKED_BYTES);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&entry.entry_id().to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
