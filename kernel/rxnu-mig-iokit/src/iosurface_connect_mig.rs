#![forbid(unsafe_code)]

//! `IOSurfaceRootUserClient` MIG `2865`/`2872` Auto-Map VA Cache, `sel=34` Mach-Port Lookup Reuse,
//! `IoSurfaceMachPortKObject` (`on_no_senders` -> `release_mach_port_token`), and Process-Exit VA Eviction.

use super::*;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rio_kit::{SharedMemDescriptor, UserClient};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KObjectOps;

#[path = "iosurface_connect_mig_p64.rs"]
mod iosurface_connect_mig_p64;
pub(crate) use self::iosurface_connect_mig_p64::*;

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

const IOSURFACE_VA_CACHE_SHARDS: usize = 16;
const MAX_IOSURFACE_VA_CACHE_PER_SHARD: usize =
    MAX_IOSURFACE_VA_CACHE_ENTRIES / IOSURFACE_VA_CACHE_SHARDS;

#[inline]
const fn iosurface_va_shard_idx(pid: u32, sid: u32) -> usize {
    ((pid as usize).wrapping_mul(31) ^ (sid as usize)) & (IOSURFACE_VA_CACHE_SHARDS - 1)
}

/// 16-shard `IrqRwLock` per-`(pid, surface_id)` Ring-3 VA cache `(pix_va, state_va, ts_va, alloc_size)`.
static IOSURFACE_TASK_VA_CACHE: [IrqRwLock<BTreeMap<(u32, u32), IoSurfaceVaCacheEntry>>;
    IOSURFACE_VA_CACHE_SHARDS] = [
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
    IrqRwLock::new(BTreeMap::new()),
];

/// Exact global entry count across all 16 `IOSURFACE_TASK_VA_CACHE` shards.
/// Enables 0-lock fast-path return when no `IOSurface` mappings are cached.
static IOSURFACE_TASK_VA_TOTAL_ENTRIES: AtomicUsize = AtomicUsize::new(0);

/// Lock-free-reader lookup in the `(pid, sid)` `IrqRwLock` shard.
#[inline]
pub(crate) fn iosurface_va_cache_get(pid: u32, sid: u32) -> Option<IoSurfaceVaCacheEntry> {
    if IOSURFACE_TASK_VA_TOTAL_ENTRIES.load(Ordering::Acquire) == 0 {
        return None;
    }
    IOSURFACE_TASK_VA_CACHE[iosurface_va_shard_idx(pid, sid)]
        .read()
        .get(&(pid, sid))
        .copied()
}

/// Inserts or updates `(pid, sid)` in its `IrqRwLock` shard with bounded per-shard eviction.
pub(crate) fn iosurface_va_cache_insert(
    pid: u32,
    sid: u32,
    entry: IoSurfaceVaCacheEntry,
) {
    let mut cache = IOSURFACE_TASK_VA_CACHE[iosurface_va_shard_idx(pid, sid)].write();
    let mut evicted = false;
    if !cache.contains_key(&(pid, sid)) && cache.len() >= MAX_IOSURFACE_VA_CACHE_PER_SHARD {
        if let Some(&first_k) = cache.keys().next() {
            evicted = cache.remove(&first_k).is_some();
        }
    }
    let inserted_new = cache.insert((pid, sid), entry).is_none();
    if inserted_new && !evicted {
        IOSURFACE_TASK_VA_TOTAL_ENTRIES.fetch_add(1, Ordering::Release);
    } else if !inserted_new && evicted {
        IOSURFACE_TASK_VA_TOTAL_ENTRIES.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Evicts all cached `((entry_pid, _), _)` `IOSurface` VA entries belonging to `pid` on process exit.
/// Does not unmap `WindowServer`'s active VAs on other PIDs so `WindowServer` never faults mid-composite.
pub fn cleanup_iosurface_va_cache_for_pid(pid: u32) {
    if IOSURFACE_TASK_VA_TOTAL_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    for shard in &IOSURFACE_TASK_VA_CACHE {
        if !shard.read().keys().any(|&(entry_pid, _)| entry_pid == pid) {
            continue;
        }
        let mut cache = shard.write();
        let before = cache.len();
        cache.retain(|&(entry_pid, _), _| entry_pid != pid);
        let removed = before.saturating_sub(cache.len());
        if removed > 0 {
            IOSURFACE_TASK_VA_TOTAL_ENTRIES.fetch_sub(removed, Ordering::AcqRel);
        }
    }
}

/// Returns the number of cached `(pid, surface_id)` VA entries currently recorded for `pid`.
pub fn iosurface_va_cache_count_for_pid(pid: u32) -> usize {
    if IOSURFACE_TASK_VA_TOTAL_ENTRIES.load(Ordering::Acquire) == 0 {
        return 0;
    }
    IOSURFACE_TASK_VA_CACHE
        .iter()
        .map(|shard| {
            shard
                .read()
                .keys()
                .filter(|&&(entry_pid, _)| entry_pid == pid)
                .count()
        })
        .sum()
}

pub(crate) fn evict_iosurface_task_va(pid: u32, sid: u32) {
    if sid == 0 || IOSURFACE_TASK_VA_TOTAL_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    let shard = &IOSURFACE_TASK_VA_CACHE[iosurface_va_shard_idx(pid, sid)];
    if !shard.read().contains_key(&(pid, sid)) {
        return;
    }
    if shard.write().remove(&(pid, sid)).is_some() {
        IOSURFACE_TASK_VA_TOTAL_ENTRIES.fetch_sub(1, Ordering::AcqRel);
    }
}

fn evict_iosurface_recycled_sid(sid: u32) {
    if sid == 0 || IOSURFACE_TASK_VA_TOTAL_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    for shard in &IOSURFACE_TASK_VA_CACHE {
        if !shard.read().keys().any(|&(_, s)| s == sid) {
            continue;
        }
        let mut cache = shard.write();
        let before = cache.len();
        cache.retain(|&(_, s), _| s != sid);
        let removed = before.saturating_sub(cache.len());
        if removed > 0 {
            IOSURFACE_TASK_VA_TOTAL_ENTRIES.fetch_sub(removed, Ordering::AcqRel);
        }
    }
}

pub(crate) fn evict_iosurface_task_va_by_addr(pid: u32, vaddr: u64) {
    let page_va = vaddr & !0xFFFu64;
    if page_va == 0 || IOSURFACE_TASK_VA_TOTAL_ENTRIES.load(Ordering::Acquire) == 0 {
        return;
    }
    for shard in &IOSURFACE_TASK_VA_CACHE {
        let has_match = shard
            .read()
            .iter()
            .any(|(&(p, _), &(pix_va, st_va, ts_va, _))| {
                p == pid
                    && ((pix_va & !0xFFFu64) == page_va
                        || (st_va & !0xFFFu64) == page_va
                        || (ts_va & !0xFFFu64) == page_va)
            });
        if !has_match {
            continue;
        }
        let mut cache = shard.write();
        let before = cache.len();
        cache.retain(|&(p, _), &mut (pix_va, st_va, ts_va, _)| {
            p != pid
                || ((pix_va & !0xFFFu64) != page_va
                    && (st_va & !0xFFFu64) != page_va
                    && (ts_va & !0xFFFu64) != page_va)
        });
        let removed = before.saturating_sub(cache.len());
        if removed > 0 {
            IOSURFACE_TASK_VA_TOTAL_ENTRIES.fetch_sub(removed, Ordering::AcqRel);
        }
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
        if let Ok(port_obj) = task.ipc.read().lookup_receive_or_send(pn) {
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
