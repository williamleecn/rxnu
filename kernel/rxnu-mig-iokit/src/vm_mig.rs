#![forbid(unsafe_code)]

//! Darwin `mach_vm` (`4800..4821`) MIG KernelServer Handlers:
//! - `4800`: `mach_vm_allocate` (`VM_MAKE_TAG` `user_tag` extraction)
//! - `4801`: `mach_vm_deallocate`
//! - `4802`: `mach_vm_protect` (`MAP_JIT` `W+X`-aware via `TaskVmSpace::mprotect_region_raw`)
//! - `4811`: `mach_vm_map` (`VM_MAKE_TAG` `user_tag` + `VM_PROT_IS_MASK`-aware zero-copy `NamedEntryBacking::SharedPages` + `align_mask` + `VM_FLAGS_RETURN_DATA_ADDR` / `4K`)
//! - `4813` / `4821`: `mach_vm_remap` / `mach_vm_remap_new` (`vm_mig_remap.rs`)
//!
//! `mach_vm_read` / `mach_vm_copy` / `mach_vm_read_overwrite` / `mach_vm_page_*query` (`4804`/`4807`/`4808`/`4814`/`4820`)
//! live in `crate::vm_read_query_mig`; `mach_vm_region*` (`4815`/`4816`), `mach_make_memory_entry*` (`203`/`215`/`4817`),
//! and `mach_memory_entry_*` (`4900..=4902`) live in `crate::vm_memory_entry_mig` and are re-exported here.

use super::*;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::arch::USER_CANONICAL_LIMIT;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};

pub use crate::vm_memory_entry_mig::*;

#[path = "vm_mig_remap.rs"]
mod vm_mig_remap;

/// `xnu/osfmk/mach/vm_statistics.h`: return exact `mapped_page + (offset & 0xFFF)` data address.
pub const VM_FLAGS_RETURN_DATA_ADDR: i32 = 0x0010_0000;
/// `xnu/osfmk/mach/vm_statistics.h`: 4K data-address return flag (`0x0080_0000`).
pub const VM_FLAGS_RETURN_4K_DATA_ADDR: i32 = 0x0080_0000;
const VM_RETURN_DATA_ADDR_MASK: i32 = VM_FLAGS_RETURN_DATA_ADDR | VM_FLAGS_RETURN_4K_DATA_ADDR;
/// `xnu/osfmk/mach/vm_prot.h`: `VM_PROT_IS_MASK = 0x40`.
pub(crate) const VM_PROT_IS_MASK_FLAG: i32 = 0x40;
const VM_MIG_TAG_SHARDS: usize = 16;
const MAX_VM_MIG_TAGS_PER_SHARD: usize = 128;

type VmMigEventHookFn = fn(u32, u32, u64, usize);

#[repr(align(64))]
struct VmMigTagShard(IrqRwLock<BTreeMap<(u32, u64), u8>>);

impl VmMigTagShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static VM_MIG_EVENT_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static VM_MIG_EVENT_HOOK: IrqRwLock<Option<VmMigEventHookFn>> = IrqRwLock::new(None);
static VM_MIG_TAG_COUNT: AtomicUsize = AtomicUsize::new(0);
static VM_MIG_TAG_SHARDS_TABLE: [VmMigTagShard; VM_MIG_TAG_SHARDS] = [
    VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(),
    VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(),
    VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(),
    VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(), VmMigTagShard::new(),
];

#[inline]
fn vm_mig_tag_shard_idx(pid: u32, va: u64) -> usize {
    let h = (pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (va >> 12).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    ((h ^ (h >> 32)) as usize) & (VM_MIG_TAG_SHARDS - 1)
}

#[inline]
fn notify_vm_mig_event(mig_id: u32, pid: u32, va: u64, size: usize) {
    if !VM_MIG_EVENT_HOOK_PRESENT.load(Ordering::Acquire) {
        return;
    }
    if let Some(hook) = *VM_MIG_EVENT_HOOK.read() {
        hook(mig_id, pid, va, size);
    }
}

#[inline]
fn record_vm_mig_user_tag(pid: u32, va: u64, tag: u8) {
    if tag == 0 {
        return;
    }
    let page_va = va & !0xFFFu64;
    let idx = vm_mig_tag_shard_idx(pid, page_va);
    let mut g = VM_MIG_TAG_SHARDS_TABLE[idx].0.write();
    if let Some(slot) = g.get_mut(&(pid, page_va)) {
        *slot = tag;
        return;
    }
    if g.len() >= MAX_VM_MIG_TAGS_PER_SHARD && g.pop_first().is_some() {
        VM_MIG_TAG_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
    if g.insert((pid, page_va), tag).is_none() {
        VM_MIG_TAG_COUNT.fetch_add(1, Ordering::Release);
    }
}

#[inline]
fn evict_vm_mig_user_tag(pid: u32, va: u64) {
    if VM_MIG_TAG_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let page_va = va & !0xFFFu64;
    let idx = vm_mig_tag_shard_idx(pid, page_va);
    if VM_MIG_TAG_SHARDS_TABLE[idx].0.read().contains_key(&(pid, page_va)) {
        if VM_MIG_TAG_SHARDS_TABLE[idx].0.write().remove(&(pid, page_va)).is_some() {
            VM_MIG_TAG_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

pub(self) fn validate_shared_overwrite_precheck(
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

impl IokitMigServer {
    /// Registers an optional VM-MIG event hook `(mig_id, pid, va, size)`.
    pub fn register_vm_mig_event_hook(hook: fn(u32, u32, u64, usize)) {
        *VM_MIG_EVENT_HOOK.write() = Some(hook);
        VM_MIG_EVENT_HOOK_PRESENT.store(true, Ordering::Release);
    }

    /// Returns whether the optional VM-MIG event hook is registered (0-lock).
    #[inline]
    pub fn vm_mig_event_hook_present() -> bool {
        VM_MIG_EVENT_HOOK_PRESENT.load(Ordering::Acquire)
    }

    /// Returns the active entry count in the 16-shard VM-MIG user-tag table.
    #[inline]
    pub fn vm_mig_tracked_tag_count() -> usize {
        VM_MIG_TAG_COUNT.load(Ordering::Acquire)
    }

    /// Looks up a tracked `VM_MAKE_TAG` user tag for `(pid, va)` (0-lock when table is empty).
    #[inline]
    pub fn lookup_vm_mig_user_tag(pid: u32, va: u64) -> Option<u8> {
        if VM_MIG_TAG_COUNT.load(Ordering::Acquire) == 0 {
            return None;
        }
        let page_va = va & !0xFFFu64;
        let idx = vm_mig_tag_shard_idx(pid, page_va);
        VM_MIG_TAG_SHARDS_TABLE[idx].0.read().get(&(pid, page_va)).copied()
    }

    /// Clears all tracked VM-MIG user tags for `pid` (0-lock when table is empty).
    pub fn clear_vm_mig_user_tags_for_pid(pid: u32) {
        if VM_MIG_TAG_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        for shard in &VM_MIG_TAG_SHARDS_TABLE {
            let has_pid = shard.0.read().range((pid, 0)..=(pid, u64::MAX)).next().is_some();
            if !has_pid {
                continue;
            }
            let mut g = shard.0.write();
            let before = g.len();
            g.retain(|&(p, _), _| p != pid);
            let removed = before - g.len();
            if removed > 0 {
                VM_MIG_TAG_COUNT.fetch_sub(removed, Ordering::AcqRel);
            }
        }
    }

    /// Returns the memory addresses of all 16 `VM_MIG_TAG_SHARDS_TABLE` 64B-aligned shards.
    pub fn vm_mig_tag_shard_addrs() -> [usize; VM_MIG_TAG_SHARDS] {
        core::array::from_fn(|i| &VM_MIG_TAG_SHARDS_TABLE[i] as *const VmMigTagShard as usize)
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
        let alloc_size = size.max(4096);
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy_tagged(
            addr_in,
            anywhere,
            overwrite,
            alloc_size,
            0xFFF,
            rxnu_mach::vm::VmProt::RW,
            user_tag,
        )?;
        record_vm_mig_user_tag(task.pid, out_va, user_tag);
        notify_vm_mig_event(4800, task.pid, out_va, alloc_size);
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
            evict_vm_mig_user_tag(task.pid, page_va);
            notify_vm_mig_event(4801, task.pid, page_va, span);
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
            task.vm.lock().mprotect_region_raw_allow_rwx(
                start_page,
                aligned_len,
                new_prot_raw,
                task.is_single_user_null_bootstrap(),
            )?;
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
            // XNU `osfmk/vm/vm_map.c:4455-4470`: exceeding a `named_entry`'s protection without
            // `VM_PROT_IS_MASK` returns `KERN_INVALID_RIGHT` (17), which Chromium's
            // `CheckPlatformHandlePermissionsCorrespondToMode` specifically checks.
            if (max_prot_raw & VM_PROT_IS_MASK_FLAG) == 0
                && (max_prot_raw & 0x07) != 0
                && ((max_prot_raw & 0x07) & !avail_prot) != 0
            {
                return Err(KernReturn::InvalidRight);
            }
            if (cur_prot_raw & VM_PROT_IS_MASK_FLAG) == 0
                && ((cur_prot_raw & 0x07) & !avail_prot) != 0
            {
                return Err(KernReturn::InvalidRight);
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
        record_vm_mig_user_tag(task.pid, out_va, user_tag);
        notify_vm_mig_event(4811, task.pid, out_va, size.max(4096));
        Ok(Self::encode_single_u64_reply(req_hdr, out_va))
    }
}
