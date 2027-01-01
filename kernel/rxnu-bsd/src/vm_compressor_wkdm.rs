#![forbid(unsafe_code)]

//! Stage M158 (`v30.3.0`) of Phase XXXII — Pure-RAM Mach `VM Compressor` (`/dev/vmcomp`):
//! - Lossless `WKdm` 16-Word LRU/Hash Dictionary 4 KiB (`1024`-word) Page Codec
//! - `O(1)` Zero-Byte `C_SLOT_TAG_ZERO_PAGE` All-Zero Page Short-Circuit
//! - Pure-RAM `c_seg` Compressed Slot Pool with FNV-1a 32-Bit Integrity Verification
//! - Crash-Safe Process Exit Reclamation (`on_process_exit`) and `sysctl [1, 239]`
//!   (`kern.vm_compressor_wkdm_summary`).

pub use crate::vm_compressor_wkdm_consts::*;

#[path = "vm_compressor_wkdm_p62.rs"]
mod vm_compressor_wkdm_p62;
pub use self::vm_compressor_wkdm_p62::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/vmcomp` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_VM_COMPRESSOR_WKDM: VmCompressorWkdmSubsystem =
    VmCompressorWkdmSubsystem::new();

struct CSlotEntry {
    owner_pid: u32,
    tag: u8,
    checksum32: u32,
    data: Vec<u8>,
}

struct CSegPool {
    next_slot_id: u32,
    compressed_pool_bytes: usize,
    slots: BTreeMap<u32, CSlotEntry>,
}

impl CSegPool {
    const fn new() -> Self {
        Self {
            next_slot_id: 1,
            compressed_pool_bytes: 0,
            slots: BTreeMap::new(),
        }
    }
}

/// Kernel-wide Stage M158 (`v30.3.0`) pure-RAM Mach `VM Compressor` (`WKdm` 16-word dictionary
/// 4 KiB lossless codec, `O(1)` zero-page short-circuit, and `/dev/vmcomp` `c_seg` pool).
struct VmCompTrackedRwLock {
    inner: IrqRwLock<CSegPool>,
    active_items: AtomicUsize,
}

struct VmCompTrackedRwLockWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, CSegPool>,
    active_items: &'a AtomicUsize,
}

impl core::ops::Deref for VmCompTrackedRwLockWriteGuard<'_> {
    type Target = CSegPool;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for VmCompTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for VmCompTrackedRwLockWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let s = &*self.guard;
        self.active_items.store(s.slots.len(), Ordering::Release);
    }
}

impl VmCompTrackedRwLock {
    const fn new(inner: CSegPool) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, CSegPool> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> VmCompTrackedRwLockWriteGuard<'_> {
        VmCompTrackedRwLockWriteGuard {
            guard: self.inner.write(),
            active_items: &self.active_items,
        }
    }
}

pub struct VmCompressorWkdmSubsystem {
    pool: VmCompTrackedRwLock,
    pages_compressed: AtomicU64,
    pages_decompressed: AtomicU64,
    zero_pages_shortcircuited: AtomicU64,
}

impl Default for VmCompressorWkdmSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl VmCompressorWkdmSubsystem {
    /// Const-constructible `VmCompressorWkdmSubsystem` with empty `c_seg` RAM pool and zeroed counters.
    pub const fn new() -> Self {
        Self {
            pool: VmCompTrackedRwLock::new(CSegPool::new()),
            pages_compressed: AtomicU64::new(0),
            pages_decompressed: AtomicU64::new(0),
            zero_pages_shortcircuited: AtomicU64::new(0),
        }
    }

    /// Compresses a 4 KiB (`4096`-byte) VM page into the pure-RAM `c_seg` pool:
    /// - Rejects `owner_pid == 0` with `Err(Errno::Einval)`.
    /// - Short-circuits all-zero pages into a `0`-byte `C_SLOT_TAG_ZERO_PAGE` slot, incrementing
    ///   both `zero_pages_shortcircuited` and `pages_compressed`.
    /// - Otherwise runs the 16-word `WKdm` dictionary encoder, storing `C_SLOT_TAG_WKDM_DICT` when
    ///   `< 4096` bytes or `C_SLOT_TAG_RAW_FALLBACK` (`4096` bytes) for high-entropy pages.
    /// - Returns `Ok((slot_id, tag, stored_bytes, checksum32))`.
    pub fn compress_page_wkdm_raw(
        &self,
        owner_pid: u32,
        page_4k: &[u8; 4096],
    ) -> BsdResult<(u32, u8, usize, u32)> {
        if owner_pid == 0 {
            return Err(Errno::Einval);
        }

        let checksum32 = fnv1a_page_checksum32(page_4k);
        let (tag, payload) = if is_zero_page_4k(page_4k) {
            (C_SLOT_TAG_ZERO_PAGE, Vec::new())
        } else if let Some(encoded) = wkdm_encode_page_4k(page_4k) {
            (C_SLOT_TAG_WKDM_DICT, encoded)
        } else {
            (C_SLOT_TAG_RAW_FALLBACK, page_4k.to_vec())
        };
        let stored_bytes = payload.len();

        let slot_id = {
            let mut pool = self.pool.write();
            if pool.next_slot_id == 0 {
                pool.next_slot_id = 1;
            }
            let id = pool.next_slot_id;
            pool.next_slot_id = pool.next_slot_id.checked_add(1).ok_or(Errno::Enomem)?;
            pool.compressed_pool_bytes = pool.compressed_pool_bytes.saturating_add(stored_bytes);
            pool.slots.insert(
                id,
                CSlotEntry {
                    owner_pid,
                    tag,
                    checksum32,
                    data: payload,
                },
            );
            id
        };

        if tag == C_SLOT_TAG_ZERO_PAGE {
            self.zero_pages_shortcircuited
                .fetch_add(1, Ordering::Relaxed);
        }
        self.pages_compressed.fetch_add(1, Ordering::Relaxed);
        Ok((slot_id, tag, stored_bytes, checksum32))
    }

    /// Decompresses a `c_seg` slot back to its exact 4 KiB (`4096`-byte) page and verifies integrity:
    /// - Returns `Err(Errno::Enoent)` if `slot_id` is absent.
    /// - Reconstructs all `4096` bytes and verifies `fnv1a_page_checksum32(&page) == stored_checksum`,
    ///   returning `Err(Errno::Eio)` on corruption or checksum mismatch.
    /// - Increments `pages_decompressed`, and when `release == true`, removes the slot and subtracts
    ///   its `stored_bytes` from `compressed_pool_bytes`.
    pub fn decompress_page_wkdm_raw(
        &self,
        slot_id: u32,
        release: bool,
    ) -> BsdResult<([u8; 4096], u32)> {
        if slot_id == 0 {
            return Err(Errno::Enoent);
        }

        let (page, stored_checksum) = if release {
            let mut pool = self.pool.write();
            let entry = pool.slots.get(&slot_id).ok_or(Errno::Enoent)?;
            let restored = Self::decode_and_verify_entry(entry)?;
            let checksum = entry.checksum32;
            if let Some(removed) = pool.slots.remove(&slot_id) {
                pool.compressed_pool_bytes =
                    pool.compressed_pool_bytes.saturating_sub(removed.data.len());
                if pool.slots.is_empty() {
                    pool.compressed_pool_bytes = 0;
                }
            }
            (restored, checksum)
        } else {
            let pool = self.pool.read();
            let entry = pool.slots.get(&slot_id).ok_or(Errno::Enoent)?;
            let restored = Self::decode_and_verify_entry(entry)?;
            (restored, entry.checksum32)
        };

        self.pages_decompressed.fetch_add(1, Ordering::Relaxed);
        Ok((page, stored_checksum))
    }

    fn decode_and_verify_entry(entry: &CSlotEntry) -> BsdResult<[u8; WKDM_PAGE_BYTES]> {
        let restored = match entry.tag {
            C_SLOT_TAG_ZERO_PAGE => {
                if !entry.data.is_empty() {
                    return Err(Errno::Eio);
                }
                [0u8; WKDM_PAGE_BYTES]
            }
            C_SLOT_TAG_WKDM_DICT => wkdm_decode_page_4k(&entry.data).ok_or(Errno::Eio)?,
            C_SLOT_TAG_RAW_FALLBACK => {
                if entry.data.len() != WKDM_PAGE_BYTES {
                    return Err(Errno::Eio);
                }
                let mut raw_page = [0u8; WKDM_PAGE_BYTES];
                raw_page.copy_from_slice(&entry.data);
                raw_page
            }
            _ => return Err(Errno::Eio),
        };

        if fnv1a_page_checksum32(&restored) != entry.checksum32 {
            return Err(Errno::Eio);
        }
        Ok(restored)
    }

    /// Serves a newline-terminated human-readable `/dev/vmcomp` telemetry snapshot for VFS `read`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let line = format!("{}\n", self.format_summary());
        let bytes = line.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/vmcomp`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_summary().len().saturating_add(1), true)
    }

    /// Services Darwin `/dev/vmcomp` character device `ioctl` commands:
    /// - `VMCOMP_IOC_COMPRESS_PAGE` (`0xC020_5701`): compresses a 4 KiB user page (or synthesized
    ///   zero/dictionary pattern page when `page_va == 0`) into the pure-RAM `c_seg` pool.
    /// - `VMCOMP_IOC_DECOMPRESS_VERIFY` (`0xC010_5702`): decompresses a `c_seg` slot, verifies its
    ///   32-bit FNV-1a checksum, and optionally releases the slot when `release_slot != 0`.
    pub fn ioctl_dev_vmcomp(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            VMCOMP_IOC_COMPRESS_PAGE => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, WKDM_COMPRESS_WIRE_LEN)?;
                let mut req = WkdmCompressWire::decode(&raw).ok_or(Errno::Einval)?;
                let page_4k = if req.page_va == 0 {
                    match req.synth_mode {
                        VMCOMP_SYNTH_ZERO => [0u8; WKDM_PAGE_BYTES],
                        VMCOMP_SYNTH_DICT_PATTERN => synthesize_wkdm_dict_page(req.pattern_seed),
                        _ => return Err(Errno::Einval),
                    }
                } else {
                    let user_bytes = Self::read_user(proc, req.page_va, WKDM_PAGE_BYTES)?;
                    let mut buf = [0u8; WKDM_PAGE_BYTES];
                    buf.copy_from_slice(&user_bytes);
                    buf
                };

                let (slot_id, tag, stored_bytes, checksum32) =
                    self.compress_page_wkdm_raw(proc.pid, &page_4k)?;
                req.out_slot_id = slot_id;
                req.out_compressed_bytes = stored_bytes as u32;
                req.out_tag = tag as u32;
                req.out_checksum32 = checksum32;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            VMCOMP_IOC_DECOMPRESS_VERIFY => {
                let ptr = Self::require_uptr(arg_va)?;
                let raw = Self::read_user(proc, ptr, WKDM_DECOMPRESS_WIRE_LEN)?;
                let mut req = WkdmDecompressWire::decode(&raw).ok_or(Errno::Einval)?;
                let (restored, checksum32) =
                    self.decompress_page_wkdm_raw(req.slot_id, req.release_slot != 0)?;
                req.out_restored_bytes = restored.len() as u32;
                req.out_checksum32 = checksum32;
                Self::write_user(proc, ptr, &req.encode())?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Crash-safe process exit cleanup: reaps all `c_seg` slots owned by `pid` and updates `compressed_pool_bytes`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 || self.pool.active_count() == 0 {
            return;
        }
        let has_pid = self
            .pool
            .read()
            .slots
            .values()
            .any(|entry| entry.owner_pid == pid);
        if !has_pid {
            return;
        }
        let mut pool = self.pool.write();
        let mut reclaimed: usize = 0;
        pool.slots.retain(|_, entry| {
            if entry.owner_pid == pid {
                reclaimed = reclaimed.saturating_add(entry.data.len());
                false
            } else {
                true
            }
        });
        pool.compressed_pool_bytes = pool.compressed_pool_bytes.saturating_sub(reclaimed);
        if pool.slots.is_empty() {
            pool.compressed_pool_bytes = 0;
        }
    }

    #[inline]
    pub fn active_cslots_count(&self) -> usize {
        self.pool.read().slots.len()
    }

    #[inline]
    pub fn compressed_pool_bytes_count(&self) -> usize {
        self.pool.read().compressed_pool_bytes
    }

    #[inline]
    pub fn pages_compressed_count(&self) -> u64 {
        self.pages_compressed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pages_decompressed_count(&self) -> u64 {
        self.pages_decompressed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn zero_pages_shortcircuited_count(&self) -> u64 {
        self.zero_pages_shortcircuited.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.vm_compressor_wkdm_summary` (`[1, 239]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        let (active_cslots, pool_bytes) = {
            let pool = self.pool.read();
            (pool.slots.len(), pool.compressed_pool_bytes)
        };
        format!(
            "active_cslots={} pool_bytes={} compressed={} decompressed={} zero_shortcircuits={}",
            active_cslots,
            pool_bytes,
            self.pages_compressed_count(),
            self.pages_decompressed_count(),
            self.zero_pages_shortcircuited_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase32Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
