#![forbid(unsafe_code)]

//! Stage M37 (`v6.2.0`) & Phase LVII (`v56.0.0`) — 64 MiB Lock-Free/Lazy POSIX Shared Memory
//! (`shm_open` `#266` / `shm_unlink` `#267` / `MAP_SHARED`, `xnu/bsd/kern/posix_shm.c`), backing
//! Apple `notifyd` (`"apple.shm.notification_center"`), `logd`, `instlogd` (`0x0400_0000`), and
//! cross-process shared memory tables across isolated `CR3` hardware page tables and host tests.

use super::*;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::SharedCowFrame;

pub const MAX_POSIX_SHM_BYTES: usize = 64 * 1024 * 1024;

/// `IrqRwLock`-guarded page vector with a `Drop`-synced `AtomicUsize` length tracker.
/// `backed_len` is updated strictly inside `TrackedPagesWriteGuard::drop` *before* releasing
/// the `IrqRwWriteGuard`, enabling 0-lock fast-path checks in `ensure_backed_pages` and
/// write-existing/zero-tail bounds checks.
struct TrackedPages<T> {
    pages: IrqRwLock<Vec<T>>,
    backed_len: AtomicUsize,
}

impl<T> TrackedPages<T> {
    const fn new() -> Self {
        Self {
            pages: IrqRwLock::new(Vec::new()),
            backed_len: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn backed_len(&self) -> usize {
        self.backed_len.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Vec<T>> {
        self.pages.read()
    }

    #[inline]
    fn write(&self) -> TrackedPagesWriteGuard<'_, T> {
        TrackedPagesWriteGuard {
            guard: Some(self.pages.write()),
            backed_len: &self.backed_len,
        }
    }
}

struct TrackedPagesWriteGuard<'a, T> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, Vec<T>>>,
    backed_len: &'a AtomicUsize,
}

impl<T> core::ops::Deref for TrackedPagesWriteGuard<'_, T> {
    type Target = Vec<T>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().unwrap()
    }
}

impl<T> core::ops::DerefMut for TrackedPagesWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().unwrap()
    }
}

impl<T> Drop for TrackedPagesWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(g) = self.guard.take() {
            self.backed_len.store(g.len(), Ordering::Release);
            drop(g);
        }
    }
}

pub struct PosixShmObject {
    name: String,
    ino: u64,
    mode: AtomicU32,
    size_bytes: AtomicU64,
    hw_frames: TrackedPages<Arc<SharedCowFrame>>,
    sim_pages: TrackedPages<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>,
}

impl PosixShmObject {
    pub fn new(name: String, mode: u16) -> Arc<Self> {
        let ino = fnv1a_ino(&name) | 0x4000_0000;
        Arc::new(Self {
            name,
            ino,
            mode: AtomicU32::new(0o100000 | ((mode & 0o777) as u32)),
            size_bytes: AtomicU64::new(0),
            hw_frames: TrackedPages::new(),
            sim_pages: TrackedPages::new(),
        })
    }

    #[inline]
    pub fn backed_hw_pages(&self) -> usize {
        self.hw_frames.backed_len()
    }

    #[inline]
    pub fn backed_sim_pages(&self) -> usize {
        self.sim_pages.backed_len()
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn ino(&self) -> u64 {
        self.ino
    }

    #[inline]
    pub fn mode(&self) -> u16 {
        self.mode.load(Ordering::Acquire) as u16
    }

    #[inline]
    pub fn size_bytes(&self) -> u64 {
        self.size_bytes.load(Ordering::Acquire)
    }

    /// Ensures at least `needed_pages` 4 KiB pages are backed with a 0-lock fast-path when
    /// `backed_len >= needed_pages`. Never holds `self.hw_frames` or `self.sim_pages` write
    /// locks during frame/page allocation, freeing any raced surplus outside the lock.
    pub fn ensure_backed_pages(&self, needed_pages: usize, use_hw: bool) -> BsdResult<()> {
        if needed_pages > MAX_POSIX_SHM_BYTES / PAGE_SIZE {
            return Err(Errno::Efbig);
        }
        if use_hw {
            if self.hw_frames.backed_len() >= needed_pages {
                return Ok(());
            }
            let zero_page = [0u8; PAGE_SIZE];
            loop {
                let cur_len = self.hw_frames.backed_len();
                if cur_len >= needed_pages {
                    break;
                }
                let delta = needed_pages - cur_len;
                let mut staged = Vec::with_capacity(delta);
                for _ in 0..delta {
                    let frame = SharedCowFrame::alloc_with_data(&zero_page)
                        .map_err(Errno::from_kern_return)?;
                    staged.push(frame);
                }
                {
                    let mut hw = self.hw_frames.write();
                    if hw.len() < needed_pages {
                        let take = (needed_pages - hw.len()).min(staged.len());
                        hw.extend(staged.drain(..take));
                    }
                }
                drop(staged);
            }
        } else {
            if self.sim_pages.backed_len() >= needed_pages {
                return Ok(());
            }
            loop {
                let cur_len = self.sim_pages.backed_len();
                if cur_len >= needed_pages {
                    break;
                }
                let delta = needed_pages - cur_len;
                let mut staged = Vec::with_capacity(delta);
                for _ in 0..delta {
                    staged.push(Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE])));
                }
                {
                    let mut sp = self.sim_pages.write();
                    if sp.len() < needed_pages {
                        let take = (needed_pages - sp.len()).min(staged.len());
                        sp.extend(staged.drain(..take));
                    }
                }
                drop(staged);
            }
        }
        Ok(())
    }

    /// Updates logical object size up to `MAX_POSIX_SHM_BYTES` (`64 MiB`).
    /// Lazy on growth so `ftruncate` under `FdTable` `IrqSpinLock` never allocates physical frames
    /// with interrupts disabled; on shrink, splits off and drops surplus frames outside `IrqSpinLock`
    /// and zeroes any retained partial tail page.
    pub fn resize(&self, new_len: usize, use_hw: bool) -> BsdResult<()> {
        if new_len > MAX_POSIX_SHM_BYTES {
            return Err(Errno::Efbig);
        }
        let prev_len = self.size_bytes() as usize;
        let needed_pages = new_len.div_ceil(PAGE_SIZE);
        let tail_off = new_len % PAGE_SIZE;
        let last_idx = new_len / PAGE_SIZE;

        if use_hw {
            let mut excess_hw: Vec<Arc<SharedCowFrame>> = Vec::new();
            let mut tail_frame: Option<Arc<SharedCowFrame>> = None;
            {
                let mut hw = self.hw_frames.write();
                if needed_pages < hw.len() {
                    excess_hw = hw.split_off(needed_pages);
                }
                if new_len < prev_len && tail_off != 0 {
                    tail_frame = hw.get(last_idx).cloned();
                }
            }
            drop(excess_hw);
            if let Some(frame) = tail_frame {
                let zeros = vec![0u8; PAGE_SIZE - tail_off];
                let _ = rxnu_hal::mm::KERNEL_PMAP.copy_to_mapped_vaddr(
                    rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE
                        + frame.phys_addr()
                        + (tail_off as u64),
                    &zeros,
                );
            }
        } else {
            let mut excess_sim: Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>> = Vec::new();
            let mut tail_pg: Option<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>> = None;
            {
                let mut sp = self.sim_pages.write();
                if needed_pages < sp.len() {
                    excess_sim = sp.split_off(needed_pages);
                }
                if new_len < prev_len && tail_off != 0 {
                    tail_pg = sp.get(last_idx).cloned();
                }
            }
            drop(excess_sim);
            if let Some(pg) = tail_pg {
                pg.lock()[tail_off..PAGE_SIZE].fill(0);
            }
        }
        self.size_bytes.store(new_len as u64, Ordering::Release);
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub fn prepare_shared_mapping(
        &self,
        min_bytes: usize,
        use_hw: bool,
    ) -> BsdResult<(
        Arc<Vec<u64>>,
        Option<Arc<Vec<Arc<SharedCowFrame>>>>,
        Option<Arc<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>>,
    )> {
        if min_bytes > MAX_POSIX_SHM_BYTES {
            return Err(Errno::Efbig);
        }
        let cur = self.size_bytes() as usize;
        if cur < min_bytes {
            self.resize(min_bytes, use_hw)?;
        }
        let needed_pages = min_bytes.div_ceil(PAGE_SIZE);
        self.ensure_backed_pages(needed_pages, use_hw)?;

        if use_hw {
            let hw_clone = self.hw_frames.read().clone();
            let phys: Vec<u64> = hw_clone.iter().map(|f| f.phys_addr()).collect();
            Ok((Arc::new(phys), Some(Arc::new(hw_clone)), None))
        } else {
            let sim_clone = self.sim_pages.read().clone();
            let dummy_phys = vec![0u64; sim_clone.len()];
            Ok((Arc::new(dummy_phys), None, Some(Arc::new(sim_clone))))
        }
    }

    pub fn read_bytes_at(&self, offset: usize, dst: &mut [u8], use_hw: bool) -> BsdResult<usize> {
        let sz = self.size_bytes() as usize;
        if offset >= sz || dst.is_empty() {
            return Ok(0);
        }
        let take = (sz - offset).min(dst.len());
        let mut done = 0usize;
        while done < take {
            let pos = offset + done;
            let pidx = pos / PAGE_SIZE;
            let poff = pos % PAGE_SIZE;
            let chunk = (take - done).min(PAGE_SIZE - poff);
            if use_hw {
                let frame_opt = self.hw_frames.read().get(pidx).cloned();
                if let Some(frame) = frame_opt {
                    rxnu_hal::mm::KERNEL_PMAP
                        .copy_from_mapped_vaddr(
                            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE
                                + frame.phys_addr()
                                + (poff as u64),
                            &mut dst[done..done + chunk],
                        )
                        .map_err(|_| Errno::Eio)?;
                } else {
                    dst[done..done + chunk].fill(0);
                }
            } else {
                let pg_opt = self.sim_pages.read().get(pidx).cloned();
                if let Some(pg) = pg_opt {
                    dst[done..done + chunk].copy_from_slice(&pg.lock()[poff..poff + chunk]);
                } else {
                    dst[done..done + chunk].fill(0);
                }
            }
            done += chunk;
        }
        Ok(take)
    }

    pub fn write_bytes_at(&self, offset: usize, src: &[u8], use_hw: bool) -> BsdResult<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(src.len()).ok_or(Errno::Efbig)?;
        if end > MAX_POSIX_SHM_BYTES {
            return Err(Errno::Efbig);
        }
        self.ensure_backed_pages(end.div_ceil(PAGE_SIZE), use_hw)?;
        if end > (self.size_bytes() as usize) {
            self.size_bytes.store(end as u64, Ordering::Release);
        }
        let mut done = 0usize;
        while done < src.len() {
            let pos = offset + done;
            let pidx = pos / PAGE_SIZE;
            let poff = pos % PAGE_SIZE;
            let chunk = (src.len() - done).min(PAGE_SIZE - poff);
            if use_hw {
                let frame_opt = self.hw_frames.read().get(pidx).cloned();
                if let Some(frame) = frame_opt {
                    rxnu_hal::mm::KERNEL_PMAP
                        .copy_to_mapped_vaddr(
                            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE
                                + frame.phys_addr()
                                + (poff as u64),
                            &src[done..done + chunk],
                        )
                        .map_err(|_| Errno::Eio)?;
                }
            } else {
                let pg_opt = self.sim_pages.read().get(pidx).cloned();
                if let Some(pg) = pg_opt {
                    pg.lock()[poff..poff + chunk].copy_from_slice(&src[done..done + chunk]);
                }
            }
            done += chunk;
        }
        Ok(src.len())
    }

    /// Writes `src` at `offset` into already-backed pages only without allocating frames.
    /// Safe to invoke while holding an `IrqSpinLock` (e.g., `FdTable::pwrite` coherency with
    /// active `MAP_SHARED` regular-file mappings).
    pub fn write_existing_bytes_at(&self, offset: usize, src: &[u8], use_hw: bool) {
        if src.is_empty() {
            return;
        }
        let backed_bytes = if use_hw {
            self.hw_frames.backed_len().saturating_mul(PAGE_SIZE)
        } else {
            self.sim_pages.backed_len().saturating_mul(PAGE_SIZE)
        };
        if offset >= backed_bytes {
            return;
        }
        let take = (backed_bytes - offset).min(src.len());
        let mut done = 0usize;
        while done < take {
            let pos = offset + done;
            let pidx = pos / PAGE_SIZE;
            let poff = pos % PAGE_SIZE;
            let chunk = (take - done).min(PAGE_SIZE - poff);
            if use_hw {
                let frame_opt = self.hw_frames.read().get(pidx).cloned();
                if let Some(frame) = frame_opt {
                    let _ = rxnu_hal::mm::KERNEL_PMAP.copy_to_mapped_vaddr(
                        rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE
                            + frame.phys_addr()
                            + (poff as u64),
                        &src[done..done + chunk],
                    );
                }
            } else {
                let pg_opt = self.sim_pages.read().get(pidx).cloned();
                if let Some(pg) = pg_opt {
                    pg.lock()[poff..poff + chunk].copy_from_slice(&src[done..done + chunk]);
                }
            }
            done += chunk;
        }
        let new_end = offset.saturating_add(take);
        let cur = self.size_bytes() as usize;
        if new_end > cur {
            self.size_bytes.store(new_end as u64, Ordering::Release);
        }
    }

    /// Zeroes already-backed bytes from `new_len` up to the previous logical size without
    /// allocating or dropping frames (safe under `IrqSpinLock`, e.g. `FdTable::ftruncate`).
    pub fn zero_existing_tail_from(&self, new_len: usize, use_hw: bool) {
        let cur_sz = self.size_bytes() as usize;
        if new_len >= cur_sz {
            return;
        }
        let backed_bytes = if use_hw {
            self.hw_frames.backed_len().saturating_mul(PAGE_SIZE)
        } else {
            self.sim_pages.backed_len().saturating_mul(PAGE_SIZE)
        };
        let end = cur_sz.min(backed_bytes);
        if new_len < end {
            let zeros = [0u8; PAGE_SIZE];
            let mut pos = new_len;
            while pos < end {
                let pidx = pos / PAGE_SIZE;
                let poff = pos % PAGE_SIZE;
                let chunk = (end - pos).min(PAGE_SIZE - poff);
                if use_hw {
                    let frame_opt = self.hw_frames.read().get(pidx).cloned();
                    if let Some(frame) = frame_opt {
                        let _ = rxnu_hal::mm::KERNEL_PMAP.copy_to_mapped_vaddr(
                            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE
                                + frame.phys_addr()
                                + (poff as u64),
                            &zeros[..chunk],
                        );
                    }
                } else {
                    let pg_opt = self.sim_pages.read().get(pidx).cloned();
                    if let Some(pg) = pg_opt {
                        pg.lock()[poff..poff + chunk].fill(0);
                    }
                }
                pos += chunk;
            }
        }
        self.size_bytes.store(new_len as u64, Ordering::Release);
    }
}

pub fn normalize_posix_shm_name(raw: &str) -> BsdResult<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.contains('/') {
        return Err(Errno::Einval);
    }
    Ok(String::from(trimmed))
}

/// Number of 64B cache-line-aligned `IrqRwLock` shards backing `RamFs.posix_shm`.
pub const POSIX_SHM_SHARDS: usize = 16;

#[inline]
pub fn posix_shm_shard_index(shm_name: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in shm_name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & (POSIX_SHM_SHARDS - 1)
}

#[repr(align(64))]
pub(super) struct AlignedPosixShmShard(IrqRwLock<BTreeMap<String, Arc<PosixShmObject>>>);

impl AlignedPosixShmShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

/// Returns the alignment (in bytes) of a single `posix_shm` shard (guaranteed `>= 64`).
pub const fn posix_shm_shard_align() -> usize {
    core::mem::align_of::<AlignedPosixShmShard>()
}

/// 16-shard 64B-aligned `IrqRwLock` POSIX shared memory namespace table.
pub(super) struct ShardedPosixShm {
    shards: [AlignedPosixShmShard; POSIX_SHM_SHARDS],
    active_objects: AtomicUsize,
}

impl ShardedPosixShm {
    pub(super) const fn new() -> Self {
        Self {
            shards: [
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
                AlignedPosixShmShard::new(),
            ],
            active_objects: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn shard_for(&self, key: &str) -> &IrqRwLock<BTreeMap<String, Arc<PosixShmObject>>> {
        &self.shards[posix_shm_shard_index(key)].0
    }

    fn shard_counts(&self) -> [usize; POSIX_SHM_SHARDS] {
        let mut out = [0usize; POSIX_SHM_SHARDS];
        for (i, shard) in self.shards.iter().enumerate() {
            out[i] = shard.0.read().len();
        }
        out
    }

    #[inline]
    fn len(&self) -> usize {
        self.active_objects.load(Ordering::Acquire)
    }
}

impl RamFs {
    pub fn shm_open(
        &self,
        raw_name: &str,
        oflags: i32,
        mode: u16,
        use_hw: bool,
    ) -> BsdResult<Arc<PosixShmObject>> {
        let key = normalize_posix_shm_name(raw_name)?;
        if self.posix_shm.len() == 0 && (oflags & O_CREAT) == 0 {
            return Err(Errno::Enoent);
        }
        let shard = self.posix_shm.shard_for(&key);
        let trunc = (oflags & O_TRUNC) != 0 && (oflags & 0x3) != O_RDONLY;
        // Read-lock fast-path for existing shm segments (`notifyd`, `WindowServer`, `SecurityServer`).
        if self.posix_shm.len() != 0 {
            if let Some(existing) = shard.read().get(&key).cloned() {
                if (oflags & O_CREAT) != 0 && (oflags & O_EXCL) != 0 {
                    return Err(Errno::Eexist);
                }
                if trunc {
                    existing.resize(0, use_hw)?;
                }
                self.posix_sem.note_shm_open();
                return Ok(existing);
            }
        }
        if (oflags & O_CREAT) == 0 {
            return Err(Errno::Enoent);
        }
        let existing_opt = {
            let mut g = shard.write();
            if let Some(existing) = g.get(&key).cloned() {
                if (oflags & O_EXCL) != 0 {
                    return Err(Errno::Eexist);
                }
                Some(existing)
            } else {
                let created = PosixShmObject::new(key.clone(), mode);
                g.insert(key, Arc::clone(&created));
                self.posix_shm.active_objects.fetch_add(1, Ordering::Release);
                self.posix_sem.note_shm_open();
                return Ok(created);
            }
        };
        let existing = existing_opt.unwrap();
        if trunc {
            existing.resize(0, use_hw)?;
        }
        self.posix_sem.note_shm_open();
        Ok(existing)
    }

    pub fn shm_unlink(&self, raw_name: &str) -> BsdResult<()> {
        let key = normalize_posix_shm_name(raw_name)?;
        if self.posix_shm.len() == 0 {
            return Err(Errno::Enoent);
        }
        let removed = {
            let mut g = self.posix_shm.shard_for(&key).write();
            let r = g.remove(&key);
            if r.is_some() {
                self.posix_shm.active_objects.fetch_sub(1, Ordering::Release);
            }
            r
        };
        if removed.is_some() {
            drop(removed);
            self.posix_sem.note_shm_unlink();
            Ok(())
        } else {
            Err(Errno::Enoent)
        }
    }

    pub fn active_posix_shm_count(&self) -> usize {
        self.posix_shm.len()
    }

    pub fn posix_shm_shard_counts(&self) -> [usize; POSIX_SHM_SHARDS] {
        self.posix_shm.shard_counts()
    }
}
