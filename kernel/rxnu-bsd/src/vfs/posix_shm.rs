//! Stage M37 (`v6.2.0`) — POSIX Shared Memory (`shm_open` `#266` / `shm_unlink` `#267` / `MAP_SHARED`)
//! (`xnu/bsd/kern/posix_shm.c`), backing Apple `notifyd` (`"apple.shm.notification_center"`), `logd`,
//! and cross-process shared memory tables across isolated `CR3` hardware page tables and host tests.

use super::*;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::SharedCowFrame;

pub const MAX_POSIX_SHM_BYTES: usize = 32 * 1024 * 1024;

pub struct PosixShmObject {
    name: String,
    ino: u64,
    mode: AtomicU32,
    size_bytes: AtomicU64,
    hw_frames: IrqSpinLock<Vec<Arc<SharedCowFrame>>>,
    sim_pages: IrqSpinLock<Vec<Arc<IrqSpinLock<[u8; PAGE_SIZE]>>>>,
}

impl PosixShmObject {
    pub fn new(name: String, mode: u16) -> Arc<Self> {
        let ino = fnv1a_ino(&name) | 0x4000_0000;
        Arc::new(Self {
            name,
            ino,
            mode: AtomicU32::new(0o100000 | ((mode & 0o777) as u32)),
            size_bytes: AtomicU64::new(0),
            hw_frames: IrqSpinLock::new(Vec::new()),
            sim_pages: IrqSpinLock::new(Vec::new()),
        })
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

    pub fn resize(&self, new_len: usize, use_hw: bool) -> BsdResult<()> {
        if new_len > MAX_POSIX_SHM_BYTES {
            return Err(Errno::Efbig);
        }
        let needed_pages = (new_len + PAGE_SIZE - 1) / PAGE_SIZE;
        if use_hw {
            let mut hw = self.hw_frames.lock();
            let zero_page = [0u8; PAGE_SIZE];
            while hw.len() < needed_pages {
                let frame = SharedCowFrame::alloc_with_data(&zero_page)
                    .map_err(Errno::from_kern_return)?;
                hw.push(frame);
            }
            if needed_pages < hw.len() {
                hw.truncate(needed_pages);
            }
        } else {
            let mut sp = self.sim_pages.lock();
            while sp.len() < needed_pages {
                sp.push(Arc::new(IrqSpinLock::new([0u8; PAGE_SIZE])));
            }
            if needed_pages < sp.len() {
                sp.truncate(needed_pages);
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
        let cur = self.size_bytes() as usize;
        if cur < min_bytes {
            self.resize(min_bytes, use_hw)?;
        } else if use_hw && self.hw_frames.lock().len() * PAGE_SIZE < min_bytes {
            self.resize(cur.max(min_bytes), true)?;
        } else if !use_hw && self.sim_pages.lock().len() * PAGE_SIZE < min_bytes {
            self.resize(cur.max(min_bytes), false)?;
        }

        if use_hw {
            let hw_clone = self.hw_frames.lock().clone();
            let phys: Vec<u64> = hw_clone.iter().map(|f| f.phys_addr()).collect();
            Ok((Arc::new(phys), Some(Arc::new(hw_clone)), None))
        } else {
            let sim_clone = self.sim_pages.lock().clone();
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
                let hw = self.hw_frames.lock();
                if let Some(frame) = hw.get(pidx) {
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
                let sp = self.sim_pages.lock();
                if let Some(pg) = sp.get(pidx) {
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
        let end = offset.saturating_add(src.len());
        if end > (self.size_bytes() as usize) {
            self.resize(end, use_hw)?;
        }
        let mut done = 0usize;
        while done < src.len() {
            let pos = offset + done;
            let pidx = pos / PAGE_SIZE;
            let poff = pos % PAGE_SIZE;
            let chunk = (src.len() - done).min(PAGE_SIZE - poff);
            if use_hw {
                let hw = self.hw_frames.lock();
                if let Some(frame) = hw.get(pidx) {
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
                let sp = self.sim_pages.lock();
                if let Some(pg) = sp.get(pidx) {
                    pg.lock()[poff..poff + chunk].copy_from_slice(&src[done..done + chunk]);
                }
            }
            done += chunk;
        }
        Ok(src.len())
    }
}

pub fn normalize_posix_shm_name(raw: &str) -> BsdResult<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.contains('/') {
        return Err(Errno::Einval);
    }
    Ok(String::from(trimmed))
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
        let mut g = self.posix_shm.lock();
        if let Some(existing) = g.get(&key).cloned() {
            if (oflags & O_CREAT) != 0 && (oflags & O_EXCL) != 0 {
                return Err(Errno::Eexist);
            }
            if (oflags & O_TRUNC) != 0 && (oflags & 0x3) != O_RDONLY {
                existing.resize(0, use_hw)?;
            }
            self.posix_sem.note_shm_open();
            return Ok(existing);
        }
        if (oflags & O_CREAT) == 0 {
            return Err(Errno::Enoent);
        }
        let created = PosixShmObject::new(key.clone(), mode);
        g.insert(key, Arc::clone(&created));
        self.posix_sem.note_shm_open();
        Ok(created)
    }

    pub fn shm_unlink(&self, raw_name: &str) -> BsdResult<()> {
        let key = normalize_posix_shm_name(raw_name)?;
        if self.posix_shm.lock().remove(&key).is_some() {
            self.posix_sem.note_shm_unlink();
            Ok(())
        } else {
            Err(Errno::Enoent)
        }
    }

    pub fn active_posix_shm_count(&self) -> usize {
        self.posix_shm.lock().len()
    }
}
