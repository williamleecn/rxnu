#![forbid(unsafe_code)]

//! Stage M100 (`v19.0.0` Centennial Milestone GA) — Darwin `#360 bsdthread_create` &
//! `#361 bsdthread_terminate` (`libpthread` Kernel-Allocated Stack & `_opaque_pthread_t` Shims),
//! `#537 pivot_root` Container Rootfs Isolation (`RamFs`-native, zero APFS coupling), &
//! `sysctl kern.rxnu_centennial_summary` (`[1, 181]`) Subsystem.

pub use crate::rxnu_centennial_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use rxnu_mach::vm::VmProt;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{normalize_vfs_path, resolve_cwd_path, VfsEntry};

struct SyncedBTreeMapWriteGuard<'a, K, V> {
    guard: IrqRwWriteGuard<'a, BTreeMap<K, V>>,
    active_count: &'a AtomicUsize,
}

impl<K, V> Deref for SyncedBTreeMapWriteGuard<'_, K, V> {
    type Target = BTreeMap<K, V>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<K, V> DerefMut for SyncedBTreeMapWriteGuard<'_, K, V> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<K, V> Drop for SyncedBTreeMapWriteGuard<'_, K, V> {
    #[inline]
    fn drop(&mut self) {
        // Store the exact post-mutation count strictly before `IrqRwWriteGuard` releases the lock.
        self.active_count.store(self.guard.len(), Ordering::Release);
    }
}

struct SyncedBTreeMap<K, V> {
    inner: IrqRwLock<BTreeMap<K, V>>,
    active_count: AtomicUsize,
}

impl<K, V> SyncedBTreeMap<K, V> {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
            active_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn has_active(&self) -> bool {
        self.active_count.load(Ordering::Acquire) != 0
    }

    #[inline]
    fn active_len(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<K, V>> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> SyncedBTreeMapWriteGuard<'_, K, V> {
        SyncedBTreeMapWriteGuard {
            guard: self.inner.write(),
            active_count: &self.active_count,
        }
    }
}

/// Per-thread kernel tracking descriptor registered by `#360 bsdthread_create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BsdThreadRecord {
    pub tid: u64,
    pub stack_base: u64,
    pub alloc_len: usize,
    pub func_va: u64,
    pub arg_va: u64,
}

/// Per-process active container rootfs isolation pivot registered by `#537 pivot_root`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PivotRootRecord {
    pub new_root: String,
    pub old_root: String,
}

/// Resolves and normalizes a user pathname, verifying it refers to an existing `RamFs` directory.
fn resolve_existing_directory(proc: &BsdProcess, raw_path: &str) -> BsdResult<String> {
    if raw_path.is_empty() {
        return Err(Errno::Einval);
    }
    let norm = if raw_path.starts_with('/') {
        normalize_vfs_path(raw_path)?
    } else {
        let cwd = proc.cwd.lock().clone();
        resolve_cwd_path(&cwd, raw_path)?
    };
    match proc.vfs.lookup_ex(&norm, true)? {
        VfsEntry::Directory(_) => Ok(norm),
        _ => Err(Errno::Enotdir),
    }
}

/// Kernel-wide Stage M100 Centennial subsystem managing Darwin `#360 bsdthread_create` /
/// `#361 bsdthread_terminate` user thread allocations and `#537 pivot_root` container rootfs pivots.
pub struct RxnuCentennialSubsystem {
    threads: SyncedBTreeMap<(u32, u64), BsdThreadRecord>,
    pivots: SyncedBTreeMap<u32, PivotRootRecord>,
    next_stack_slot: AtomicU64,
    threads_created: AtomicU64,
    threads_terminated: AtomicU64,
    pivot_ops: AtomicU64,
    pivot_rollbacks: AtomicU64,
}

impl Default for RxnuCentennialSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl RxnuCentennialSubsystem {
    /// Creates an empty `RxnuCentennialSubsystem` with zeroed thread and container pivot counters.
    pub const fn new() -> Self {
        Self {
            threads: SyncedBTreeMap::new(),
            pivots: SyncedBTreeMap::new(),
            next_stack_slot: AtomicU64::new(0),
            threads_created: AtomicU64::new(0),
            threads_terminated: AtomicU64::new(0),
            pivot_ops: AtomicU64::new(0),
            pivot_rollbacks: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_threads_count(&self) -> usize {
        self.threads.active_len()
    }

    #[inline]
    pub fn threads_created_count(&self) -> u64 {
        self.threads_created.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn threads_terminated_count(&self) -> u64 {
        self.threads_terminated.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_pivots_count(&self) -> usize {
        self.pivots.active_len()
    }

    #[inline]
    pub fn pivot_ops_count(&self) -> u64 {
        self.pivot_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn pivot_rollbacks_count(&self) -> u64 {
        self.pivot_rollbacks.load(Ordering::Relaxed)
    }

    /// Looks up a live `BsdThreadRecord` for `(pid, pthread_va)`.
    #[inline]
    pub fn lookup_thread(&self, pid: u32, pthread_va: u64) -> Option<BsdThreadRecord> {
        if !self.threads.has_active() {
            return None;
        }
        self.threads.read().get(&(pid, pthread_va)).copied()
    }

    /// Looks up the active `PivotRootRecord` for `pid`, if pivoted.
    #[inline]
    pub fn lookup_pivot(&self, pid: u32) -> Option<PivotRootRecord> {
        if !self.pivots.has_active() {
            return None;
        }
        self.pivots.read().get(&pid).cloned()
    }

    /// Releases any residual BSD thread records and active container root pivot when `pid` exits.
    pub fn cleanup_on_exit(&self, pid: u32) {
        if self.threads.has_active() {
            let has_thread = self
                .threads
                .read()
                .range((pid, 0)..=(pid, u64::MAX))
                .next()
                .is_some();
            if has_thread {
                self.threads
                    .write()
                    .retain(|&(owner_pid, _), _| owner_pid != pid);
            }
        }
        if self.pivots.has_active() && self.pivots.read().contains_key(&pid) {
            let _ = self.pivots.write().remove(&pid);
        }
    }

    /// Records a live 4-core SMP scheduler `#360 bsdthread_create` Ring-3 thread spawn.
    #[inline]
    pub fn record_sched_thread_create(&self) {
        self.threads_created.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a live 4-core SMP scheduler `#361 bsdthread_terminate` Ring-3 thread exit.
    #[inline]
    pub fn record_sched_thread_terminate(&self) {
        self.threads_terminated.fetch_add(1, Ordering::Relaxed);
    }

    /// Handles Darwin BSD syscall `#360 bsdthread_create(func_va, func_arg, stack_arg, pthread_arg, flags)`.
    pub fn handle_sys_bsdthread_create(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let func_va = frame.arg0_rdi;
        let func_arg = frame.arg1_rsi;
        let stack_arg = frame.arg2_rdx;
        let pthread_arg = frame.arg3_r10;
        let flags = frame.arg4_r8 as u32;

        if func_va == 0 {
            return Err(Errno::Einval);
        }

        let (pthread_va, stack_base, alloc_len) = if (flags & PTHREAD_START_CUSTOM) != 0 {
            if pthread_arg == 0 || (pthread_arg & BSDTHREAD_PAGE_OFFSET_MASK) != 0 {
                return Err(Errno::Einval);
            }
            (pthread_arg, pthread_arg, 0usize)
        } else {
            let stack_sz = if stack_arg == 0 {
                BSDTHREAD_DEFAULT_STACK_SIZE
            } else {
                ((stack_arg as usize).saturating_add(BSDTHREAD_PAGE_ALIGN_MASK)
                    & !BSDTHREAD_PAGE_ALIGN_MASK)
                    .clamp(BSDTHREAD_MIN_STACK_SIZE, BSDTHREAD_MAX_STACK_SIZE)
            };
            let total_len =
                BSDTHREAD_GUARD_PAGE_SIZE + stack_sz + BSDTHREAD_PTHREAD_STRUCT_SIZE;
            let slots_needed = ((total_len as u64) + BSDTHREAD_STACK_SLOT_STRIDE - 1)
                / BSDTHREAD_STACK_SLOT_STRIDE;
            let slot = self
                .next_stack_slot
                .fetch_add(slots_needed.max(1), Ordering::Relaxed)
                % BSDTHREAD_MAX_STACK_SLOTS;
            let hint_va = BSDTHREAD_STACK_REGION_BASE + slot * BSDTHREAD_STACK_SLOT_STRIDE;

            let (mapped_base, pth_va) = {
                let mut vm = proc.task.vm.lock();
                let base = vm
                    .map_mach_vm_anonymous_lazy(hint_va, true, false, total_len, 0, VmProt::RW)
                    .map_err(Errno::from_kern_return)?;
                let pth = base + (BSDTHREAD_GUARD_PAGE_SIZE + stack_sz) as u64;
                if let Err(kr) = vm.write_user_bytes(pth, &PTHREAD_SIGNATURE_MAGIC.to_le_bytes()) {
                    let _ = vm.unmap_range(base, total_len);
                    return Err(Errno::from_kern_return(kr));
                }
                if let Err(kr) =
                    vm.write_user_bytes(pth + PTHREAD_FUNC_VA_OFFSET, &func_va.to_le_bytes())
                {
                    let _ = vm.unmap_range(base, total_len);
                    return Err(Errno::from_kern_return(kr));
                }
                (base, pth)
            };
            (pth_va, mapped_base, total_len)
        };

        let tid = proc.alloc_tid();
        self.threads.write().insert(
            (proc.pid, pthread_va),
            BsdThreadRecord {
                tid,
                stack_base,
                alloc_len,
                func_va,
                arg_va: func_arg,
            },
        );
        self.threads_created.fetch_add(1, Ordering::Relaxed);
        Ok(pthread_va as i64)
    }

    /// Handles Darwin BSD syscall `#361 bsdthread_terminate(freeaddr, freesize, kport, joinsem_or_ulock)`.
    pub fn handle_sys_bsdthread_terminate(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let freeaddr = frame.arg0_rdi;
        let _freesize = frame.arg1_rsi as usize;
        let _kport = frame.arg2_rdx as u32;
        let _joinsem_or_ulock = frame.arg3_r10 as u32;

        let removed = if !self.threads.has_active() {
            None
        } else {
            let mut threads = self.threads.write();
            if let Some(rec) = threads.remove(&(proc.pid, freeaddr)) {
                Some(rec)
            } else if freeaddr != 0 {
                let matched_key = threads
                    .range((proc.pid, 0)..=(proc.pid, u64::MAX))
                    .find(|(_, rec)| {
                        rec.stack_base == freeaddr
                            || (rec.alloc_len > 0
                                && freeaddr >= rec.stack_base
                                && freeaddr < rec.stack_base.saturating_add(rec.alloc_len as u64))
                    })
                    .map(|(&k, _)| k);
                matched_key.and_then(|k| threads.remove(&k))
            } else {
                None
            }
        };

        if let Some(rec) = removed {
            if rec.alloc_len > 0 && (rec.stack_base & BSDTHREAD_PAGE_OFFSET_MASK) == 0 {
                let _ = proc.task.vm.lock().unmap_range(rec.stack_base, rec.alloc_len);
            }
        }

        self.threads_terminated.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin/RXNU BSD syscall `#537 pivot_root(const char *new_rootfs, const char *old_rootfs)`.
    pub fn handle_sys_pivot_root(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != PIVOT_ROOT_SUPERUSER_UID {
            return Err(Errno::Eperm);
        }
        if proc.pid == PIVOT_ROOT_INIT_PID {
            return Err(Errno::Ebusy);
        }

        let new_rootfs_va = frame.arg0_rdi;
        let old_rootfs_va = frame.arg1_rsi;
        if new_rootfs_va == 0 || old_rootfs_va == 0 {
            return Err(Errno::Efault);
        }

        let (raw_new, raw_old) = {
            let mut vm = proc.task.vm.lock();
            let rn = vm
                .read_user_cstring(new_rootfs_va, PIVOT_ROOT_PATH_MAX_LEN)
                .map_err(Errno::from_kern_return)?;
            let ro = vm
                .read_user_cstring(old_rootfs_va, PIVOT_ROOT_PATH_MAX_LEN)
                .map_err(Errno::from_kern_return)?;
            (rn, ro)
        };

        if raw_new.is_empty() || raw_old.is_empty() {
            return Err(Errno::Einval);
        }

        let new_rootfs = resolve_existing_directory(proc, &raw_new)?;
        let old_rootfs = resolve_existing_directory(proc, &raw_old)?;

        if new_rootfs == old_rootfs {
            return Err(Errno::Einval);
        }

        if new_rootfs == PIVOT_ROOT_CANONICAL_ROOT {
            if !self.pivots.has_active() {
                return Err(Errno::Einval);
            }
            let mut pivots = self.pivots.write();
            if pivots.remove(&proc.pid).is_none() {
                return Err(Errno::Einval);
            }
            self.pivot_rollbacks.fetch_add(1, Ordering::Relaxed);
            return Ok(0);
        }

        self.pivots.write().insert(
            proc.pid,
            PivotRootRecord {
                new_root: new_rootfs,
                old_root: old_rootfs,
            },
        );
        self.pivot_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Formats `sysctl kern.rxnu_centennial_summary` (`[1, 181]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "milestones={} active_threads={} threads_created={} threads_terminated={} active_pivots={} pivot_ops={} rollbacks={}",
            RXNU_CENTENNIAL_MILESTONE_COUNT,
            self.threads.active_len(),
            self.threads_created.load(Ordering::Relaxed),
            self.threads_terminated.load(Ordering::Relaxed),
            self.pivots.active_len(),
            self.pivot_ops.load(Ordering::Relaxed),
            self.pivot_rollbacks.load(Ordering::Relaxed),
        )
    }
}
