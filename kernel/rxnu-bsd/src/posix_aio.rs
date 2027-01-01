#![forbid(unsafe_code)]

//! Stage M96 (`v18.1.0`) — Darwin / POSIX Asynchronous I/O Engine (`xnu/bsd/kern/kern_aio.c`,
//! `#313 aio_fsync`, `#314 aio_return`, `#315 aio_suspend`, `#316 aio_cancel`, `#317 aio_error`,
//! `#318 aio_read`, `#319 aio_write`, `#320 lio_listio`, `#421 aio_suspend_nocancel`) +
//! `sysctl kern.posix_aio_summary` (`[1, 177]`).

#[path = "posix_aio_p64.rs"]
mod posix_aio_p64;

pub use crate::posix_aio_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Per-`(pid, aiocbp_va)` completion slot tracked until single-consumption `#314 aio_return`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AioCompletionRecord {
    pub fd: i32,
    pub error_code: i32,
    pub result_bytes: i64,
    pub canceled: bool,
}

struct SyncedAioCompletionsWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, BTreeMap<(u32, u64), AioCompletionRecord>>,
    active_count: &'a AtomicUsize,
}

impl Deref for SyncedAioCompletionsWriteGuard<'_> {
    type Target = BTreeMap<(u32, u64), AioCompletionRecord>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for SyncedAioCompletionsWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedAioCompletionsWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        // Store the exact post-mutation count strictly before `IrqRwWriteGuard` releases the lock.
        self.active_count.store(self.guard.len(), Ordering::Release);
    }
}

struct SyncedAioCompletions {
    inner: IrqRwLock<BTreeMap<(u32, u64), AioCompletionRecord>>,
    active_count: AtomicUsize,
}

impl SyncedAioCompletions {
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
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<(u32, u64), AioCompletionRecord>> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> SyncedAioCompletionsWriteGuard<'_> {
        SyncedAioCompletionsWriteGuard {
            guard: self.inner.write(),
            active_count: &self.active_count,
        }
    }
}

/// Kernel-wide POSIX Asynchronous I/O Engine (`#313..#320`, `#421`) keyed by `(pid, aiocbp_va)`.
pub struct PosixAioSubsystem {
    completions: SyncedAioCompletions,
    aio_reads: AtomicU64,
    aio_writes: AtomicU64,
    aio_fsyncs: AtomicU64,
    lio_batches: AtomicU64,
    aio_suspends: AtomicU64,
    aio_cancels: AtomicU64,
    bytes_transferred: AtomicU64,
}

impl Default for PosixAioSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PosixAioSubsystem {
    /// Creates an empty const-initialized `PosixAioSubsystem` with zeroed AIO telemetry counters.
    pub const fn new() -> Self {
        Self {
            completions: SyncedAioCompletions::new(),
            aio_reads: AtomicU64::new(0),
            aio_writes: AtomicU64::new(0),
            aio_fsyncs: AtomicU64::new(0),
            lio_batches: AtomicU64::new(0),
            aio_suspends: AtomicU64::new(0),
            aio_cancels: AtomicU64::new(0),
            bytes_transferred: AtomicU64::new(0),
        }
    }

    /// Returns `true` if `num` is one of the 9 Darwin POSIX AIO BSD syscalls (`#313..#320`, `#421`).
    #[inline]
    pub const fn is_aio_syscall(num: u32) -> bool {
        matches!(
            num,
            SYS_AIO_FSYNC_NUM
                | SYS_AIO_RETURN_NUM
                | SYS_AIO_SUSPEND_NUM
                | SYS_AIO_CANCEL_NUM
                | SYS_AIO_ERROR_NUM
                | SYS_AIO_READ_NUM
                | SYS_AIO_WRITE_NUM
                | SYS_LIO_LISTIO_NUM
                | SYS_AIO_SUSPEND_NOCANCEL_NUM
        )
    }

    #[inline]
    pub fn active_slots_count(&self) -> usize {
        self.completions.active_len()
    }

    #[inline]
    pub fn aio_reads_count(&self) -> u64 {
        self.aio_reads.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn aio_writes_count(&self) -> u64 {
        self.aio_writes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn aio_fsyncs_count(&self) -> u64 {
        self.aio_fsyncs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn lio_batches_count(&self) -> u64 {
        self.lio_batches.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn aio_suspends_count(&self) -> u64 {
        self.aio_suspends.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn aio_cancels_count(&self) -> u64 {
        self.aio_cancels.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn bytes_transferred_count(&self) -> u64 {
        self.bytes_transferred.load(Ordering::Relaxed)
    }

    /// Reclaims unconsumed AIO completion slots belonging to `pid` on process teardown or `execve`.
    pub fn remove_pid(&self, pid: u32) {
        if !self.completions.has_active() {
            return;
        }
        let has_pid = self
            .completions
            .read()
            .range((pid, 0)..=(pid, u64::MAX))
            .next()
            .is_some();
        if !has_pid {
            return;
        }
        self.completions
            .write()
            .retain(|&(entry_pid, _), _| entry_pid != pid);
    }

    /// Counts active unconsumed completion records for `pid` matching `fd` (and `aiocbp_va` if non-zero).
    pub fn completed_count_for_fd(&self, pid: u32, fd: i32, aiocbp_va: u64) -> usize {
        if !self.completions.has_active() {
            return 0;
        }
        self.completions
            .read()
            .range((pid, 0)..=(pid, u64::MAX))
            .filter(|(key, rec)| {
                !rec.canceled && rec.fd == fd && (aiocbp_va == 0 || key.1 == aiocbp_va)
            })
            .count()
    }

    fn read_user_aiocb(proc: &BsdProcess, aiocbp_va: u64) -> BsdResult<Aiocb64Wire> {
        if aiocbp_va == 0 {
            return Err(Errno::Einval);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(aiocbp_va, AIOCB64_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        Aiocb64Wire::decode(&raw).ok_or(Errno::Einval)
    }

    fn validate_rw_aiocb(cb: &Aiocb64Wire) -> BsdResult<usize> {
        if cb.aio_fildes < 0 {
            return Err(Errno::Ebadf);
        }
        if cb.aio_offset < 0 || cb.aio_nbytes > (AIO_MAX_TRANSFER_LEN as u64) {
            return Err(Errno::Einval);
        }
        let nbytes = cb.aio_nbytes as usize;
        if nbytes > 0 && cb.aio_buf == 0 {
            return Err(Errno::Einval);
        }
        Ok(nbytes)
    }

    fn execute_read_cb(
        &self,
        proc: &BsdProcess,
        aiocbp_va: u64,
        cb: &Aiocb64Wire,
    ) -> BsdResult<()> {
        let nbytes = Self::validate_rw_aiocb(cb)?;
        let mut buf = vec![0u8; nbytes];
        match proc
            .fds
            .lock()
            .pread(cb.aio_fildes, &mut buf, cb.aio_offset as usize)
        {
            Ok(n) => {
                if n > 0 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(cb.aio_buf, &buf[..n])
                        .map_err(Errno::from_kern_return)?;
                }
                self.completions.write().insert(
                    (proc.pid, aiocbp_va),
                    AioCompletionRecord {
                        fd: cb.aio_fildes,
                        error_code: 0,
                        result_bytes: n as i64,
                        canceled: false,
                    },
                );
                self.aio_reads.fetch_add(1, Ordering::Relaxed);
                self.bytes_transferred
                    .fetch_add(n as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(Errno::Ebadf) => Err(Errno::Ebadf),
            Err(err) => {
                self.completions.write().insert(
                    (proc.pid, aiocbp_va),
                    AioCompletionRecord {
                        fd: cb.aio_fildes,
                        error_code: err.code() as i32,
                        result_bytes: -1,
                        canceled: false,
                    },
                );
                self.aio_reads.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn execute_write_cb(
        &self,
        proc: &BsdProcess,
        aiocbp_va: u64,
        cb: &Aiocb64Wire,
    ) -> BsdResult<()> {
        let nbytes = Self::validate_rw_aiocb(cb)?;
        let _ = proc.fds.lock().get_fd_flags(cb.aio_fildes)?;
        let buf = if nbytes > 0 {
            proc.task
                .vm
                .lock()
                .read_user_bytes(cb.aio_buf, nbytes)
                .map_err(Errno::from_kern_return)?
        } else {
            Vec::new()
        };
        match proc
            .fds
            .lock()
            .pwrite(cb.aio_fildes, &buf, cb.aio_offset as usize)
        {
            Ok(n) => {
                self.completions.write().insert(
                    (proc.pid, aiocbp_va),
                    AioCompletionRecord {
                        fd: cb.aio_fildes,
                        error_code: 0,
                        result_bytes: n as i64,
                        canceled: false,
                    },
                );
                self.aio_writes.fetch_add(1, Ordering::Relaxed);
                self.bytes_transferred
                    .fetch_add(n as u64, Ordering::Relaxed);
                Ok(())
            }
            Err(Errno::Ebadf) => Err(Errno::Ebadf),
            Err(err) => {
                self.completions.write().insert(
                    (proc.pid, aiocbp_va),
                    AioCompletionRecord {
                        fd: cb.aio_fildes,
                        error_code: err.code() as i32,
                        result_bytes: -1,
                        canceled: false,
                    },
                );
                self.aio_writes.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
    }
}
