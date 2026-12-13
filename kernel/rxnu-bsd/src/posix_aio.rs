#![forbid(unsafe_code)]

//! Stage M96 (`v18.1.0`) — Darwin / POSIX Asynchronous I/O Engine (`xnu/bsd/kern/kern_aio.c`,
//! `#313 aio_fsync`, `#314 aio_return`, `#315 aio_suspend`, `#316 aio_cancel`, `#317 aio_error`,
//! `#318 aio_read`, `#319 aio_write`, `#320 lio_listio`, `#421 aio_suspend_nocancel`) +
//! `sysctl kern.posix_aio_summary` (`[1, 177]`).

pub use crate::posix_aio_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;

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

/// Kernel-wide POSIX Asynchronous I/O Engine (`#313..#320`, `#421`) keyed by `(pid, aiocbp_va)`.
pub struct PosixAioSubsystem {
    completions: IrqSpinLock<BTreeMap<(u32, u64), AioCompletionRecord>>,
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
            completions: IrqSpinLock::new(BTreeMap::new()),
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
        self.completions.lock().len()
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
        self.completions
            .lock()
            .retain(|&(entry_pid, _), _| entry_pid != pid);
    }

    /// Counts active unconsumed completion records for `pid` matching `fd` (and `aiocbp_va` if non-zero).
    pub fn completed_count_for_fd(&self, pid: u32, fd: i32, aiocbp_va: u64) -> usize {
        self.completions
            .lock()
            .iter()
            .filter(|(key, rec)| {
                key.0 == pid
                    && !rec.canceled
                    && rec.fd == fd
                    && (aiocbp_va == 0 || key.1 == aiocbp_va)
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
                self.completions.lock().insert(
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
                self.completions.lock().insert(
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
                self.completions.lock().insert(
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
                self.completions.lock().insert(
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

    /// Handles `#318 aio_read(struct aiocb *aiocbp)`.
    pub fn handle_sys_aio_read(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let aiocbp_va = frame.arg0_rdi;
        let cb = Self::read_user_aiocb(proc, aiocbp_va)?;
        self.execute_read_cb(proc, aiocbp_va, &cb)?;
        Ok(0)
    }

    /// Handles `#319 aio_write(struct aiocb *aiocbp)`.
    pub fn handle_sys_aio_write(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let aiocbp_va = frame.arg0_rdi;
        let cb = Self::read_user_aiocb(proc, aiocbp_va)?;
        self.execute_write_cb(proc, aiocbp_va, &cb)?;
        Ok(0)
    }

    /// Handles `#313 aio_fsync(int op, struct aiocb *aiocbp)`.
    pub fn handle_sys_aio_fsync(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let op = frame.arg0_rdi as i32;
        let aiocbp_va = frame.arg1_rsi;
        if op != 0 && op != O_SYNC_AIO && op != O_DSYNC_AIO {
            return Err(Errno::Einval);
        }
        let cb = Self::read_user_aiocb(proc, aiocbp_va)?;
        if cb.aio_fildes < 0 {
            return Err(Errno::Ebadf);
        }
        let _ = proc.fds.lock().get_fd_flags(cb.aio_fildes)?;
        self.completions.lock().insert(
            (proc.pid, aiocbp_va),
            AioCompletionRecord {
                fd: cb.aio_fildes,
                error_code: 0,
                result_bytes: 0,
                canceled: false,
            },
        );
        self.aio_fsyncs.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles `#317 aio_error(const struct aiocb *aiocbp)`.
    pub fn handle_sys_aio_error(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let aiocbp_va = frame.arg0_rdi;
        if aiocbp_va == 0 {
            return Err(Errno::Einval);
        }
        let guard = self.completions.lock();
        let rec = guard.get(&(proc.pid, aiocbp_va)).ok_or(Errno::Einval)?;
        Ok(rec.error_code as i64)
    }

    /// Handles `#314 aio_return(struct aiocb *aiocbp)` with POSIX single-consumption semantics.
    pub fn handle_sys_aio_return(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let aiocbp_va = frame.arg0_rdi;
        if aiocbp_va == 0 {
            return Err(Errno::Einval);
        }
        let rec = self
            .completions
            .lock()
            .remove(&(proc.pid, aiocbp_va))
            .ok_or(Errno::Einval)?;
        Ok(rec.result_bytes)
    }

    /// Handles `#315 aio_suspend(list, nent, timeoutp)` and `#421 aio_suspend_nocancel`.
    pub fn handle_sys_aio_suspend(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let list_va = frame.arg0_rdi;
        let nent = frame.arg1_rsi as i32;
        let timeout_va = frame.arg2_rdx;
        if list_va == 0 || nent <= 0 || !(1..=AIO_LISTIO_MAX).contains(&(nent as usize)) {
            return Err(Errno::Einval);
        }
        if timeout_va != 0 {
            let raw_ts = proc
                .task
                .vm
                .lock()
                .read_user_bytes(timeout_va, AIO_TIMESPEC64_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            let ts = AioTimespec64Wire::decode(&raw_ts).ok_or(Errno::Einval)?;
            if !ts.is_valid() {
                return Err(Errno::Einval);
            }
        }
        let count = nent as usize;
        let raw_ptrs = proc
            .task
            .vm
            .lock()
            .read_user_bytes(list_va, count * AIO_PTR64_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let guard = self.completions.lock();
        let mut any_tracked = false;
        for chunk in raw_ptrs.chunks_exact(AIO_PTR64_WIRE_LEN) {
            let ptr = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            if ptr != 0 && guard.contains_key(&(proc.pid, ptr)) {
                any_tracked = true;
                break;
            }
        }
        drop(guard);
        if !any_tracked {
            return Err(Errno::Eagain);
        }
        self.aio_suspends.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles `#316 aio_cancel(int fd, struct aiocb *aiocbp)`.
    pub fn handle_sys_aio_cancel(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let aiocbp_va = frame.arg1_rsi;
        if fd < 0 {
            return Err(Errno::Ebadf);
        }
        self.aio_cancels.fetch_add(1, Ordering::Relaxed);
        let _completed_matching = self.completed_count_for_fd(proc.pid, fd, aiocbp_va);
        Ok(AIO_ALLDONE as i64)
    }

    /// Handles `#320 lio_listio(int mode, struct aiocb *const list[], int nent, struct sigevent *sigp)`.
    pub fn handle_sys_lio_listio(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let mode = frame.arg0_rdi as i32;
        let list_va = frame.arg1_rsi;
        let nent = frame.arg2_rdx as i32;
        let _sigp_va = frame.arg3_r10;
        if (mode != LIO_WAIT && mode != LIO_NOWAIT)
            || list_va == 0
            || nent <= 0
            || !(1..=AIO_LISTIO_MAX).contains(&(nent as usize))
        {
            return Err(Errno::Einval);
        }
        let count = nent as usize;
        let raw_ptrs = proc
            .task
            .vm
            .lock()
            .read_user_bytes(list_va, count * AIO_PTR64_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;

        let mut batch: Vec<(u64, Aiocb64Wire)> = Vec::with_capacity(count);
        for chunk in raw_ptrs.chunks_exact(AIO_PTR64_WIRE_LEN) {
            let cb_ptr = u64::from_le_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            if cb_ptr == 0 {
                continue;
            }
            let cb = Self::read_user_aiocb(proc, cb_ptr)?;
            match cb.aio_lio_opcode {
                LIO_NOP => {}
                LIO_READ | LIO_WRITE => {
                    let _ = Self::validate_rw_aiocb(&cb)?;
                    batch.push((cb_ptr, cb));
                }
                _ => return Err(Errno::Einval),
            }
        }

        for (cb_ptr, cb) in &batch {
            match cb.aio_lio_opcode {
                LIO_READ => self.execute_read_cb(proc, *cb_ptr, cb)?,
                LIO_WRITE => self.execute_write_cb(proc, *cb_ptr, cb)?,
                _ => {}
            }
        }

        self.lio_batches.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Unified router entry point for Darwin POSIX AIO syscalls (`#313..#320`, `#421`).
    pub fn handle_aio_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        match num {
            SYS_AIO_FSYNC_NUM => self.handle_sys_aio_fsync(proc, frame),
            SYS_AIO_RETURN_NUM => self.handle_sys_aio_return(proc, frame),
            SYS_AIO_SUSPEND_NUM | SYS_AIO_SUSPEND_NOCANCEL_NUM => {
                self.handle_sys_aio_suspend(proc, frame)
            }
            SYS_AIO_CANCEL_NUM => self.handle_sys_aio_cancel(proc, frame),
            SYS_AIO_ERROR_NUM => self.handle_sys_aio_error(proc, frame),
            SYS_AIO_READ_NUM => self.handle_sys_aio_read(proc, frame),
            SYS_AIO_WRITE_NUM => self.handle_sys_aio_write(proc, frame),
            SYS_LIO_LISTIO_NUM => self.handle_sys_lio_listio(proc, frame),
            _ => Err(Errno::Enosys),
        }
    }

    /// Formats `sysctl kern.posix_aio_summary` (`[1, 177]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        let active = self.completions.lock().len();
        format!(
            "active_slots={} reads={} writes={} fsyncs={} lio_batches={} suspends={} cancels={} bytes={}",
            active,
            self.aio_reads.load(Ordering::Relaxed),
            self.aio_writes.load(Ordering::Relaxed),
            self.aio_fsyncs.load(Ordering::Relaxed),
            self.lio_batches.load(Ordering::Relaxed),
            self.aio_suspends.load(Ordering::Relaxed),
            self.aio_cancels.load(Ordering::Relaxed),
            self.bytes_transferred.load(Ordering::Relaxed),
        )
    }
}
