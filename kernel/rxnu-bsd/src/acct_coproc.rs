#![forbid(unsafe_code)]

//! Stage M106 (`v20.1.0`) — BSD `#51 acct(path)` Process Exit Accounting (`struct acct`,
//! `comp_t` Base-8 Floating Point, `AHZ = 64`), Darwin `#67 oslog_coproc_reg` / `#68 oslog_coproc`
//! Co-Processor Unified Firehose Bridge, & `sysctl kern.acct_coproc_summary` (`[1, 187]`) Subsystem.

pub use crate::acct_coproc_consts::*;

use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::{alloc_file_page_cache_id, invalidate_global_page_cache_file};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{resolve_cwd_path, RamFs, VfsEntry};

struct CoprocFirehoseState {
    regs: [[u8; COPROC_UUID_LEN]; COPROC_MAX_REGISTRATIONS],
    reg_count: usize,
    ring: [Option<CoprocLogEntry>; COPROC_RING_CAPACITY],
    write_head: usize,
    next_seq: u64,
}

impl CoprocFirehoseState {
    const fn new() -> Self {
        Self {
            regs: [[0u8; COPROC_UUID_LEN]; COPROC_MAX_REGISTRATIONS],
            reg_count: 0,
            ring: [None; COPROC_RING_CAPACITY],
            write_head: 0,
            next_seq: 0,
        }
    }
}

/// Kernel-wide Stage M106 (`v20.1.0`) subsystem managing BSD `#51 acct` process exit accounting
/// and Darwin `#67 oslog_coproc_reg` / `#68 oslog_coproc` co-processor unified firehose logging.
pub struct AcctCoprocSubsystem {
    acct_path: IrqRwLock<Option<String>>,
    coproc: IrqRwLock<CoprocFirehoseState>,
    acct_records: AtomicU64,
    acct_bytes: AtomicU64,
    coproc_logs: AtomicU64,
    coproc_bytes: AtomicU64,
}

impl Default for AcctCoprocSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl AcctCoprocSubsystem {
    /// Creates an empty `AcctCoprocSubsystem` with accounting disabled and an empty co-processor ring.
    pub const fn new() -> Self {
        Self {
            acct_path: IrqRwLock::new(None),
            coproc: IrqRwLock::new(CoprocFirehoseState::new()),
            acct_records: AtomicU64::new(0),
            acct_bytes: AtomicU64::new(0),
            coproc_logs: AtomicU64::new(0),
            coproc_bytes: AtomicU64::new(0),
        }
    }

    /// Enables (`Some(norm_path)`) or disables (`None`) BSD `#51 acct` process exit accounting,
    /// enforcing root privilege (`caller_euid == 0`) and normalized absolute target path syntax.
    pub fn enable_acct_raw(&self, caller_euid: u32, norm_path: Option<&str>) -> BsdResult<bool> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        match norm_path {
            None => {
                *self.acct_path.write() = None;
                Ok(false)
            }
            Some(p) => {
                if p.is_empty()
                    || !p.starts_with('/')
                    || p == "/"
                    || p.len() > ACCT_PATH_MAX_LEN
                    || p.as_bytes().contains(&0)
                {
                    return Err(Errno::Einval);
                }
                *self.acct_path.write() = Some(String::from(p));
                Ok(true)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_and_record_with_path(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        comm: &[u8],
        uticks: u64,
        sticks: u64,
        eticks: u64,
        btime_sec: u32,
        extra_flags: u8,
        exit_stat: u8,
    ) -> Option<(String, [u8; ACCT_RECORD_WIRE_LEN])> {
        let target_path = self.acct_path.read().clone()?;

        let mut ac_comm = [0u8; ACCT_COMM_LEN];
        let copy_len = comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(comm.len())
            .min(ACCT_COMM_LEN);
        ac_comm[..copy_len].copy_from_slice(&comm[..copy_len]);

        let ac_flag = extra_flags | if uid == SUPERUSER_EUID { ASU } else { 0 };
        let wire = AcctRecordWire {
            ac_comm,
            ac_utime: encode_comp_t(uticks),
            ac_stime: encode_comp_t(sticks),
            ac_etime: encode_comp_t(eticks),
            ac_btime: btime_sec,
            ac_uid: uid,
            ac_gid: gid,
            ac_mem: 0,
            ac_io: 0,
            ac_tty: 0,
            ac_flag,
            ac_stat: exit_stat,
            ac_magic: ACCT_WIRE_MAGIC,
            ac_pid: pid,
            reserved: [0u8; 20],
        }
        .encode();

        self.acct_records.fetch_add(1, Ordering::Relaxed);
        self.acct_bytes
            .fetch_add(ACCT_RECORD_WIRE_LEN as u64, Ordering::Relaxed);
        Some((target_path, wire))
    }

    /// Builds and accounts a 64-byte `AcctRecordWire` when accounting is active (`None` when disabled),
    /// automatically setting `ASU` for `uid == 0` and encoding `uticks`/`sticks`/`eticks` via `encode_comp_t`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_record_acct_raw(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        comm: &[u8],
        uticks: u64,
        sticks: u64,
        eticks: u64,
        btime_sec: u32,
        extra_flags: u8,
        exit_stat: u8,
    ) -> Option<[u8; ACCT_RECORD_WIRE_LEN]> {
        self.build_and_record_with_path(
            pid,
            uid,
            gid,
            comm,
            uticks,
            sticks,
            eticks,
            btime_sec,
            extra_flags,
            exit_stat,
        )
        .map(|(_, wire)| wire)
    }

    /// Appends a 64-byte `AcctRecordWire` directly onto the active `RamFs` regular accounting file
    /// when a process terminates while `#51 acct` is enabled.
    pub fn on_process_exit(&self, vfs: &RamFs, pid: u32, uid: u32, exit_wstatus: i32) {
        let gid = if uid == SUPERUSER_EUID { 0 } else { 20 };
        let btime_sec = (monotonic_ns() / 1_000_000_000) as u32;
        let extra_flags = if (exit_wstatus & 0x7F) != 0 {
            AXSIG
        } else {
            0
        };
        let exit_stat = ((exit_wstatus >> 8) & 0xFF) as u8;

        let Some((target_path, wire)) = self.build_and_record_with_path(
            pid,
            uid,
            gid,
            DEFAULT_EXIT_ACCT_COMM,
            DEFAULT_EXIT_UTICKS,
            DEFAULT_EXIT_STICKS,
            DEFAULT_EXIT_ETICKS,
            btime_sec,
            extra_flags,
            exit_stat,
        ) else {
            return;
        };

        if let Ok(VfsEntry::RegularFile {
            path: file_path,
            buf,
            cache_id,
            ..
        }) = vfs.lookup_ex(&target_path, true)
        {
            buf.lock().extend_from_slice(&wire);
            let prev_cid = cache_id.swap(alloc_file_page_cache_id(), Ordering::AcqRel);
            invalidate_global_page_cache_file(prev_cid);
            vfs.ubc.invalidate_file(&file_path);
        }
    }

    /// Registers a 16-byte co-processor firmware UUID (`#67 oslog_coproc_reg`), enforcing
    /// `caller_euid == 0`, rejecting an all-zero UUID, and returning an idempotent `1..=16` handle.
    pub fn register_coproc_raw(
        &self,
        caller_euid: u32,
        uuid: [u8; COPROC_UUID_LEN],
    ) -> BsdResult<u32> {
        if caller_euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }
        if uuid == [0u8; COPROC_UUID_LEN] {
            return Err(Errno::Einval);
        }

        let mut state = self.coproc.write();
        for idx in 0..state.reg_count {
            if state.regs[idx] == uuid {
                return Ok((idx + 1) as u32);
            }
        }
        if state.reg_count >= COPROC_MAX_REGISTRATIONS {
            return Err(Errno::Enospc);
        }
        let slot = state.reg_count;
        state.regs[slot] = uuid;
        state.reg_count += 1;
        Ok((slot + 1) as u32)
    }

    /// Emits or flushes a co-processor firehose log entry (`#68 oslog_coproc`) for a registered `handle_id`.
    pub fn emit_coproc_log_raw(
        &self,
        handle_id: u32,
        op: u32,
        level: u8,
        payload: &[u8],
    ) -> BsdResult<usize> {
        let mut state = self.coproc.write();
        if handle_id == 0 || (handle_id as usize) > state.reg_count {
            return Err(Errno::Ebadf);
        }
        let uuid = state.regs[(handle_id as usize) - 1];

        match op {
            OSLOG_COPROC_OP_FLUSH => Ok(0),
            OSLOG_COPROC_OP_WRITE => {
                if payload.is_empty() || payload.len() > COPROC_MAX_PAYLOAD_LEN {
                    return Err(Errno::Einval);
                }
                state.next_seq = state.next_seq.wrapping_add(1);
                let seq = state.next_seq;
                let mut msg = [0u8; COPROC_MAX_PAYLOAD_LEN];
                msg[..payload.len()].copy_from_slice(payload);

                let ring_slot = state.write_head % COPROC_RING_CAPACITY;
                state.ring[ring_slot] = Some(CoprocLogEntry {
                    seq,
                    handle_id,
                    uuid,
                    level,
                    msg_len: payload.len(),
                    msg,
                });
                state.write_head = state.write_head.wrapping_add(1);
                drop(state);

                self.coproc_logs.fetch_add(1, Ordering::Relaxed);
                self.coproc_bytes
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                Ok(payload.len())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Returns the most recently recorded co-processor firehose log entry, if any.
    pub fn latest_coproc_log(&self) -> Option<CoprocLogEntry> {
        let state = self.coproc.read();
        if state.write_head == 0 {
            return None;
        }
        let idx = state.write_head.wrapping_sub(1) % COPROC_RING_CAPACITY;
        state.ring[idx]
    }

    /// Returns `true` when BSD `#51 acct` process exit accounting is currently active.
    #[inline]
    pub fn is_acct_active(&self) -> bool {
        self.acct_path.read().is_some()
    }

    /// Returns the normalized `RamFs` target path currently receiving BSD `#51 acct` records, if enabled.
    #[inline]
    pub fn active_acct_path(&self) -> Option<String> {
        self.acct_path.read().clone()
    }

    /// Returns total BSD `#51 acct` exit records written since boot.
    #[inline]
    pub fn acct_records_count(&self) -> u64 {
        self.acct_records.load(Ordering::Relaxed)
    }

    /// Returns total BSD `#51 acct` wire bytes written since boot.
    #[inline]
    pub fn acct_bytes_count(&self) -> u64 {
        self.acct_bytes.load(Ordering::Relaxed)
    }

    /// Returns the number of registered co-processor firmware UUID handles (`0..=16`).
    #[inline]
    pub fn coproc_regs_count(&self) -> usize {
        self.coproc.read().reg_count
    }

    /// Returns total co-processor firehose log entries emitted via `#68 oslog_coproc`.
    #[inline]
    pub fn coproc_logs_count(&self) -> u64 {
        self.coproc_logs.load(Ordering::Relaxed)
    }

    /// Returns total co-processor firehose log payload bytes emitted via `#68 oslog_coproc`.
    #[inline]
    pub fn coproc_bytes_count(&self) -> u64 {
        self.coproc_bytes.load(Ordering::Relaxed)
    }

    /// Handles Darwin BSD syscall `#51 acct(const char *path)`.
    pub fn handle_sys_acct(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let path_va = frame.arg0_rdi;
        let euid = proc.euid.load(Ordering::Acquire);

        if path_va == 0 {
            let _ = self.enable_acct_raw(euid, None)?;
            return Ok(0);
        }
        if euid != SUPERUSER_EUID {
            return Err(Errno::Eperm);
        }

        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_va, ACCT_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        if raw_path.is_empty() {
            return Err(Errno::Enoent);
        }
        let cwd = proc.cwd.lock().clone();
        let resolved = resolve_cwd_path(&cwd, &raw_path)?;

        match proc.vfs.lookup_ex(&resolved, true) {
            Ok(VfsEntry::RegularFile { .. }) => {}
            Ok(_) => return Err(Errno::Eacces),
            Err(e) => return Err(e),
        }

        let _ = self.enable_acct_raw(euid, Some(&resolved))?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#67 oslog_coproc_reg(const uuid_t uuid)`.
    pub fn handle_sys_oslog_coproc_reg(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let uuid_va = frame.arg0_rdi;
        if uuid_va == 0 {
            return Err(Errno::Efault);
        }

        let raw_uuid = proc
            .task
            .vm
            .lock()
            .read_user_bytes(uuid_va, COPROC_UUID_LEN)
            .map_err(Errno::from_kern_return)?;
        let mut uuid = [0u8; COPROC_UUID_LEN];
        uuid.copy_from_slice(&raw_uuid[..COPROC_UUID_LEN]);

        let euid = proc.euid.load(Ordering::Acquire);
        let handle_id = self.register_coproc_raw(euid, uuid)?;
        Ok(handle_id as i64)
    }

    /// Handles Darwin BSD syscall `#68 oslog_coproc(uint32_t handle, uint32_t op, uint8_t level, const void *buf, size_t len)`.
    pub fn handle_sys_oslog_coproc(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let handle_id = frame.arg0_rdi as u32;
        let op = frame.arg1_rsi as u32;
        let level = frame.arg2_rdx as u8;
        let buf_va = frame.arg3_r10;
        let len = frame.arg4_r8 as usize;

        if op == OSLOG_COPROC_OP_WRITE {
            if buf_va == 0 {
                return Err(Errno::Efault);
            }
            if len == 0 || len > COPROC_MAX_PAYLOAD_LEN {
                return Err(Errno::Einval);
            }
            let payload = proc
                .task
                .vm
                .lock()
                .read_user_bytes(buf_va, len)
                .map_err(Errno::from_kern_return)?;
            let written = self.emit_coproc_log_raw(handle_id, op, level, &payload)?;
            return Ok(written as i64);
        }

        let written = self.emit_coproc_log_raw(handle_id, op, level, &[])?;
        Ok(written as i64)
    }

    /// Formats `sysctl kern.acct_coproc_summary` (`[1, 187]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "acct_active={} acct_records={} acct_bytes={} coproc_regs={} coproc_logs={} coproc_bytes={}",
            u8::from(self.is_acct_active()),
            self.acct_records_count(),
            self.acct_bytes_count(),
            self.coproc_regs_count(),
            self.coproc_logs_count(),
            self.coproc_bytes_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU phase hub `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
