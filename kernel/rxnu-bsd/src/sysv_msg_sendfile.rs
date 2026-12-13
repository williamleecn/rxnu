#![forbid(unsafe_code)]

//! Stage M97 (`v18.2.0`) — Darwin System V Message Queues (`#258 msgctl`, `#259 msgget`,
//! `#260 msgsnd`, `#261 msgrcv`, `#418 msgsnd_nocancel`, `#419 msgrcv_nocancel`), Zero-Copy
//! `#337 sendfile` (`sf_hdtr` Header/Trailer Scatter-Gather Framing), &
//! `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`) Subsystem.

pub use crate::sysv_msg_sendfile_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::signal::SIGPIPE;
use crate::vfs::{pump_hw_network_io, O_RDONLY, O_WRONLY};

const UNIX_EPOCH_BASE_SEC: i64 = 1_735_689_600;

#[inline]
fn current_unix_sec() -> i64 {
    UNIX_EPOCH_BASE_SEC + ((monotonic_ns() / 1_000_000_000) as i64)
}

#[derive(Debug, Clone)]
struct SysvMsgEntry {
    mtype: i64,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct SysvMsgQueue {
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u16,
    seq: u16,
    key: i32,
    cbytes: u64,
    qbytes: u64,
    lspid: i32,
    lrpid: i32,
    stime: i64,
    rtime: i64,
    ctime: i64,
    messages: Vec<SysvMsgEntry>,
}

impl SysvMsgQueue {
    fn to_wire_ds(&self) -> MsqidDs64Wire {
        MsqidDs64Wire {
            uid: self.uid,
            gid: self.gid,
            cuid: self.cuid,
            cgid: self.cgid,
            mode: self.mode,
            seq: self.seq,
            key: self.key,
            msg_first: 0,
            msg_last: 0,
            msg_cbytes: self.cbytes,
            msg_qnum: self.messages.len() as u64,
            msg_qbytes: self.qbytes,
            msg_lspid: self.lspid,
            msg_lrpid: self.lrpid,
            msg_stime: self.stime,
            msg_pad1: 0,
            _pad_a: 0,
            msg_rtime: self.rtime,
            msg_pad2: 0,
            msg_ctime: self.ctime,
            msg_pad3: 0,
        }
    }

    fn find_matching_index(&self, msgtyp: i64) -> Option<usize> {
        if self.messages.is_empty() {
            return None;
        }
        if msgtyp == 0 {
            Some(0)
        } else if msgtyp > 0 {
            self.messages.iter().position(|entry| entry.mtype == msgtyp)
        } else {
            let limit = msgtyp.checked_neg().unwrap_or(i64::MAX);
            let mut best: Option<(usize, i64)> = None;
            for (idx, entry) in self.messages.iter().enumerate() {
                if entry.mtype <= limit {
                    match best {
                        None => best = Some((idx, entry.mtype)),
                        Some((_, best_mtype)) if entry.mtype < best_mtype => {
                            best = Some((idx, entry.mtype));
                        }
                        _ => {}
                    }
                }
            }
            best.map(|(idx, _)| idx)
        }
    }
}

struct SysvMsgTable {
    next_msqid: i32,
    next_seq: u16,
    queues: BTreeMap<i32, SysvMsgQueue>,
    key_to_msqid: BTreeMap<i32, i32>,
}

/// Kernel-wide Darwin System V Message Queue (`#258..#261`, `#418..#419`) & Zero-Copy
/// `#337 sendfile` (`sf_hdtr`) Subsystem (`xnu/bsd/kern/sysv_msg.c`, `xnu/bsd/kern/uipc_syscalls.c`).
pub struct SysvMsgSendfileSubsystem {
    inner: IrqRwLock<SysvMsgTable>,
    queues_created: AtomicU64,
    msgs_sent: AtomicU64,
    msgs_rcvd: AtomicU64,
    sendfile_calls: AtomicU64,
    sendfile_bytes: AtomicU64,
}

impl Default for SysvMsgSendfileSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SysvMsgSendfileSubsystem {
    /// Creates an empty `SysvMsgSendfileSubsystem` with monotonic `msqid >= 100` and zeroed counters.
    pub const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(SysvMsgTable {
                next_msqid: SYSV_MSQID_BASE,
                next_seq: 1,
                queues: BTreeMap::new(),
                key_to_msqid: BTreeMap::new(),
            }),
            queues_created: AtomicU64::new(0),
            msgs_sent: AtomicU64::new(0),
            msgs_rcvd: AtomicU64::new(0),
            sendfile_calls: AtomicU64::new(0),
            sendfile_bytes: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_msqs_count(&self) -> usize {
        self.inner.read().queues.len()
    }

    #[inline]
    pub fn queues_created_count(&self) -> u64 {
        self.queues_created.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn msgs_sent_count(&self) -> u64 {
        self.msgs_sent.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn msgs_rcvd_count(&self) -> u64 {
        self.msgs_rcvd.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sendfile_calls_count(&self) -> u64 {
        self.sendfile_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn sendfile_bytes_count(&self) -> u64 {
        self.sendfile_bytes.load(Ordering::Relaxed)
    }

    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }

    fn handle_msgget(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let key = frame.arg0_rdi as i32;
        let msgflg = frame.arg1_rsi as i32;

        let mut g = self.inner.write();
        if key != IPC_PRIVATE {
            if let Some(&existing_id) = g.key_to_msqid.get(&key) {
                if g.queues.contains_key(&existing_id) {
                    if (msgflg & IPC_CREAT) != 0 && (msgflg & IPC_EXCL) != 0 {
                        return Err(Errno::Eexist);
                    }
                    return Ok(existing_id as i64);
                }
                g.key_to_msqid.remove(&key);
            }
            if (msgflg & IPC_CREAT) == 0 {
                return Err(Errno::Enoent);
            }
        }

        if g.queues.len() >= SYSV_MAX_QUEUES {
            return Err(Errno::Enospc);
        }

        let mut msqid = g.next_msqid.max(SYSV_MSQID_BASE);
        while g.queues.contains_key(&msqid) {
            msqid = msqid.checked_add(1).ok_or(Errno::Enospc)?;
        }
        g.next_msqid = msqid.saturating_add(1).max(SYSV_MSQID_BASE);

        let seq = g.next_seq;
        g.next_seq = g.next_seq.wrapping_add(1).max(1);

        let euid = proc.euid.load(Ordering::Acquire);
        let egid = proc.egid.load(Ordering::Acquire);
        let mode = (msgflg as u16) & SYSV_PERM_MODE_MASK;
        let now = current_unix_sec();

        let queue = SysvMsgQueue {
            uid: euid,
            gid: egid,
            cuid: euid,
            cgid: egid,
            mode,
            seq,
            key,
            cbytes: 0,
            qbytes: SYSV_MSQ_DEFAULT_QBYTES,
            lspid: 0,
            lrpid: 0,
            stime: 0,
            rtime: 0,
            ctime: now,
            messages: Vec::new(),
        };

        if key != IPC_PRIVATE {
            g.key_to_msqid.insert(key, msqid);
        }
        g.queues.insert(msqid, queue);
        drop(g);

        self.queues_created.fetch_add(1, Ordering::Relaxed);
        Ok(msqid as i64)
    }

    fn handle_msgsnd(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let msqid = frame.arg0_rdi as i32;
        let msgp_va = frame.arg1_rsi;
        let msgsz = frame.arg2_rdx as usize;
        let _msgflg = frame.arg3_r10 as i32;

        if msgp_va == 0 || msgsz > SYSV_MSG_MAX_SIZE {
            return Err(Errno::Einval);
        }

        let mtype_raw = Self::read_user(proc, msgp_va, SYSV_MTYPE_WIRE_LEN)?;
        let mtype = i64::from_le_bytes([
            mtype_raw[0],
            mtype_raw[1],
            mtype_raw[2],
            mtype_raw[3],
            mtype_raw[4],
            mtype_raw[5],
            mtype_raw[6],
            mtype_raw[7],
        ]);
        if mtype < 1 {
            return Err(Errno::Einval);
        }

        let payload = if msgsz > 0 {
            let body_va = msgp_va
                .checked_add(SYSV_MTYPE_WIRE_LEN as u64)
                .ok_or(Errno::Efault)?;
            Self::read_user(proc, body_va, msgsz)?
        } else {
            Vec::new()
        };

        let now = current_unix_sec();
        {
            let mut g = self.inner.write();
            let q = g.queues.get_mut(&msqid).ok_or(Errno::Einval)?;
            let next_cbytes = q
                .cbytes
                .checked_add(msgsz as u64)
                .ok_or(Errno::Eagain)?;
            if next_cbytes > q.qbytes {
                return Err(Errno::Eagain);
            }
            q.messages.push(SysvMsgEntry {
                mtype,
                data: payload,
            });
            q.cbytes = next_cbytes;
            q.lspid = proc.pid as i32;
            q.stime = now;
        }

        self.msgs_sent.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    fn handle_msgrcv(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let msqid = frame.arg0_rdi as i32;
        let msgp_va = frame.arg1_rsi;
        let msgsz_i64 = frame.arg2_rdx as i64;
        let msgtyp = frame.arg3_r10 as i64;
        let msgflg = frame.arg4_r8 as i32;

        if msgp_va == 0 || msgsz_i64 < 0 {
            return Err(Errno::Einval);
        }
        let msgsz = msgsz_i64 as usize;

        let now = current_unix_sec();
        let (entry, copy_len) = {
            let mut g = self.inner.write();
            let q = g.queues.get_mut(&msqid).ok_or(Errno::Einval)?;
            let idx = q.find_matching_index(msgtyp).ok_or(Errno::Enomsg)?;
            let msg_len = q.messages[idx].data.len();
            if msg_len > msgsz && (msgflg & MSG_NOERROR) == 0 {
                return Err(Errno::E2big);
            }
            let popped = q.messages.remove(idx);
            q.cbytes = q.cbytes.saturating_sub(popped.data.len() as u64);
            q.lrpid = proc.pid as i32;
            q.rtime = now;
            let n = popped.data.len().min(msgsz);
            (popped, n)
        };

        let mut out_wire = Vec::with_capacity(SYSV_MTYPE_WIRE_LEN + copy_len);
        out_wire.extend_from_slice(&entry.mtype.to_le_bytes());
        out_wire.extend_from_slice(&entry.data[..copy_len]);
        Self::write_user(proc, msgp_va, &out_wire)?;

        self.msgs_rcvd.fetch_add(1, Ordering::Relaxed);
        Ok(copy_len as i64)
    }

    fn handle_msgctl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let msqid = frame.arg0_rdi as i32;
        let cmd = frame.arg1_rsi as i32;
        let buf_va = frame.arg2_rdx;
        let euid = proc.euid.load(Ordering::Acquire);

        match cmd {
            IPC_RMID => {
                let mut g = self.inner.write();
                let key = {
                    let q = g.queues.get(&msqid).ok_or(Errno::Einval)?;
                    if euid != 0 && proc.uid != q.uid && euid != q.uid && euid != q.cuid {
                        return Err(Errno::Eperm);
                    }
                    q.key
                };
                g.queues.remove(&msqid);
                if key != IPC_PRIVATE && g.key_to_msqid.get(&key) == Some(&msqid) {
                    g.key_to_msqid.remove(&key);
                }
                Ok(0)
            }
            IPC_STAT => {
                if buf_va == 0 {
                    return Err(Errno::Efault);
                }
                let wire = {
                    let g = self.inner.read();
                    let q = g.queues.get(&msqid).ok_or(Errno::Einval)?;
                    q.to_wire_ds().encode()
                };
                Self::write_user(proc, buf_va, &wire)?;
                Ok(0)
            }
            IPC_SET => {
                if buf_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = Self::read_user(proc, buf_va, MSQID_DS64_WIRE_LEN)?;
                let upd = MsqidDs64Wire::decode(&raw).ok_or(Errno::Einval)?;
                if upd.msg_qbytes > SYSV_MSQ_DEFAULT_QBYTES && euid != 0 {
                    return Err(Errno::Eperm);
                }
                let now = current_unix_sec();
                let mut g = self.inner.write();
                let q = g.queues.get_mut(&msqid).ok_or(Errno::Einval)?;
                if euid != 0 && proc.uid != q.uid && euid != q.uid && euid != q.cuid {
                    return Err(Errno::Eperm);
                }
                q.mode = upd.mode & SYSV_PERM_MODE_MASK;
                q.qbytes = upd.msg_qbytes;
                q.ctime = now;
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Dispatches Darwin System V Message Queue syscalls (`#258 msgctl`, `#259 msgget`,
    /// `#260 msgsnd`, `#261 msgrcv`, `#418 msgsnd_nocancel`, `#419 msgrcv_nocancel`).
    pub fn handle_sysv_msg_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        match num {
            SYS_MSGCTL_NUM => self.handle_msgctl(proc, frame),
            SYS_MSGGET_NUM => self.handle_msgget(proc, frame),
            SYS_MSGSND_NUM | SYS_MSGSND_NOCANCEL_NUM => self.handle_msgsnd(proc, frame),
            SYS_MSGRCV_NUM | SYS_MSGRCV_NOCANCEL_NUM => self.handle_msgrcv(proc, frame),
            SYS_SENDFILE_NUM => self.handle_sys_sendfile(proc, frame),
            _ => Err(Errno::Enosys),
        }
    }

    fn append_user_iovecs(
        proc: &BsdProcess,
        iov_va: u64,
        cnt: i32,
        out_frame: &mut Vec<u8>,
    ) -> BsdResult<()> {
        if cnt < 0 || (cnt as usize) > SENDFILE_MAX_IOVECS {
            return Err(Errno::Einval);
        }
        if cnt == 0 {
            return Ok(());
        }
        if iov_va == 0 {
            return Err(Errno::Einval);
        }
        let count = cnt as usize;
        let raw_iovs = Self::read_user(proc, iov_va, count * SENDFILE_IOVEC64_WIRE_LEN)?;
        for chunk in raw_iovs.chunks_exact(SENDFILE_IOVEC64_WIRE_LEN) {
            let iov = SendfileIoVec64Wire::decode(chunk).ok_or(Errno::Einval)?;
            let seg_len = usize::try_from(iov.iov_len).map_err(|_| Errno::Einval)?;
            if seg_len == 0 {
                continue;
            }
            if iov.iov_base == 0 {
                return Err(Errno::Efault);
            }
            let next_total = out_frame
                .len()
                .checked_add(seg_len)
                .ok_or(Errno::Emsgsize)?;
            if next_total > SENDFILE_MAX_FRAME_BYTES {
                return Err(Errno::Emsgsize);
            }
            let seg = Self::read_user(proc, iov.iov_base, seg_len)?;
            out_frame.extend_from_slice(&seg);
        }
        Ok(())
    }

    /// Handles Darwin `#337 sendfile(int fd, int s, off_t offset, off_t *len, struct sf_hdtr *hdtr, int flags)`.
    pub fn handle_sys_sendfile(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let fd = frame.arg0_rdi as i32;
        let s = frame.arg1_rsi as i32;
        let offset = frame.arg2_rdx as i64;
        let nbytes_ptr_va = frame.arg3_r10;
        let hdtr_va = frame.arg4_r8;
        let flags = frame.arg5_r9 as i32;

        if offset < 0 || nbytes_ptr_va == 0 || flags != 0 {
            return Err(Errno::Einval);
        }

        let sid_opt = {
            let fg = proc.fds.lock();
            fg.check_write_syscall_guard(s, None)?;
            if (fg.get_fd_flags(s)? & 0x3) == O_RDONLY {
                return Err(Errno::Ebadf);
            }
            if fg.get_vsock_id(s).is_some() {
                None
            } else {
                Some(fg.get_socket_id(s)?)
            }
        };

        let raw_req = Self::read_user(proc, nbytes_ptr_va, 8)?;
        let requested_len = i64::from_le_bytes([
            raw_req[0], raw_req[1], raw_req[2], raw_req[3], raw_req[4], raw_req[5], raw_req[6],
            raw_req[7],
        ]);
        if requested_len < 0 {
            return Err(Errno::Einval);
        }

        let hdtr_opt = if hdtr_va != 0 {
            let raw_hdtr = Self::read_user(proc, hdtr_va, SF_HDTR64_WIRE_LEN)?;
            let hdtr = SfHdtr64Wire::decode(&raw_hdtr).ok_or(Errno::Einval)?;
            if hdtr.hdr_cnt < 0
                || hdtr.trl_cnt < 0
                || (hdtr.hdr_cnt as usize) > SENDFILE_MAX_IOVECS
                || (hdtr.trl_cnt as usize) > SENDFILE_MAX_IOVECS
                || (hdtr.hdr_cnt > 0 && hdtr.headers_va == 0)
                || (hdtr.trl_cnt > 0 && hdtr.trailers_va == 0)
            {
                return Err(Errno::Einval);
            }
            Some(hdtr)
        } else {
            None
        };

        let file_bytes = {
            let fg = proc.fds.lock();
            if (fg.get_fd_flags(fd)? & 0x3) == O_WRONLY {
                return Err(Errno::Ebadf);
            }
            match fg.get_regular_file_bytes(fd) {
                Ok(bytes) => bytes,
                Err(Errno::Ebadf) => return Err(Errno::Ebadf),
                Err(_) => return Err(Errno::Enotsup),
            }
        };

        let mut out_frame = Vec::new();
        if let Some(hdtr) = hdtr_opt {
            Self::append_user_iovecs(proc, hdtr.headers_va, hdtr.hdr_cnt, &mut out_frame)?;
        }

        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start < file_bytes.len() {
            let avail = file_bytes.len() - start;
            let take = if requested_len == 0 {
                avail
            } else {
                avail.min(usize::try_from(requested_len).unwrap_or(usize::MAX))
            };
            let next_total = out_frame.len().checked_add(take).ok_or(Errno::Emsgsize)?;
            if next_total > SENDFILE_MAX_FRAME_BYTES {
                return Err(Errno::Emsgsize);
            }
            out_frame.extend_from_slice(&file_bytes[start..start + take]);
        }

        if let Some(hdtr) = hdtr_opt {
            Self::append_user_iovecs(proc, hdtr.trailers_va, hdtr.trl_cnt, &mut out_frame)?;
        }

        let mut sent = 0usize;
        let write_res: BsdResult<()> = if out_frame.is_empty() {
            let r = if let Some(sid) = sid_opt {
                if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                    proc.vfs
                        .net_stack
                        .sendto_v6(sid, &[], None)
                        .map(|_| ())
                        .map_err(Errno::from_net_error)
                } else {
                    proc.fds.lock().write(s, &[]).map(|_| ())
                }
            } else {
                proc.fds.lock().write(s, &[]).map(|_| ())
            };
            if matches!(r, Err(Errno::Epipe)) {
                let _ = proc.signals.lock().post_signal(SIGPIPE);
            }
            r
        } else {
            let mut err_opt: Option<Errno> = None;
            while sent < out_frame.len() {
                let step = if let Some(sid) = sid_opt {
                    if proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid) {
                        proc.vfs
                            .net_stack
                            .sendto_v6(sid, &out_frame[sent..], None)
                            .map_err(Errno::from_net_error)
                    } else {
                        proc.fds.lock().write(s, &out_frame[sent..])
                    }
                } else {
                    proc.fds.lock().write(s, &out_frame[sent..])
                };
                match step {
                    Ok(0) => break,
                    Ok(n) => sent += n,
                    Err(e) => {
                        if e == Errno::Epipe {
                            let _ = proc.signals.lock().post_signal(SIGPIPE);
                        }
                        err_opt = Some(e);
                        break;
                    }
                }
            }
            match err_opt {
                Some(e) => Err(e),
                None => Ok(()),
            }
        };

        pump_hw_network_io();

        let reported = (sent as i64).to_le_bytes();
        Self::write_user(proc, nbytes_ptr_va, &reported)?;
        write_res?;

        self.sendfile_calls.fetch_add(1, Ordering::Relaxed);
        self.sendfile_bytes
            .fetch_add(out_frame.len() as u64, Ordering::Relaxed);
        Ok(0)
    }

    /// Formats `sysctl kern.sysv_msg_sendfile_summary` (`[1, 178]`) telemetry snapshot.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "active_msqs={} msqs_created={} msgs_sent={} msgs_rcvd={} sendfile_calls={} sendfile_bytes={}",
            self.active_msqs_count(),
            self.queues_created.load(Ordering::Relaxed),
            self.msgs_sent.load(Ordering::Relaxed),
            self.msgs_rcvd.load(Ordering::Relaxed),
            self.sendfile_calls.load(Ordering::Relaxed),
            self.sendfile_bytes.load(Ordering::Relaxed),
        )
    }
}
