#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — msgrcv/msgctl/sendfile handlers.

use super::*;

impl SysvMsgSendfileSubsystem {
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
        if !self.inner.has_active() {
            return Err(Errno::Einval);
        }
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
                if !self.inner.has_active() {
                    return Err(Errno::Einval);
                }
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
                if !self.inner.has_active() {
                    return Err(Errno::Einval);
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
                if !self.inner.has_active() {
                    return Err(Errno::Einval);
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
}
