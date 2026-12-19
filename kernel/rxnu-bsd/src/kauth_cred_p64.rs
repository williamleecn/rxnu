#![forbid(unsafe_code)]

//! POSIX / Darwin UID, GID, supplementary-group, and login-name mutation syscall
//! handlers (`handle_syscall`) and bounded user C-string reader for `KauthCredCache`.

use super::*;
use crate::bsm_audit_consts::KAUTH_MAXLOGNAME;
use crate::errno::{BsdResult, Errno};
use crate::syscall::consts::{
    SYS_GETGROUPS, SYS_GETLOGIN, SYS_INITGROUPS, SYS_SETEGID, SYS_SETEUID, SYS_SETGID,
    SYS_SETGROUPS, SYS_SETLOGIN, SYS_SETREGID, SYS_SETREUID, SYS_SETUID,
};
use alloc::vec::Vec;
use rxnu_hal::arch::SyscallFrame;

impl KauthCredCache {
    pub fn handle_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        match num {
            SYS_GETGROUPS => {
                let max_cnt = frame.arg0_rdi as usize;
                let list_va = frame.arg1_rsi;
                let cred = self.snapshot(proc);
                if max_cnt == 0 {
                    return Ok(cred.ngroups as i64);
                }
                if max_cnt < cred.ngroups {
                    return Err(Errno::Einval);
                }
                if list_va != 0 {
                    let mut raw = Vec::with_capacity(cred.ngroups * 4);
                    for &g in cred.groups_slice() {
                        raw.extend_from_slice(&g.to_le_bytes());
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(list_va, &raw)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(cred.ngroups as i64)
            }
            SYS_SETGROUPS | SYS_INITGROUPS => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let mut cur = (*self.snapshot(proc)).clone();
                let cnt = (frame.arg0_rdi as u32) as usize;
                let list_va = frame.arg1_rsi;
                let _gmuid = (num == SYS_INITGROUPS).then_some(frame.arg2_rdx as i32);
                if cnt > KAUTH_NGROUPS_MAX {
                    return Err(Errno::Einval);
                }
                cur.groups = [0u32; KAUTH_NGROUPS_MAX];
                if cnt == 0 {
                    cur.groups[0] = cur.egid;
                    cur.ngroups = 1;
                } else {
                    if list_va == 0 {
                        return Err(Errno::Efault);
                    }
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(list_va, cnt * 4)
                        .map_err(Errno::from_kern_return)?;
                    for i in 0..cnt {
                        cur.groups[i] = u32::from_le_bytes([
                            raw[i * 4],
                            raw[i * 4 + 1],
                            raw[i * 4 + 2],
                            raw[i * 4 + 3],
                        ]);
                    }
                    cur.ngroups = cnt;
                    cur.egid = cur.groups[0];
                    proc.egid.store(cur.egid, Ordering::Release);
                }
                proc.task.update_audit_credentials(cur.ruid, cur.euid, cur.rgid, cur.egid);
                self.install_cow(proc.pid, cur);
                Ok(0)
            }
            SYS_GETLOGIN => {
                let buf_va = frame.arg0_rdi;
                let max_len = (frame.arg1_rsi as usize).min(KAUTH_MAXLOGNAME);
                let cred = self.snapshot(proc);
                let mut bytes = cred.login.as_bytes().to_vec();
                bytes.push(0);
                if buf_va == 0 {
                    return Err(Errno::Efault);
                }
                if max_len < bytes.len() {
                    return Err(Errno::Erange);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_va, &bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_SETLOGIN => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let name = read_user_cstr_checked(proc, frame.arg0_rdi, KAUTH_MAXLOGNAME)?;
                if name.is_empty() {
                    return Err(Errno::Einval);
                }
                let mut cur = (*self.snapshot(proc)).clone();
                cur.login = name;
                self.install_cow(proc.pid, cur);
                Ok(0)
            }
            SYS_SETUID | SYS_SETEUID | SYS_SETREUID | SYS_SETGID | SYS_SETEGID | SYS_SETREGID => {
                self.apply_uid_gid_mutation(proc, num, frame)
            }
            _ => Err(Errno::Enosys),
        }
    }

    fn apply_uid_gid_mutation(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let mut cur = (*self.snapshot(proc)).clone();
        let cur_euid = proc.euid.load(Ordering::Acquire);
        let cur_ruid = proc.ruid.load(Ordering::Acquire);
        let cur_suid = proc.suid.load(Ordering::Acquire);
        let cur_rgid = proc.gid.load(Ordering::Acquire);
        let cur_egid = proc.egid.load(Ordering::Acquire);
        let cur_sgid = proc.sgid.load(Ordering::Acquire);

        match num {
            SYS_SETUID => {
                let t = frame.arg0_rdi as u32;
                if cur_euid == 0 {
                    proc.ruid.store(t, Ordering::Release);
                    proc.euid.store(t, Ordering::Release);
                    proc.suid.store(t, Ordering::Release);
                    proc.task.set_effective_uid(t);
                    cur.ruid = t;
                    cur.euid = t;
                    cur.svuid = t;
                } else if t == cur_ruid || t == cur_suid || t == cur_euid {
                    proc.euid.store(t, Ordering::Release);
                    proc.task.set_effective_uid(t);
                    cur.euid = t;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETEUID => {
                let t = frame.arg0_rdi as u32;
                if cur_euid == 0 || t == cur_ruid || t == cur_suid || t == cur_euid {
                    proc.euid.store(t, Ordering::Release);
                    proc.task.set_effective_uid(t);
                    cur.euid = t;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETREUID => {
                let r = frame.arg0_rdi as u32;
                let e = frame.arg1_rsi as u32;
                if cur_euid != 0 {
                    if r != u32::MAX && r != cur_ruid && r != cur_euid {
                        return Err(Errno::Eperm);
                    }
                    if e != u32::MAX && e != cur_ruid && e != cur_euid && e != cur_suid {
                        return Err(Errno::Eperm);
                    }
                }
                if r != u32::MAX {
                    proc.ruid.store(r, Ordering::Release);
                    cur.ruid = r;
                }
                if e != u32::MAX {
                    proc.euid.store(e, Ordering::Release);
                    proc.task.set_effective_uid(e);
                    cur.euid = e;
                    if r != u32::MAX {
                        proc.suid.store(e, Ordering::Release);
                        cur.svuid = e;
                    }
                }
            }
            SYS_SETGID => {
                let g = frame.arg0_rdi as u32;
                if cur_euid == 0 {
                    proc.gid.store(g, Ordering::Release);
                    proc.egid.store(g, Ordering::Release);
                    proc.sgid.store(g, Ordering::Release);
                    cur.rgid = g;
                    cur.egid = g;
                    cur.svgid = g;
                } else if g == cur_rgid || g == cur_sgid || g == cur_egid {
                    proc.egid.store(g, Ordering::Release);
                    cur.egid = g;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETEGID => {
                let g = frame.arg0_rdi as u32;
                if cur_euid == 0 || g == cur_rgid || g == cur_sgid || g == cur_egid {
                    proc.egid.store(g, Ordering::Release);
                    cur.egid = g;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETREGID => {
                let rg = frame.arg0_rdi as u32;
                let eg = frame.arg1_rsi as u32;
                if cur_euid != 0 {
                    if rg != u32::MAX && rg != cur_rgid && rg != cur_egid {
                        return Err(Errno::Eperm);
                    }
                    if eg != u32::MAX && eg != cur_rgid && eg != cur_egid && eg != cur_sgid {
                        return Err(Errno::Eperm);
                    }
                }
                if rg != u32::MAX {
                    proc.gid.store(rg, Ordering::Release);
                    cur.rgid = rg;
                }
                if eg != u32::MAX {
                    proc.egid.store(eg, Ordering::Release);
                    cur.egid = eg;
                    if rg != u32::MAX {
                        proc.sgid.store(eg, Ordering::Release);
                        cur.svgid = eg;
                    }
                }
            }
            _ => {}
        }
        proc.task.update_audit_credentials(cur.ruid, cur.euid, cur.rgid, cur.egid);
        self.install_cow(proc.pid, cur);
        Ok(0)
    }
}

pub(crate) fn read_user_cstr_checked(
    proc: &BsdProcess,
    va: u64,
    max_bytes: usize,
) -> BsdResult<String> {
    if va == 0 {
        return Err(Errno::Efault);
    }
    let mut vm = proc.task.vm.lock();
    let mut out = Vec::new();
    for i in 0..max_bytes {
        let b = vm
            .read_user_bytes(va + (i as u64), 1)
            .map_err(Errno::from_kern_return)?[0];
        if b == 0 {
            return String::from_utf8(out).map_err(|_| Errno::Einval);
        }
        out.push(b);
    }
    Err(Errno::Enametoolong)
}
