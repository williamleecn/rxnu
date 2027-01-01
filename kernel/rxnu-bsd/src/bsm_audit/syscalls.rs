#![forbid(unsafe_code)]

//! Darwin OpenBSM Audit syscall dispatcher (`#350..#359`, `#428`, `#429`, `#432`) and
//! `sysctl kern.bsm_audit_summary` (`[1, 151]`) telemetry formatter.

use super::*;
use crate::kauth_cred::read_user_cstr_checked;
use alloc::format;
use rxnu_mach::PortName;

impl BsmAuditKauthSubsystem {
    /// Handles Darwin OpenBSM Audit syscalls (`#350..#359`, `#428`, `#429`, `#432`).
    pub fn handle_audit_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let is_root =
            proc.euid.load(Ordering::Acquire) == 0 || proc.ruid.load(Ordering::Acquire) == 0;
        match num {
            SYS_AUDIT => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                let rec_va = frame.arg0_rdi;
                let len = frame.arg1_rsi as isize;
                if rec_va == 0 {
                    return Err(Errno::Efault);
                }
                let max_len = self.max_bufsz_atomic.load(Ordering::Acquire) as isize;
                if len <= 0 || len > max_len {
                    return Err(Errno::Einval);
                }
                let ulen = len as usize;
                let raw = read_vm(proc, rec_va, ulen)?;
                let cond_fast = self.cond_atomic.load(Ordering::Acquire);
                if cond_fast == AUC_NOAUDIT || cond_fast == AUC_DISABLED {
                    return Ok(0);
                }
                let mut g = self.audit.write();
                if g.cond == AUC_NOAUDIT || g.cond == AUC_DISABLED {
                    return Ok(0);
                }
                let aia = g
                    .proc_audit
                    .get(&proc.pid)
                    .copied()
                    .unwrap_or_else(AuditInfoAddr::initial_session);
                g.total_records += 1;
                g.total_bytes += ulen as u64;
                g.fstat_currsz += ulen as u64;
                let seq = g.total_records;
                self.total_records_atomic.store(seq, Ordering::Release);
                if g.records.len() >= BSM_RECORD_RING_CAP {
                    g.records.pop_front();
                }
                g.records.push_back(BsmAuditRecord {
                    seq,
                    pid: proc.pid,
                    auid: aia.ai_auid,
                    asid: aia.ai_asid,
                    raw_len: ulen,
                    preview: raw[..ulen.min(BSM_RECORD_PREVIEW_CAP)].to_vec(),
                });
                Ok(0)
            }
            SYS_GETAUID_CMD => {
                let out_va = frame.arg0_rdi;
                if out_va == 0 {
                    return Err(Errno::Efault);
                }
                let aia = self.proc_aia(proc.pid);
                write_vm(proc, out_va, &aia.ai_auid.to_le_bytes())?;
                Ok(0)
            }
            SYS_SETAUID => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                let in_va = frame.arg0_rdi;
                if in_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = read_vm(proc, in_va, 4)?;
                let auid = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let copy_aia = {
                    let mut g = self.audit.write();
                    let aia = g
                        .proc_audit
                        .entry(proc.pid)
                        .or_insert_with(AuditInfoAddr::initial_session);
                    aia.ai_auid = auid;
                    if auid != AU_DEFAUDITID {
                        aia.ai_flags |= AU_SESSION_FLAG_HAS_AUTHENTICATED;
                    }
                    if aia.ai_asid <= 0 {
                        aia.ai_asid = INITIAL_PID1_ASID;
                    }
                    let asid = aia.ai_asid;
                    let c = *aia;
                    g.sessions.insert(asid, c);
                    self.active_proc_audits.store(g.proc_audit.len(), Ordering::Release);
                    self.active_sessions.store(g.sessions.len(), Ordering::Release);
                    c
                };
                proc.task.update_audit_session(copy_aia.ai_auid, copy_aia.ai_asid as u32);
                Ok(0)
            }
            SYS_GETAUDIT => {
                let out_va = frame.arg0_rdi;
                if out_va == 0 {
                    return Err(Errno::Efault);
                }
                let aia = self.proc_aia(proc.pid);
                write_vm(proc, out_va, &aia.encode_legacy_24b())?;
                Ok(0)
            }
            SYS_SETAUDIT => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                let in_va = frame.arg0_rdi;
                if in_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = read_vm(proc, in_va, AUDITINFO_BYTES)?;
                let req_asid = i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
                let assigned_asid = if req_asid <= 0 { self.alloc_positive_asid() } else { req_asid };
                let mut g = self.audit.write();
                let mut aia = g
                    .proc_audit
                    .get(&proc.pid)
                    .copied()
                    .unwrap_or_else(AuditInfoAddr::initial_session);
                aia.ai_auid = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                aia.am_success = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                aia.am_failure = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
                aia.at_port = i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
                aia.at_type = AU_IPV4;
                aia.at_addr = [u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]), 0, 0, 0];
                aia.ai_asid = assigned_asid;
                if aia.ai_auid != AU_DEFAUDITID {
                    aia.ai_flags |= AU_SESSION_FLAG_HAS_AUTHENTICATED;
                }
                g.proc_audit.insert(proc.pid, aia);
                g.sessions.insert(aia.ai_asid, aia);
                self.active_proc_audits.store(g.proc_audit.len(), Ordering::Release);
                self.active_sessions.store(g.sessions.len(), Ordering::Release);
                drop(g);
                proc.task.update_audit_session(aia.ai_auid, aia.ai_asid as u32);
                Ok(0)
            }
            SYS_GETAUDIT_ADDR_CMD => {
                let out_va = frame.arg0_rdi;
                let signed_len = frame.arg1_rsi as i32;
                if out_va == 0 {
                    return Err(Errno::Efault);
                }
                if signed_len < (AUDITINFO_ADDR_BYTES as i32) {
                    return Err(Errno::E2big);
                }
                let aia = self.proc_aia(proc.pid);
                Self::write_aia_to_user(proc, out_va, signed_len as usize, &aia)?;
                Ok(0)
            }
            SYS_SETAUDIT_ADDR => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                let in_va = frame.arg0_rdi;
                let signed_len = frame.arg1_rsi as i32;
                if in_va == 0 {
                    return Err(Errno::Efault);
                }
                if signed_len < (AUDITINFO_ADDR_BYTES as i32)
                    || (signed_len as usize) > AUDITINFO_ADDR_MAX_USER_LEN
                {
                    return Err(Errno::Einval);
                }
                let raw = read_vm(proc, in_va, AUDITINFO_ADDR_BYTES)?;
                let mut aia = AuditInfoAddr::decode_48b(&raw)?;
                let needed_assign = aia.ai_asid <= 0;
                if needed_assign {
                    aia.ai_asid = self.alloc_positive_asid();
                }
                if aia.ai_auid != AU_DEFAUDITID {
                    aia.ai_flags |= AU_SESSION_FLAG_HAS_AUTHENTICATED;
                }
                {
                    let mut g = self.audit.write();
                    if let Some(prev) = g.sessions.get(&aia.ai_asid) {
                        aia.ai_flags |= prev.ai_flags
                            & (AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS
                                | AU_SESSION_FLAG_HAS_TTY
                                | AU_SESSION_FLAG_HAS_CONSOLE_ACCESS);
                    }
                    g.proc_audit.insert(proc.pid, aia);
                    g.sessions.insert(aia.ai_asid, aia);
                    self.active_proc_audits.store(g.proc_audit.len(), Ordering::Release);
                    self.active_sessions.store(g.sessions.len(), Ordering::Release);
                }
                proc.task.update_audit_session(aia.ai_auid, aia.ai_asid as u32);
                let wb_res = write_vm(proc, in_va, &aia.encode_48b());
                if needed_assign {
                    wb_res?;
                }
                Ok(0)
            }
            SYS_AUDITCTL => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                let path_va = frame.arg0_rdi;
                let mut g = self.audit.write();
                g.auditctl_calls += 1;
                if path_va == 0 {
                    g.trail_path.clear();
                    g.cond = AUC_NOAUDIT;
                    self.cond_atomic.store(AUC_NOAUDIT, Ordering::Release);
                } else {
                    drop(g);
                    let path = read_user_cstr_checked(proc, path_va, 256)?;
                    if path.is_empty() || !path.starts_with('/') {
                        return Err(Errno::Einval);
                    }
                    let mut g2 = self.audit.write();
                    g2.trail_path = path;
                    g2.cond = AUC_AUDITING;
                    self.cond_atomic.store(AUC_AUDITING, Ordering::Release);
                }
                Ok(0)
            }
            SYS_AUDITON_CMD => self.handle_auditon(proc, is_root, frame),
            SYS_AUDIT_SESSION_SELF_CMD => {
                let aia = self.proc_aia(proc.pid);
                let port = IpcPort::new_kobject(KernelObject::IoService(Arc::new(
                    AuditSessionKObject { asid: aia.ai_asid },
                )));
                let pname = proc
                    .task
                    .ipc
                    .lock()
                    .insert_send_right(port)
                    .map_err(Errno::from_kern_return)?;
                Ok((pname.raw().max(1)) as i64)
            }
            SYS_AUDIT_SESSION_JOIN => {
                let raw_arg = frame.arg0_rdi as u32;
                let pname = PortName(raw_arg);
                let target_asid = if pname.raw() == 0 {
                    self.alloc_positive_asid()
                } else if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(pname) {
                    if let KernelObject::IoService(ref kobj) = *port.kobject() {
                        match kobj.as_any().downcast_ref::<AuditSessionKObject>() {
                            Some(s) if s.asid > 0 => s.asid,
                            _ => return Err(Errno::Einval),
                        }
                    } else {
                        return Err(Errno::Einval);
                    }
                } else {
                    let cand_asid = raw_arg as i32;
                    if cand_asid > 0 && self.audit.read().sessions.contains_key(&cand_asid) {
                        cand_asid
                    } else {
                        return Err(Errno::Einval);
                    }
                };
                let sess_aia = {
                    let mut g = self.audit.write();
                    let s = g
                        .sessions
                        .get(&target_asid)
                        .copied()
                        .unwrap_or_else(|| AuditInfoAddr::initial_for_asid(target_asid));
                    g.sessions.insert(target_asid, s);
                    g.proc_audit.insert(proc.pid, s);
                    self.active_sessions.store(g.sessions.len(), Ordering::Release);
                    self.active_proc_audits.store(g.proc_audit.len(), Ordering::Release);
                    s
                };
                proc.task.update_audit_session(sess_aia.ai_auid, sess_aia.ai_asid as u32);
                self.session_joins.fetch_add(1, Ordering::Relaxed);
                Ok(target_asid as i64)
            }
            SYS_AUDIT_SESSION_PORT => {
                let raw_asid = frame.arg0_rdi as i32;
                let out_port_va = frame.arg1_rsi;
                if out_port_va == 0 {
                    return Err(Errno::Efault);
                }
                let asid = if raw_asid <= 0 { self.proc_aia(proc.pid).ai_asid } else { raw_asid };
                {
                    let mut g = self.audit.write();
                    g.sessions
                        .entry(asid)
                        .or_insert_with(|| AuditInfoAddr::initial_for_asid(asid));
                    self.active_sessions.store(g.sessions.len(), Ordering::Release);
                }
                let port = IpcPort::new_kobject(KernelObject::IoService(Arc::new(
                    AuditSessionKObject { asid },
                )));
                let pname = proc
                    .task
                    .ipc
                    .lock()
                    .insert_send_right(port)
                    .map_err(Errno::from_kern_return)?;
                write_vm(proc, out_port_va, &pname.raw().to_le_bytes())?;
                Ok(0)
            }
            _ => Err(Errno::Enosys),
        }
    }

    /// Formats `sysctl kern.bsm_audit_summary` (`[1, 151]`).
    pub fn telemetry_summary(&self) -> String {
        let (cond, policy, sessions, records, ring_len, trail, auditctl_calls) = {
            let g = self.audit.read();
            (
                g.cond,
                g.policy,
                g.sessions.len(),
                g.total_records,
                g.records.len(),
                if g.trail_path.is_empty() {
                    String::from("disabled")
                } else {
                    g.trail_path.clone()
                },
                g.auditctl_calls,
            )
        };
        let (kauth_procs, kauth_pool, kauth_rwhits, kauth_cow_updates) = self.kauth.stats();
        format!(
            "cond={} policy=0x{:x} sessions={} records={} ring={} auditctl={} auditon_ops={} session_joins={} trail={} kauth_procs={} kauth_pool={} kauth_rwhits={} kauth_cow_updates={}",
            cond,
            policy,
            sessions,
            records,
            ring_len,
            auditctl_calls,
            self.auditon_ops.load(Ordering::Relaxed),
            self.session_joins.load(Ordering::Relaxed),
            trail,
            kauth_procs,
            kauth_pool,
            kauth_rwhits,
            kauth_cow_updates,
        )
    }
}
