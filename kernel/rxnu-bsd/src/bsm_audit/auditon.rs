#![forbid(unsafe_code)]

//! Darwin OpenBSM `#351 auditon` Control Multiplexer (`A_GETPOLICY`, `A_SETPOLICY`,
//! `A_GETQCTRL`, `A_SETQCTRL`, `A_GETCOND`, `A_SETCOND`, `A_GETPINFO*`, `A_SETPMASK`).

use super::*;
use alloc::vec;

impl BsmAuditKauthSubsystem {
    fn resolve_target_proc_aia(&self, caller: &BsdProcess, raw_pid: i32) -> BsdResult<(u32, AuditInfoAddr)> {
        let lookup_pid = if raw_pid <= 0 { caller.pid } else { raw_pid as u32 };
        if lookup_pid == caller.pid || lookup_pid == 1 || caller.vfs.get_pid_pgid(lookup_pid).is_ok() {
            return Ok((lookup_pid, self.proc_aia(lookup_pid)));
        }
        let aia = self.audit.read().proc_audit.get(&lookup_pid).copied().ok_or(Errno::Esrch)?;
        Ok((lookup_pid, aia))
    }

    pub(super) fn handle_auditon(&self, proc: &BsdProcess, is_root: bool, frame: &SyscallFrame) -> BsdResult<i64> {
        let cmd = frame.arg0_rdi as i32;
        let data_va = frame.arg1_rsi;
        let signed_len = frame.arg2_rdx as i32;
        if signed_len < 0 {
            return Err(Errno::Einval);
        }
        let len = signed_len as usize;
        self.auditon_ops.fetch_add(1, Ordering::Relaxed);

        match cmd {
            A_OLDGETPOLICY | A_GETPOLICY => {
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let pol = self.policy_atomic.load(Ordering::Acquire);
                let mut out = vec![0u8; len.min(8)];
                out[0..4].copy_from_slice(&pol.to_le_bytes());
                write_vm(proc, data_va, &out)?;
                Ok(0)
            }
            A_OLDSETPOLICY | A_SETPOLICY => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let b = read_vm(proc, data_va, 4)?;
                let pol = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let mut g = self.audit.write();
                g.policy = pol;
                self.policy_atomic.store(pol, Ordering::Release);
                Ok(0)
            }
            A_OLDGETCOND | A_GETCOND => {
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let cond = self.cond_atomic.load(Ordering::Acquire);
                let mut out = vec![0u8; len.min(8)];
                out[0..4].copy_from_slice(&cond.to_le_bytes());
                write_vm(proc, data_va, &out)?;
                Ok(0)
            }
            A_OLDSETCOND | A_SETCOND => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let b = read_vm(proc, data_va, 4)?;
                let c = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if !matches!(c, AUC_UNSET | AUC_AUDITING | AUC_NOAUDIT | AUC_DISABLED) {
                    return Err(Errno::Einval);
                }
                let mut g = self.audit.write();
                g.cond = c;
                self.cond_atomic.store(c, Ordering::Release);
                Ok(0)
            }
            A_GETKMASK => {
                if data_va == 0 || len < AU_MASK_BYTES {
                    return Err(Errno::Einval);
                }
                let (s, f) = {
                    let g = self.audit.read();
                    (g.kmask_success, g.kmask_failure)
                };
                let mut out = [0u8; AU_MASK_BYTES];
                out[0..4].copy_from_slice(&s.to_le_bytes());
                out[4..8].copy_from_slice(&f.to_le_bytes());
                write_vm(proc, data_va, &out)?;
                Ok(0)
            }
            A_SETKMASK => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < AU_MASK_BYTES {
                    return Err(Errno::Einval);
                }
                let b = read_vm(proc, data_va, AU_MASK_BYTES)?;
                let mut g = self.audit.write();
                g.kmask_success = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                g.kmask_failure = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                Ok(0)
            }
            A_OLDGETQCTRL | A_GETQCTRL => {
                if data_va == 0 || len < AU_QCTRL_BYTES {
                    return Err(Errno::Einval);
                }
                let qc = self.audit.read().qctrl;
                let mut out = [0u8; AU_QCTRL_BYTES];
                out[0..4].copy_from_slice(&qc.hiwater.to_le_bytes());
                out[4..8].copy_from_slice(&qc.lowater.to_le_bytes());
                out[8..12].copy_from_slice(&qc.bufsz.to_le_bytes());
                out[12..16].copy_from_slice(&qc.delay.to_le_bytes());
                out[16..20].copy_from_slice(&qc.minfree.to_le_bytes());
                write_vm(proc, data_va, &out)?;
                Ok(0)
            }
            A_OLDSETQCTRL | A_SETQCTRL => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < AU_QCTRL_BYTES {
                    return Err(Errno::Einval);
                }
                let b = read_vm(proc, data_va, AU_QCTRL_BYTES)?;
                let hi = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let lo = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let bufsz = i32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let delay = i32::from_le_bytes([b[12], b[13], b[14], b[15]]);
                let minfree = i32::from_le_bytes([b[16], b[17], b[18], b[19]]);
                if hi <= lo
                    || hi > AQ_MAXHIGH
                    || lo < 0
                    || bufsz <= 0
                    || bufsz > AQ_MAXBUFSZ
                    || !(0..=100).contains(&minfree)
                {
                    return Err(Errno::Einval);
                }
                let mut g = self.audit.write();
                g.qctrl = AuditQueueCtrl {
                    hiwater: hi,
                    lowater: lo,
                    bufsz,
                    delay,
                    minfree,
                };
                self.max_bufsz_atomic
                    .store(bufsz.max(MAXAUDITDATA as i32), Ordering::Release);
                Ok(0)
            }
            A_GETSTAT => {
                if data_va == 0 || len < AUDIT_STAT_BYTES {
                    return Err(Errno::Einval);
                }
                let mut st = [0u8; AUDIT_STAT_BYTES];
                let g = self.audit.read();
                st[0..4].copy_from_slice(&1u32.to_le_bytes());
                st[4..8].copy_from_slice(&(g.evclass_map.len() as u32).to_le_bytes());
                st[8..12].copy_from_slice(&(g.total_records as i32).to_le_bytes());
                st[20..24].copy_from_slice(&(g.total_records as i32).to_le_bytes());
                st[24..28].copy_from_slice(&(g.auditctl_calls as i32).to_le_bytes());
                st[28..32].copy_from_slice(&(g.total_records as i32).to_le_bytes());
                st[32..36].copy_from_slice(&(g.total_records as i32).to_le_bytes());
                st[48..52].copy_from_slice(&(g.total_bytes as i32).to_le_bytes());
                st[52..56].copy_from_slice(&((g.records.len() * 256) as u32).to_le_bytes());
                drop(g);
                write_vm(proc, data_va, &st)?;
                Ok(0)
            }
            A_GETPINFO => {
                if data_va == 0 || len < AUDITPINFO_BYTES {
                    return Err(Errno::Einval);
                }
                let pid_b = read_vm(proc, data_va, 4)?;
                let raw_pid = i32::from_le_bytes([pid_b[0], pid_b[1], pid_b[2], pid_b[3]]);
                let (lookup_pid, aia) = self.resolve_target_proc_aia(proc, raw_pid)?;
                write_vm(proc, data_va, &aia.encode_pinfo_28b(lookup_pid as i32))?;
                Ok(0)
            }
            A_SETPMASK => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < 16 {
                    return Err(Errno::Einval);
                }
                let raw = read_vm(proc, data_va, 16)?;
                let raw_pid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let (lookup_pid, mut aia) = self.resolve_target_proc_aia(proc, raw_pid)?;
                aia.am_success = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
                aia.am_failure = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
                let mut g = self.audit.write();
                g.proc_audit.insert(lookup_pid, aia);
                g.sessions.insert(aia.ai_asid, aia);
                self.active_proc_audits.store(g.proc_audit.len(), Ordering::Release);
                self.active_sessions.store(g.sessions.len(), Ordering::Release);
                Ok(0)
            }
            A_GETPINFO_ADDR => {
                if data_va == 0 || len < AUDITPINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let pid_b = read_vm(proc, data_va, 4)?;
                let raw_pid = i32::from_le_bytes([pid_b[0], pid_b[1], pid_b[2], pid_b[3]]);
                let (lookup_pid, aia) = self.resolve_target_proc_aia(proc, raw_pid)?;
                write_vm(proc, data_va, &aia.encode_pinfo_addr_56b(lookup_pid as i32))?;
                Ok(0)
            }
            A_GETKAUDIT => {
                if data_va == 0 || len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let ka = self.audit.read().host_kaudit;
                Self::write_aia_to_user(proc, data_va, len, &ka)?;
                Ok(0)
            }
            A_SETKAUDIT => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = read_vm(proc, data_va, AUDITINFO_ADDR_BYTES)?;
                self.audit.write().host_kaudit = AuditInfoAddr::decode_48b(&raw)?;
                Ok(0)
            }
            A_GETSINFO_ADDR => {
                if data_va == 0 || len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = read_vm(proc, data_va, AUDITINFO_ADDR_BYTES)?;
                let raw_asid = i32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
                if raw_asid < 0 {
                    return Err(Errno::Einval);
                }
                let asid = if raw_asid == 0 {
                    self.proc_aia(proc.pid).ai_asid
                } else {
                    raw_asid
                };
                let sess = match self.audit.read().sessions.get(&asid).copied() {
                    Some(s) => s,
                    None => {
                        let mut g = self.audit.write();
                        let s = *g
                            .sessions
                            .entry(asid)
                            .or_insert_with(|| AuditInfoAddr::initial_for_asid(asid));
                        self.active_sessions.store(g.sessions.len(), Ordering::Release);
                        s
                    }
                };
                Self::write_aia_to_user(proc, data_va, len, &sess)?;
                Ok(0)
            }
            A_GETCWD | A_GETCAR => {
                if data_va == 0 || len < 2 {
                    return Err(Errno::Einval);
                }
                let s = if cmd == A_GETCWD { proc.cwd.read().clone() } else { String::from("/") };
                let mut b = s.into_bytes();
                b.push(0);
                if b.len() > len {
                    return Err(Errno::Erange);
                }
                write_vm(proc, data_va, &b)?;
                Ok(0)
            }
            A_GETCLASS | A_SETCLASS => {
                if data_va == 0 || len < AU_EVCLASS_MAP_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = read_vm(proc, data_va, AU_EVCLASS_MAP_BYTES)?;
                let ev = u16::from_le_bytes([raw[0], raw[1]]);
                if cmd == A_SETCLASS {
                    if !is_root {
                        return Err(Errno::Eperm);
                    }
                    let cls = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                    self.audit.write().evclass_map.insert(ev, cls);
                } else {
                    let cls = self.audit.read().evclass_map.get(&ev).copied().unwrap_or(0);
                    let mut out = raw;
                    out[4..8].copy_from_slice(&cls.to_le_bytes());
                    write_vm(proc, data_va, &out)?;
                }
                Ok(0)
            }
            A_GETFSIZE | A_SETFSIZE => {
                if data_va == 0 || len < AUDIT_FSTAT_BYTES {
                    return Err(Errno::Einval);
                }
                if cmd == A_SETFSIZE {
                    if !is_root {
                        return Err(Errno::Eperm);
                    }
                    let raw = read_vm(proc, data_va, AUDIT_FSTAT_BYTES)?;
                    self.audit.write().fstat_filesz =
                        u64::from_le_bytes(raw[0..8].try_into().unwrap());
                } else {
                    let (fsz, csz) = {
                        let g = self.audit.read();
                        (g.fstat_filesz, g.fstat_currsz)
                    };
                    let mut out = [0u8; AUDIT_FSTAT_BYTES];
                    out[0..8].copy_from_slice(&fsz.to_le_bytes());
                    out[8..16].copy_from_slice(&csz.to_le_bytes());
                    write_vm(proc, data_va, &out)?;
                }
                Ok(0)
            }
            A_SENDTRIGGER => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let raw = read_vm(proc, data_va, 4)?;
                let trig = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if !(AUDIT_TRIGGER_MIN..=AUDIT_TRIGGER_MAX).contains(&trig) {
                    return Err(Errno::Einval);
                }
                self.audit.write().last_trigger = trig;
                Ok(0)
            }
            A_GETSFLAGS | A_SETSFLAGS => {
                if data_va == 0 || len < 8 {
                    return Err(Errno::Einval);
                }
                if cmd == A_SETSFLAGS {
                    if !is_root {
                        return Err(Errno::Eperm);
                    }
                    let raw = read_vm(proc, data_va, 8)?;
                    let fl = u64::from_le_bytes(raw.try_into().unwrap());
                    let mut g = self.audit.write();
                    let aia = g
                        .proc_audit
                        .entry(proc.pid)
                        .or_insert_with(AuditInfoAddr::initial_session);
                    aia.ai_flags = fl;
                    if aia.ai_asid <= 0 {
                        aia.ai_asid = INITIAL_PID1_ASID;
                    }
                    let asid = aia.ai_asid;
                    let copy_aia = *aia;
                    g.sessions.insert(asid, copy_aia);
                    self.active_proc_audits.store(g.proc_audit.len(), Ordering::Release);
                    self.active_sessions.store(g.sessions.len(), Ordering::Release);
                } else {
                    let aia = self.proc_aia(proc.pid);
                    write_vm(proc, data_va, &aia.ai_flags.to_le_bytes())?;
                }
                Ok(0)
            }
            A_GETCTLMODE | A_SETCTLMODE => {
                if data_va == 0 || len < 1 {
                    return Err(Errno::Einval);
                }
                if cmd == A_SETCTLMODE {
                    if !is_root {
                        return Err(Errno::Eperm);
                    }
                    let raw = read_vm(proc, data_va, 1)?;
                    if !matches!(raw[0], AUDIT_CTLMODE_NORMAL | AUDIT_CTLMODE_EXTERNAL) {
                        return Err(Errno::Einval);
                    }
                    let mut g = self.audit.write();
                    g.ctlmode = raw[0];
                    self.ctlmode_atomic.store(raw[0], Ordering::Release);
                } else {
                    let m = self.ctlmode_atomic.load(Ordering::Acquire);
                    write_vm(proc, data_va, &[m])?;
                }
                Ok(0)
            }
            _ => {
                if data_va != 0 && len > 0 && len <= 256 {
                    write_vm(proc, data_va, &vec![0u8; len])?;
                }
                Ok(0)
            }
        }
    }
}
