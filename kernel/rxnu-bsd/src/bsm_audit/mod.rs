#![forbid(unsafe_code)]

//! Stage M70 (`v13.0.0` GA) & Wave 4 Track 9 — Darwin OpenBSM Security Audit Engine
//! (`#350..#359`, `#428/#429/#432` for `recoveryosd`, `securityd`, `Security.framework` & `launchd`)
//! paired with `KauthCredCache` (`kauth_cred.rs`).

pub use crate::bsm_audit_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::kauth_cred::{read_user_cstr_checked, KauthCredCache, KauthCredEntry};
use crate::proc::BsdProcess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KObjectOps, KernelObject, PortName};


mod auditon;

/// Mach `KObjectOps` representing a transferable Darwin Audit Session reference (`#428`/`#429`/`#432`).
pub struct AuditSessionKObject {
    pub asid: i32,
}

impl KObjectOps for AuditSessionKObject {
    fn type_name(&self) -> &'static str {
        "AuditSessionPort"
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

#[derive(Debug, Clone)]
pub struct BsmAuditRecord {
    pub seq: u64,
    pub pid: u32,
    pub auid: u32,
    pub asid: i32,
    pub raw_len: usize,
    pub preview: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct AuditQueueCtrl {
    hiwater: i32,
    lowater: i32,
    bufsz: i32,
    delay: i32,
    minfree: i32,
}

impl Default for AuditQueueCtrl {
    fn default() -> Self {
        Self {
            hiwater: AQ_HIWATER,
            lowater: AQ_LOWATER,
            bufsz: AQ_BUFSZ,
            delay: AQ_DEFAULT_DELAY,
            minfree: AU_FS_MINFREE,
        }
    }
}

struct BsmEngineState {
    cond: i32,
    policy: i32,
    ctlmode: u8,
    last_trigger: i32,
    kmask_success: u32,
    kmask_failure: u32,
    qctrl: AuditQueueCtrl,
    fstat_filesz: u64,
    fstat_currsz: u64,
    host_kaudit: AuditInfoAddr,
    trail_path: String,
    sessions: BTreeMap<i32, AuditInfoAddr>,
    proc_audit: BTreeMap<u32, AuditInfoAddr>,
    evclass_map: BTreeMap<u16, u32>,
    records: VecDeque<BsmAuditRecord>,
    total_records: u64,
    total_bytes: u64,
    auditctl_calls: u64,
}

pub struct BsmAuditKauthSubsystem {
    audit: IrqSpinLock<BsmEngineState>,
    next_asid: AtomicI32,
    auditon_ops: AtomicU64,
    session_joins: AtomicU64,
    pub kauth: KauthCredCache,
}

impl Default for BsmAuditKauthSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn read_vm(proc: &BsdProcess, va: u64, len: usize) -> BsdResult<Vec<u8>> {
    proc.task.vm.lock().read_user_bytes(va, len).map_err(Errno::from_kern_return)
}

#[inline]
fn write_vm(proc: &BsdProcess, va: u64, bytes: &[u8]) -> BsdResult<()> {
    proc.task.vm.lock().write_user_bytes(va, bytes).map_err(Errno::from_kern_return)
}

impl BsmAuditKauthSubsystem {
    pub fn new() -> Self {
        let init_aia = AuditInfoAddr::initial_session();
        let mut sessions = BTreeMap::new();
        sessions.insert(INITIAL_PID1_ASID, init_aia);
        let mut proc_audit = BTreeMap::new();
        proc_audit.insert(1, init_aia);

        Self {
            audit: IrqSpinLock::new(BsmEngineState {
                cond: AUC_AUDITING,
                policy: AUDIT_CNT | AUDIT_ARGV,
                ctlmode: AUDIT_CTLMODE_NORMAL,
                last_trigger: 0,
                kmask_success: 0xFFFF_FFFF,
                kmask_failure: 0xFFFF_FFFF,
                qctrl: AuditQueueCtrl::default(),
                fstat_filesz: 0,
                fstat_currsz: 0,
                host_kaudit: init_aia,
                trail_path: String::from("/private/var/audit/current"),
                sessions,
                proc_audit,
                evclass_map: BTreeMap::new(),
                records: VecDeque::with_capacity(BSM_RECORD_RING_CAP),
                total_records: 0,
                total_bytes: 0,
                auditctl_calls: 0,
            }),
            next_asid: AtomicI32::new(INITIAL_PID1_ASID + 1),
            auditon_ops: AtomicU64::new(0),
            session_joins: AtomicU64::new(0),
            kauth: KauthCredCache::new(),
        }
    }

    fn alloc_positive_asid(&self) -> i32 {
        loop {
            let cur = self.next_asid.load(Ordering::Relaxed);
            let assigned = if cur <= INITIAL_PID1_ASID { INITIAL_PID1_ASID + 1 } else { cur };
            let next = assigned.checked_add(1).unwrap_or(INITIAL_PID1_ASID + 1);
            if self
                .next_asid
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return assigned;
            }
        }
    }

    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let _ = self.copy_parent_aia_to_child(parent_pid, child_pid);
        self.kauth.inherit_on_fork(parent_pid, child_pid);
    }

    pub fn inherit_on_fork_to_task(
        &self,
        parent_pid: u32,
        child_pid: u32,
        child_task: &rxnu_mach::vm::MachTaskContext,
    ) {
        let aia = self.copy_parent_aia_to_child(parent_pid, child_pid);
        child_task.update_audit_session(aia.ai_auid, aia.ai_asid as u32);
        self.kauth.inherit_on_fork(parent_pid, child_pid);
    }

    fn copy_parent_aia_to_child(&self, parent_pid: u32, child_pid: u32) -> AuditInfoAddr {
        let mut g = self.audit.lock();
        let mut aia = g
            .proc_audit
            .get(&parent_pid)
            .copied()
            .unwrap_or_else(AuditInfoAddr::initial_session);
        if aia.ai_asid <= 0 {
            aia.ai_asid = INITIAL_PID1_ASID;
        }
        if aia.at_type != AU_IPV6 {
            aia.at_type = AU_IPV4;
        }
        g.sessions.entry(aia.ai_asid).or_insert(aia);
        g.proc_audit.insert(child_pid, aia);
        aia
    }

    /// Joins `proc` to the BSM audit session referenced by `port` (`PSPA_AU_SESSION`, benign no-op otherwise).
    pub fn join_audit_session_from_port(
        &self,
        proc: &BsdProcess,
        port: &Arc<IpcPort>,
    ) -> BsdResult<i32> {
        let Some(target_asid) = (match *port.kobject() {
            KernelObject::IoService(ref kobj) => kobj
                .as_any()
                .downcast_ref::<AuditSessionKObject>()
                .map(|s| if s.asid > 0 { s.asid } else { self.alloc_positive_asid() }),
            _ => None,
        }) else {
            return Ok(self.proc_aia(proc.pid).ai_asid);
        };
        let sess_aia = {
            let mut g = self.audit.lock();
            let s = g
                .sessions
                .get(&target_asid)
                .copied()
                .unwrap_or_else(|| AuditInfoAddr::initial_for_asid(target_asid));
            g.sessions.insert(target_asid, s);
            g.proc_audit.insert(proc.pid, s);
            s
        };
        proc.task
            .update_audit_session(sess_aia.ai_auid, sess_aia.ai_asid as u32);
        self.session_joins.fetch_add(1, Ordering::Relaxed);
        Ok(target_asid)
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        if pid <= 1 {
            return;
        }
        self.audit.lock().proc_audit.remove(&pid);
        self.kauth.cleanup_for_pid(pid);
    }

    #[inline]
    pub fn snapshot_kauth_cred(&self, proc: &BsdProcess) -> Arc<KauthCredEntry> {
        self.kauth.snapshot(proc)
    }

    #[inline]
    pub fn handle_kauth_cred_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.kauth.handle_syscall(proc, num, frame)
    }

    fn proc_aia(&self, pid: u32) -> AuditInfoAddr {
        let mut g = self.audit.lock();
        let mut aia = *g
            .proc_audit
            .entry(pid)
            .or_insert_with(AuditInfoAddr::initial_session);
        if aia.ai_asid <= 0 {
            aia.ai_asid = INITIAL_PID1_ASID;
            g.proc_audit.insert(pid, aia);
        }
        if aia.at_type != AU_IPV6 {
            aia.at_type = AU_IPV4;
            g.proc_audit.insert(pid, aia);
        }
        g.sessions.entry(aia.ai_asid).or_insert(aia);
        aia
    }

    fn write_aia_to_user(proc: &BsdProcess, out_va: u64, user_len: usize, aia: &AuditInfoAddr) -> BsdResult<()> {
        let core_bytes = aia.encode_48b();
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(out_va, &core_bytes).map_err(Errno::from_kern_return)?;
        let pad_len = user_len
            .min(AUDITINFO_ADDR_MAX_WIRE_BYTES)
            .saturating_sub(AUDITINFO_ADDR_BYTES);
        if pad_len > 0 {
            let zeros = [0u8; AUDITINFO_ADDR_MAX_WIRE_BYTES - AUDITINFO_ADDR_BYTES];
            let _ = vm.write_user_bytes(
                out_va.wrapping_add(AUDITINFO_ADDR_BYTES as u64),
                &zeros[..pad_len],
            );
        }
        Ok(())
    }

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
                let max_len = self.audit.lock().qctrl.bufsz.max(MAXAUDITDATA as i32) as isize;
                if len <= 0 || len > max_len {
                    return Err(Errno::Einval);
                }
                let ulen = len as usize;
                let raw = read_vm(proc, rec_va, ulen)?;
                let mut g = self.audit.lock();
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
                    let mut g = self.audit.lock();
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
                let mut g = self.audit.lock();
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
                    let mut g = self.audit.lock();
                    if let Some(prev) = g.sessions.get(&aia.ai_asid) {
                        aia.ai_flags |= prev.ai_flags
                            & (AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS
                                | AU_SESSION_FLAG_HAS_TTY
                                | AU_SESSION_FLAG_HAS_CONSOLE_ACCESS);
                    }
                    g.proc_audit.insert(proc.pid, aia);
                    g.sessions.insert(aia.ai_asid, aia);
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
                let mut g = self.audit.lock();
                g.auditctl_calls += 1;
                if path_va == 0 {
                    g.trail_path.clear();
                    g.cond = AUC_NOAUDIT;
                } else {
                    drop(g);
                    let path = read_user_cstr_checked(proc, path_va, 256)?;
                    if path.is_empty() || !path.starts_with('/') {
                        return Err(Errno::Einval);
                    }
                    let mut g2 = self.audit.lock();
                    g2.trail_path = path;
                    g2.cond = AUC_AUDITING;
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
                        kobj.as_any()
                            .downcast_ref::<AuditSessionKObject>()
                            .map(|s| if s.asid > 0 { s.asid } else { self.alloc_positive_asid() })
                            .unwrap_or_else(|| self.alloc_positive_asid())
                    } else {
                        self.alloc_positive_asid()
                    }
                } else {
                    let cand_asid = raw_arg as i32;
                    if cand_asid > 0 && self.audit.lock().sessions.contains_key(&cand_asid) {
                        cand_asid
                    } else {
                        return Err(Errno::Einval);
                    }
                };
                let sess_aia = {
                    let mut g = self.audit.lock();
                    let s = g
                        .sessions
                        .get(&target_asid)
                        .copied()
                        .unwrap_or_else(|| AuditInfoAddr::initial_for_asid(target_asid));
                    g.sessions.insert(target_asid, s);
                    g.proc_audit.insert(proc.pid, s);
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
                    let mut g = self.audit.lock();
                    g.sessions
                        .entry(asid)
                        .or_insert_with(|| AuditInfoAddr::initial_for_asid(asid));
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
            let g = self.audit.lock();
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
