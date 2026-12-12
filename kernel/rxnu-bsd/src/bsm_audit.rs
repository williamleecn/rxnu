//! Stage M70 (`v13.0.0` GA) — Darwin OpenBSM Security Audit Engine (`#350..#359`, `#428/#429/#432`)
//! paired with `KauthCredCache` (`kauth_cred.rs`).

pub use crate::bsm_audit_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::kauth_cred::{read_user_cstr_checked, KauthCredCache, KauthCredEntry};
use crate::proc::BsdProcess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KObjectOps, KernelObject, PortName};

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

    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        {
            let mut g = self.audit.lock();
            let aia = g
                .proc_audit
                .get(&parent_pid)
                .copied()
                .unwrap_or_else(AuditInfoAddr::initial_session);
            g.proc_audit.insert(child_pid, aia);
        }
        self.kauth.inherit_on_fork(parent_pid, child_pid);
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
        *g.proc_audit
            .entry(pid)
            .or_insert_with(AuditInfoAddr::initial_session)
    }

    /// Handles Darwin OpenBSM Audit syscalls (`#350..#359`, `#428`, `#429`, `#432`).
    pub fn handle_audit_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let is_root = proc.euid.load(Ordering::Acquire) == 0;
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
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(rec_va, ulen)
                    .map_err(Errno::from_kern_return)?;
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
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &aia.ai_auid.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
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
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(in_va, 4)
                    .map_err(Errno::from_kern_return)?;
                let auid = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                let mut g = self.audit.lock();
                let aia = g
                    .proc_audit
                    .entry(proc.pid)
                    .or_insert_with(AuditInfoAddr::initial_session);
                aia.ai_auid = auid;
                let asid = aia.ai_asid;
                let copy_aia = *aia;
                g.sessions.insert(asid, copy_aia);
                Ok(0)
            }
            SYS_GETAUDIT => {
                let out_va = frame.arg0_rdi;
                if out_va == 0 {
                    return Err(Errno::Efault);
                }
                let aia = self.proc_aia(proc.pid);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &aia.encode_legacy_24b())
                    .map_err(Errno::from_kern_return)?;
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
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(in_va, AUDITINFO_BYTES)
                    .map_err(Errno::from_kern_return)?;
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
                aia.at_addr[0] = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
                let req_asid = i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
                aia.ai_asid = if req_asid == AU_ASSIGN_ASID || req_asid == 0 {
                    self.next_asid.fetch_add(1, Ordering::Relaxed)
                } else {
                    req_asid
                };
                g.proc_audit.insert(proc.pid, aia);
                g.sessions.insert(aia.ai_asid, aia);
                Ok(0)
            }
            SYS_GETAUDIT_ADDR_CMD => {
                let out_va = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if out_va == 0 {
                    return Err(Errno::Efault);
                }
                if len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::E2big);
                }
                let aia = self.proc_aia(proc.pid);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_va, &aia.encode_48b())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_SETAUDIT_ADDR => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                let in_va = frame.arg0_rdi;
                let len = frame.arg1_rsi as usize;
                if in_va == 0 {
                    return Err(Errno::Efault);
                }
                if len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(in_va, AUDITINFO_ADDR_BYTES)
                    .map_err(Errno::from_kern_return)?;
                let mut aia = AuditInfoAddr::decode_48b(&raw)?;
                if aia.ai_asid == AU_ASSIGN_ASID || aia.ai_asid == 0 {
                    aia.ai_asid = self.next_asid.fetch_add(1, Ordering::Relaxed);
                }
                if aia.ai_auid != AU_DEFAUDITID {
                    aia.ai_flags |= AU_SESSION_FLAG_HAS_AUTHENTICATED;
                }
                {
                    let mut g = self.audit.lock();
                    g.proc_audit.insert(proc.pid, aia);
                    g.sessions.insert(aia.ai_asid, aia);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(in_va, &aia.encode_48b())
                    .map_err(Errno::from_kern_return)?;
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
                Ok(pname.raw() as i64)
            }
            SYS_AUDIT_SESSION_JOIN => {
                let pname = PortName(frame.arg0_rdi as u32);
                let target_asid = if pname.raw() == 0 {
                    self.next_asid.fetch_add(1, Ordering::Relaxed)
                } else if let Ok(port) = proc.task.ipc.lock().lookup_receive_or_send(pname) {
                    if let KernelObject::IoService(ref kobj) = *port.kobject() {
                        kobj.as_any()
                            .downcast_ref::<AuditSessionKObject>()
                            .map(|s| s.asid)
                            .unwrap_or_else(|| self.next_asid.fetch_add(1, Ordering::Relaxed))
                    } else {
                        self.next_asid.fetch_add(1, Ordering::Relaxed)
                    }
                } else {
                    return Err(Errno::Einval);
                };
                let mut g = self.audit.lock();
                let sess_aia = g
                    .sessions
                    .get(&target_asid)
                    .copied()
                    .unwrap_or(AuditInfoAddr {
                        ai_asid: target_asid,
                        ..AuditInfoAddr::initial_session()
                    });
                g.sessions.insert(target_asid, sess_aia);
                g.proc_audit.insert(proc.pid, sess_aia);
                self.session_joins.fetch_add(1, Ordering::Relaxed);
                Ok(target_asid as i64)
            }
            SYS_AUDIT_SESSION_PORT => {
                let asid = frame.arg0_rdi as i32;
                let out_port_va = frame.arg1_rsi;
                if out_port_va == 0 {
                    return Err(Errno::Efault);
                }
                {
                    let mut g = self.audit.lock();
                    g.sessions.entry(asid).or_insert(AuditInfoAddr {
                        ai_asid: asid,
                        ..AuditInfoAddr::initial_session()
                    });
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
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_port_va, &pname.raw().to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            _ => Err(Errno::Enosys),
        }
    }

    fn handle_auditon(
        &self,
        proc: &BsdProcess,
        is_root: bool,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let cmd = frame.arg0_rdi as i32;
        let data_va = frame.arg1_rsi;
        let len = frame.arg2_rdx as usize;
        self.auditon_ops.fetch_add(1, Ordering::Relaxed);

        match cmd {
            A_OLDGETPOLICY | A_GETPOLICY => {
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let pol = self.audit.lock().policy;
                let mut out = vec![0u8; len.min(8)];
                out[0..4].copy_from_slice(&pol.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_OLDSETPOLICY | A_SETPOLICY => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let b = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, 4)
                    .map_err(Errno::from_kern_return)?;
                self.audit.lock().policy = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                Ok(0)
            }
            A_OLDGETCOND | A_GETCOND => {
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let cond = self.audit.lock().cond;
                let mut out = vec![0u8; len.min(8)];
                out[0..4].copy_from_slice(&cond.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_OLDSETCOND | A_SETCOND => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < 4 {
                    return Err(Errno::Einval);
                }
                let b = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, 4)
                    .map_err(Errno::from_kern_return)?;
                let c = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if !matches!(c, AUC_UNSET | AUC_AUDITING | AUC_NOAUDIT | AUC_DISABLED) {
                    return Err(Errno::Einval);
                }
                self.audit.lock().cond = c;
                Ok(0)
            }
            A_GETKMASK => {
                if data_va == 0 || len < AU_MASK_BYTES {
                    return Err(Errno::Einval);
                }
                let (s, f) = {
                    let g = self.audit.lock();
                    (g.kmask_success, g.kmask_failure)
                };
                let mut out = [0u8; AU_MASK_BYTES];
                out[0..4].copy_from_slice(&s.to_le_bytes());
                out[4..8].copy_from_slice(&f.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_SETKMASK => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < AU_MASK_BYTES {
                    return Err(Errno::Einval);
                }
                let b = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, AU_MASK_BYTES)
                    .map_err(Errno::from_kern_return)?;
                let mut g = self.audit.lock();
                g.kmask_success = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                g.kmask_failure = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                Ok(0)
            }
            A_OLDGETQCTRL | A_GETQCTRL => {
                if data_va == 0 || len < AU_QCTRL_BYTES {
                    return Err(Errno::Einval);
                }
                let qc = self.audit.lock().qctrl;
                let mut out = [0u8; AU_QCTRL_BYTES];
                out[0..4].copy_from_slice(&qc.hiwater.to_le_bytes());
                out[4..8].copy_from_slice(&qc.lowater.to_le_bytes());
                out[8..12].copy_from_slice(&qc.bufsz.to_le_bytes());
                out[12..16].copy_from_slice(&qc.delay.to_le_bytes());
                out[16..20].copy_from_slice(&qc.minfree.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_OLDSETQCTRL | A_SETQCTRL => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < AU_QCTRL_BYTES {
                    return Err(Errno::Einval);
                }
                let b = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, AU_QCTRL_BYTES)
                    .map_err(Errno::from_kern_return)?;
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
                self.audit.lock().qctrl = AuditQueueCtrl {
                    hiwater: hi,
                    lowater: lo,
                    bufsz,
                    delay,
                    minfree,
                };
                Ok(0)
            }
            A_GETSTAT => {
                if data_va == 0 || len < AUDIT_STAT_BYTES {
                    return Err(Errno::Einval);
                }
                let mut st = [0u8; AUDIT_STAT_BYTES];
                let g = self.audit.lock();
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
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &st)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_GETPINFO_ADDR => {
                if data_va == 0 || len < AUDITPINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let pid_b = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, 4)
                    .map_err(Errno::from_kern_return)?;
                let target_pid = i32::from_le_bytes([pid_b[0], pid_b[1], pid_b[2], pid_b[3]]);
                let lookup_pid = if target_pid <= 0 {
                    proc.pid
                } else {
                    target_pid as u32
                };
                let aia = self
                    .audit
                    .lock()
                    .proc_audit
                    .get(&lookup_pid)
                    .copied()
                    .ok_or(Errno::Esrch)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &aia.encode_pinfo_addr_56b(lookup_pid as i32))
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_GETKAUDIT => {
                if data_va == 0 || len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let ka = self.audit.lock().host_kaudit;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &ka.encode_48b())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_SETKAUDIT => {
                if !is_root {
                    return Err(Errno::Eperm);
                }
                if data_va == 0 || len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, AUDITINFO_ADDR_BYTES)
                    .map_err(Errno::from_kern_return)?;
                self.audit.lock().host_kaudit = AuditInfoAddr::decode_48b(&raw)?;
                Ok(0)
            }
            A_GETSINFO_ADDR => {
                if data_va == 0 || len < AUDITINFO_ADDR_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, AUDITINFO_ADDR_BYTES)
                    .map_err(Errno::from_kern_return)?;
                let asid = i32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
                let sess = self
                    .audit
                    .lock()
                    .sessions
                    .get(&asid)
                    .copied()
                    .ok_or(Errno::Esrch)?;
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &sess.encode_48b())
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_GETCWD | A_GETCAR => {
                if data_va == 0 || len < 2 {
                    return Err(Errno::Einval);
                }
                let s = if cmd == A_GETCWD {
                    proc.cwd.lock().clone()
                } else {
                    String::from("/")
                };
                let mut b = s.into_bytes();
                b.push(0);
                if b.len() > len {
                    return Err(Errno::Erange);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(data_va, &b)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            A_GETCLASS | A_SETCLASS => {
                if data_va == 0 || len < AU_EVCLASS_MAP_BYTES {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, AU_EVCLASS_MAP_BYTES)
                    .map_err(Errno::from_kern_return)?;
                let ev = u16::from_le_bytes([raw[0], raw[1]]);
                if cmd == A_SETCLASS {
                    if !is_root {
                        return Err(Errno::Eperm);
                    }
                    let cls = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                    self.audit.lock().evclass_map.insert(ev, cls);
                } else {
                    let cls = self.audit.lock().evclass_map.get(&ev).copied().unwrap_or(0);
                    let mut out = raw;
                    out[4..8].copy_from_slice(&cls.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(data_va, &out)
                        .map_err(Errno::from_kern_return)?;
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
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(data_va, AUDIT_FSTAT_BYTES)
                        .map_err(Errno::from_kern_return)?;
                    self.audit.lock().fstat_filesz =
                        u64::from_le_bytes(raw[0..8].try_into().unwrap());
                } else {
                    let (fsz, csz) = {
                        let g = self.audit.lock();
                        (g.fstat_filesz, g.fstat_currsz)
                    };
                    let mut out = [0u8; AUDIT_FSTAT_BYTES];
                    out[0..8].copy_from_slice(&fsz.to_le_bytes());
                    out[8..16].copy_from_slice(&csz.to_le_bytes());
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(data_va, &out)
                        .map_err(Errno::from_kern_return)?;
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
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(data_va, 4)
                    .map_err(Errno::from_kern_return)?;
                let trig = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if !(AUDIT_TRIGGER_MIN..=AUDIT_TRIGGER_MAX).contains(&trig) {
                    return Err(Errno::Einval);
                }
                self.audit.lock().last_trigger = trig;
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
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(data_va, 8)
                        .map_err(Errno::from_kern_return)?;
                    let fl = u64::from_le_bytes(raw.try_into().unwrap());
                    let mut g = self.audit.lock();
                    let aia = g
                        .proc_audit
                        .entry(proc.pid)
                        .or_insert_with(AuditInfoAddr::initial_session);
                    aia.ai_flags = fl;
                    let asid = aia.ai_asid;
                    let copy_aia = *aia;
                    g.sessions.insert(asid, copy_aia);
                } else {
                    let aia = self.proc_aia(proc.pid);
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(data_va, &aia.ai_flags.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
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
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(data_va, 1)
                        .map_err(Errno::from_kern_return)?;
                    if !matches!(raw[0], AUDIT_CTLMODE_NORMAL | AUDIT_CTLMODE_EXTERNAL) {
                        return Err(Errno::Einval);
                    }
                    self.audit.lock().ctlmode = raw[0];
                } else {
                    let m = self.audit.lock().ctlmode;
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(data_va, &[m])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            _ => {
                if data_va != 0 && len > 0 && len <= 256 {
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(data_va, &vec![0u8; len])
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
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
