#![forbid(unsafe_code)]

//! Stage M70 (`v13.0.0` GA) & Wave 4 Track 9 — Darwin OpenBSM Security Audit Engine
//! (`#350..#359`, `#428/#429/#432` for `recoveryosd`, `securityd`, `Security.framework` & `launchd`)
//! paired with `KauthCredCache` (`kauth_cred.rs`).

pub use crate::bsm_audit_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::kauth_cred::{KauthCredCache, KauthCredEntry};
use crate::proc::BsdProcess;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KObjectOps, KernelObject};

mod auditon;
mod syscalls;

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
}
