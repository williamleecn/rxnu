#![forbid(unsafe_code)]

//! Stage M85 (`v16.0.0` GA) — Darwin `#538 task_inspect_for_pid` / `#539 task_read_for_pid`
//! Graded Read-Only Task Ports, `#552 sys_record_system_event` Boot/Lifecycle Ring, & Darwin
//! `EndpointSecurity` (`/dev/es` MAC Event Bus & `IrqRwLock` Auth Cache) +
//! `sysctl kern.endpoint_sec_summary` (`[1, 166]`) Subsystem.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::vm::TaskVmSpace;
use rxnu_mach::{IpcPort, KernelObject};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::{FIOCLEX, FIONBIO, FIONCLEX};

pub use crate::endpoint_sec_consts::*;

/// Installed Darwin `EndpointSecurity` path-prefix authorization rule (`ES_IOC_SET_PATH_RULE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EsPathRule {
    pub event_type: u32,
    pub auth_result: u32,
    pub cacheable: bool,
    pub path_prefix: String,
}

/// Structured boot/lifecycle system event captured via `#552 sys_record_system_event`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemEventRecord {
    pub seq: u64,
    pub pid: u32,
    pub event_type: u32,
    pub subsystem: u32,
    pub event: String,
    pub payload: String,
}

/// Copies a NUL-terminated UTF-8 string bounded to `max_len` bytes from user virtual memory
/// page-by-page so short strings near page boundaries never fault across unmapped pages.
fn copyin_bounded_utf8(vm: &mut TaskVmSpace, str_va: u64, max_len: usize) -> BsdResult<String> {
    let mut raw = Vec::new();
    let mut cur_va = str_va;
    while raw.len() < max_len {
        let page_off = (cur_va & ((PAGE_SIZE as u64) - 1)) as usize;
        let rem_in_page = PAGE_SIZE - page_off;
        let take = (max_len - raw.len()).min(rem_in_page);
        let chunk = vm
            .read_user_bytes(cur_va, take)
            .map_err(Errno::from_kern_return)?;
        if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
            raw.extend_from_slice(&chunk[..nul_pos]);
            return core::str::from_utf8(&raw)
                .map(String::from)
                .map_err(|_| Errno::Einval);
        }
        raw.extend_from_slice(&chunk);
        cur_va = cur_va.checked_add(take as u64).ok_or(Errno::Efault)?;
    }
    match core::str::from_utf8(&raw) {
        Ok(s) => Ok(String::from(s)),
        Err(err) if err.error_len().is_none() => {
            Ok(String::from_utf8_lossy(&raw[..err.valid_up_to()]).into_owned())
        }
        Err(_) => Err(Errno::Einval),
    }
}

/// Kernel-wide Darwin Graded Task Port (`#538`/`#539`), `#552 sys_record_system_event` Ring,
/// and `EndpointSecurity` (`/dev/es`) MAC Event Bus & `IrqRwLock` Authorization Cache Subsystem.
pub struct EndpointSecSubsystem {
    rule_count: AtomicUsize,
    sub_mask: AtomicUsize,
    next_es_seq: AtomicU64,
    next_sys_event_seq: AtomicU64,
    rules: IrqRwLock<Vec<EsPathRule>>,
    auth_cache: IrqRwLock<BTreeMap<(u32, String), u32>>,
    es_events: IrqSpinLock<VecDeque<EsEventWire>>,
    system_events: IrqSpinLock<VecDeque<SystemEventRecord>>,
    inspect_ports_granted: AtomicU64,
    read_ports_granted: AtomicU64,
    port_denials: AtomicU64,
    sys_events_recorded: AtomicU64,
    es_auth_evals: AtomicU64,
    es_cache_hits: AtomicU64,
    es_denials: AtomicU64,
    es_notify_events: AtomicU64,
}

impl Default for EndpointSecSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl EndpointSecSubsystem {
    /// Const-constructible `EndpointSecSubsystem` with zero boot allocation and atomic fast-path.
    pub const fn new() -> Self {
        Self {
            rule_count: AtomicUsize::new(0),
            sub_mask: AtomicUsize::new(0),
            next_es_seq: AtomicU64::new(1),
            next_sys_event_seq: AtomicU64::new(1),
            rules: IrqRwLock::new(Vec::new()),
            auth_cache: IrqRwLock::new(BTreeMap::new()),
            es_events: IrqSpinLock::new(VecDeque::new()),
            system_events: IrqSpinLock::new(VecDeque::new()),
            inspect_ports_granted: AtomicU64::new(0),
            read_ports_granted: AtomicU64::new(0),
            port_denials: AtomicU64::new(0),
            sys_events_recorded: AtomicU64::new(0),
            es_auth_evals: AtomicU64::new(0),
            es_cache_hits: AtomicU64::new(0),
            es_denials: AtomicU64::new(0),
            es_notify_events: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn inspect_ports_granted(&self) -> u64 {
        self.inspect_ports_granted.load(Ordering::Acquire)
    }

    #[inline]
    pub fn read_ports_granted(&self) -> u64 {
        self.read_ports_granted.load(Ordering::Acquire)
    }

    #[inline]
    pub fn port_denials(&self) -> u64 {
        self.port_denials.load(Ordering::Acquire)
    }

    #[inline]
    pub fn sys_events_recorded(&self) -> u64 {
        self.sys_events_recorded.load(Ordering::Acquire)
    }

    #[inline]
    pub fn es_auth_evals(&self) -> u64 {
        self.es_auth_evals.load(Ordering::Acquire)
    }

    #[inline]
    pub fn es_cache_hits(&self) -> u64 {
        self.es_cache_hits.load(Ordering::Acquire)
    }

    #[inline]
    pub fn es_denials(&self) -> u64 {
        self.es_denials.load(Ordering::Acquire)
    }

    #[inline]
    pub fn es_notify_events(&self) -> u64 {
        self.es_notify_events.load(Ordering::Acquire)
    }

    #[inline]
    pub fn subscription_mask(&self) -> u32 {
        self.sub_mask.load(Ordering::Acquire) as u32
    }

    #[inline]
    pub fn set_subscription_mask(&self, mask: u32) {
        self.sub_mask.store(mask as usize, Ordering::Release);
    }

    #[inline]
    pub fn rule_count(&self) -> usize {
        self.rule_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn auth_cache_len(&self) -> usize {
        self.auth_cache.read().len()
    }

    #[inline]
    pub fn es_event_ring_len(&self) -> usize {
        self.es_events.lock().len()
    }

    #[inline]
    pub fn system_event_ring_len(&self) -> usize {
        self.system_events.lock().len()
    }

    /// Returns chronologically ordered (`oldest..=newest`) recorded `#552` `SystemEventRecord`s.
    pub fn recent_system_events(&self) -> Vec<SystemEventRecord> {
        self.system_events.lock().iter().cloned().collect()
    }

    /// Returns the most recent `#552` `SystemEventRecord`, if any.
    pub fn last_system_event(&self) -> Option<SystemEventRecord> {
        self.system_events.lock().back().cloned()
    }

    /// Installs or updates an `EndpointSecurity` path-prefix rule and flushes stale `auth_cache` entries.
    pub fn set_path_rule(
        &self,
        event_type: u32,
        auth_result: u32,
        cacheable: bool,
        path_prefix: &str,
    ) -> BsdResult<()> {
        if event_type != ES_EVENT_TYPE_AUTH_EXEC && event_type != ES_EVENT_TYPE_AUTH_OPEN {
            return Err(Errno::Einval);
        }
        if auth_result != ES_AUTH_RESULT_ALLOW && auth_result != ES_AUTH_RESULT_DENY {
            return Err(Errno::Einval);
        }
        if path_prefix.is_empty()
            || !path_prefix.starts_with('/')
            || path_prefix.len() > ES_PATH_RULE_PREFIX_LEN
        {
            return Err(Errno::Einval);
        }

        {
            let mut rules = self.rules.write();
            if let Some(existing) = rules
                .iter_mut()
                .find(|r| r.event_type == event_type && r.path_prefix == path_prefix)
            {
                existing.auth_result = auth_result;
                existing.cacheable = cacheable;
            } else {
                if rules.len() >= ES_MAX_PATH_RULES {
                    return Err(Errno::Enomem);
                }
                rules.push(EsPathRule {
                    event_type,
                    auth_result,
                    cacheable,
                    path_prefix: String::from(path_prefix),
                });
            }
            self.rule_count.store(rules.len(), Ordering::Release);
        }
        self.auth_cache.write().clear();
        Ok(())
    }

    /// Clears all installed `EndpointSecurity` path rules and flushes the `IrqRwLock` `auth_cache`.
    pub fn clear_rules(&self) {
        {
            let mut rules = self.rules.write();
            rules.clear();
            self.rule_count.store(0, Ordering::Release);
        }
        self.auth_cache.write().clear();
    }

    /// Pops the oldest queued `EsEventWire` from the 64-slot `/dev/es` event ring.
    pub fn pop_event(&self) -> Option<EsEventWire> {
        self.es_events.lock().pop_front()
    }

    #[inline]
    fn push_es_event(&self, ev: EsEventWire) {
        let mut ring = self.es_events.lock();
        if ring.len() >= ES_EVENT_RING_CAP {
            let _ = ring.pop_front();
        }
        ring.push_back(ev);
    }

    /// Handles Darwin `#538 task_inspect_for_pid` (`is_read == false`) and
    /// `#539 task_read_for_pid` (`is_read == true`).
    pub fn handle_sys_task_inspect_or_read_for_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_read: bool,
    ) -> BsdResult<i64> {
        let _target_tport = frame.arg0_rdi as u32;
        let pid_i32 = frame.arg1_rsi as i32;
        let port_out_va = frame.arg2_rdx;

        if port_out_va == 0 || pid_i32 <= 0 {
            return Err(Errno::Einval);
        }
        let target_pid = pid_i32 as u32;
        let caller_euid = proc.euid.load(Ordering::Acquire);

        let target_uid = if target_pid == proc.pid {
            caller_euid
        } else {
            let g = proc.vfs.proc_signals.lock();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            if meta.sigs.strong_count() == 0 {
                return Err(Errno::Esrch);
            }
            meta.uid.load(Ordering::Acquire)
        };

        if (is_read && target_pid == 1 && caller_euid != 0)
            || (caller_euid != 0 && caller_euid != target_uid)
        {
            self.port_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let port_name = proc
            .task
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: target_pid,
                uid: target_uid,
            }))
            .map_err(Errno::from_kern_return)?;

        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(port_out_va, &port_name.raw().to_le_bytes())
        {
            let _ = proc.task.ipc.lock().deallocate_port(port_name);
            return Err(Errno::from_kern_return(kr));
        }

        if is_read {
            self.read_ports_granted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inspect_ports_granted.fetch_add(1, Ordering::Relaxed);
        }
        Ok(0)
    }

    /// Convenience wrapper for `#538 task_inspect_for_pid`.
    #[inline]
    pub fn handle_sys_task_inspect_for_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_sys_task_inspect_or_read_for_pid(proc, frame, false)
    }

    /// Convenience wrapper for `#539 task_read_for_pid`.
    #[inline]
    pub fn handle_sys_task_read_for_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_sys_task_inspect_or_read_for_pid(proc, frame, true)
    }

    /// Handles Darwin `#552 record_system_event(type, subsystem, event_str_va, payload_str_va)`.
    pub fn handle_sys_record_system_event(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let event_type = frame.arg0_rdi as u32;
        let subsystem = frame.arg1_rsi as u32;
        let event_str_va = frame.arg2_rdx;
        let payload_str_va = frame.arg3_r10;

        if event_str_va == 0 {
            return Err(Errno::Einval);
        }

        let (event, payload) = {
            let mut vm = proc.task.vm.lock();
            let ev = copyin_bounded_utf8(&mut vm, event_str_va, SYSTEM_EVENT_MAX_STR)?;
            let pl = if payload_str_va == 0 {
                String::new()
            } else {
                copyin_bounded_utf8(&mut vm, payload_str_va, SYSTEM_EVENT_MAX_STR)?
            };
            (ev, pl)
        };

        let seq = self.next_sys_event_seq.fetch_add(1, Ordering::Relaxed);
        let rec = SystemEventRecord {
            seq,
            pid: proc.pid,
            event_type,
            subsystem,
            event,
            payload,
        };

        {
            let mut ring = self.system_events.lock();
            if ring.len() >= SYSTEM_EVENT_RING_CAP {
                let _ = ring.pop_front();
            }
            ring.push_back(rec);
        }
        self.sys_events_recorded.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Evaluates a Darwin `EndpointSecurity` MAC `AUTH` event (`ES_EVENT_TYPE_AUTH_EXEC`,
    /// `ES_EVENT_TYPE_AUTH_OPEN`), returning `Ok(())` on `ALLOW` or `Err(Errno::Eperm)` on `DENY`.
    pub fn evaluate_auth_event(
        &self,
        event_type: u32,
        pid: u32,
        ppid: u32,
        uid: u32,
        target_path: &str,
    ) -> BsdResult<()> {
        let active_rules = self.rule_count.load(Ordering::Acquire);
        let active_subs = self.sub_mask.load(Ordering::Acquire) as u32;
        if active_rules == 0 && active_subs == 0 {
            return Ok(());
        }

        self.es_auth_evals.fetch_add(1, Ordering::Relaxed);

        let cache_key = (event_type, String::from(target_path));
        let cached_opt = self.auth_cache.read().get(&cache_key).copied();

        let (auth_result, cached_hit) = if let Some(res) = cached_opt {
            self.es_cache_hits.fetch_add(1, Ordering::Relaxed);
            (res, 1u32)
        } else {
            let mut matched: Option<(usize, u32, bool)> = None;
            if active_rules > 0 {
                let rules = self.rules.read();
                for rule in rules.iter() {
                    if rule.event_type == event_type && target_path.starts_with(&rule.path_prefix) {
                        let plen = rule.path_prefix.len();
                        let take_rule = match matched {
                            None => true,
                            Some((best_len, _, _)) => plen >= best_len,
                        };
                        if take_rule {
                            matched = Some((plen, rule.auth_result, rule.cacheable));
                        }
                    }
                }
            }

            let (res, should_cache) = match matched {
                Some((_, r, c)) => (r, c),
                None => (ES_AUTH_RESULT_ALLOW, false),
            };

            if should_cache {
                let mut cache = self.auth_cache.write();
                if cache.len() >= ES_AUTH_CACHE_CAP {
                    cache.clear();
                }
                cache.insert(cache_key, res);
            }
            (res, 0u32)
        };

        let bit = es_event_bit(event_type);
        if bit != 0 && (active_subs & bit) != 0 {
            let seq = self.next_es_seq.fetch_add(1, Ordering::Relaxed);
            self.push_es_event(EsEventWire::new(
                seq,
                event_type,
                pid,
                ppid,
                uid,
                auth_result,
                cached_hit,
                target_path,
            ));
        }

        if auth_result == ES_AUTH_RESULT_DENY {
            self.es_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    /// Records a non-blocking `EndpointSecurity` `NOTIFY` lifecycle event (`NOTIFY_FORK`,
    /// `NOTIFY_EXEC`, `NOTIFY_OPEN`, `NOTIFY_EXIT`), enqueuing an `EsEventWire` when subscribed.
    pub fn record_notify_event(
        &self,
        event_type: u32,
        pid: u32,
        ppid: u32,
        uid: u32,
        target_path: &str,
    ) {
        self.es_notify_events.fetch_add(1, Ordering::Relaxed);
        let active_subs = self.sub_mask.load(Ordering::Acquire) as u32;
        let bit = es_event_bit(event_type);
        if bit != 0 && (active_subs & bit) != 0 {
            let seq = self.next_es_seq.fetch_add(1, Ordering::Relaxed);
            self.push_es_event(EsEventWire::new(
                seq,
                event_type,
                pid,
                ppid,
                uid,
                ES_AUTH_RESULT_ALLOW,
                0,
                target_path,
            ));
        }
    }

    /// Records a Darwin `ES_EVENT_TYPE_NOTIFY_FORK` (`11`) lifecycle notification on `fork`/`posix_spawn`.
    #[inline]
    pub fn record_notify_fork(&self, parent_pid: u32, child_pid: u32, uid: u32) {
        self.record_notify_event(ES_EVENT_TYPE_NOTIFY_FORK, child_pid, parent_pid, uid, "");
    }

    /// Handles `/dev/es` Darwin `SYS_IOCTL` (`#54`) commands (`ES_IOC_SUBSCRIBE`,
    /// `ES_IOC_SET_PATH_RULE`, `ES_IOC_CLEAR_RULES`, `ES_IOC_POP_EVENT`).
    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_va: u64) -> BsdResult<i64> {
        match cmd {
            ES_IOC_SUBSCRIBE => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, ES_SUBSCRIBE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mask = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.set_subscription_mask(mask);
                Ok(0)
            }
            ES_IOC_SET_PATH_RULE => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, ES_PATH_RULE_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let wire = EsPathRuleWire::decode(&raw).ok_or(Errno::Einval)?;
                let prefix = wire.prefix_str().ok_or(Errno::Einval)?;
                self.set_path_rule(
                    wire.event_type,
                    wire.auth_result,
                    wire.cacheable != 0,
                    prefix,
                )?;
                Ok(0)
            }
            ES_IOC_CLEAR_RULES => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                self.clear_rules();
                Ok(0)
            }
            ES_IOC_POP_EVENT => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let ev = self.es_events.lock().pop_front().ok_or(Errno::Eagain)?;
                if let Err(kr) = proc.task.vm.lock().write_user_bytes(arg_va, &ev.encode()) {
                    self.es_events.lock().push_front(ev);
                    return Err(Errno::from_kern_return(kr));
                }
                Ok(0)
            }
            FIOCLEX | FIONCLEX | FIONBIO => Ok(0),
            _ => Err(Errno::Enotty),
        }
    }

    /// Alternate argument order helper matching `ioctl_dev_*(&self, cmd, arg_va, proc)` conventions.
    #[inline]
    pub fn ioctl_dev_es(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        self.handle_ioctl(proc, cmd, arg_va)
    }

    /// Formats `sysctl kern.endpoint_sec_summary` (`[1, 166]`).
    pub fn telemetry_summary(&self) -> String {
        format!(
            "inspect_ports={} read_ports={} port_denials={} sys_events={} auth_evals={} cache_hits={} es_denials={} notify_events={}",
            self.inspect_ports_granted.load(Ordering::Acquire),
            self.read_ports_granted.load(Ordering::Acquire),
            self.port_denials.load(Ordering::Acquire),
            self.sys_events_recorded.load(Ordering::Acquire),
            self.es_auth_evals.load(Ordering::Acquire),
            self.es_cache_hits.load(Ordering::Acquire),
            self.es_denials.load(Ordering::Acquire),
            self.es_notify_events.load(Ordering::Acquire),
        )
    }
}
