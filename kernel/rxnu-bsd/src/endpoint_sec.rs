#![forbid(unsafe_code)]

//! Stage M85 (`v16.0.0` GA) — Darwin `#538 task_inspect_for_pid` / `#539 task_read_for_pid`
//! Graded Read-Only Task Ports, `#552 sys_record_system_event` Boot/Lifecycle Ring, & Darwin
//! `EndpointSecurity` (`/dev/es` MAC Event Bus & `IrqRwLock` Auth Cache) +
//! `sysctl kern.endpoint_sec_summary` (`[1, 166]`) Subsystem.

#[path = "endpoint_sec_p65.rs"]
mod endpoint_sec_p65;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::TaskVmSpace;
use crate::errno::{BsdResult, Errno};
pub use crate::endpoint_sec_consts::*;

#[path = "endpoint_sec_ext.rs"]
mod endpoint_sec_ext;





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
    auth_cache_count: AtomicUsize,
    es_event_count: AtomicUsize,
    system_event_count: AtomicUsize,
    next_es_seq: AtomicU64,
    next_sys_event_seq: AtomicU64,
    rules: IrqRwLock<Vec<EsPathRule>>,
    auth_cache: IrqRwLock<BTreeMap<(u32, String), u32>>,
    es_events: IrqRwLock<VecDeque<EsEventWire>>,
    system_events: IrqRwLock<VecDeque<SystemEventRecord>>,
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
            auth_cache_count: AtomicUsize::new(0),
            es_event_count: AtomicUsize::new(0),
            system_event_count: AtomicUsize::new(0),
            next_es_seq: AtomicU64::new(1),
            next_sys_event_seq: AtomicU64::new(1),
            rules: IrqRwLock::new(Vec::new()),
            auth_cache: IrqRwLock::new(BTreeMap::new()),
            es_events: IrqRwLock::new(VecDeque::new()),
            system_events: IrqRwLock::new(VecDeque::new()),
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
        self.auth_cache_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn es_event_ring_len(&self) -> usize {
        self.es_event_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn system_event_ring_len(&self) -> usize {
        self.system_event_count.load(Ordering::Acquire)
    }

    /// Returns chronologically ordered (`oldest..=newest`) recorded `#552` `SystemEventRecord`s.
    pub fn recent_system_events(&self) -> Vec<SystemEventRecord> {
        if self.system_event_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.system_events.read().iter().cloned().collect()
    }

    /// Returns the most recent `#552` `SystemEventRecord`, if any.
    pub fn last_system_event(&self) -> Option<SystemEventRecord> {
        if self.system_event_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.system_events.read().back().cloned()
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
        let mut cache = self.auth_cache.write();
        cache.clear();
        self.auth_cache_count.store(0, Ordering::Release);
        Ok(())
    }

    /// Clears all installed `EndpointSecurity` path rules and flushes the `IrqRwLock` `auth_cache`.
    pub fn clear_rules(&self) {
        {
            let mut rules = self.rules.write();
            rules.clear();
            self.rule_count.store(0, Ordering::Release);
        }
        let mut cache = self.auth_cache.write();
        cache.clear();
        self.auth_cache_count.store(0, Ordering::Release);
    }

    /// Pops the oldest queued `EsEventWire` from the 64-slot `/dev/es` event ring.
    pub fn pop_event(&self) -> Option<EsEventWire> {
        if self.es_event_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut ring = self.es_events.write();
        let ev = ring.pop_front();
        self.es_event_count.store(ring.len(), Ordering::Release);
        ev
    }

    #[inline]
    fn push_es_event(&self, ev: EsEventWire) {
        let mut ring = self.es_events.write();
        if ring.len() >= ES_EVENT_RING_CAP {
            let _ = ring.pop_front();
        }
        ring.push_back(ev);
        self.es_event_count.store(ring.len(), Ordering::Release);
    }
}
