#![forbid(unsafe_code)]

//! `EndpointSecurity` MAC `AUTH` / `NOTIFY` event evaluation, `/dev/es` `ioctl` dispatcher,
//! and `sysctl kern.endpoint_sec_summary` (`[1, 166]`) telemetry formatter.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::{FIOCLEX, FIONBIO, FIONCLEX};

use super::{
    es_event_bit, EndpointSecSubsystem, EsEventWire, EsPathRuleWire, ES_AUTH_CACHE_CAP,
    ES_AUTH_RESULT_ALLOW, ES_AUTH_RESULT_DENY, ES_EVENT_TYPE_NOTIFY_FORK, ES_IOC_CLEAR_RULES,
    ES_IOC_POP_EVENT, ES_IOC_SET_PATH_RULE, ES_IOC_SUBSCRIBE, ES_PATH_RULE_WIRE_LEN,
    ES_SUBSCRIBE_WIRE_LEN,
};

impl EndpointSecSubsystem {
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
        let cached_opt = if self.auth_cache_count.load(Ordering::Acquire) == 0 {
            None
        } else {
            self.auth_cache.read().get(&cache_key).copied()
        };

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
                self.auth_cache_count.store(cache.len(), Ordering::Release);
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
                let ev = self.pop_event().ok_or(Errno::Eagain)?;
                if let Err(kr) = proc.task.vm.lock().write_user_bytes(arg_va, &ev.encode()) {
                    let mut ring = self.es_events.write();
                    ring.push_front(ev);
                    self.es_event_count.store(ring.len(), Ordering::Release);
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
