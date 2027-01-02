#![forbid(unsafe_code)]

//! Darwin 25 `launchd` `LaunchEvents` (`xpc_set_event_stream_handler`) Event-Stream
//! Matching & Coalescing Dispatcher (`com.apple.iokit.matching`, `com.apple.notifyd.matching`,
//! `com.apple.distnoted.matching`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

pub use crate::launch_events_stream_spec::{
    distnoted_matching_rule, iokit_matching_rule, notifyd_matching_rule, LaunchEventRule,
    LaunchEventStream, LaunchEventSubscriptionTable, KEY_ID_PRODUCT, KEY_ID_VENDOR,
    KEY_IO_MATCH_LAUNCH_STREAM, KEY_IO_PROVIDER_CLASS, KEY_NAME, KEY_NOTIFICATION, KEY_OBJECT,
    STREAM_DISTNOTED_MATCHING, STREAM_IOKIT_MATCHING, STREAM_NOTIFYD_MATCHING,
};

/// A pending (or copied) XPC LaunchEvent awaiting or completing `xpc_copy_event` consumption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingXpcEvent {
    pub token: u64,
    pub last_token: u64,
    pub job_label: String,
    pub stream: LaunchEventStream,
    pub event_name: String,
    pub payload: BTreeMap<String, String>,
    pub coalesced_count: u64,
}

/// Summary of one dispatch call across all matching daemon subscriptions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventDispatchResult {
    pub token: u64,
    pub matched_jobs: Vec<(String, String, bool)>,
}

/// `launchd` XPC event-stream matching dispatcher with monotonic `u64` tokens,
/// per-daemon pending-event coalescing while unspawned, and `xpc_copy_event` acknowledgment.
#[derive(Debug, Clone, Default)]
pub struct XpcEventStreamDispatcher {
    table: LaunchEventSubscriptionTable,
    next_token: u64,
    spawned_jobs: BTreeSet<String>,
    registered_handlers: BTreeSet<(String, LaunchEventStream)>,
    pending: BTreeMap<(String, LaunchEventStream, String), PendingXpcEvent>,
    consumed_count: u64,
    coalesced_total: u64,
}

impl XpcEventStreamDispatcher {
    pub const fn new() -> Self {
        Self {
            table: LaunchEventSubscriptionTable::new(),
            next_token: 1,
            spawned_jobs: BTreeSet::new(),
            registered_handlers: BTreeSet::new(),
            pending: BTreeMap::new(),
            consumed_count: 0,
            coalesced_total: 0,
        }
    }

    pub fn register_rule(&mut self, job_label: &str, rule: LaunchEventRule) {
        self.table.register_rule(job_label, rule);
    }

    pub fn register_job_events(&mut self, job_label: &str, rules: Vec<LaunchEventRule>) {
        self.table.register_job_events(job_label, rules);
    }

    /// Removes all subscriptions, handlers, and pending events for `job_label`.
    pub fn remove_job(&mut self, job_label: &str) -> usize {
        self.spawned_jobs.remove(job_label);
        self.registered_handlers.retain(|(label, _)| label != job_label);
        self.pending.retain(|(label, _, _), _| label != job_label);
        self.table.remove_job(job_label)
    }

    /// Records a daemon calling `xpc_set_event_stream_handler(stream, ...)`.
    pub fn xpc_set_event_stream_handler(&mut self, job_label: &str, stream: LaunchEventStream) {
        self.registered_handlers.insert((String::from(job_label), stream));
    }

    pub fn has_stream_handler(&self, job_label: &str, stream: LaunchEventStream) -> bool {
        self.registered_handlers
            .contains(&(String::from(job_label), stream))
    }

    pub fn mark_job_spawned(&mut self, job_label: &str) {
        self.spawned_jobs.insert(String::from(job_label));
    }

    pub fn mark_job_unspawned(&mut self, job_label: &str) {
        self.spawned_jobs.remove(job_label);
    }

    pub fn is_job_spawned(&self, job_label: &str) -> bool {
        self.spawned_jobs.contains(job_label)
    }

    fn alloc_token(&mut self) -> u64 {
        let tok = self.next_token.max(1);
        self.next_token = tok.saturating_add(1);
        tok
    }

    /// Matches an incoming event against registered rules, allocating a monotonic `u64` token.
    ///
    /// While a matching daemon is unspawned, repeated hits on the same `(job, stream, event_name)`
    /// are coalesced into the single pending record (preserving its initial token, refreshing its
    /// payload, updating `last_token`, and incrementing `coalesced_count`).
    /// Returns `(job_label, event_name, was_coalesced)` for each matched rule.
    pub fn dispatch_event(
        &mut self,
        stream: LaunchEventStream,
        incoming_props: &BTreeMap<String, String>,
    ) -> EventDispatchResult {
        let hits = self.table.match_event(stream, incoming_props);
        if hits.is_empty() {
            return EventDispatchResult {
                token: 0,
                matched_jobs: Vec::new(),
            };
        }
        let token = self.alloc_token();
        let mut matched_jobs = Vec::with_capacity(hits.len());

        for (job_label, event_name) in hits {
            let key = (job_label.clone(), stream, event_name.clone());
            let is_unspawned = !self.spawned_jobs.contains(&job_label);
            let was_coalesced = if let Some(existing) = self.pending.get_mut(&key) {
                if is_unspawned {
                    existing.last_token = token;
                    existing.payload = incoming_props.clone();
                    existing.coalesced_count = existing.coalesced_count.saturating_add(1);
                    self.coalesced_total = self.coalesced_total.saturating_add(1);
                    true
                } else {
                    existing.token = token;
                    existing.last_token = token;
                    existing.payload = incoming_props.clone();
                    existing.coalesced_count = 0;
                    false
                }
            } else {
                self.pending.insert(
                    key,
                    PendingXpcEvent {
                        token,
                        last_token: token,
                        job_label: job_label.clone(),
                        stream,
                        event_name: event_name.clone(),
                        payload: incoming_props.clone(),
                        coalesced_count: 0,
                    },
                );
                false
            };
            matched_jobs.push((job_label, event_name, was_coalesced));
        }

        EventDispatchResult {
            token,
            matched_jobs,
        }
    }

    /// Convenience helper for `com.apple.iokit.matching` events.
    pub fn dispatch_iokit_event(
        &mut self,
        launch_stream: &str,
        provider_class: Option<&str>,
        id_vendor: Option<&str>,
        id_product: Option<&str>,
    ) -> EventDispatchResult {
        let mut props = BTreeMap::new();
        props.insert(
            String::from(KEY_IO_MATCH_LAUNCH_STREAM),
            String::from(launch_stream),
        );
        if let Some(v) = provider_class {
            props.insert(String::from(KEY_IO_PROVIDER_CLASS), String::from(v));
        }
        if let Some(v) = id_vendor {
            props.insert(String::from(KEY_ID_VENDOR), String::from(v));
        }
        if let Some(v) = id_product {
            props.insert(String::from(KEY_ID_PRODUCT), String::from(v));
        }
        self.dispatch_event(LaunchEventStream::IokitMatching, &props)
    }

    /// Convenience helper for `com.apple.notifyd.matching` events.
    pub fn dispatch_notifyd_event(&mut self, notification: &str) -> EventDispatchResult {
        let mut props = BTreeMap::new();
        props.insert(String::from(KEY_NOTIFICATION), String::from(notification));
        self.dispatch_event(LaunchEventStream::NotifydMatching, &props)
    }

    /// Convenience helper for `com.apple.distnoted.matching` events.
    pub fn dispatch_distnoted_event(
        &mut self,
        name: &str,
        object: Option<&str>,
    ) -> EventDispatchResult {
        let mut props = BTreeMap::new();
        props.insert(String::from(KEY_NAME), String::from(name));
        if let Some(obj) = object {
            props.insert(String::from(KEY_OBJECT), String::from(obj));
        }
        self.dispatch_event(LaunchEventStream::DistnotedMatching, &props)
    }

    /// Acknowledges and consumes a pending event via `xpc_copy_event(job, stream, token)`.
    /// Matches either the initial `token` or the latest coalesced `last_token`.
    pub fn xpc_copy_event(
        &mut self,
        job_label: &str,
        stream: LaunchEventStream,
        token: u64,
    ) -> Option<PendingXpcEvent> {
        let found_key = self
            .pending
            .iter()
            .find(|((label, st, _), ev)| {
                label == job_label
                    && *st == stream
                    && (ev.token == token || ev.last_token == token)
            })
            .map(|(k, _)| k.clone())?;
        let ev = self.pending.remove(&found_key)?;
        self.consumed_count = self.consumed_count.saturating_add(1);
        Some(ev)
    }

    /// Returns all pending events for `job_label`.
    pub fn pending_events_for_job(&self, job_label: &str) -> Vec<&PendingXpcEvent> {
        self.pending
            .iter()
            .filter(|((label, _, _), _)| label == job_label)
            .map(|(_, ev)| ev)
            .collect()
    }

    /// Returns deduplicated labels of unspawned daemons that have pending events.
    pub fn pending_jobs_to_spawn(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        for ((label, _, _), _) in &self.pending {
            if !self.spawned_jobs.contains(label) {
                out.insert(label.clone());
            }
        }
        out.into_iter().collect()
    }

    #[inline]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[inline]
    pub fn consumed_count(&self) -> u64 {
        self.consumed_count
    }

    #[inline]
    pub fn coalesced_total(&self) -> u64 {
        self.coalesced_total
    }

    #[inline]
    pub fn rule_count(&self) -> usize {
        self.table.rule_count()
    }
}
