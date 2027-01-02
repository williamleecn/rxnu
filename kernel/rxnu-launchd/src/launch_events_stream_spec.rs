#![forbid(unsafe_code)]

//! Darwin 25 `LaunchEvents` (`xpc_set_event_stream_handler`) event stream definitions
//! and per-job subscription rule matcher.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const STREAM_IOKIT_MATCHING: &str = "com.apple.iokit.matching";
pub const STREAM_NOTIFYD_MATCHING: &str = "com.apple.notifyd.matching";
pub const STREAM_DISTNOTED_MATCHING: &str = "com.apple.distnoted.matching";
pub const STREAM_FSEVENTS_MATCHING: &str = "com.apple.fsevents.matching";
pub const STREAM_TIME: &str = "com.apple.time";

pub const KEY_IO_MATCH_LAUNCH_STREAM: &str = "IOMatchLaunchStream";
pub const KEY_IO_PROVIDER_CLASS: &str = "IOProviderClass";
pub const KEY_IO_NAME_MATCH: &str = "IONameMatch";
pub const KEY_ID_PRODUCT: &str = "idProduct";
pub const KEY_ID_VENDOR: &str = "idVendor";
pub const KEY_NOTIFICATION: &str = "Notification";
pub const KEY_NAME: &str = "Name";
pub const KEY_OBJECT: &str = "Object";
pub const KEY_PATH: &str = "Path";
pub const KEY_INTERVAL: &str = "Interval";
pub const KEY_DATE: &str = "Date";

/// Canonical Darwin 25 `LaunchEvents` stream identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LaunchEventStream {
    IokitMatching,
    NotifydMatching,
    DistnotedMatching,
    FsEventsMatching,
    Time,
}

impl LaunchEventStream {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            STREAM_IOKIT_MATCHING => Some(Self::IokitMatching),
            STREAM_NOTIFYD_MATCHING => Some(Self::NotifydMatching),
            STREAM_DISTNOTED_MATCHING => Some(Self::DistnotedMatching),
            STREAM_FSEVENTS_MATCHING => Some(Self::FsEventsMatching),
            STREAM_TIME => Some(Self::Time),
            _ => None,
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::IokitMatching => STREAM_IOKIT_MATCHING,
            Self::NotifydMatching => STREAM_NOTIFYD_MATCHING,
            Self::DistnotedMatching => STREAM_DISTNOTED_MATCHING,
            Self::FsEventsMatching => STREAM_FSEVENTS_MATCHING,
            Self::Time => STREAM_TIME,
        }
    }
}

/// A single named event matching rule under a job's `LaunchEvents` dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEventRule {
    pub stream: LaunchEventStream,
    pub event_name: String,
    pub properties: BTreeMap<String, String>,
}

impl LaunchEventRule {
    pub fn new(
        stream: LaunchEventStream,
        event_name: &str,
        properties: BTreeMap<String, String>,
    ) -> Self {
        Self {
            stream,
            event_name: String::from(event_name),
            properties,
        }
    }

    /// Evaluates whether an incoming event on `incoming_stream` with `incoming_props`
    /// satisfies every predicate in this rule.
    pub fn matches(
        &self,
        incoming_stream: LaunchEventStream,
        incoming_props: &BTreeMap<String, String>,
    ) -> bool {
        if self.stream != incoming_stream {
            return false;
        }
        for (k, expected) in &self.properties {
            let Some(actual) = incoming_props.get(k) else {
                return false;
            };
            if self.stream == LaunchEventStream::FsEventsMatching && k == KEY_PATH {
                if !path_matches_prefix(actual, expected) {
                    return false;
                }
            } else if actual != expected {
                return false;
            }
        }
        true
    }
}

fn path_matches_prefix(actual: &str, rule_path: &str) -> bool {
    if actual == rule_path {
        return true;
    }
    let Some(rest) = actual.strip_prefix(rule_path) else {
        return false;
    };
    rule_path.ends_with('/') || rest.starts_with('/')
}

/// Builds a `com.apple.iokit.matching` subscription rule.
pub fn iokit_matching_rule(
    event_name: &str,
    launch_stream: &str,
    provider_class: Option<&str>,
    name_match: Option<&str>,
    id_vendor: Option<&str>,
    id_product: Option<&str>,
) -> LaunchEventRule {
    let mut props = BTreeMap::new();
    props.insert(
        String::from(KEY_IO_MATCH_LAUNCH_STREAM),
        String::from(launch_stream),
    );
    if let Some(v) = provider_class {
        props.insert(String::from(KEY_IO_PROVIDER_CLASS), String::from(v));
    }
    if let Some(v) = name_match {
        props.insert(String::from(KEY_IO_NAME_MATCH), String::from(v));
    }
    if let Some(v) = id_vendor {
        props.insert(String::from(KEY_ID_VENDOR), String::from(v));
    }
    if let Some(v) = id_product {
        props.insert(String::from(KEY_ID_PRODUCT), String::from(v));
    }
    LaunchEventRule::new(LaunchEventStream::IokitMatching, event_name, props)
}

/// Builds a `com.apple.notifyd.matching` subscription rule.
pub fn notifyd_matching_rule(event_name: &str, notification: &str) -> LaunchEventRule {
    let mut props = BTreeMap::new();
    props.insert(String::from(KEY_NOTIFICATION), String::from(notification));
    LaunchEventRule::new(LaunchEventStream::NotifydMatching, event_name, props)
}

/// Builds a `com.apple.distnoted.matching` subscription rule.
pub fn distnoted_matching_rule(
    event_name: &str,
    name: &str,
    object: Option<&str>,
) -> LaunchEventRule {
    let mut props = BTreeMap::new();
    props.insert(String::from(KEY_NAME), String::from(name));
    if let Some(obj) = object {
        props.insert(String::from(KEY_OBJECT), String::from(obj));
    }
    LaunchEventRule::new(LaunchEventStream::DistnotedMatching, event_name, props)
}

/// Builds a `com.apple.fsevents.matching` subscription rule.
pub fn fsevents_matching_rule(event_name: &str, path: &str) -> LaunchEventRule {
    let mut props = BTreeMap::new();
    props.insert(String::from(KEY_PATH), String::from(path));
    LaunchEventRule::new(LaunchEventStream::FsEventsMatching, event_name, props)
}

/// Builds a `com.apple.time` subscription rule.
pub fn time_event_rule(
    event_name: &str,
    interval: Option<&str>,
    date: Option<&str>,
) -> LaunchEventRule {
    let mut props = BTreeMap::new();
    if let Some(v) = interval {
        props.insert(String::from(KEY_INTERVAL), String::from(v));
    }
    if let Some(v) = date {
        props.insert(String::from(KEY_DATE), String::from(v));
    }
    LaunchEventRule::new(LaunchEventStream::Time, event_name, props)
}

/// Per-job `LaunchEvents` subscription registry supporting stream-based event dispatch.
#[derive(Debug, Clone, Default)]
pub struct LaunchEventSubscriptionTable {
    subscriptions: Vec<(String, LaunchEventRule)>,
}

impl LaunchEventSubscriptionTable {
    pub const fn new() -> Self {
        Self {
            subscriptions: Vec::new(),
        }
    }

    pub fn register_rule(&mut self, job_label: &str, rule: LaunchEventRule) {
        self.subscriptions.push((String::from(job_label), rule));
    }

    pub fn register_job_events(&mut self, job_label: &str, rules: Vec<LaunchEventRule>) {
        for rule in rules {
            self.register_rule(job_label, rule);
        }
    }

    pub fn remove_job(&mut self, job_label: &str) -> usize {
        let before = self.subscriptions.len();
        self.subscriptions.retain(|(label, _)| label != job_label);
        before - self.subscriptions.len()
    }

    pub fn rule_count(&self) -> usize {
        self.subscriptions.len()
    }

    /// Returns `(job_label, event_name)` for every registered rule matching the event.
    pub fn match_event(
        &self,
        stream: LaunchEventStream,
        incoming_props: &BTreeMap<String, String>,
    ) -> Vec<(String, String)> {
        let mut hits = Vec::new();
        for (job_label, rule) in &self.subscriptions {
            if rule.matches(stream, incoming_props) {
                hits.push((job_label.clone(), rule.event_name.clone()));
            }
        }
        hits
    }
}
