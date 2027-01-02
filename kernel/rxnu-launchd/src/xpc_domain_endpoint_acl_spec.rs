#![forbid(unsafe_code)]

//! Darwin 25 `launchd` XPC Domain Hierarchy, Mach-Service Endpoint Access-Control
//! Verifier, and 32-byte `audit_token_t` anti-spoofing validator.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// Darwin 25 `launchd` XPC Domain Hierarchy
// ---------------------------------------------------------------------------

pub const XPC_ACL_DOMAIN_SYSTEM: u32 = 1;
pub const XPC_ACL_DOMAIN_USER: u32 = 2;
pub const XPC_ACL_DOMAIN_LOGIN_WINDOW: u32 = 3;
pub const XPC_ACL_DOMAIN_GUI: u32 = 5;
pub const XPC_ACL_DOMAIN_PID: u32 = 7;

/// Strongly-typed XPC domain hierarchy for Mach-service ACL checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchdDomainType {
    System,
    User(u32),
    LoginWindow(u32),
    Gui(u32),
    Pid(u32),
}

impl LaunchdDomainType {
    pub const fn raw_type(self) -> u32 {
        match self {
            Self::System => XPC_ACL_DOMAIN_SYSTEM,
            Self::User(_) => XPC_ACL_DOMAIN_USER,
            Self::LoginWindow(_) => XPC_ACL_DOMAIN_LOGIN_WINDOW,
            Self::Gui(_) => XPC_ACL_DOMAIN_GUI,
            Self::Pid(_) => XPC_ACL_DOMAIN_PID,
        }
    }

    pub const fn from_raw(domain_type: u32, handle: u32) -> Option<Self> {
        match domain_type {
            XPC_ACL_DOMAIN_SYSTEM => Some(Self::System),
            XPC_ACL_DOMAIN_USER => Some(Self::User(handle)),
            XPC_ACL_DOMAIN_LOGIN_WINDOW => Some(Self::LoginWindow(handle)),
            XPC_ACL_DOMAIN_GUI => Some(Self::Gui(handle)),
            XPC_ACL_DOMAIN_PID => Some(Self::Pid(handle)),
            _ => None,
        }
    }

    pub const fn handle(self) -> u32 {
        match self {
            Self::System => 0,
            Self::User(uid) => uid,
            Self::LoginWindow(asid) => asid,
            Self::Gui(uid) => uid,
            Self::Pid(pid) => pid,
        }
    }

    /// Returns true if a client running under `token` is permitted to target this domain.
    pub const fn allows_client(self, token: &AuditToken) -> bool {
        if token.euid == 0 {
            return true;
        }
        match self {
            Self::System => true,
            Self::User(uid) | Self::Gui(uid) => token.euid == uid || token.ruid == uid,
            Self::LoginWindow(asid) => token.asid == asid,
            Self::Pid(pid) => token.pid == pid,
        }
    }
}

// ---------------------------------------------------------------------------
// 32-byte `audit_token_t` (`[u32; 8]`)
// ---------------------------------------------------------------------------

pub const AUDIT_TOKEN_WIRE_SIZE: usize = 32;

/// Mirror of Darwin `audit_token_t` (`[u32; 8]`: `auid`, `euid`, `egid`, `ruid`,
/// `rgid`, `pid`, `asid`, `pidversion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditToken {
    pub auid: u32,
    pub euid: u32,
    pub egid: u32,
    pub ruid: u32,
    pub rgid: u32,
    pub pid: u32,
    pub asid: u32,
    pub pidversion: u32,
}

impl AuditToken {
    pub const fn from_words(val: [u32; 8]) -> Self {
        Self {
            auid: val[0],
            euid: val[1],
            egid: val[2],
            ruid: val[3],
            rgid: val[4],
            pid: val[5],
            asid: val[6],
            pidversion: val[7],
        }
    }

    pub const fn to_words(self) -> [u32; 8] {
        [
            self.auid,
            self.euid,
            self.egid,
            self.ruid,
            self.rgid,
            self.pid,
            self.asid,
            self.pidversion,
        ]
    }

    pub fn from_le_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < AUDIT_TOKEN_WIRE_SIZE {
            return None;
        }
        let mut words = [0u32; 8];
        for (i, w) in words.iter_mut().enumerate() {
            let off = i * 4;
            *w = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        }
        Some(Self::from_words(words))
    }

    pub fn to_le_bytes(self) -> [u8; AUDIT_TOKEN_WIRE_SIZE] {
        let mut out = [0u8; AUDIT_TOKEN_WIRE_SIZE];
        for (i, w) in self.to_words().iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    #[inline]
    pub const fn is_root(self) -> bool {
        self.euid == 0
    }
}

// ---------------------------------------------------------------------------
// `LimitLoadToSessionType` & Client Identity
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionType {
    System,
    Aqua,
    Background,
    LoginWindow,
}

impl SessionType {
    pub fn from_str_name(s: &str) -> Option<Self> {
        match s {
            "System" => Some(Self::System),
            "Aqua" => Some(Self::Aqua),
            "Background" => Some(Self::Background),
            "LoginWindow" => Some(Self::LoginWindow),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Aqua => "Aqua",
            Self::Background => "Background",
            Self::LoginWindow => "LoginWindow",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub token: AuditToken,
    pub entitlements: Vec<String>,
}

impl ClientIdentity {
    pub fn new(token: AuditToken, entitlements: Vec<String>) -> Self {
        Self { token, entitlements }
    }

    pub fn has_entitlement(&self, key: &str) -> bool {
        self.entitlements.iter().any(|e| e == key)
    }
}

// ---------------------------------------------------------------------------
// Endpoint Access-Control Policy & Verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachServiceAclPolicy {
    pub service_name: String,
    pub domain: LaunchdDomainType,
    pub allowed_sessions: Vec<SessionType>,
    pub required_entitlements: Vec<String>,
    pub host_special_port: bool,
    pub root_only_registration: bool,
    pub root_only_lookup: bool,
    pub expected_pidversion: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclDenyReason {
    InvalidPid,
    PidVersionMismatch { expected: u32, actual: u32 },
    DomainMismatch,
    SessionNotAllowed,
    HostSpecialPortRequiresRoot,
    RootRequiredForRegistration,
    RootRequiredForLookup,
    MissingEntitlement(String),
    UnknownService,
}

/// Anti-spoofing check verifying `pidversion` matches the live kernel record.
pub const fn verify_pidversion(expected: u32, token: &AuditToken) -> Result<(), AclDenyReason> {
    if token.pid == 0 {
        return Err(AclDenyReason::InvalidPid);
    }
    if token.pidversion != expected {
        return Err(AclDenyReason::PidVersionMismatch {
            expected,
            actual: token.pidversion,
        });
    }
    Ok(())
}

/// Verifies whether `client` in `client_session` may look up the Mach service.
pub fn verify_service_lookup(
    policy: &MachServiceAclPolicy,
    client: &ClientIdentity,
    client_session: SessionType,
) -> Result<(), AclDenyReason> {
    if client.token.pid == 0 {
        return Err(AclDenyReason::InvalidPid);
    }
    if let Some(expected_ver) = policy.expected_pidversion {
        verify_pidversion(expected_ver, &client.token)?;
    }
    if !policy.domain.allows_client(&client.token) {
        return Err(AclDenyReason::DomainMismatch);
    }
    if !policy.allowed_sessions.is_empty() && !policy.allowed_sessions.contains(&client_session) {
        return Err(AclDenyReason::SessionNotAllowed);
    }
    if policy.root_only_lookup && !client.token.is_root() {
        return Err(AclDenyReason::RootRequiredForLookup);
    }
    for req in &policy.required_entitlements {
        if !client.has_entitlement(req) {
            return Err(AclDenyReason::MissingEntitlement(req.clone()));
        }
    }
    Ok(())
}

/// Verifies whether `client` in `client_session` may register a Mach service endpoint.
pub fn verify_service_registration(
    policy: &MachServiceAclPolicy,
    client: &ClientIdentity,
    client_session: SessionType,
) -> Result<(), AclDenyReason> {
    if client.token.pid == 0 {
        return Err(AclDenyReason::InvalidPid);
    }
    if let Some(expected_ver) = policy.expected_pidversion {
        verify_pidversion(expected_ver, &client.token)?;
    }
    if policy.host_special_port && !client.token.is_root() {
        return Err(AclDenyReason::HostSpecialPortRequiresRoot);
    }
    if policy.root_only_registration && !client.token.is_root() {
        return Err(AclDenyReason::RootRequiredForRegistration);
    }
    if !policy.domain.allows_client(&client.token) {
        return Err(AclDenyReason::DomainMismatch);
    }
    if !policy.allowed_sessions.is_empty() && !policy.allowed_sessions.contains(&client_session) {
        return Err(AclDenyReason::SessionNotAllowed);
    }
    for req in &policy.required_entitlements {
        if !client.has_entitlement(req) {
            return Err(AclDenyReason::MissingEntitlement(req.clone()));
        }
    }
    Ok(())
}

/// Table storing per-service ACL policies for `launchd` XPC endpoints.
#[derive(Debug, Clone, Default)]
pub struct XpcEndpointAclTable {
    policies: BTreeMap<String, MachServiceAclPolicy>,
}

impl XpcEndpointAclTable {
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, policy: MachServiceAclPolicy) {
        self.policies.insert(policy.service_name.clone(), policy);
    }

    pub fn get(&self, service_name: &str) -> Option<&MachServiceAclPolicy> {
        self.policies.get(service_name)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.policies.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    pub fn check_lookup(
        &self,
        service_name: &str,
        client: &ClientIdentity,
        session: SessionType,
    ) -> Result<(), AclDenyReason> {
        let policy = self
            .policies
            .get(service_name)
            .ok_or(AclDenyReason::UnknownService)?;
        verify_service_lookup(policy, client, session)
    }

    pub fn check_registration(
        &self,
        service_name: &str,
        client: &ClientIdentity,
        session: SessionType,
    ) -> Result<(), AclDenyReason> {
        let policy = self
            .policies
            .get(service_name)
            .ok_or(AclDenyReason::UnknownService)?;
        verify_service_registration(policy, client, session)
    }
}
