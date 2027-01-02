#![forbid(unsafe_code)]

//! Darwin 25 `launchd` `JetsamProperties` / `ProcessType` / `EnableTransactions` /
//! `EnablePressuredExit` ledger & dual-coalition policy resolver.

/// Darwin 25 `jetsam_priority` bands (`bsd/sys/kern_memorystatus.h`).
pub const JETSAM_PRIORITY_IDLE: i32 = 0;
pub const JETSAM_PRIORITY_IDLE_DEFERRED: i32 = 1;
pub const JETSAM_PRIORITY_BACKGROUND_OPPORTUNISTIC: i32 = 2;
pub const JETSAM_PRIORITY_BACKGROUND: i32 = 3;
pub const JETSAM_PRIORITY_MAIL: i32 = 4;
pub const JETSAM_PRIORITY_PHONE: i32 = 5;
pub const JETSAM_PRIORITY_UI_SUPPORT: i32 = 8;
pub const JETSAM_PRIORITY_FOREGROUND_SUPPORT: i32 = 9;
pub const JETSAM_PRIORITY_FOREGROUND: i32 = 10;
pub const JETSAM_PRIORITY_AUDIO_AND_ACCESSORY: i32 = 12;
pub const JETSAM_PRIORITY_CONDUCTOR: i32 = 13;
pub const JETSAM_PRIORITY_HOME: i32 = 16;
pub const JETSAM_PRIORITY_EXECUTIVE: i32 = 17;
pub const JETSAM_PRIORITY_CRITICAL: i32 = 18;

/// Darwin 25 Coalition types (`osfmk/mach/coalition.h`).
pub const COALITION_TYPE_RESOURCE: u32 = 0;
pub const COALITION_TYPE_JETSAM: u32 = 1;

/// Darwin 25 `coalition_role` values.
pub const COALITION_ROLE_NONE: u32 = 0;
pub const COALITION_ROLE_SYSTEM: u32 = 1;
pub const COALITION_ROLE_BG: u32 = 2;
pub const COALITION_ROLE_EXT: u32 = 3;
pub const COALITION_ROLE_XPC: u32 = 4;
pub const COALITION_ROLE_LEADER: u32 = 5;

/// Launchd `ProcessType` values from `launchd.plist(5)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchdProcessType {
    Background,
    Standard,
    Adaptive,
    Interactive,
    App,
}

/// Abstract Darwin QoS tier derived from `ProcessType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarwinQosTier {
    Background,
    Utility,
    Default,
    UserInitiated,
    UserInteractive,
}

/// Role inside a Resource or Jetsam coalition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoalitionRole {
    Leader,
    Xpc,
    Ext,
}

impl CoalitionRole {
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Leader => COALITION_ROLE_LEADER,
            Self::Xpc => COALITION_ROLE_XPC,
            Self::Ext => COALITION_ROLE_EXT,
        }
    }
}

/// Dual Resource + Jetsam coalition assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoalitionAssignment {
    pub resource_coalition_id: u64,
    pub resource_role: CoalitionRole,
    pub jetsam_coalition_id: u64,
    pub jetsam_role: CoalitionRole,
}

/// Memory ledger byte limits derived from `JetsamProperties` / `launchd.plist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerMemoryLimits {
    pub soft_limit_bytes: u64,
    pub hard_limit_bytes: u64,
    pub fatal_on_soft: bool,
    pub fatal_on_hard: bool,
}

/// Input specification from a `launchd.plist` job manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JetsamSpawnInput {
    pub process_type: LaunchdProcessType,
    pub jetsam_memory_limit_mb: Option<u64>,
    pub soft_memory_limit_mb: Option<u64>,
    pub hard_memory_limit_mb: Option<u64>,
    pub enable_transactions: bool,
    pub enable_pressured_exit: bool,
    pub is_xpc_service: bool,
    pub is_app_extension: bool,
    pub is_system_critical: bool,
    pub coalition_leader_resource_id: u64,
    pub coalition_leader_jetsam_id: u64,
}

/// Resolved spawn policy for kernel `posix_spawn` / `memorystatus` / coalition join.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedJetsamSpawnPolicy {
    pub qos_tier: DarwinQosTier,
    pub darwin_bg_enabled: bool,
    pub idle_priority: i32,
    pub active_priority: i32,
    pub limits: LedgerMemoryLimits,
    pub coalition: CoalitionAssignment,
    pub idle_exit_eligible: bool,
}

const MIB: u64 = 1024 * 1024;

pub fn resolve_jetsam_spawn_policy(input: &JetsamSpawnInput) -> ResolvedJetsamSpawnPolicy {
    let (qos_tier, darwin_bg_enabled, base_idle, base_active, default_soft_mb, default_hard_mb) =
        match input.process_type {
            LaunchdProcessType::Background => (
                DarwinQosTier::Background,
                true,
                JETSAM_PRIORITY_IDLE,
                JETSAM_PRIORITY_BACKGROUND,
                64,
                128,
            ),
            LaunchdProcessType::Standard => (
                DarwinQosTier::Default,
                false,
                JETSAM_PRIORITY_IDLE,
                JETSAM_PRIORITY_FOREGROUND_SUPPORT,
                256,
                512,
            ),
            LaunchdProcessType::Adaptive => (
                DarwinQosTier::Utility,
                true,
                JETSAM_PRIORITY_IDLE,
                JETSAM_PRIORITY_UI_SUPPORT,
                192,
                384,
            ),
            LaunchdProcessType::Interactive => (
                DarwinQosTier::UserInitiated,
                false,
                JETSAM_PRIORITY_BACKGROUND,
                JETSAM_PRIORITY_FOREGROUND,
                512,
                1024,
            ),
            LaunchdProcessType::App => (
                DarwinQosTier::UserInteractive,
                false,
                JETSAM_PRIORITY_BACKGROUND,
                JETSAM_PRIORITY_FOREGROUND,
                1024,
                2048,
            ),
        };

    let active_priority = if input.is_system_critical {
        JETSAM_PRIORITY_CRITICAL
    } else {
        base_active
    };
    let idle_priority = if input.is_system_critical {
        JETSAM_PRIORITY_EXECUTIVE
    } else {
        base_idle
    };

    let soft_mb = input
        .soft_memory_limit_mb
        .or(input.jetsam_memory_limit_mb)
        .unwrap_or(default_soft_mb);
    let raw_hard_mb = input
        .hard_memory_limit_mb
        .or(input.jetsam_memory_limit_mb)
        .unwrap_or(default_hard_mb);
    let hard_mb = raw_hard_mb.max(soft_mb);

    let limits = LedgerMemoryLimits {
        soft_limit_bytes: soft_mb.saturating_mul(MIB),
        hard_limit_bytes: hard_mb.saturating_mul(MIB),
        fatal_on_soft: input.hard_memory_limit_mb.is_none() && input.jetsam_memory_limit_mb.is_some(),
        fatal_on_hard: true,
    };

    let role = if input.is_app_extension {
        CoalitionRole::Ext
    } else if input.is_xpc_service {
        CoalitionRole::Xpc
    } else {
        CoalitionRole::Leader
    };

    let coalition = CoalitionAssignment {
        resource_coalition_id: input.coalition_leader_resource_id,
        resource_role: role,
        jetsam_coalition_id: input.coalition_leader_jetsam_id,
        jetsam_role: role,
    };

    let idle_exit_eligible = input.enable_pressured_exit && !input.is_system_critical;

    ResolvedJetsamSpawnPolicy {
        qos_tier,
        darwin_bg_enabled,
        idle_priority,
        active_priority,
        limits,
        coalition,
        idle_exit_eligible,
    }
}

/// Dirty/clean lifecycle state for `EnableTransactions` + `EnablePressuredExit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionDirtyState {
    Clean,
    Dirty { open_transactions: u32 },
    InstantKilled,
}

/// Action returned by the dirty/clean pressured-exit FSM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureExitAction {
    StayAlive,
    TransitionToIdleBand { priority: i32 },
    InstantKillSigkill,
}

/// Tracks `vproc_transaction_begin`/`end` and `EnablePressuredExit` instant-kill semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyExitFsm {
    pub enable_transactions: bool,
    pub enable_pressured_exit: bool,
    pub idle_priority: i32,
    pub active_priority: i32,
    pub state: TransactionDirtyState,
}

impl DirtyExitFsm {
    pub fn new(policy: &ResolvedJetsamSpawnPolicy, enable_transactions: bool, enable_pressured_exit: bool) -> Self {
        Self {
            enable_transactions,
            enable_pressured_exit,
            idle_priority: policy.idle_priority,
            active_priority: policy.active_priority,
            state: TransactionDirtyState::Clean,
        }
    }

    pub fn begin_transaction(&mut self) -> i32 {
        if self.state == TransactionDirtyState::InstantKilled {
            return self.idle_priority;
        }
        let next = match self.state {
            TransactionDirtyState::Clean => 1,
            TransactionDirtyState::Dirty { open_transactions } => {
                open_transactions.saturating_add(1)
            }
            TransactionDirtyState::InstantKilled => 0,
        };
        if self.enable_transactions {
            self.state = TransactionDirtyState::Dirty {
                open_transactions: next,
            };
            self.active_priority
        } else {
            self.active_priority
        }
    }

    pub fn end_transaction(&mut self) -> i32 {
        if let TransactionDirtyState::Dirty { open_transactions } = self.state {
            if open_transactions <= 1 {
                self.state = TransactionDirtyState::Clean;
                return self.idle_priority;
            }
            self.state = TransactionDirtyState::Dirty {
                open_transactions: open_transactions - 1,
            };
            return self.active_priority;
        }
        self.idle_priority
    }

    pub fn on_memory_pressure(&mut self) -> PressureExitAction {
        if !self.enable_pressured_exit {
            return PressureExitAction::StayAlive;
        }
        match self.state {
            TransactionDirtyState::Clean => {
                self.state = TransactionDirtyState::InstantKilled;
                PressureExitAction::InstantKillSigkill
            }
            TransactionDirtyState::Dirty { .. } => PressureExitAction::TransitionToIdleBand {
                priority: self.active_priority,
            },
            TransactionDirtyState::InstantKilled => PressureExitAction::InstantKillSigkill,
        }
    }
}
