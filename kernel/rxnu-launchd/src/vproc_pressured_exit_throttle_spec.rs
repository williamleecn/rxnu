#![forbid(unsafe_code)]

//! Darwin 25 `launchd` `vproc` Pressured-Exit Dirty/Clean Transaction lifecycle,
//! `ExitTimeOut` (`SIGTERM` -> `SIGKILL`) grace window, and `ThrottleInterval`
//! rapid-respawn / `KeepAlive` (`SuccessfulExit`) crash-loop state machine.

use alloc::string::String;

pub const DEFAULT_THROTTLE_INTERVAL_SECS: u64 = 10;
pub const DEFAULT_EXIT_TIMEOUT_SECS: u64 = 20;
pub const DEFAULT_MAX_CRASH_LOOP_COUNT: u32 = 5;
pub const MAX_BACKOFF_SECS: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VprocError {
    TransactionUnderflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VprocMemoryState {
    Stopped,
    ActiveDirty,
    CleanIdle,
    ExitingGrace { deadline_sec: u64 },
    KilledByTimeout,
    JetsamReaped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAlivePolicy {
    Never,
    Always,
    OnUnsuccessfulExit,
    OnSuccessfulExit,
    OnCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitOutcome {
    CleanExit(i32),
    Signaled(i32),
}

impl ExitOutcome {
    pub const fn is_successful(self) -> bool {
        matches!(self, Self::CleanExit(0))
    }

    pub const fn is_crash(self) -> bool {
        matches!(self, Self::Signaled(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VprocAction {
    None,
    SendSigTerm { deadline_sec: u64 },
    SendSigKill,
    ReapCleanJetsam,
    RespawnAt { ready_at_sec: u64 },
    EnterCrashLoopHold { resume_at_sec: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VprocJobConfig {
    pub label: String,
    pub enable_pressured_exit: bool,
    pub exit_timeout_secs: u64,
    pub throttle_interval_secs: u64,
    pub start_interval_secs: Option<u64>,
    pub keep_alive: KeepAlivePolicy,
    pub max_crash_loop_count: u32,
}

impl VprocJobConfig {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            enable_pressured_exit: false,
            exit_timeout_secs: DEFAULT_EXIT_TIMEOUT_SECS,
            throttle_interval_secs: DEFAULT_THROTTLE_INTERVAL_SECS,
            start_interval_secs: None,
            keep_alive: KeepAlivePolicy::Never,
            max_crash_loop_count: DEFAULT_MAX_CRASH_LOOP_COUNT,
        }
    }
}

/// Pure state machine modeling Darwin 25 `launchd` pressured-exit transactions
/// and `ThrottleInterval` crash-loop backoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VprocJobStateMachine {
    config: VprocJobConfig,
    state: VprocMemoryState,
    pid: Option<u32>,
    active_transactions: u32,
    last_spawn_sec: u64,
    next_eligible_spawn_sec: Option<u64>,
    consecutive_rapid_exits: u32,
    total_restarts: u64,
    crash_loop_active: bool,
}

impl VprocJobStateMachine {
    pub fn new(config: VprocJobConfig) -> Self {
        Self {
            config,
            state: VprocMemoryState::Stopped,
            pid: None,
            active_transactions: 0,
            last_spawn_sec: 0,
            next_eligible_spawn_sec: None,
            consecutive_rapid_exits: 0,
            total_restarts: 0,
            crash_loop_active: false,
        }
    }

    pub const fn state(&self) -> VprocMemoryState {
        self.state
    }

    pub const fn active_transactions(&self) -> u32 {
        self.active_transactions
    }

    pub const fn consecutive_rapid_exits(&self) -> u32 {
        self.consecutive_rapid_exits
    }

    pub const fn crash_loop_active(&self) -> bool {
        self.crash_loop_active
    }

    pub const fn next_eligible_spawn_sec(&self) -> Option<u64> {
        self.next_eligible_spawn_sec
    }

    pub fn mark_spawned(&mut self, pid: u32, now_sec: u64) {
        self.pid = Some(pid);
        self.last_spawn_sec = now_sec;
        self.next_eligible_spawn_sec = None;
        self.active_transactions = 0;
        self.state = if self.config.enable_pressured_exit {
            VprocMemoryState::CleanIdle
        } else {
            VprocMemoryState::ActiveDirty
        };
    }

    /// Mirrors `vproc_transaction_begin(NULL)`: keeps the daemon `ActiveDirty`
    /// and immune to idle pressured-exit jetsam until matching `end`.
    pub fn vproc_transaction_begin(&mut self) -> u32 {
        self.active_transactions = self.active_transactions.saturating_add(1);
        if matches!(self.state, VprocMemoryState::CleanIdle) {
            self.state = VprocMemoryState::ActiveDirty;
        }
        self.active_transactions
    }

    /// Mirrors `vproc_transaction_end(NULL, tx)`: transitions back to `CleanIdle`
    /// once active transaction count reaches zero on pressured-exit jobs.
    pub fn vproc_transaction_end(&mut self) -> Result<u32, VprocError> {
        if self.active_transactions == 0 {
            return Err(VprocError::TransactionUnderflow);
        }
        self.active_transactions -= 1;
        if self.active_transactions == 0
            && self.config.enable_pressured_exit
            && matches!(self.state, VprocMemoryState::ActiveDirty)
        {
            self.state = VprocMemoryState::CleanIdle;
        }
        Ok(self.active_transactions)
    }

    /// Evaluates idle-jetsam eligibility under system memory pressure.
    pub fn handle_memory_pressure(&mut self) -> VprocAction {
        if self.config.enable_pressured_exit
            && self.active_transactions == 0
            && matches!(self.state, VprocMemoryState::CleanIdle)
        {
            self.state = VprocMemoryState::JetsamReaped;
            self.pid = None;
            VprocAction::ReapCleanJetsam
        } else {
            VprocAction::None
        }
    }

    /// Initiates graceful shutdown by sending `SIGTERM` with an `ExitTimeOut` deadline.
    pub fn begin_shutdown(&mut self, now_sec: u64) -> VprocAction {
        if self.pid.is_none() {
            return VprocAction::None;
        }
        let deadline_sec = now_sec.saturating_add(self.config.exit_timeout_secs);
        self.state = VprocMemoryState::ExitingGrace { deadline_sec };
        VprocAction::SendSigTerm { deadline_sec }
    }

    /// Advances time-driven transitions (`ExitTimeOut` -> `SIGKILL`, `ThrottleInterval`
    /// / `StartInterval` respawn readiness).
    pub fn tick(&mut self, now_sec: u64) -> VprocAction {
        if let VprocMemoryState::ExitingGrace { deadline_sec } = self.state {
            if now_sec >= deadline_sec {
                self.state = VprocMemoryState::KilledByTimeout;
                self.pid = None;
                return VprocAction::SendSigKill;
            }
        }
        if self.pid.is_none() {
            if let Some(ready_at) = self.next_eligible_spawn_sec {
                if now_sec >= ready_at {
                    return VprocAction::RespawnAt { ready_at_sec: ready_at };
                }
            }
        }
        VprocAction::None
    }

    fn should_keep_alive(&self, outcome: ExitOutcome) -> bool {
        match self.config.keep_alive {
            KeepAlivePolicy::Never => false,
            KeepAlivePolicy::Always => true,
            KeepAlivePolicy::OnUnsuccessfulExit => !outcome.is_successful(),
            KeepAlivePolicy::OnSuccessfulExit => outcome.is_successful(),
            KeepAlivePolicy::OnCrash => outcome.is_crash(),
        }
    }

    /// Records process exit and computes `ThrottleInterval` penalty or crash-loop hold.
    pub fn record_exit(&mut self, outcome: ExitOutcome, now_sec: u64) -> VprocAction {
        self.pid = None;
        self.active_transactions = 0;
        self.state = VprocMemoryState::Stopped;

        let uptime = now_sec.saturating_sub(self.last_spawn_sec);
        let want_respawn = self.should_keep_alive(outcome);
        if !want_respawn {
            if let Some(interval) = self.config.start_interval_secs {
                let ready = now_sec.saturating_add(interval);
                self.next_eligible_spawn_sec = Some(ready);
                return VprocAction::RespawnAt { ready_at_sec: ready };
            }
            self.next_eligible_spawn_sec = None;
            return VprocAction::None;
        }

        self.total_restarts = self.total_restarts.saturating_add(1);
        if uptime < self.config.throttle_interval_secs {
            self.consecutive_rapid_exits = self.consecutive_rapid_exits.saturating_add(1);
            if self.consecutive_rapid_exits >= self.config.max_crash_loop_count {
                self.crash_loop_active = true;
                let shift = self
                    .consecutive_rapid_exits
                    .saturating_sub(self.config.max_crash_loop_count)
                    .min(5);
                let hold = self
                    .config
                    .throttle_interval_secs
                    .saturating_mul(1u64 << shift)
                    .min(MAX_BACKOFF_SECS);
                let resume_at = now_sec.saturating_add(hold);
                self.next_eligible_spawn_sec = Some(resume_at);
                return VprocAction::EnterCrashLoopHold { resume_at_sec: resume_at };
            }
            let ready = now_sec.saturating_add(self.config.throttle_interval_secs);
            self.next_eligible_spawn_sec = Some(ready);
            VprocAction::RespawnAt { ready_at_sec: ready }
        } else {
            self.consecutive_rapid_exits = 0;
            self.crash_loop_active = false;
            self.next_eligible_spawn_sec = Some(now_sec);
            VprocAction::RespawnAt { ready_at_sec: now_sec }
        }
    }
}
