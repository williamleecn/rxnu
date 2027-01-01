#![forbid(unsafe_code)]

use super::*;

pub struct PfFirewall {
    pub(crate) enabled_flag: AtomicBool,
    pub(crate) has_stateful_rules: AtomicBool,
    pub(crate) active_states_count: AtomicUsize,
    pub(crate) packets_evaluated: AtomicU64,
    pub(crate) packets_passed: AtomicU64,
    pub(crate) packets_dropped: AtomicU64,
    pub(crate) ioctl_ops: AtomicU64,
    pub(crate) atomic_pcounters: [[[AtomicU64; 2]; 2]; 2],
    pub(crate) atomic_bcounters: [[AtomicU64; 2]; 2],
    pub(crate) inner: IrqRwLock<PfFirewallInner>,
}

impl Default for PfFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl PfFirewall {
    pub fn new() -> Self {
        Self {
            enabled_flag: AtomicBool::new(false),
            has_stateful_rules: AtomicBool::new(false),
            active_states_count: AtomicUsize::new(0),
            packets_evaluated: AtomicU64::new(0),
            packets_passed: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            ioctl_ops: AtomicU64::new(0),
            atomic_pcounters: [const {
                [const { [const { AtomicU64::new(0) }; 2] }; 2]
            }; 2],
            atomic_bcounters: [const { [const { AtomicU64::new(0) }; 2] }; 2],
            inner: IrqRwLock::new(PfFirewallInner {
                running: false,
                since_sec: 0,
                next_ticket: 1,
                staged_ticket: 0,
                active_ticket: 1,
                staged_rules: Vec::new(),
                active_rules: Vec::new(),
                states: BTreeMap::new(),
                next_state_id: 1,
                counters: [0; PFRES_MAX],
                fcounters: [0; FCNT_MAX],
                pcounters: [[[0; 3]; 2]; 2],
                bcounters: [[0; 2]; 2],
                ioctl_ops: 0,
            }),
        }
    }

    #[inline]
    pub fn is_running(&self) -> bool {
        self.enabled_flag.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled_flag.load(Ordering::Acquire)
    }

    /// Lock-free snapshot of `(evaluated, passed, dropped)` packet counters.
    #[inline]
    pub fn packet_counters(&self) -> (u64, u64, u64) {
        (
            self.packets_evaluated.load(Ordering::Relaxed),
            self.packets_passed.load(Ordering::Relaxed),
            self.packets_dropped.load(Ordering::Relaxed),
        )
    }

    #[inline]
    pub(crate) fn record_atomic_verdict(&self, af_idx: usize, dir_idx: usize, act: u8, bytes_u64: u64) {
        self.packets_evaluated.fetch_add(1, Ordering::Relaxed);
        self.atomic_bcounters[af_idx][dir_idx].fetch_add(bytes_u64, Ordering::Relaxed);
        if act == PF_DROP {
            self.packets_dropped.fetch_add(1, Ordering::Relaxed);
            self.atomic_pcounters[af_idx][dir_idx][PF_DROP as usize].fetch_add(1, Ordering::Relaxed);
        } else {
            self.packets_passed.fetch_add(1, Ordering::Relaxed);
            self.atomic_pcounters[af_idx][dir_idx][PF_PASS as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `DIOCSTART`: returns `false` (`EEXIST`) if already running.
    pub fn start(&self, now_sec: u64) -> bool {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        if g.running {
            return false;
        }
        g.running = true;
        g.since_sec = now_sec;
        self.enabled_flag.store(true, Ordering::Release);
        true
    }

    /// `DIOCSTOP`: returns `false` (`ENOENT`) if not running.
    pub fn stop(&self) -> bool {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        if !g.running {
            return false;
        }
        g.running = false;
        self.enabled_flag.store(false, Ordering::Release);
        true
    }

    pub fn clear_status_counters(&self) {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        g.counters = [0; PFRES_MAX];
        g.fcounters = [0; FCNT_MAX];
        g.pcounters = [[[0; 3]; 2]; 2];
        g.bcounters = [[0; 2]; 2];
        self.packets_evaluated.store(0, Ordering::Relaxed);
        self.packets_passed.store(0, Ordering::Relaxed);
        self.packets_dropped.store(0, Ordering::Relaxed);
        for af in 0..2 {
            for dir in 0..2 {
                self.atomic_bcounters[af][dir].store(0, Ordering::Relaxed);
                for act in 0..2 {
                    self.atomic_pcounters[af][dir][act].store(0, Ordering::Relaxed);
                }
            }
        }
    }

    pub fn clear_rule_counters(&self) {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        for r in &mut g.active_rules {
            r.evaluations = 0;
            r.packets = 0;
            r.bytes = 0;
        }
    }

    pub fn begin_rules_transaction(&self) -> u32 {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        let t = g.next_ticket;
        g.next_ticket = g.next_ticket.wrapping_add(1).max(1);
        g.staged_ticket = t;
        g.staged_rules.clear();
        t
    }

    pub fn add_staged_rule(&self, ticket: u32, rule: PfRule) -> Result<u32, ()> {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        if ticket == 0 || ticket != g.staged_ticket {
            return Err(());
        }
        if g.staged_rules.len() >= 256 {
            return Err(());
        }
        let nr = g.staged_rules.len() as u32;
        g.staged_rules.push(rule);
        Ok(nr)
    }

    pub fn commit_rules_transaction(&self, ticket: u32) -> Result<usize, ()> {
        let mut g = self.inner.write();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        g.ioctl_ops += 1;
        if ticket == 0 || ticket != g.staged_ticket {
            return Err(());
        }
        let committed = core::mem::take(&mut g.staged_rules);
        let stateful = committed.iter().any(|r| r.keep_state != PF_STATE_NONE);
        let count = committed.len();
        g.active_rules = committed;
        g.active_ticket = ticket;
        g.staged_ticket = 0;
        self.has_stateful_rules.store(stateful, Ordering::Release);
        Ok(count)
    }

    pub fn get_active_rules_meta(&self) -> (u32, u32) {
        let g = self.inner.read();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        (g.active_ticket, g.active_rules.len() as u32)
    }

    pub fn get_active_rule(&self, nr: u32) -> Option<(u32, PfRule)> {
        let g = self.inner.read();
        self.ioctl_ops.fetch_add(1, Ordering::Relaxed);
        let rule = g.active_rules.get(nr as usize)?.clone();
        Some((g.active_ticket, rule))
    }
}
