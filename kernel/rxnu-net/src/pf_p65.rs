#![forbid(unsafe_code)]

use super::*;

pub struct PfFirewall {
    pub(crate) running_fast: AtomicBool,
    pub(crate) inner: IrqSpinLock<PfFirewallInner>,
}

impl Default for PfFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl PfFirewall {
    pub fn new() -> Self {
        Self {
            running_fast: AtomicBool::new(false),
            inner: IrqSpinLock::new(PfFirewallInner {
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
        self.running_fast.load(Ordering::Acquire)
    }

    /// `DIOCSTART`: returns `false` (`EEXIST`) if already running.
    pub fn start(&self, now_sec: u64) -> bool {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if g.running {
            return false;
        }
        g.running = true;
        g.since_sec = now_sec;
        self.running_fast.store(true, Ordering::Release);
        true
    }

    /// `DIOCSTOP`: returns `false` (`ENOENT`) if not running.
    pub fn stop(&self) -> bool {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if !g.running {
            return false;
        }
        g.running = false;
        self.running_fast.store(false, Ordering::Release);
        true
    }

    pub fn clear_status_counters(&self) {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        g.counters = [0; PFRES_MAX];
        g.fcounters = [0; FCNT_MAX];
        g.pcounters = [[[0; 3]; 2]; 2];
        g.bcounters = [[0; 2]; 2];
    }

    pub fn clear_rule_counters(&self) {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        for r in &mut g.active_rules {
            r.evaluations = 0;
            r.packets = 0;
            r.bytes = 0;
        }
    }

    pub fn begin_rules_transaction(&self) -> u32 {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let t = g.next_ticket;
        g.next_ticket = g.next_ticket.wrapping_add(1).max(1);
        g.staged_ticket = t;
        g.staged_rules.clear();
        t
    }

    pub fn add_staged_rule(&self, ticket: u32, rule: PfRule) -> Result<u32, ()> {
        let mut g = self.inner.lock();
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
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        if ticket == 0 || ticket != g.staged_ticket {
            return Err(());
        }
        let committed = core::mem::take(&mut g.staged_rules);
        let count = committed.len();
        g.active_rules = committed;
        g.active_ticket = ticket;
        g.staged_ticket = 0;
        Ok(count)
    }

    pub fn get_active_rules_meta(&self) -> (u32, u32) {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        (g.active_ticket, g.active_rules.len() as u32)
    }

    pub fn get_active_rule(&self, nr: u32) -> Option<(u32, PfRule)> {
        let mut g = self.inner.lock();
        g.ioctl_ops += 1;
        let rule = g.active_rules.get(nr as usize)?.clone();
        Some((g.active_ticket, rule))
    }
}
