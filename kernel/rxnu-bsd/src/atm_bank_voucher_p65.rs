#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `atm_bank_voucher.rs`.

use super::*;
use alloc::format;
use alloc::string::String;

impl AtmBankVoucherSubsystem {
    /// Decodes a 24-byte `AtmBankCtlWire` written via `sysctl [1, 214]` `newp`/`newlen` and
    /// dispatches `ATMBANK_OP_*` on behalf of `pid`.
    pub fn apply_sysctl_ctl_wire(&self, pid: u32, raw: &[u8]) -> BsdResult<()> {
        let wire = AtmBankCtlWire::decode(raw).ok_or(Errno::Einval)?;
        match wire.op {
            ATMBANK_OP_CREATE_ACTIVITY => {
                let sub_aid_count = if wire.arg0 != 0 {
                    wire.arg0
                } else if wire.target_id != 0 && wire.target_id != pid {
                    wire.target_id
                } else {
                    1
                };
                self.create_atm_activity_raw(pid, sub_aid_count).map(|_| ())
            }
            ATMBANK_OP_CREATE_MERCHANT_VOUCHER => {
                let (proximate_pid, persona_id, aid) =
                    if wire.target_id != 0 && wire.target_id != pid {
                        let a = (wire.arg1 as u64) | ((wire.arg2 as u64) << 32);
                        (wire.target_id, wire.arg0, a)
                    } else {
                        let prox = if wire.arg0 != 0 { wire.arg0 } else { pid };
                        let a = (wire.arg2 as u64) | ((wire.arg3 as u64) << 32);
                        (prox, wire.arg1, a)
                    };
                self.create_bank_voucher_raw(pid, proximate_pid, persona_id, aid)
                    .map(|_| ())
            }
            ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE => {
                let (voucher_id, daemon_pid, cpu_delta_ns) = {
                    let guard = self.inner.read();
                    if let Some(v) = guard.vouchers.get(&wire.target_id) {
                        let d_pid = if wire.arg0 != 0 {
                            wire.arg0
                        } else {
                            v.tuple.proximate_pid
                        };
                        let delta = (wire.arg1 as u64) | ((wire.arg2 as u64) << 32);
                        (wire.target_id, d_pid, delta)
                    } else if wire.target_id != 0 && guard.vouchers.contains_key(&wire.arg0) {
                        let delta = (wire.arg1 as u64) | ((wire.arg2 as u64) << 32);
                        (wire.arg0, wire.target_id, delta)
                    } else {
                        let d_pid = if wire.arg0 != 0 { wire.arg0 } else { pid };
                        let delta = (wire.arg1 as u64) | ((wire.arg2 as u64) << 32);
                        (wire.target_id, d_pid, delta)
                    }
                };
                self.donate_importance_and_charge_raw(voucher_id, daemon_pid, cpu_delta_ns)
                    .map(|_| ())
            }
            ATMBANK_OP_DROP_BOOST_AND_CLOSE => {
                let (daemon_pid, aid) = {
                    let guard = self.inner.read();
                    let target_boosted = guard.daemon_boost_counts.contains_key(&wire.target_id);
                    let arg0_boosted =
                        wire.arg0 != 0 && guard.daemon_boost_counts.contains_key(&wire.arg0);
                    let raw_d_pid = if target_boosted {
                        wire.target_id
                    } else if arg0_boosted {
                        wire.arg0
                    } else if wire.target_id != 0 {
                        wire.target_id
                    } else {
                        pid
                    };
                    let raw_aid = if !target_boosted && arg0_boosted {
                        if wire.target_id != 0
                            && guard.activities.contains_key(&(wire.target_id as u64))
                        {
                            wire.target_id as u64
                        } else {
                            (wire.arg1 as u64) | ((wire.arg2 as u64) << 32)
                        }
                    } else {
                        (wire.arg0 as u64) | ((wire.arg1 as u64) << 32)
                    };
                    let resolved_aid = if raw_aid != 0 {
                        raw_aid
                    } else {
                        guard
                            .activities
                            .iter()
                            .rev()
                            .find_map(|(&k, rec)| (rec.owner_pid == pid).then_some(k))
                            .unwrap_or(0)
                    };
                    if !guard.daemon_boost_counts.contains_key(&raw_d_pid) {
                        return Err(Errno::Einval);
                    }
                    match guard.activities.get(&resolved_aid) {
                        Some(rec) if rec.owner_pid == pid => (raw_d_pid, resolved_aid),
                        _ => return Err(Errno::Enoent),
                    }
                };
                self.drop_importance_boost_raw(daemon_pid)?;
                self.close_atm_activity_raw(pid, aid)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reclaims all `ATM` activities, `Bank` vouchers, active importance boosts, and per-originator
    /// ledger entries owned by `pid` on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.inner.active_pid_items() == 0 {
            return;
        }
        {
            let guard = self.inner.read();
            let has_owned = guard.activities.values().any(|rec| rec.owner_pid == pid)
                || guard
                    .vouchers
                    .values()
                    .any(|rec| rec.tuple.originator_pid == pid || rec.tuple.proximate_pid == pid)
                || guard.daemon_boost_counts.contains_key(&pid)
                || guard.originator_billed_ns.contains_key(&pid);
            if !has_owned {
                return;
            }
        }
        let mut guard = self.inner.write();
        guard.activities.retain(|_, rec| rec.owner_pid != pid);
        guard
            .vouchers
            .retain(|_, rec| rec.tuple.originator_pid != pid && rec.tuple.proximate_pid != pid);
        guard.daemon_boost_counts.remove(&pid);
        guard.originator_billed_ns.remove(&pid);
    }

    /// Returns the number of currently active `ATM` distributed activity traces.
    #[inline]
    pub fn active_activities_count(&self) -> usize {
        self.inner.read().activities.len()
    }

    /// Returns the number of currently active `Bank` cross-process account vouchers.
    #[inline]
    pub fn active_bank_vouchers_count(&self) -> usize {
        self.inner.read().vouchers.len()
    }

    /// Returns the number of daemon PIDs currently holding a positive adaptive importance boost.
    #[inline]
    pub fn boosted_daemons_count(&self) -> usize {
        self.inner.read().daemon_boost_counts.len()
    }

    /// Returns cumulative `ATM` activities created since boot.
    #[inline]
    pub fn atm_activities_created_count(&self) -> u64 {
        self.atm_activities_created.load(Ordering::Relaxed)
    }

    /// Returns cumulative `Bank` account vouchers created since boot.
    #[inline]
    pub fn bank_vouchers_created_count(&self) -> u64 {
        self.bank_vouchers_created.load(Ordering::Relaxed)
    }

    /// Returns cumulative `MACH_SEND_IMPORTANCE` boost donation & charge events since boot.
    #[inline]
    pub fn importance_donations_count(&self) -> u64 {
        self.importance_donations.load(Ordering::Relaxed)
    }

    /// Returns cumulative adaptive importance boost drop operations since boot.
    #[inline]
    pub fn importance_drops_count(&self) -> u64 {
        self.importance_drops.load(Ordering::Relaxed)
    }

    /// Returns cumulative CPU nanoseconds charged across all `Bank` originator ledgers since boot.
    #[inline]
    pub fn billed_cpu_ns_total(&self) -> u64 {
        self.billed_cpu_ns_sum.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.atm_bank_voucher_summary` (`[1, 214]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_atm={} bank_vouchers={} boosted_pids={} atm_created={} vouchers_created={} boost_donations={} billed_cpu_ns={}",
            self.active_activities_count(),
            self.active_bank_vouchers_count(),
            self.boosted_daemons_count(),
            self.atm_activities_created_count(),
            self.bank_vouchers_created_count(),
            self.importance_donations_count(),
            self.billed_cpu_ns_total(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.atm_bank_voucher_summary` (`[1, 214]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
