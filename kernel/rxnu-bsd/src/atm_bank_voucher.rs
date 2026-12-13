#![forbid(unsafe_code)]

//! Stage M133 (`v25.3.0`, Phase XXVII) — Darwin `ATM` (`aid_t` Distributed Activity Trace) &
//! `Bank` Cross-Process Voucher Importance / Resource Charge Ledger (`MIG 5400..5403`,
//! `BANK_ORIGINATOR_PID` / `BANK_PROXIMATE_PID`, `MACH_SEND_IMPORTANCE` Adaptive Boost Donation)
//! + `sysctl kern.atm_bank_voucher_summary` (`[1, 214]`) Subsystem.

pub use crate::atm_bank_voucher_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Active Darwin `ATM` (`atm_value_t`) distributed activity trace descriptor.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct AtmActivityRecord {
    owner_pid: u32,
    sub_aid_count: u32,
}

/// Active Darwin `Bank` (`bank_account_t`) cross-process voucher attribution entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct BankVoucherRecord {
    tuple: BankAccountTuple,
    aid: u64,
}

/// Protected mutable state for `ATM` activities, `Bank` vouchers, per-originator CPU billing
/// ledgers, and per-daemon adaptive importance boost counts.
struct AtmBankVoucherInner {
    activities: BTreeMap<u64, AtmActivityRecord>,
    vouchers: BTreeMap<u32, BankVoucherRecord>,
    originator_billed_ns: BTreeMap<u32, u64>,
    daemon_boost_counts: BTreeMap<u32, u32>,
    next_aid: u64,
    next_voucher_id: u32,
}

impl AtmBankVoucherInner {
    const fn new() -> Self {
        Self {
            activities: BTreeMap::new(),
            vouchers: BTreeMap::new(),
            originator_billed_ns: BTreeMap::new(),
            daemon_boost_counts: BTreeMap::new(),
            next_aid: ATM_INITIAL_AID,
            next_voucher_id: BANK_INITIAL_VOUCHER_ID,
        }
    }
}

/// Kernel-wide Stage M133 (`v25.3.0`) Darwin `ATM` Distributed Activity Trace (`aid_t`),
/// `Bank` Cross-Process Voucher Resource Charge Ledger, and `MACH_SEND_IMPORTANCE` Adaptive
/// Boost Donation Subsystem (`sysctl [1, 214]` `kern.atm_bank_voucher_summary`).
pub struct AtmBankVoucherSubsystem {
    inner: IrqRwLock<AtmBankVoucherInner>,
    atm_activities_created: AtomicU64,
    bank_vouchers_created: AtomicU64,
    importance_donations: AtomicU64,
    importance_drops: AtomicU64,
    billed_cpu_ns_sum: AtomicU64,
}

impl Default for AtmBankVoucherSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl AtmBankVoucherSubsystem {
    /// Creates an empty, const-initialized `AtmBankVoucherSubsystem`.
    pub const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(AtmBankVoucherInner::new()),
            atm_activities_created: AtomicU64::new(0),
            bank_vouchers_created: AtomicU64::new(0),
            importance_donations: AtomicU64::new(0),
            importance_drops: AtomicU64::new(0),
            billed_cpu_ns_sum: AtomicU64::new(0),
        }
    }

    /// Allocates a new monotonic 64-bit `ATM` distributed activity trace identifier
    /// (`aid_t >= 0x1000`) owned by `pid` after validating `sub_aid_count in 1..=64` (`Einval`).
    pub fn create_atm_activity_raw(&self, pid: u32, sub_aid_count: u32) -> BsdResult<u64> {
        if !(ATM_SUBAID_MIN_COUNT..=ATM_SUBAID_MAX_COUNT).contains(&sub_aid_count) {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let aid = guard.next_aid;
        guard.next_aid = aid.saturating_add(1);
        guard.activities.insert(
            aid,
            AtmActivityRecord {
                owner_pid: pid,
                sub_aid_count,
            },
        );
        drop(guard);

        self.atm_activities_created.fetch_add(1, Ordering::Relaxed);
        Ok(aid)
    }

    /// Closes an active `ATM` distributed activity `aid` owned by `pid`, returning `Err(Errno::Enoent)`
    /// if `aid` does not exist or is not owned by `pid`.
    pub fn close_atm_activity_raw(&self, pid: u32, aid: u64) -> BsdResult<()> {
        let mut guard = self.inner.write();
        match guard.activities.get(&aid) {
            Some(rec) if rec.owner_pid == pid => {
                guard.activities.remove(&aid);
                Ok(())
            }
            _ => Err(Errno::Enoent),
        }
    }

    /// Creates a Darwin `Bank` cross-process account voucher (`voucher_id >= 1`) attributing
    /// merchant work by `proximate_pid` back to customer `originator_pid` under `persona_id` and
    /// `aid` (`Einval` if `originator_pid == 0 || proximate_pid == 0`).
    pub fn create_bank_voucher_raw(
        &self,
        originator_pid: u32,
        proximate_pid: u32,
        persona_id: u32,
        aid: u64,
    ) -> BsdResult<u32> {
        if originator_pid == 0 || proximate_pid == 0 {
            return Err(Errno::Einval);
        }
        let mut guard = self.inner.write();
        let voucher_id = guard.next_voucher_id;
        guard.next_voucher_id = voucher_id.saturating_add(1);
        let tuple = BankAccountTuple::new(voucher_id, originator_pid, proximate_pid, persona_id, 0);
        guard
            .vouchers
            .insert(voucher_id, BankVoucherRecord { tuple, aid });
        drop(guard);

        self.bank_vouchers_created.fetch_add(1, Ordering::Relaxed);
        Ok(voucher_id)
    }

    /// Returns a snapshot of `BankAccountTuple` for `voucher_id`, if active.
    #[inline]
    pub fn inspect_bank_voucher(&self, voucher_id: u32) -> Option<BankAccountTuple> {
        self.inner.read().vouchers.get(&voucher_id).map(|r| r.tuple)
    }

    /// Returns the `ATM` `aid_t` associated with `voucher_id`, if active.
    #[inline]
    pub fn voucher_activity_id(&self, voucher_id: u32) -> Option<u64> {
        self.inner.read().vouchers.get(&voucher_id).map(|r| r.aid)
    }

    /// Returns `(owner_pid, sub_aid_count)` for an active `ATM` activity `aid`, if present.
    #[inline]
    pub fn inspect_atm_activity(&self, aid: u64) -> Option<(u32, u32)> {
        self.inner
            .read()
            .activities
            .get(&aid)
            .map(|r| (r.owner_pid, r.sub_aid_count))
    }

    /// Donates a `MACH_SEND_IMPORTANCE` adaptive boost (`+1`) to `daemon_pid` under `voucher_id`
    /// (`Enoent` if `voucher_id` is missing, `Einval` if `daemon_pid == 0`) while charging
    /// `cpu_delta_ns` directly to the voucher's `originator_pid` ledger (not `daemon_pid`),
    /// returning `Ok((new_boost_count, originator_total_billed_ns))`.
    pub fn donate_importance_and_charge_raw(
        &self,
        voucher_id: u32,
        daemon_pid: u32,
        cpu_delta_ns: u64,
    ) -> BsdResult<(u32, u64)> {
        let mut guard = self.inner.write();
        let originator_pid = {
            let voucher = guard.vouchers.get_mut(&voucher_id).ok_or(Errno::Enoent)?;
            if daemon_pid == 0 {
                return Err(Errno::Einval);
            }
            voucher.tuple.billed_cpu_ns = voucher.tuple.billed_cpu_ns.saturating_add(cpu_delta_ns);
            voucher.tuple.originator_pid
        };

        let boost_entry = guard.daemon_boost_counts.entry(daemon_pid).or_insert(0);
        *boost_entry = boost_entry.saturating_add(1);
        let new_boost_count = *boost_entry;

        let ledger_entry = guard
            .originator_billed_ns
            .entry(originator_pid)
            .or_insert(0);
        *ledger_entry = ledger_entry.saturating_add(cpu_delta_ns);
        let originator_total_billed_ns = *ledger_entry;
        drop(guard);

        self.importance_donations.fetch_add(1, Ordering::Relaxed);
        if cpu_delta_ns > 0 {
            self.billed_cpu_ns_sum
                .fetch_add(cpu_delta_ns, Ordering::Relaxed);
        }
        Ok((new_boost_count, originator_total_billed_ns))
    }

    /// Drops one adaptive importance boost assertion from `daemon_pid` (`Einval` if current boost
    /// count is `0`), incrementing `importance_drops` and returning `Ok(remaining_boosts)`.
    pub fn drop_importance_boost_raw(&self, daemon_pid: u32) -> BsdResult<u32> {
        let mut guard = self.inner.write();
        let current = guard
            .daemon_boost_counts
            .get(&daemon_pid)
            .copied()
            .unwrap_or(0);
        if current == 0 {
            return Err(Errno::Einval);
        }
        let remaining = current - 1;
        if remaining == 0 {
            guard.daemon_boost_counts.remove(&daemon_pid);
        } else {
            guard.daemon_boost_counts.insert(daemon_pid, remaining);
        }
        drop(guard);

        self.importance_drops.fetch_add(1, Ordering::Relaxed);
        Ok(remaining)
    }

    /// Returns total CPU nanoseconds billed to `originator_pid` across `Bank` voucher donations.
    #[inline]
    pub fn billed_cpu_ns_for_originator(&self, originator_pid: u32) -> u64 {
        self.inner
            .read()
            .originator_billed_ns
            .get(&originator_pid)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the active adaptive importance boost count held by `pid`.
    #[inline]
    pub fn boost_count_for_pid(&self, pid: u32) -> u32 {
        self.inner
            .read()
            .daemon_boost_counts
            .get(&pid)
            .copied()
            .unwrap_or(0)
    }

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
