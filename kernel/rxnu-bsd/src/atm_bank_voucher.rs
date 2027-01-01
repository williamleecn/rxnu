#![forbid(unsafe_code)]

//! Stage M133 (`v25.3.0`, Phase XXVII) — Darwin `ATM` (`aid_t` Distributed Activity Trace) &
//! `Bank` Cross-Process Voucher Importance / Resource Charge Ledger (`MIG 5400..5403`,
//! `BANK_ORIGINATOR_PID` / `BANK_PROXIMATE_PID`, `MACH_SEND_IMPORTANCE` Adaptive Boost Donation)
//! + `sysctl kern.atm_bank_voucher_summary` (`[1, 214]`) Subsystem.

#[path = "atm_bank_voucher_p65.rs"]
mod atm_bank_voucher_p65;

pub use crate::atm_bank_voucher_consts::*;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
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
struct AtmBankVoucherLock {
    lock: IrqRwLock<AtmBankVoucherInner>,
    active_pid_items: AtomicUsize,
}

impl AtmBankVoucherLock {
    const fn new(inner: AtmBankVoucherInner) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, AtmBankVoucherInner> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> AtmBankVoucherWriteGuard<'_> {
        AtmBankVoucherWriteGuard {
            guard: Some(self.lock.write()),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct AtmBankVoucherWriteGuard<'a> {
    guard: Option<rxnu_hal::sync::IrqRwWriteGuard<'a, AtmBankVoucherInner>>,
    active_pid_items: &'a AtomicUsize,
}

impl core::ops::Deref for AtmBankVoucherWriteGuard<'_> {
    type Target = AtmBankVoucherInner;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard active")
    }
}

impl core::ops::DerefMut for AtmBankVoucherWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard active")
    }
}

impl Drop for AtmBankVoucherWriteGuard<'_> {
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let inner: &AtmBankVoucherInner = &guard;
            self.active_pid_items
                .store(inner.activities.len() + inner.vouchers.len() + inner.daemon_boost_counts.len() + inner.originator_billed_ns.len(), Ordering::Release);
            drop(guard);
        }
    }
}

pub struct AtmBankVoucherSubsystem {
    inner: AtmBankVoucherLock,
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
            inner: AtmBankVoucherLock::new(AtmBankVoucherInner::new()),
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

        let inner = &mut *guard;
        let boost_entry = inner.daemon_boost_counts.entry(daemon_pid).or_insert(0);
        *boost_entry = boost_entry.saturating_add(1);
        let new_boost_count = *boost_entry;

        let ledger_entry = inner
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
}
