#![forbid(unsafe_code)]

//! Stage M181 (`v35.1.0`, Phase XXXVII) — Darwin 24.2 Mach `ipc_voucher_attr_control`
//! Multi-Recipe Attribute Manager & `Trap #70/#72` Content-Addressed Deduplication Cache
//! (`/dev/machvoucher`, `sysctl [1, 262]` `kern.mach_voucher_recipe_summary`):
//! - Bounded `MVCH_MAX_VOUCHERS` (`64`) content-addressed Mach `ipc_voucher` table (`voucher_id >= 1`)
//!   managing 5 Darwin attribute managers (`IMPORTANCE`, `ATM`, `BANK`, `PTHPRIORITY`, `USER_DATA`)
//! - `MVCH_IOC_CREATE_RECIPE` (`0xC030_5601`, `48B`): Trap `#70` multi-recipe composition with
//!   optional `voucher_id_in` inheritance for unset key bits, `BANK` cross-PID `euid == 0` guard
//!   (`perm_denials` + `Eperm`), canonical-tuple content-addressed deduplication (`out_dedup_hit`),
//!   and per-PID reference-counted `MVCH_OP_RELEASE`
//! - `MVCH_IOC_EXTRACT_ATTR` (`0xC028_5602`, `40B`): Trap `#72` attribute redemption (`0..=5`)
//!   computing clamped `out_effective_qos = (pth_qos + importance_boost).min(63)`, plus
//!   `on_process_exit(pid)` per-PID reference teardown.

pub use crate::mach_voucher_recipe_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/machvoucher` Darwin 24.2 Mach `ipc_voucher_attr_control` Multi-Recipe
/// Attribute Manager & `Trap #70/#72` Content-Addressed Deduplication Cache instance.
pub static GLOBAL_MACH_VOUCHER_RECIPE: MachVoucherRecipeSubsystem =
    MachVoucherRecipeSubsystem::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalVoucherTuple {
    origin_pid: u32,
    effective_pid: u32,
    key_mask: u32,
    importance_boost: u32,
    pth_qos: u32,
    atm_aid: u64,
    user_data_tag: u64,
}

#[derive(Clone)]
struct ManagedVoucher {
    tuple: CanonicalVoucherTuple,
    ref_count: u32,
    pid_refs: BTreeMap<u32, u32>,
}

struct MachVoucherRecipeState {
    next_voucher_id: u32,
    vouchers: BTreeMap<u32, ManagedVoucher>,
    dedup_index: BTreeMap<CanonicalVoucherTuple, u32>,
    recipes_composed: u64,
    dedup_hits: u64,
    attr_extractions: u64,
    perm_denials: u64,
}

impl MachVoucherRecipeState {
    const fn new() -> Self {
        Self {
            next_voucher_id: MVCH_VOUCHER_ID_MIN,
            vouchers: BTreeMap::new(),
            dedup_index: BTreeMap::new(),
            recipes_composed: 0,
            dedup_hits: 0,
            attr_extractions: 0,
            perm_denials: 0,
        }
    }

    fn alloc_voucher_id(&mut self) -> BsdResult<u32> {
        if self.vouchers.len() >= MVCH_MAX_VOUCHERS {
            return Err(Errno::Enomem);
        }
        let start = if self.next_voucher_id < MVCH_VOUCHER_ID_MIN {
            MVCH_VOUCHER_ID_MIN
        } else {
            self.next_voucher_id
        };
        let mut candidate = start;
        loop {
            if candidate >= MVCH_VOUCHER_ID_MIN && !self.vouchers.contains_key(&candidate) {
                self.next_voucher_id = if candidate == u32::MAX {
                    MVCH_VOUCHER_ID_MIN
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                MVCH_VOUCHER_ID_MIN
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }
}

/// Kernel-wide Stage M181 (`v35.1.0`) Darwin 24.2 Mach `ipc_voucher_attr_control` Multi-Recipe
/// Attribute Manager & `Trap #70/#72` Content-Addressed Deduplication Cache (`/dev/machvoucher`).
pub struct MachVoucherRecipeSubsystem {
    state: IrqRwLock<MachVoucherRecipeState>,
}

impl Default for MachVoucherRecipeSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachVoucherRecipeSubsystem {
    /// Const-constructible `MachVoucherRecipeSubsystem` initialized with an empty content-addressed
    /// voucher cache (`voucher_id >= 1`) and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MachVoucherRecipeState::new()),
        }
    }

    /// Executes `/dev/machvoucher` buffer-slice `ioctl` commands:
    /// - `MVCH_IOC_CREATE_RECIPE` (`0xC030_5601`, `48` bytes): `MVCH_OP_COMPOSE` (`1`) and
    ///   `MVCH_OP_RELEASE` (`2`).
    /// - `MVCH_IOC_EXTRACT_ATTR` (`0xC028_5602`, `40` bytes): per-attribute (`1..=5`) or
    ///   `MVCH_ATTR_REDEEM_ALL` (`0`) voucher redemption.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MVCH_IOC_CREATE_RECIPE => {
                self.handle_ioc_create_recipe(caller_pid, caller_euid, arg_buf)
            }
            MVCH_IOC_EXTRACT_ATTR => self.handle_ioc_extract_attr(arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_create_recipe(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachVoucherRecipeCreateWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MVCH_OP_COMPOSE => {
                if caller_pid == 0
                    || !is_valid_voucher_key_mask(req.key_mask)
                    || !is_valid_voucher_qos(req.pth_qos)
                {
                    return Err(Errno::Einval);
                }

                let mut st = self.state.write();
                if (req.key_mask & MVCH_KEY_BIT_BANK) != 0
                    && req.e_pid != 0
                    && req.e_pid != caller_pid
                    && caller_euid != 0
                {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                let base_tuple = if req.voucher_id_in != MVCH_VOUCHER_NULL {
                    Some(
                        st.vouchers
                            .get(&req.voucher_id_in)
                            .ok_or(Errno::Enoent)?
                            .tuple,
                    )
                } else {
                    None
                };

                let merged_mask = req.key_mask | base_tuple.map_or(0, |b| b.key_mask);

                let effective_pid = if (req.key_mask & MVCH_KEY_BIT_BANK) != 0 {
                    if req.e_pid != 0 {
                        req.e_pid
                    } else {
                        caller_pid
                    }
                } else if let Some(b) = base_tuple {
                    if (b.key_mask & MVCH_KEY_BIT_BANK) != 0 {
                        b.effective_pid
                    } else {
                        caller_pid
                    }
                } else {
                    caller_pid
                };

                let norm_imp = if (req.key_mask & MVCH_KEY_BIT_IMPORTANCE) != 0 {
                    req.importance_boost
                } else {
                    base_tuple.map_or(0, |b| b.importance_boost)
                };

                let norm_qos = if (req.key_mask & MVCH_KEY_BIT_PTHPRIORITY) != 0 {
                    req.pth_qos
                } else {
                    base_tuple.map_or(0, |b| b.pth_qos)
                };

                let norm_aid = if (req.key_mask & MVCH_KEY_BIT_ATM) != 0 {
                    req.atm_aid
                } else {
                    base_tuple.map_or(0, |b| b.atm_aid)
                };

                let norm_udata = if (req.key_mask & MVCH_KEY_BIT_USER_DATA) != 0 {
                    req.user_data_tag
                } else {
                    base_tuple.map_or(0, |b| b.user_data_tag)
                };

                let canonical = CanonicalVoucherTuple {
                    origin_pid: caller_pid,
                    effective_pid,
                    key_mask: merged_mask,
                    importance_boost: norm_imp,
                    pth_qos: norm_qos,
                    atm_aid: norm_aid,
                    user_data_tag: norm_udata,
                };

                if let Some(&existing_id) = st.dedup_index.get(&canonical) {
                    if let Some(existing) = st.vouchers.get_mut(&existing_id) {
                        existing.ref_count = existing.ref_count.saturating_add(1);
                        let pid_entry = existing.pid_refs.entry(caller_pid).or_insert(0);
                        *pid_entry = pid_entry.saturating_add(1);
                        st.recipes_composed = st.recipes_composed.saturating_add(1);
                        st.dedup_hits = st.dedup_hits.saturating_add(1);
                        drop(st);

                        req.out_voucher_id = existing_id;
                        req.out_dedup_hit = 1;
                        arg_buf[..MACH_VOUCHER_CREATE_WIRE_LEN].copy_from_slice(&req.encode());
                        return Ok(MACH_VOUCHER_CREATE_WIRE_LEN);
                    }
                    st.dedup_index.remove(&canonical);
                }

                let id = st.alloc_voucher_id()?;
                let mut pid_refs = BTreeMap::new();
                pid_refs.insert(caller_pid, 1);
                st.vouchers.insert(
                    id,
                    ManagedVoucher {
                        tuple: canonical,
                        ref_count: 1,
                        pid_refs,
                    },
                );
                st.dedup_index.insert(canonical, id);
                st.recipes_composed = st.recipes_composed.saturating_add(1);
                drop(st);

                req.out_voucher_id = id;
                req.out_dedup_hit = 0;
                arg_buf[..MACH_VOUCHER_CREATE_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_VOUCHER_CREATE_WIRE_LEN)
            }
            MVCH_OP_RELEASE => {
                let mut st = self.state.write();
                let caller_held = st
                    .vouchers
                    .get(&req.voucher_id_in)
                    .ok_or(Errno::Enoent)?
                    .pid_refs
                    .get(&caller_pid)
                    .copied()
                    .unwrap_or(0);

                if caller_held == 0 && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                let should_remove = {
                    let voucher = st
                        .vouchers
                        .get_mut(&req.voucher_id_in)
                        .ok_or(Errno::Enoent)?;
                    if caller_held > 0 {
                        if caller_held == 1 {
                            voucher.pid_refs.remove(&caller_pid);
                        } else {
                            voucher.pid_refs.insert(caller_pid, caller_held - 1);
                        }
                    } else {
                        let victim_pid =
                            if voucher.pid_refs.contains_key(&voucher.tuple.origin_pid) {
                                Some(voucher.tuple.origin_pid)
                            } else {
                                voucher.pid_refs.keys().next().copied()
                            };
                        if let Some(vpid) = victim_pid {
                            if let Some(&cnt) = voucher.pid_refs.get(&vpid) {
                                if cnt <= 1 {
                                    voucher.pid_refs.remove(&vpid);
                                } else {
                                    voucher.pid_refs.insert(vpid, cnt - 1);
                                }
                            }
                        }
                    }
                    voucher.ref_count = voucher.ref_count.saturating_sub(1);
                    voucher.ref_count == 0
                };

                if should_remove {
                    if let Some(removed) = st.vouchers.remove(&req.voucher_id_in) {
                        st.dedup_index.remove(&removed.tuple);
                    }
                }
                drop(st);

                req.out_voucher_id = req.voucher_id_in;
                req.out_dedup_hit = 0;
                arg_buf[..MACH_VOUCHER_CREATE_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_VOUCHER_CREATE_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    fn handle_ioc_extract_attr(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachVoucherExtractAttrWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if !is_valid_extract_attr_key(req.attr_key) {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let (tuple, ref_count) = {
            let v = st.vouchers.get(&req.voucher_id).ok_or(Errno::Enoent)?;
            if req.attr_key != MVCH_ATTR_REDEEM_ALL
                && (v.tuple.key_mask & attr_key_to_bit(req.attr_key)) == 0
            {
                return Err(Errno::Enoent);
            }
            (v.tuple, v.ref_count)
        };

        st.attr_extractions = st.attr_extractions.saturating_add(1);
        drop(st);

        req.out_origin_pid = tuple.origin_pid;
        req.out_effective_pid = tuple.effective_pid;
        req.out_effective_qos = tuple
            .pth_qos
            .saturating_add(tuple.importance_boost)
            .min(MVCH_QOS_MAX);
        req.out_ref_count = ref_count;
        req.out_atm_aid = tuple.atm_aid;
        req.out_user_data_tag = tuple.user_data_tag;
        arg_buf[..MACH_VOUCHER_EXTRACT_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(MACH_VOUCHER_EXTRACT_WIRE_LEN)
    }

    /// Services Darwin `/dev/machvoucher` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machvoucher(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MVCH_IOC_CREATE_RECIPE => MACH_VOUCHER_CREATE_WIRE_LEN,
            MVCH_IOC_EXTRACT_ATTR => MACH_VOUCHER_EXTRACT_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        let written = self.ioctl(proc.pid, caller_euid, cmd, &mut buf)?;
        Self::write_user(proc, ptr, &buf[..written])?;
        Ok(0)
    }

    /// Serves a human-readable `/dev/machvoucher` status snapshot for VFS `read`/`pread`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machvoucher`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machvoucher` character device status snapshot.
    pub fn format_status(&self) -> String {
        let st = self.state.read();
        format!(
            "dev={} sysctl_oid={} active_vouchers={} recipes_composed={} dedup_hits={} attr_extractions={} perm_denials={}\n",
            DEV_MACHVOUCHER_PATH,
            KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID,
            st.vouchers.len(),
            st.recipes_composed,
            st.dedup_hits,
            st.attr_extractions,
            st.perm_denials,
        )
    }

    /// Formats `sysctl kern.mach_voucher_recipe_summary` (`[1, 262]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_vouchers={} recipes_composed={} dedup_hits={} attr_extractions={} perm_denials={}",
            st.vouchers.len(),
            st.recipes_composed,
            st.dedup_hits,
            st.attr_extractions,
            st.perm_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching RXNU `sysctl` & phase hub conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching RXNU phase hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Releases all voucher references held by `pid` and reaps any voucher whose `ref_count` drops
    /// to zero from both the active table and the content-addressed deduplication index.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        for voucher in st.vouchers.values_mut() {
            if let Some(held) = voucher.pid_refs.remove(&pid) {
                voucher.ref_count = voucher.ref_count.saturating_sub(held);
            }
        }
        st.vouchers.retain(|_, v| v.ref_count > 0);
        let active_vouchers = &st.vouchers;
        let mut stale_tuples = Vec::new();
        for (&tuple, &vid) in &st.dedup_index {
            if !active_vouchers.contains_key(&vid) {
                stale_tuples.push(tuple);
            }
        }
        for tuple in stale_tuples {
            st.dedup_index.remove(&tuple);
        }
    }

    /// Atomically clears all active Mach vouchers, resets `voucher_id` allocation back to `1`,
    /// and zeroes all composition, deduplication, extraction, and permission-denial counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachVoucherRecipeState::new();
    }

    /// Returns the number of currently active deduplicated Mach vouchers.
    #[inline]
    pub fn active_vouchers_count(&self) -> usize {
        self.state.read().vouchers.len()
    }

    /// Returns the cumulative count of `MVCH_OP_COMPOSE` operations succeeded.
    #[inline]
    pub fn recipes_composed_count(&self) -> u64 {
        self.state.read().recipes_composed
    }

    /// Returns the cumulative count of content-addressed deduplication cache hits.
    #[inline]
    pub fn dedup_hits_count(&self) -> u64 {
        self.state.read().dedup_hits
    }

    /// Returns the cumulative count of `MVCH_IOC_EXTRACT_ATTR` redemptions succeeded.
    #[inline]
    pub fn attr_extractions_count(&self) -> u64 {
        self.state.read().attr_extractions
    }

    /// Returns the cumulative count of `Eperm` privilege/reference denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns `(key_mask, ref_count)` for `voucher_id` when active.
    #[inline]
    pub fn voucher_metadata(&self, voucher_id: u32) -> Option<(u32, u32)> {
        let st = self.state.read();
        st.vouchers
            .get(&voucher_id)
            .map(|v| (v.tuple.key_mask, v.ref_count))
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
