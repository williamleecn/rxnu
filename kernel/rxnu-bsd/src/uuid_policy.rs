//! Stage M76 (`v14.1.0`) — Darwin `#452 proc_uuid_policy` (`xnu/bsd/sys/proc_uuid_policy.h`,
//! `xnu/bsd/kern/proc_uuid_policy.c`) In-Kernel Policy Table, 64-bit Mach-O `LC_UUID` (`0x1B`)
//! Extractor, & Lock-Shared SMP `AMFI` UUID Entitlements Cache (`IrqRwLock`).

pub use crate::uuid_policy_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::mach_fat::unwrap_fat_macho_bytes;
use crate::proc::BsdProcess;

const UUID_POLICY_SHARDS: usize = 16;

#[repr(align(64))]
struct UuidPolicyShard(IrqRwLock<BTreeMap<[u8; UUID_BYTE_LEN], u32>>);

impl UuidPolicyShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct UuidEntitleShard(IrqRwLock<BTreeMap<[u8; UUID_BYTE_LEN], u64>>);

impl UuidEntitleShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn uuid_shard_idx(uuid: &[u8; UUID_BYTE_LEN]) -> usize {
    ((uuid[0] ^ uuid[7] ^ uuid[15]) as usize) & (UUID_POLICY_SHARDS - 1)
}

#[inline]
fn read_le_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Kernel-wide Darwin `proc_uuid_policy` (`#452`) table, Mach-O `LC_UUID` parser,
/// and `AMFI` UUID entitlements cache backed by 16-shard 64B-aligned `IrqRwLock`s
/// with zero-lock atomic empty-table fast-paths.
pub struct ProcUuidPolicySubsystem {
    policy_shards: [UuidPolicyShard; UUID_POLICY_SHARDS],
    entitlement_shards: [UuidEntitleShard; UUID_POLICY_SHARDS],
    active_entries: AtomicUsize,
    active_entitlements: AtomicUsize,
    gencount: AtomicU64,
    add_ops: AtomicU64,
    remove_ops: AtomicU64,
    clear_ops: AtomicU64,
    lookup_hits: AtomicU64,
    lookup_misses: AtomicU64,
    entitlement_hits: AtomicU64,
    lc_uuid_extractions: AtomicU64,
}

impl Default for ProcUuidPolicySubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcUuidPolicySubsystem {
    /// Creates an empty `ProcUuidPolicySubsystem` with `gencount` initialized to `1`.
    pub const fn new() -> Self {
        Self {
            policy_shards: [const { UuidPolicyShard::new() }; UUID_POLICY_SHARDS],
            entitlement_shards: [const { UuidEntitleShard::new() }; UUID_POLICY_SHARDS],
            active_entries: AtomicUsize::new(0),
            active_entitlements: AtomicUsize::new(0),
            gencount: AtomicU64::new(1),
            add_ops: AtomicU64::new(0),
            remove_ops: AtomicU64::new(0),
            clear_ops: AtomicU64::new(0),
            lookup_hits: AtomicU64::new(0),
            lookup_misses: AtomicU64::new(0),
            entitlement_hits: AtomicU64::new(0),
            lc_uuid_extractions: AtomicU64::new(0),
        }
    }

    fn read_user_uuid(proc: &BsdProcess, uuid_va: u64, uuid_len: usize) -> BsdResult<[u8; UUID_BYTE_LEN]> {
        if uuid_va == 0 || uuid_len != UUID_BYTE_LEN {
            return Err(Errno::Einval);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(uuid_va, UUID_BYTE_LEN)
            .map_err(Errno::from_kern_return)?;
        if raw.len() != UUID_BYTE_LEN {
            return Err(Errno::Efault);
        }
        let mut uuid = [0u8; UUID_BYTE_LEN];
        uuid.copy_from_slice(&raw);
        Ok(uuid)
    }

    /// Handles Darwin BSD syscall `#452 proc_uuid_policy(operation, uuid, uuidlen, flags)`.
    pub fn handle_sys_proc_uuid_policy(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let operation = frame.arg0_rdi as u32;
        let uuid_va = frame.arg1_rsi;
        let uuid_len = frame.arg2_rdx as usize;
        let flags = frame.arg3_r10 as u32;

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if (flags & !PROC_UUID_POLICY_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }

        match operation {
            PROC_UUID_POLICY_OPERATION_CLEAR => {
                if uuid_va == 0 && uuid_len == 0 {
                    if self.active_entries.load(Ordering::Acquire) > 0 {
                        let mut removed = 0usize;
                        for shard in &self.policy_shards {
                            let mut table = shard.0.write();
                            let before = table.len();
                            if flags == PROC_UUID_POLICY_FLAGS_NONE {
                                table.clear();
                            } else {
                                table.retain(|_, entry_flags| {
                                    *entry_flags &= !flags;
                                    *entry_flags != 0
                                });
                            }
                            removed = removed.saturating_add(before.saturating_sub(table.len()));
                        }
                        if removed > 0 {
                            self.active_entries.fetch_sub(removed, Ordering::Release);
                        }
                    }
                    self.gencount.fetch_add(1, Ordering::AcqRel);
                    self.clear_ops.fetch_add(1, Ordering::Relaxed);
                    Ok(0)
                } else {
                    let uuid = Self::read_user_uuid(proc, uuid_va, uuid_len)?;
                    {
                        let mut table = self.policy_shards[uuid_shard_idx(&uuid)].0.write();
                        let before = table.len();
                        if flags == PROC_UUID_POLICY_FLAGS_NONE {
                            table.remove(&uuid);
                        } else if let Some(entry_flags) = table.get_mut(&uuid) {
                            *entry_flags &= !flags;
                            if *entry_flags == 0 {
                                table.remove(&uuid);
                            }
                        }
                        if table.len() < before {
                            self.active_entries.fetch_sub(1, Ordering::Release);
                        }
                        self.gencount.fetch_add(1, Ordering::AcqRel);
                    }
                    self.clear_ops.fetch_add(1, Ordering::Relaxed);
                    Ok(0)
                }
            }
            PROC_UUID_POLICY_OPERATION_ADD => {
                if uuid_va == 0 || uuid_len != UUID_BYTE_LEN || flags == PROC_UUID_POLICY_FLAGS_NONE {
                    return Err(Errno::Einval);
                }
                let uuid = Self::read_user_uuid(proc, uuid_va, uuid_len)?;
                if uuid == ZERO_UUID {
                    return Err(Errno::Einval);
                }
                {
                    let mut table = self.policy_shards[uuid_shard_idx(&uuid)].0.write();
                    if let Some(entry_flags) = table.get_mut(&uuid) {
                        *entry_flags |= flags;
                    } else {
                        if self.active_entries.load(Ordering::Acquire) >= MAX_UUID_POLICY_ENTRIES {
                            return Err(Errno::Enospc);
                        }
                        table.insert(uuid, flags);
                        self.active_entries.fetch_add(1, Ordering::Release);
                    }
                    self.gencount.fetch_add(1, Ordering::AcqRel);
                }
                self.add_ops.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            PROC_UUID_POLICY_OPERATION_REMOVE => {
                if uuid_va == 0 || uuid_len != UUID_BYTE_LEN {
                    return Err(Errno::Einval);
                }
                let uuid = Self::read_user_uuid(proc, uuid_va, uuid_len)?;
                if uuid == ZERO_UUID {
                    return Err(Errno::Einval);
                }
                {
                    let mut table = self.policy_shards[uuid_shard_idx(&uuid)].0.write();
                    let before = table.len();
                    if flags == PROC_UUID_POLICY_FLAGS_NONE {
                        if table.remove(&uuid).is_none() {
                            return Err(Errno::Enoent);
                        }
                    } else {
                        let Some(entry_flags) = table.get_mut(&uuid) else {
                            return Err(Errno::Enoent);
                        };
                        *entry_flags &= !flags;
                        if *entry_flags == 0 {
                            table.remove(&uuid);
                        }
                    }
                    if table.len() < before {
                        self.active_entries.fetch_sub(1, Ordering::Release);
                    }
                    self.gencount.fetch_add(1, Ordering::AcqRel);
                }
                self.remove_ops.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Lock-shared SMP lookup returning `Some((flags, gencount))` on policy hit or `None` on miss.
    /// Fast-paths all-zero `[0u8; 16]` UUIDs and empty policy tables with zero locks.
    pub fn lookup_uuid_flags(&self, uuid: &[u8; UUID_BYTE_LEN]) -> Option<(u32, u64)> {
        if *uuid == ZERO_UUID {
            return None;
        }
        if self.active_entries.load(Ordering::Acquire) == 0 {
            self.lookup_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let found = {
            let table = self.policy_shards[uuid_shard_idx(uuid)].0.read();
            table
                .get(uuid)
                .copied()
                .map(|flags| (flags, self.gencount.load(Ordering::Acquire)))
        };
        if found.is_some() {
            self.lookup_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.lookup_misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    /// Parses a 64-bit Mach-O header (`0xFEED_FACF`, unwrapping Universal Fat slices when present),
    /// safely walks `ncmds` load commands with bounds checks, and extracts `LC_UUID` (`0x1B`).
    pub fn extract_macho_lc_uuid(&self, image_bytes: &[u8]) -> Option<[u8; UUID_BYTE_LEN]> {
        let slice = unwrap_fat_macho_bytes(image_bytes).ok()?;
        if slice.len() < MACHO_HEADER_64_SIZE || read_le_u32(slice, 0)? != MACHO_MAGIC_64 {
            return None;
        }
        let ncmds = read_le_u32(slice, 16)? as usize;
        let sizeofcmds = read_le_u32(slice, 20)? as usize;
        if ncmds > MACHO_MAX_LOAD_CMDS {
            return None;
        }
        let cmds_end = MACHO_HEADER_64_SIZE
            .saturating_add(sizeofcmds)
            .min(slice.len());
        let mut off = MACHO_HEADER_64_SIZE;
        for _ in 0..ncmds {
            if off.saturating_add(MACHO_LOAD_CMD_HDR_SIZE) > cmds_end {
                break;
            }
            let cmd = read_le_u32(slice, off)?;
            let cmdsize = read_le_u32(slice, off + 4)? as usize;
            if cmdsize < MACHO_LOAD_CMD_HDR_SIZE || off.saturating_add(cmdsize) > cmds_end {
                break;
            }
            if cmd == LC_UUID_CMD {
                if cmdsize < (LC_UUID_CMD_SIZE as usize) {
                    return None;
                }
                let uuid_bytes = slice.get(off + 8..off + 8 + UUID_BYTE_LEN)?;
                let mut uuid = [0u8; UUID_BYTE_LEN];
                uuid.copy_from_slice(uuid_bytes);
                self.lc_uuid_extractions.fetch_add(1, Ordering::Relaxed);
                return Some(uuid);
            }
            off += cmdsize;
        }
        None
    }

    /// Caches a 64-bit `AMFI` entitlement bitmask for a verified Mach-O `LC_UUID`.
    pub fn cache_uuid_entitlements(&self, uuid: [u8; UUID_BYTE_LEN], mask: u64) {
        if uuid == ZERO_UUID {
            return;
        }
        let mut cache = self.entitlement_shards[uuid_shard_idx(&uuid)].0.write();
        if !cache.contains_key(&uuid) {
            if self.active_entitlements.load(Ordering::Acquire) >= MAX_UUID_POLICY_ENTRIES {
                if let Some(&evict_key) = cache.keys().next() {
                    cache.remove(&evict_key);
                    self.active_entitlements.fetch_sub(1, Ordering::Release);
                }
            }
            cache.insert(uuid, mask);
            self.active_entitlements.fetch_add(1, Ordering::Release);
        } else {
            cache.insert(uuid, mask);
        }
    }

    /// Looks up a cached 64-bit `AMFI` entitlement bitmask by Mach-O `LC_UUID`, returning `0` on miss.
    pub fn lookup_uuid_entitlements(&self, uuid: &[u8; UUID_BYTE_LEN]) -> u64 {
        if *uuid == ZERO_UUID || self.active_entitlements.load(Ordering::Acquire) == 0 {
            return ENTITLEMENT_NONE;
        }
        let hit = self.entitlement_shards[uuid_shard_idx(uuid)]
            .0
            .read()
            .get(uuid)
            .copied();
        if let Some(mask) = hit {
            self.entitlement_hits.fetch_add(1, Ordering::Relaxed);
            mask
        } else {
            ENTITLEMENT_NONE
        }
    }

    /// Returns the number of active UUID entries currently registered in the `proc_uuid_policy` table.
    #[inline]
    pub fn active_entry_count(&self) -> usize {
        self.active_entries.load(Ordering::Acquire)
    }

    /// Returns the monotonic generation counter of the `proc_uuid_policy` table (`>= 1`).
    #[inline]
    pub fn generation_count(&self) -> u64 {
        self.gencount.load(Ordering::Acquire)
    }

    /// Formats `sysctl kern.proc_uuid_policy_summary` (`[1, 157]`) telemetry string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "entries={} gencount={} adds={} removes={} clears={} hits={} misses={} lc_uuids={} entitlements={}",
            self.active_entry_count(),
            self.generation_count(),
            self.add_ops.load(Ordering::Relaxed),
            self.remove_ops.load(Ordering::Relaxed),
            self.clear_ops.load(Ordering::Relaxed),
            self.lookup_hits.load(Ordering::Relaxed),
            self.lookup_misses.load(Ordering::Relaxed),
            self.lc_uuid_extractions.load(Ordering::Relaxed),
            self.entitlement_hits.load(Ordering::Relaxed),
        )
    }
}
