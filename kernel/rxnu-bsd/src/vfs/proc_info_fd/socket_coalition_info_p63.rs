#![forbid(unsafe_code)]

//! Phase LXIII (`v62.0.0` GA) Modularity Split — `PROC_PIDUNIQIDENTIFIERINFO(17)`,
//! `PROC_PIDCOALITIONINFO(20)`, `PROC_PIDORIGINATORINFO(21)`, and Shared Coalition Cache Helpers.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::sync::IrqRwLock;

use crate::coalition_persona_consts::{COALITION_ID_KERNEL, COALITION_INFO_GET_DEBUG_INFO};
use crate::errno::BsdResult;
use crate::proc::BsdProcess;
use crate::syscall::consts::SYS_COALITION_INFO;
use crate::syscall::proc_info_consts::*;
use crate::vfs::{RamFs, RegisteredProcMeta, VfsEntry};

const PID_COALITION_CACHE_SHARDS: usize = 16;

#[repr(align(64))]
struct PidCoalitionCacheShard(IrqRwLock<BTreeMap<(usize, u32), u64>>);

impl PidCoalitionCacheShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn coalition_cache_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn coalition_cache_shard_idx(vfs_addr: usize, pid: u32) -> usize {
    let key = (vfs_addr as u64) ^ ((pid as u64).rotate_left(32));
    (coalition_cache_splitmix64(key) as usize) & (PID_COALITION_CACHE_SHARDS - 1)
}

static PID_COALITION_CACHE: [PidCoalitionCacheShard; PID_COALITION_CACHE_SHARDS] =
    [const { PidCoalitionCacheShard::new() }; PID_COALITION_CACHE_SHARDS];

#[inline]
fn coalition_cache_get(vfs_addr: usize, pid: u32) -> Option<u64> {
    PID_COALITION_CACHE[coalition_cache_shard_idx(vfs_addr, pid)]
        .0
        .read()
        .get(&(vfs_addr, pid))
        .copied()
}

#[inline]
fn coalition_cache_set_if_changed(vfs_addr: usize, pid: u32, cid: u64) {
    let shard = &PID_COALITION_CACHE[coalition_cache_shard_idx(vfs_addr, pid)].0;
    if shard.read().get(&(vfs_addr, pid)).copied() != Some(cid) {
        shard.write().insert((vfs_addr, pid), cid);
    }
}

#[inline]
fn vfs_key(vfs: &RamFs) -> usize {
    core::ptr::from_ref(vfs) as usize
}

fn deterministic_darwin_proc_uuid(label: &str, pid: u32) -> [u8; 16] {
    let mut h0: u64 = 0xcbf2_9ce4_8422_2325 ^ (pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut h1: u64 = 0x8422_2325_cbf2_9ce4 ^ ((pid as u64) << 32);
    for (idx, &b) in label.as_bytes().iter().enumerate() {
        h0 = (h0 ^ (b as u64)).wrapping_mul(0x0100_0000_01b3);
        h1 = (h1 ^ ((b as u64).wrapping_add(idx as u64))).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h0 ^= pid as u64;
    h1 ^= (pid as u64).rotate_left(19) ^ 0x4441_5257_494E_3235;
    let mut uuid = [0u8; 16];
    uuid[0..8].copy_from_slice(&h0.to_be_bytes());
    uuid[8..16].copy_from_slice(&h1.to_be_bytes());
    uuid[6] = (uuid[6] & 0x0F) | 0x50;
    uuid[8] = (uuid[8] & 0x3F) | 0x80;
    uuid
}

fn parse_latest_created_cid(summary: &str) -> u64 {
    for tok in summary.split_whitespace() {
        if let Some(val_str) = tok.strip_prefix("created=") {
            if let Ok(created) = val_str.parse::<u64>() {
                if created > 0 {
                    return COALITION_ID_KERNEL + created;
                }
            }
        }
    }
    COALITION_ID_KERNEL
}

impl RamFs {
    pub(in crate::vfs::proc_info_fd) fn resolve_proc_executable_uuid(&self, pid: u32, meta: &RegisteredProcMeta) -> [u8; 16] {
        let exec_path = meta.exec_path.read().clone();
        if !exec_path.is_empty() {
            let entry_opt = self.lookup_ex(&exec_path, true).ok();
            if let Some(entry) = entry_opt {
                let maybe_uuid = match entry {
                    VfsEntry::RegularFile { buf, .. } => {
                        let g = buf.read();
                        let cap = g.len().min(65_536);
                        self.uuid_policy.extract_macho_lc_uuid(&g[..cap])
                    }
                    VfsEntry::StreamingApfsFile { source, .. } => {
                        let mut hdr = vec![0u8; (source.file_len() as usize).min(16_384)];
                        if source.read_at(0, &mut hdr).is_ok() {
                            self.uuid_policy.extract_macho_lc_uuid(&hdr)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(uuid) = maybe_uuid {
                    if uuid != [0u8; 16] {
                        return uuid;
                    }
                }
            }
            return deterministic_darwin_proc_uuid(&exec_path, pid);
        }
        let comm = meta.comm.read().clone();
        deterministic_darwin_proc_uuid(&comm, pid)
    }

    /// Probes and caches live `CoalitionPersonaSubsystem` `cid` for `proc` before `#336 proc_info`
    /// `PROC_PIDCOALITIONINFO (20)` or `PROC_INFO_CALL_LISTCOALITIONS (10)` runs.
    pub(in crate::vfs::proc_info_fd) fn maybe_sync_caller_coalition_cache(
        &self,
        proc: &BsdProcess,
        target_pid: u32,
        buf_va: u64,
        raw_bufsize: usize,
    ) {
        let summary = self.coalition_persona.telemetry_summary();
        if summary.contains(" created=0 ") {
            coalition_cache_set_if_changed(vfs_key(self), target_pid, COALITION_ID_KERNEL);
            return;
        }
        if target_pid == proc.pid && buf_va >= 0x1000 && raw_bufsize >= 8 {
            let probe = SyscallFrame {
                raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_COALITION_INFO),
                arg0_rdi: COALITION_INFO_GET_DEBUG_INFO as u64,
                arg1_rsi: 0,
                arg2_rdx: buf_va,
                arg3_r10: 8,
                arg4_r8: 0,
                arg5_r9: 0,
                user_rip: 0,
                user_rsp: 0,
                user_rflags: 0,
                rbx: 0,
                rbp: 0,
                r12: 0,
                r13: 0,
                r14: 0,
                r15: 0,
            };
            if self.coalition_persona.handle_coalition_info(proc, &probe).is_ok() {
                let raw8_opt = proc.task.vm.lock().read_user_bytes(buf_va, 8).ok();
                if let Some(raw8) = raw8_opt {
                    let cid = u64::from_le_bytes(raw8.try_into().unwrap()).max(COALITION_ID_KERNEL);
                    coalition_cache_set_if_changed(vfs_key(self), proc.pid, cid);
                }
            }
        }
    }

    fn resolve_pid_coalition_ids(&self, pid: u32, ppid: u32) -> [u64; 3] {
        let summary = self.coalition_persona.telemetry_summary();
        if summary.contains(" created=0 ") {
            return [COALITION_ID_KERNEL, COALITION_ID_KERNEL, 0];
        }
        let k = vfs_key(self);
        let cid = coalition_cache_get(k, pid)
            .or_else(|| (ppid != 0).then(|| coalition_cache_get(k, ppid)).flatten())
            .unwrap_or_else(|| parse_latest_created_cid(&summary))
            .max(COALITION_ID_KERNEL);
        [cid, cid, 0]
    }

    /// Resolves `pid`'s coalition ID during `PROC_INFO_CALL_LISTCOALITIONS`, preserving
    /// `COALITION_ID_KERNEL` (`1`) for unrelated background processes when `caller_pid` created a coalition.
    pub(in crate::vfs::proc_info_fd) fn coalition_id_for_pid_in_list(
        &self,
        pid: u32,
        ppid: u32,
        caller_pid: u32,
    ) -> u64 {
        let summary = self.coalition_persona.telemetry_summary();
        if summary.contains(" created=0 ") {
            return COALITION_ID_KERNEL;
        }
        let k = vfs_key(self);
        if let Some(cid) = coalition_cache_get(k, pid) {
            return cid.max(COALITION_ID_KERNEL);
        }
        if ppid != 0 {
            if let Some(pcid) = coalition_cache_get(k, ppid) {
                return pcid.max(COALITION_ID_KERNEL);
            }
        }
        if pid == caller_pid || ppid == caller_pid {
            parse_latest_created_cid(&summary).max(COALITION_ID_KERNEL)
        } else {
            COALITION_ID_KERNEL
        }
    }

    /// Handles Darwin 25 `PROC_PIDUNIQIDENTIFIERINFO(17)` (`56` B), `PROC_PIDCOALITIONINFO(20)` (`24` B),
    /// and `PROC_PIDORIGINATORINFO(21)` (`36` B) under `PROC_INFO_CALL_PIDINFO (2)`.
    pub(in crate::vfs::proc_info_fd) fn query_proc_identity_or_coalition_info(
        &self,
        pid: u32,
        meta: &RegisteredProcMeta,
        flavor: i32,
        buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        match flavor {
            PROC_PIDUNIQIDENTIFIERINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_UNIQIDENTIFIERINFO as i64)));
                }
                let uuid = self.resolve_proc_executable_uuid(pid, meta);
                let uniqueid = self.fdinfo_ext.pid_uniqueid(pid);
                let ppid = meta.ppid.load(Ordering::Acquire);
                let puniqueid = if ppid != 0 { self.fdinfo_ext.pid_uniqueid(ppid) } else { 0 };
                let idversion = meta
                    .task
                    .upgrade()
                    .map(|t| t.current_audit_token().vals[7])
                    .filter(|&v| v != 0)
                    .unwrap_or_else(|| self.fdinfo_ext.pid_idversion(pid) as u32)
                    as i32;
                let mut out = [0u8; SIZEOF_PROC_UNIQIDENTIFIERINFO];
                out[0..16].copy_from_slice(&uuid);
                out[16..24].copy_from_slice(&uniqueid.to_le_bytes());
                out[24..32].copy_from_slice(&puniqueid.to_le_bytes());
                out[32..36].copy_from_slice(&idversion.to_le_bytes());
                let take = out.len().min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            PROC_PIDCOALITIONINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_PIDCOALITIONINFO as i64)));
                }
                let ppid = meta.ppid.load(Ordering::Acquire);
                let cids = self.resolve_pid_coalition_ids(pid, ppid);
                let mut out = [0u8; SIZEOF_PROC_PIDCOALITIONINFO];
                out[0..8].copy_from_slice(&cids[0].to_le_bytes());
                out[8..16].copy_from_slice(&cids[1].to_le_bytes());
                out[16..24].copy_from_slice(&cids[2].to_le_bytes());
                let take = out.len().min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            PROC_PIDNOTEEXIT => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), 4)));
                }
                let out = 0u32.to_le_bytes();
                let take = 4.min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            PROC_PIDORIGINATORINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_ORIGINATORINFO as i64)));
                }
                let uuid = self.resolve_proc_executable_uuid(pid, meta);
                let mut out = [0u8; SIZEOF_PROC_ORIGINATORINFO];
                out[0..16].copy_from_slice(&uuid);
                out[16..20].copy_from_slice(&(pid as i32).to_le_bytes());
                let take = out.len().min(buffersize);
                Some(Ok((out[..take].to_vec(), take as i64)))
            }
            _ => None,
        }
    }
}
