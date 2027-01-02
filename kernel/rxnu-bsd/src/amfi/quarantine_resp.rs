#![forbid(unsafe_code)]

//! Darwin `#381 __mac_syscall("Quarantine", call, arg)` Process Responsibility Attribution
//! (`libquarantine.dylib` `0xb4` / `0xb5` / `0xb6`, consumed by `tccd`, `launchd`, and `WindowServer`).

use crate::codesign::{MachOCodeSignature, CS_PLATFORM_BINARY};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

const QTN_SYSCALL_GETINFO_PATH: i32 = 0x50;
const QTN_SYSCALL_SETINFO_PATH: i32 = 0x51;
const QTN_SYSCALL_GETINFO_FD: i32 = 0x52;
const QTN_SYSCALL_SETINFO_FD: i32 = 0x53;
const QTN_SYSCALL_GETINFO_MNT: i32 = 0x58;
const QTN_SYSCALL_RESPONSIBILITY_GET: i32 = 0xb4;
const QTN_SYSCALL_RESPONSIBILITY_SET: i32 = 0xb5;
const QTN_SYSCALL_RESPONSIBILITY_GET3: i32 = 0xb6;

const CSMAGIC_EMBEDDED_ENTITLEMENTS_BE: [u8; 4] = [0xFA, 0xDE, 0x71, 0x71];
const PLATFORM_MACOS: u32 = 1;
const DARWIN_26_7_SDK: u32 = 0x001A_0700;

const RESPONSIBLE_PID_SHARDS: usize = 16;

#[repr(align(64))]
struct ResponsiblePidShard(IrqRwLock<BTreeMap<u32, u32>>);

impl ResponsiblePidShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn resp_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn responsible_pid_shard_idx(pid: u32) -> usize {
    (resp_splitmix64(pid as u64) as usize) & (RESPONSIBLE_PID_SHARDS - 1)
}

static RESPONSIBLE_PID_OVERRIDE_COUNT: AtomicUsize = AtomicUsize::new(0);

static RESPONSIBLE_PID_OVERRIDES: [ResponsiblePidShard; RESPONSIBLE_PID_SHARDS] = [
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
    ResponsiblePidShard::new(),
];

struct RespProcSnap {
    pid: u32,
    audit_vals: [u32; 8],
    exec_path: String,
    code_sig: MachOCodeSignature,
}

fn resolve_pid_snapshot(caller: &BsdProcess, pid: u32) -> BsdResult<RespProcSnap> {
    if pid == caller.pid {
        return Ok(RespProcSnap {
            pid,
            audit_vals: caller.task.current_audit_token().vals,
            exec_path: caller.exec_path.read().clone(),
            code_sig: caller.code_sig.read().clone(),
        });
    }
    let meta = caller.vfs.clone_live_meta(pid)?;
    let task = meta.task.upgrade().ok_or(Errno::Esrch)?;
    let audit_vals = task.current_audit_token().vals;
    let exec_path = meta.exec_path.read().clone();
    let code_sig = meta.code_sig.read().clone();
    Ok(RespProcSnap {
        pid,
        audit_vals,
        exec_path,
        code_sig,
    })
}

fn resolve_responsible_snapshot(
    caller: &BsdProcess,
    target_pid: u32,
    expected_pidver: u64,
) -> BsdResult<RespProcSnap> {
    let target = resolve_pid_snapshot(caller, target_pid)?;
    if expected_pidver != 0 && (expected_pidver as u32) != target.audit_vals[7] {
        return Err(Errno::Esrch);
    }

    let mut cur_pid = target_pid;
    if RESPONSIBLE_PID_OVERRIDE_COUNT.load(Ordering::Acquire) != 0 {
        for _ in 0..4 {
            let shard = &RESPONSIBLE_PID_OVERRIDES[responsible_pid_shard_idx(cur_pid)];
            let next = shard.0.read().get(&cur_pid).copied();
            match next {
                Some(n) if n != 0 && n != cur_pid => cur_pid = n,
                _ => break,
            }
        }
    }
    if cur_pid != target_pid {
        if let Ok(resp) = resolve_pid_snapshot(caller, cur_pid) {
            return Ok(resp);
        }
    }
    Ok(target)
}

fn cstr_bytes(s: &str) -> Vec<u8> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut v = Vec::with_capacity(s.len() + 1);
    v.extend_from_slice(s.as_bytes());
    v.push(0);
    v
}

fn encode_entitlements_osserialize(code_sig: &MachOCodeSignature) -> Vec<u8> {
    let Some(mut raw) = code_sig.xml_entitlements_blob.as_deref() else {
        return Vec::new();
    };
    if raw.len() >= 8 && raw[0..4] == CSMAGIC_EMBEDDED_ENTITLEMENTS_BE {
        raw = &raw[8..];
    }
    while raw.last() == Some(&0) {
        raw = &raw[..raw.len() - 1];
    }
    let Ok(xml) = core::str::from_utf8(raw) else {
        return Vec::new();
    };
    let Ok(parsed) = rxnu_osserialize::decode_xml_subset(xml) else {
        return Vec::new();
    };
    rxnu_osserialize::encode_binary(&parsed).unwrap_or_default()
}

fn write_sized_buf(
    caller: &BsdProcess,
    len_ptr: u64,
    buf_ptr: u64,
    payload: &[u8],
) -> BsdResult<()> {
    if len_ptr < 0x1000 || buf_ptr < 0x1000 {
        return Ok(());
    }
    let raw_cap = caller
        .task
        .vm
        .lock()
        .read_user_bytes(len_ptr, 8)
        .map_err(Errno::from_kern_return)?;
    let cap = u64::from_le_bytes(raw_cap[0..8].try_into().unwrap()) as usize;
    if payload.is_empty() {
        caller
            .task
            .vm
            .lock()
            .write_user_bytes(len_ptr, &0u64.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        return Ok(());
    }
    let needed = payload.len();
    if needed > cap {
        caller
            .task
            .vm
            .lock()
            .write_user_bytes(len_ptr, &(needed as u64).to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        return Err(Errno::Erange);
    }
    let mut vm = caller.task.vm.lock();
    vm.write_user_bytes(buf_ptr, payload)
        .map_err(Errno::from_kern_return)?;
    vm.write_user_bytes(len_ptr, &(needed as u64).to_le_bytes())
        .map_err(Errno::from_kern_return)?;
    Ok(())
}

/// Evaluates BSD `#381 __mac_syscall("Quarantine", call, arg)` (`libquarantine.dylib`).
pub(crate) fn evaluate_quarantine_mac_syscall(
    proc: &BsdProcess,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    if arg_uptr < 0x1000 {
        return Ok(0);
    }
    match call {
        QTN_SYSCALL_GETINFO_FD => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 24)
                .map_err(Errno::from_kern_return)?;
            let fd = i64::from_le_bytes(raw[0..8].try_into().unwrap()) as i32;
            let _ = proc.fds.lock().get_fd_path(fd)?;
            Err(Errno::Enoattr)
        }
        QTN_SYSCALL_GETINFO_PATH | QTN_SYSCALL_GETINFO_MNT => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 24)
                .map_err(Errno::from_kern_return)?;
            let path_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            if path_ptr < 0x1000 {
                return Err(Errno::Efault);
            }
            let _ = proc
                .task
                .vm
                .lock()
                .read_user_cstring(path_ptr, 1024)
                .map_err(Errno::from_kern_return)?;
            Err(Errno::Enoattr)
        }
        QTN_SYSCALL_SETINFO_PATH | QTN_SYSCALL_SETINFO_FD => Ok(0),
        QTN_SYSCALL_RESPONSIBILITY_SET => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 16)
                .map_err(Errno::from_kern_return)?;
            let target_pid = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let resp_pid = i64::from_le_bytes(raw[8..16].try_into().unwrap());
            if target_pid > 0 {
                let tid = target_pid as u32;
                let shard = &RESPONSIBLE_PID_OVERRIDES[responsible_pid_shard_idx(tid)];
                let mut map = shard.0.write();
                if resp_pid <= 0 {
                    if map.remove(&tid).is_some() {
                        RESPONSIBLE_PID_OVERRIDE_COUNT.fetch_sub(1, Ordering::Release);
                    }
                } else if map.insert(tid, resp_pid as u32).is_none() {
                    RESPONSIBLE_PID_OVERRIDE_COUNT.fetch_add(1, Ordering::Release);
                }
            }
            Ok(0)
        }
        QTN_SYSCALL_RESPONSIBILITY_GET => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 40)
                .map_err(Errno::from_kern_return)?;
            let raw_pid = i64::from_le_bytes(raw[0..8].try_into().unwrap());
            let out_resp_pid_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let out_unique_pid_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
            let out_path_len_ptr = u64::from_le_bytes(raw[24..32].try_into().unwrap());
            let out_path_buf_ptr = u64::from_le_bytes(raw[32..40].try_into().unwrap());

            if raw_pid < 0 {
                return Err(Errno::Esrch);
            }
            let target_pid = if raw_pid == 0 {
                proc.pid
            } else {
                raw_pid as u32
            };
            let resp = resolve_responsible_snapshot(proc, target_pid, 0)?;

            if out_resp_pid_ptr >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(out_resp_pid_ptr, &(resp.pid as u64).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            if out_unique_pid_ptr >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(
                        out_unique_pid_ptr,
                        &(resp.audit_vals[7] as u64).to_le_bytes(),
                    )
                    .map_err(Errno::from_kern_return)?;
            }
            let path_bytes = cstr_bytes(&resp.exec_path);
            write_sized_buf(proc, out_path_len_ptr, out_path_buf_ptr, &path_bytes)?;
            Ok(0)
        }
        QTN_SYSCALL_RESPONSIBILITY_GET3 => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 25 * 8)
                .map_err(Errno::from_kern_return)?;
            let mut q = [0u64; 25];
            for (i, slot) in q.iter_mut().enumerate() {
                *slot = u64::from_le_bytes(raw[i * 8..(i + 1) * 8].try_into().unwrap());
            }

            let raw_pid = q[0] as i32;
            let raw_pidver = q[1];
            if raw_pid <= 0 {
                return Err(Errno::Esrch);
            }
            let resp = resolve_responsible_snapshot(proc, raw_pid as u32, raw_pidver)?;

            // +0x10: out_responsible_audit_token (`audit_token_t`, 32 bytes)
            if q[2] >= 0x1000 {
                let mut tok_bytes = [0u8; 32];
                for (i, &w) in resp.audit_vals.iter().enumerate() {
                    tok_bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[2], &tok_bytes)
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x18/+0x20: binary_path
            let path_bytes = cstr_bytes(&resp.exec_path);
            write_sized_buf(proc, q[3], q[4], &path_bytes)?;

            // +0x28: binary_offset
            if q[5] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[5], &0u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x30/+0x38: binary_team_id
            let team_bytes = cstr_bytes(&resp.code_sig.team_id);
            write_sized_buf(proc, q[6], q[7], &team_bytes)?;

            // +0x40/+0x48: binary_signing_id
            let sign_bytes = cstr_bytes(&resp.code_sig.identity);
            write_sized_buf(proc, q[8], q[9], &sign_bytes)?;

            // +0x50: user_uuid (16 bytes)
            if q[10] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[10], &[0u8; 16])
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x58: binary_is_platform (`u64`)
            if q[11] >= 0x1000 {
                let is_plat = u64::from((resp.code_sig.status_flags & CS_PLATFORM_BINARY) != 0);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[11], &is_plat.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x70/+0x78: hosted_path (none -> zero out len)
            write_sized_buf(proc, q[14], q[15], &[])?;

            // +0x80: persistent_identifier (32 bytes: 20-byte cdhash + 12 zero bytes)
            if q[16] >= 0x1000 {
                let mut pid_bytes = [0u8; 32];
                pid_bytes[..resp.code_sig.cdhash.len()].copy_from_slice(&resp.code_sig.cdhash);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[16], &pid_bytes)
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x88: platform (`u32`)
            if q[17] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[17], &PLATFORM_MACOS.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x90: sdk (`u32`)
            if q[18] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[18], &DARWIN_26_7_SDK.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x98: csflags (`u64`)
            if q[19] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[19], &(resp.code_sig.status_flags as u64).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }

            // +0xa0/+0xa8/+0xc0: fsid, fileid, has_fileid (0 => open_binary_fd returns ENOTSUP cleanly)
            if q[20] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[20], &0u32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            if q[21] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[21], &0u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            // +0xb0/+0xb8: hosted_team_id (none -> zero out len)
            write_sized_buf(proc, q[22], q[23], &[])?;
            if q[24] >= 0x1000 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(q[24], &[0u8])
                    .map_err(Errno::from_kern_return)?;
            }

            // +0x60/+0x68: binary_entitlement_data (`OSSerializeBinary`, checked last so caller
            // can retry with `reallocf` if `ERANGE` is returned for >16 KiB entitlements).
            if q[12] >= 0x1000 && q[13] >= 0x1000 {
                let ent_bytes = encode_entitlements_osserialize(&resp.code_sig);
                write_sized_buf(proc, q[12], q[13], &ent_bytes)?;
            }
            Ok(0)
        }
        _ => Ok(0),
    }
}
