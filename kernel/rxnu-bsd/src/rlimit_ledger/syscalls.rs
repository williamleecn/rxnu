#![forbid(unsafe_code)]

//! BSD `getrlimit`/`setrlimit`/`getrusage`, Mach `#373 ledger` & Jetsam `memorystatus` Syscall Evaluators.

use super::*;
use crate::proc::BsdProcess;

pub fn evaluate_sys_getrlimit(proc: &BsdProcess, raw_resource: u32, rlp_va: u64) -> BsdResult<i64> {
    if rlp_va == 0 {
        return Err(Errno::Efault);
    }
    let pair = proc
        .vfs
        .rlimit_ledger
        .get_rlimit_pair(proc.pid, raw_resource)?;
    let mut rl = [0u8; 16];
    rl[0..8].copy_from_slice(&pair.cur.to_le_bytes());
    rl[8..16].copy_from_slice(&pair.max.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(rlp_va, &rl)
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}

pub fn evaluate_sys_setrlimit(proc: &BsdProcess, raw_resource: u32, rlp_va: u64) -> BsdResult<i64> {
    if rlp_va == 0 {
        return Err(Errno::Efault);
    }
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(rlp_va, 16)
        .map_err(Errno::from_kern_return)?;
    let cur = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let max = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let euid = proc.euid.load(Ordering::Acquire);
    proc.vfs
        .rlimit_ledger
        .set_rlimit_pair(proc.pid, euid, raw_resource, cur, max)?;
    Ok(0)
}

pub fn evaluate_sys_getrusage(proc: &BsdProcess, who: i32, ru_va: u64) -> BsdResult<i64> {
    if who != 0 && who != -1 {
        return Err(Errno::Einval);
    }
    if ru_va == 0 {
        return Err(Errno::Efault);
    }
    let (user_ns, sys_ns, resident_b, _, _, pageins, writes) = proc
        .vfs
        .rlimit_ledger
        .snapshot_live_task_metrics(&proc.vfs, proc.pid)?;
    let mut ru = [0u8; SIZEOF_POSIX_RUSAGE];
    ru[0..8].copy_from_slice(&((user_ns / 1_000_000_000) as i64).to_le_bytes());
    ru[8..16].copy_from_slice(&(((user_ns / 1_000) % 1_000_000) as i64).to_le_bytes());
    ru[16..24].copy_from_slice(&((sys_ns / 1_000_000_000) as i64).to_le_bytes());
    ru[24..32].copy_from_slice(&(((sys_ns / 1_000) % 1_000_000) as i64).to_le_bytes());
    ru[32..40].copy_from_slice(&(resident_b as i64).to_le_bytes()); // Darwin ru_maxrss is in bytes!
    ru[64..72].copy_from_slice(&(pageins as i64).to_le_bytes()); // ru_minflt
    ru[88..96].copy_from_slice(&((writes / 512) as i64).to_le_bytes()); // ru_oublock
    proc.task
        .vm
        .lock()
        .write_user_bytes(ru_va, &ru)
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}

/// `#373 SYS_LEDGER`: `int ledger(int cmd, caddr_t arg1, caddr_t arg2, caddr_t arg3)`.
pub fn evaluate_sys_ledger(
    proc: &BsdProcess,
    cmd: i32,
    arg1: u64,
    arg2: u64,
    arg3: u64,
) -> BsdResult<i64> {
    if !(0..=LEDGER_MAX_CMD).contains(&cmd) {
        return Err(Errno::Einval);
    }
    proc.vfs
        .rlimit_ledger
        .ledger_ops
        .fetch_add(1, Ordering::Relaxed);
    match cmd {
        LEDGER_TEMPLATE_INFO => {
            if arg2 == 0 {
                return Err(Errno::Efault);
            }
            let len_b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg2, 4)
                .map_err(Errno::from_kern_return)?;
            let req_cnt = i32::from_le_bytes(len_b.try_into().unwrap());
            if req_cnt < 0 {
                return Err(Errno::Einval);
            }
            let take = (req_cnt as usize).min(RXNU_TASK_LEDGER_ENTRY_COUNT);
            let mut out = vec![0u8; take * SIZEOF_LEDGER_TEMPLATE_INFO];
            for (i, &(name, group, units)) in LEDGER_TEMPLATES.iter().take(take).enumerate() {
                let base = i * SIZEOF_LEDGER_TEMPLATE_INFO;
                write_fixed_cstr(&mut out[base..base + 32], name);
                write_fixed_cstr(&mut out[base + 32..base + 64], group);
                write_fixed_cstr(&mut out[base + 64..base + 96], units);
            }
            if take > 0 {
                if arg1 == 0 {
                    return Err(Errno::Efault);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg1, &out)
                    .map_err(Errno::from_kern_return)?;
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg2, &(take as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        LEDGER_INFO => {
            let target_pid = (arg1 as i32).max(0) as u32;
            let _ = proc
                .vfs
                .rlimit_ledger
                .snapshot_live_task_metrics(&proc.vfs, target_pid)?;
            if arg2 == 0 {
                return Err(Errno::Efault);
            }
            let mut info = [0u8; SIZEOF_LEDGER_INFO];
            write_fixed_cstr(&mut info[0..32], "rxnu_task_ledger");
            info[32..40].copy_from_slice(&(target_pid as i64).to_le_bytes());
            info[40..48].copy_from_slice(&(RXNU_TASK_LEDGER_ENTRY_COUNT as i64).to_le_bytes());
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg2, &info)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        LEDGER_ENTRY_INFO | LEDGER_ENTRY_INFO_V2 => {
            let target_pid = (arg1 as i32).max(0) as u32;
            if arg3 == 0 {
                return Err(Errno::Efault);
            }
            let len_b = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg3, 4)
                .map_err(Errno::from_kern_return)?;
            let req_cnt = i32::from_le_bytes(len_b.try_into().unwrap());
            if req_cnt < 0 {
                return Err(Errno::Einval);
            }
            let (user_ns, sys_ns, resident_b, footprint_b, wired_b, pageins, _) = proc
                .vfs
                .rlimit_ledger
                .snapshot_live_task_metrics(&proc.vfs, target_pid)?;
            let (lims, refills) = {
                let g = proc.vfs.rlimit_ledger.shard_for(target_pid).read();
                match g.get(&target_pid) {
                    Some(s) => (s.ledger_limits, s.ledger_refill_ns),
                    None => (
                        [RLIM_INFINITY; RXNU_TASK_LEDGER_ENTRY_COUNT],
                        [0; RXNU_TASK_LEDGER_ENTRY_COUNT],
                    ),
                }
            };
            let balances = [
                user_ns.saturating_add(sys_ns) as i64,
                resident_b as i64,
                footprint_b as i64,
                wired_b as i64,
                pageins as i64,
            ];
            let ent_sz = if cmd == LEDGER_ENTRY_INFO_V2 {
                SIZEOF_LEDGER_ENTRY_INFO_V2
            } else {
                SIZEOF_LEDGER_ENTRY_INFO
            };
            let take = (req_cnt as usize).min(RXNU_TASK_LEDGER_ENTRY_COUNT);
            let mut out = vec![0u8; take * ent_sz];
            for i in 0..take {
                let b = i * ent_sz;
                out[b..b + 8].copy_from_slice(&balances[i].to_le_bytes());
                out[b + 8..b + 16].copy_from_slice(&balances[i].to_le_bytes()); // credit
                out[b + 16..b + 24].copy_from_slice(&0i64.to_le_bytes()); // debit
                out[b + 24..b + 32].copy_from_slice(&lims[i].to_le_bytes());
                out[b + 32..b + 40].copy_from_slice(&refills[i].to_le_bytes());
            }
            if take > 0 {
                if arg2 == 0 {
                    return Err(Errno::Efault);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg2, &out)
                    .map_err(Errno::from_kern_return)?;
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg3, &(take as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        LEDGER_LIMIT => {
            let target_pid = (arg1 as i32).max(0) as u32;
            if arg2 == 0 {
                return Err(Errno::Efault);
            }
            let euid = proc.euid.load(Ordering::Acquire);
            if euid != 0 && target_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            let _ = proc
                .vfs
                .rlimit_ledger
                .snapshot_live_task_metrics(&proc.vfs, target_pid)?;
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg2, SIZEOF_LEDGER_LIMIT_ARGS)
                .map_err(Errno::from_kern_return)?;
            let nul = raw[0..32].iter().position(|&c| c == 0).unwrap_or(32);
            let name = core::str::from_utf8(&raw[0..nul]).map_err(|_| Errno::Einval)?;
            let limit = u64::from_le_bytes(raw[32..40].try_into().unwrap());
            let refill = u64::from_le_bytes(raw[40..48].try_into().unwrap());
            let idx = LEDGER_TEMPLATES
                .iter()
                .position(|&(n, _, _)| n == name)
                .ok_or(Errno::Einval)?;
            let mut g = proc.vfs.rlimit_ledger.shard_for(target_pid).write();
            let st = g.entry(target_pid).or_default();
            st.ledger_limits[idx] = limit;
            st.ledger_refill_ns[idx] = refill;
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}

/// `#440 SYS_MEMORYSTATUS_CONTROL`: `(command, pid, flags, buffer, buffersize)`.
pub fn evaluate_sys_memorystatus_control(
    proc: &BsdProcess,
    command: u32,
    pid: i32,
    _flags: u32,
    buffer_va: u64,
    buffersize: usize,
) -> BsdResult<i64> {
    proc.vfs
        .rlimit_ledger
        .jetsam_ops
        .fetch_add(1, Ordering::Relaxed);
    match command {
        MEMORYSTATUS_CMD_GET_PRIORITY_LIST | MEMORYSTATUS_CMD_GET_PRIORITY_LIST_V2 => {
            let mut pids: Vec<u32> = if pid > 0 {
                vec![pid as u32]
            } else {
                let pg = proc.vfs.proc_signals.lock();
                pg.iter()
                    .filter(|(_, m)| m.sigs.strong_count() > 0)
                    .map(|(&p, _)| p)
                    .collect()
            };
            if !pids.contains(&proc.pid) && (pid <= 0 || pid as u32 == proc.pid) {
                pids.push(proc.pid);
                pids.sort_unstable();
            }
            let total_bytes = pids.len() * SIZEOF_MEMORYSTATUS_PRIORITY_ENTRY;
            if buffer_va == 0 || buffersize == 0 {
                return Ok(total_bytes as i64);
            }
            if buffersize < SIZEOF_MEMORYSTATUS_PRIORITY_ENTRY {
                return Err(Errno::Einval);
            }
            let max_entries = (buffersize / SIZEOF_MEMORYSTATUS_PRIORITY_ENTRY).min(pids.len());
            let mut out = vec![0u8; max_entries * SIZEOF_MEMORYSTATUS_PRIORITY_ENTRY];
            for (i, &p) in pids.iter().take(max_entries).enumerate() {
                let (prio, udata, lim_mb) = {
                    let g = proc.vfs.rlimit_ledger.shard_for(p).read();
                    g.get(&p)
                        .map(|s| (s.jetsam_priority, s.jetsam_user_data, s.jetsam_memlimit_mb))
                        .unwrap_or((JETSAM_PRIORITY_DEFAULT, 0, -1))
                };
                let off = i * SIZEOF_MEMORYSTATUS_PRIORITY_ENTRY;
                out[off..off + 4].copy_from_slice(&(p as i32).to_le_bytes());
                out[off + 4..off + 8].copy_from_slice(&prio.to_le_bytes());
                out[off + 8..off + 16].copy_from_slice(&udata.to_le_bytes());
                out[off + 16..off + 20].copy_from_slice(&lim_mb.to_le_bytes());
                out[off + 20..off + 24].copy_from_slice(&1u32.to_le_bytes());
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(buffer_va, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(out.len() as i64)
        }
        MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES => {
            let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
            if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            if buffer_va == 0 || buffersize < SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(buffer_va, SIZEOF_MEMORYSTATUS_PRIORITY_PROPERTIES)
                .map_err(Errno::from_kern_return)?;
            let raw_prio = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let prio = if raw_prio == -1 {
                JETSAM_PRIORITY_DEFAULT
            } else if crate::vm_footprint_jetsam_consts::is_valid_jetsam_priority(raw_prio) {
                raw_prio
            } else {
                return Err(Errno::Einval);
            };
            let udata = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let mut g = proc.vfs.rlimit_ledger.shard_for(target_pid).write();
            let st = g.entry(target_pid).or_default();
            st.jetsam_priority = prio;
            st.jetsam_user_data = udata;
            Ok(0)
        }
        MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK | MEMORYSTATUS_CMD_SET_JETSAM_MEMORY_LIMIT => {
            let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
            if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            let mut g = proc.vfs.rlimit_ledger.shard_for(target_pid).write();
            g.entry(target_pid).or_default().jetsam_memlimit_mb = buffer_va as i32;
            Ok(0)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_SET_MEMLIMIT_PROPERTIES => {
            let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
            if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            if buffer_va == 0
                || buffersize
                    < crate::vm_footprint_jetsam_consts::SIZEOF_MEMORYSTATUS_MEMLIMIT_PROPERTIES
            {
                return Err(Errno::Einval);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(
                    buffer_va,
                    crate::vm_footprint_jetsam_consts::SIZEOF_MEMORYSTATUS_MEMLIMIT_PROPERTIES,
                )
                .map_err(Errno::from_kern_return)?;
            let lim_active = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let mut g = proc.vfs.rlimit_ledger.shard_for(target_pid).write();
            g.entry(target_pid).or_default().jetsam_memlimit_mb = lim_active;
            Ok(0)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_MEMLIMIT_PROPERTIES => {
            if buffer_va != 0 && buffersize >= 16 {
                let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
                let lim_mb = proc
                    .vfs
                    .rlimit_ledger
                    .shard_for(target_pid)
                    .read()
                    .get(&target_pid)
                    .map(|s| s.jetsam_memlimit_mb)
                    .unwrap_or(-1);
                let mut lim = [0u8; 16];
                lim[0..4].copy_from_slice(&lim_mb.to_le_bytes());
                lim[8..12].copy_from_slice(&lim_mb.to_le_bytes());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buffer_va, &lim)
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_MEMLIMIT_EXCESS => {
            let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
            Ok(proc
                .vfs
                .rlimit_ledger
                .jetsam_memlimit_excess_bytes(target_pid) as i64)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_PROCESS_IS_MANAGED
        | crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_PROCESS_IS_FREEZABLE
        | crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_AGGRESSIVE_JETSAM_LENIENT_MODE
        | crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN
        | crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_GET_PROCESS_COALITION_IS_SWAPPABLE => {
            Ok(0)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_INCREASE_JETSAM_TASK_LIMIT => {
            let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
            if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            let inc_mb = _flags as i32;
            if inc_mb > 0 {
                let mut g = proc.vfs.rlimit_ledger.shard_for(target_pid).write();
                let st = g.entry(target_pid).or_default();
                let base = if st.jetsam_memlimit_mb <= 0 {
                    RlimitLedgerSubsystem::default_jetsam_memlimit_mb()
                } else {
                    st.jetsam_memlimit_mb
                };
                st.jetsam_memlimit_mb = base.saturating_add(inc_mb);
            }
            Ok(0)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_CONVERT_MEMLIMIT_MB => {
            let converted = RlimitLedgerSubsystem::convert_memlimit_mb(_flags as i32)?;
            Ok(converted as i64)
        }
        crate::vm_footprint_jetsam_consts::MEMORYSTATUS_CMD_REARM_MEMLIMIT => {
            let target_pid = if pid <= 0 { proc.pid } else { pid as u32 };
            if proc.euid.load(Ordering::Acquire) != 0 && target_pid != proc.pid {
                return Err(Errno::Eperm);
            }
            Ok(0)
        }
        MEMORYSTATUS_CMD_GET_PRESSURE_STATUS => Ok(1),
        _ => Ok(0),
    }
}

/// `#453 SYS_MEMORYSTATUS_GET_LEVEL`: writes `u32` memory availability percentage to `level_va`.
pub fn evaluate_sys_memorystatus_get_level(proc: &BsdProcess, level_va: u64) -> BsdResult<i64> {
    if level_va == 0 {
        return Err(Errno::Efault);
    }
    proc.vfs
        .rlimit_ledger
        .jetsam_ops
        .fetch_add(1, Ordering::Relaxed);
    let pct = current_memory_pressure_percent();
    proc.task
        .vm
        .lock()
        .write_user_bytes(level_va, &pct.to_le_bytes())
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}
