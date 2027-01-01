#![forbid(unsafe_code)]

//! BSD `#336 proc_info` LP64 serializers (`proc_listpids`, `proc_bsdinfo`,
//! `proc_taskinfo`, `proc_taskallinfo`, `proc_bsdshortinfo`, `proc_pidpathinfo`).

use super::*;
use alloc::vec;
use crate::syscall::proc_info_consts::{
    PROC_INFO_CALL_LISTPIDS, PROC_INFO_CALL_PIDINFO, PROC_PIDPATHINFO, PROC_PIDTASKALLINFO,
    PROC_PIDTASKINFO, PROC_PIDTBSDINFO, PROC_PIDT_SHORTBSDINFO,
};

// 1. BSD `#336 proc_info` Serializers (`proc_bsdinfo`, `proc_taskinfo`, `proc_taskallinfo`)

/// Encodes `PROC_INFO_CALL_LISTPIDS` (`callnum = 1`) honoring Darwin `PROC_*_ONLY` filters.
pub fn encode_proc_listpids(
    vfs: &RamFs,
    list_type: u32,
    typeinfo: u32,
    buffersize: usize,
) -> (Vec<u8>, i64) {
    let filtered: Vec<u32> = snapshot_all_live_procs(vfs)
        .into_iter()
        .filter(|r| match list_type {
            PROC_PGRP_ONLY => r.pgid == typeinfo,
            PROC_TTY_ONLY => r.tdev == typeinfo,
            PROC_UID_ONLY => r.uid == typeinfo,
            PROC_RUID_ONLY => r.ruid == typeinfo,
            PROC_PPID_ONLY => r.ppid == typeinfo,
            _ => true,
        })
        .map(|r| r.pid)
        .collect();

    if buffersize == 0 {
        return (Vec::new(), ((filtered.len().saturating_add(4)) * 4) as i64);
    }
    let max_pids = buffersize / 4;
    let mut out = Vec::with_capacity(filtered.len().min(max_pids) * 4);
    for pid in filtered.into_iter().take(max_pids) {
        out.extend_from_slice(&pid.to_le_bytes());
    }
    let ret = out.len() as i64;
    (out, ret)
}

/// Serializes exact `136`-byte Darwin `x86_64` `struct proc_bsdinfo` (`PROC_PIDTBSDINFO = 3`).
pub fn encode_proc_bsdinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_BSDINFO] {
    let mut b = [0u8; SIZEOF_PROC_BSDINFO];
    let mut pbi_flags = PROC_FLAG_LP64;
    if row.is_session_leader {
        pbi_flags |= PROC_FLAG_SLEADER;
    }
    if row.has_ctty {
        pbi_flags |= PROC_FLAG_CTTY | PROC_FLAG_CONTROLT;
    }
    if (row.extra_p_flags & P_TRACED) != 0 {
        pbi_flags |= PROC_FLAG_TRACED;
    }
    pbi_flags |= crate::syscall::proc_info_consts::pcontrol_to_proc_flag_pc(
        crate::posix_spawn_abi::lookup_spawn_pcontrol(row.pid),
    );
    let status = if (row.extra_p_flags & P_ZOMBIE_ROW_FLAG) != 0 {
        BSD_SZOMB
    } else if row.is_suspended {
        BSD_SSTOP
    } else {
        BSD_SRUN
    };

    put_u32(&mut b, PBI_OFF_FLAGS, pbi_flags);
    put_u32(&mut b, PBI_OFF_STATUS, status);
    put_u32(&mut b, PBI_OFF_PID, row.pid);
    put_u32(&mut b, PBI_OFF_PPID, row.ppid);
    put_u32(&mut b, PBI_OFF_UID, row.uid);
    put_u32(&mut b, PBI_OFF_GID, row.gid);
    put_u32(&mut b, PBI_OFF_RUID, row.ruid);
    put_u32(&mut b, PBI_OFF_RGID, row.rgid);
    put_u32(&mut b, PBI_OFF_SVUID, row.uid);
    put_u32(&mut b, PBI_OFF_SVGID, row.gid);

    let cb = row.comm_short.as_bytes();
    let cl1 = cb.len().min(15);
    b[PBI_OFF_COMM..PBI_OFF_COMM + cl1].copy_from_slice(&cb[..cl1]);
    let cl2 = cb.len().min(31);
    b[PBI_OFF_NAME..PBI_OFF_NAME + cl2].copy_from_slice(&cb[..cl2]);

    put_u32(&mut b, PBI_OFF_NFILES, row.open_files);
    put_u32(&mut b, PBI_OFF_PGID, row.pgid);
    put_u32(&mut b, PBI_OFF_PJOBC, 1);
    put_u32(&mut b, PBI_OFF_E_TDEV, row.tdev);
    put_u32(&mut b, PBI_OFF_E_TPGID, row.tpgid);
    put_i32(&mut b, PBI_OFF_NICE, 0);
    put_u64(&mut b, PBI_OFF_START_TVSEC, row.start_sec.max(0) as u64);
    put_u64(&mut b, PBI_OFF_START_TVUSEC, row.start_usec.max(0) as u64);
    b
}

/// Serializes exact `96`-byte Darwin `x86_64` `struct proc_taskinfo` (`PROC_PIDTASKINFO = 4`).
pub fn encode_proc_taskinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_TASKINFO] {
    let mut t = [0u8; SIZEOF_PROC_TASKINFO];
    put_u64(&mut t, PTI_OFF_VIRTUAL_SIZE, row.virtual_bytes);
    put_u64(&mut t, PTI_OFF_RESIDENT_SIZE, row.resident_bytes);
    put_u64(&mut t, PTI_OFF_TOTAL_USER, row.user_time_ns);
    put_u64(&mut t, PTI_OFF_TOTAL_SYSTEM, row.system_time_ns);
    put_u64(&mut t, PTI_OFF_THREADS_USER, row.user_time_ns);
    put_u64(&mut t, PTI_OFF_THREADS_SYSTEM, row.system_time_ns);
    put_i32(&mut t, PTI_OFF_POLICY, POLICY_TIMESHARE_DARWIN);
    put_i32(&mut t, PTI_OFF_FAULTS, row.faults as i32);
    put_i32(&mut t, PTI_OFF_PAGEINS, row.pageins as i32);
    put_i32(&mut t, PTI_OFF_COW_FAULTS, row.cow_faults as i32);
    put_i32(&mut t, PTI_OFF_MESSAGES_SENT, 8);
    put_i32(&mut t, PTI_OFF_MESSAGES_RECEIVED, 8);
    put_i32(&mut t, PTI_OFF_SYSCALLS_MACH, 16);
    put_i32(&mut t, PTI_OFF_SYSCALLS_UNIX, 32);
    put_i32(&mut t, PTI_OFF_CSW, 8);
    put_i32(&mut t, PTI_OFF_THREADNUM, 1);
    put_i32(&mut t, PTI_OFF_NUMRUNNING, if row.is_suspended { 0 } else { 1 });
    put_i32(&mut t, PTI_OFF_PRIORITY, 31);
    t
}

/// Serializes exact `232`-byte Darwin `x86_64` `struct proc_taskallinfo` (`PROC_PIDTASKALLINFO = 2`).
pub fn encode_proc_taskallinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_TASKALLINFO] {
    let mut all = [0u8; SIZEOF_PROC_TASKALLINFO];
    all[..SIZEOF_PROC_BSDINFO].copy_from_slice(&encode_proc_bsdinfo_from_row(row));
    all[SIZEOF_PROC_BSDINFO..].copy_from_slice(&encode_proc_taskinfo_from_row(row));
    all
}

/// Serializes exact `64`-byte Darwin `x86_64` `struct proc_bsdshortinfo` (`PROC_PIDT_SHORTBSDINFO = 13`).
pub fn encode_proc_shortbsdinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_BSDSHORTINFO] {
    let mut sb = [0u8; SIZEOF_PROC_BSDSHORTINFO];
    let status = if (row.extra_p_flags & P_ZOMBIE_ROW_FLAG) != 0 {
        BSD_SZOMB
    } else if row.is_suspended {
        BSD_SSTOP
    } else {
        BSD_SRUN
    };
    let mut pbsf = PROC_FLAG_LP64;
    if row.is_session_leader {
        pbsf |= PROC_FLAG_SLEADER;
    }
    if row.has_ctty {
        pbsf |= PROC_FLAG_CTTY | PROC_FLAG_CONTROLT;
    }
    pbsf |= crate::syscall::proc_info_consts::pcontrol_to_proc_flag_pc(
        crate::posix_spawn_abi::lookup_spawn_pcontrol(row.pid),
    );
    put_u32(&mut sb, 0, row.pid);
    put_u32(&mut sb, 4, row.ppid);
    put_u32(&mut sb, 8, row.pgid);
    put_u32(&mut sb, 12, status);
    let cb = row.comm_short.as_bytes();
    let cl = cb.len().min(15);
    sb[16..16 + cl].copy_from_slice(&cb[..cl]);
    put_u32(&mut sb, 32, pbsf);
    put_u32(&mut sb, 36, row.uid);
    put_u32(&mut sb, 40, row.gid);
    put_u32(&mut sb, 44, row.ruid);
    put_u32(&mut sb, 48, row.rgid);
    put_u32(&mut sb, 52, row.uid);
    put_u32(&mut sb, 56, row.gid);
    sb
}

/// Serializes `PROC_PIDPATHINFO` (`flavor = 11`, NUL-terminated executable path, returning `strlen`).
pub fn encode_proc_pidpathinfo_from_row(
    row: &LiveProcIntrospectionRow,
    buffersize: usize,
) -> BsdResult<(Vec<u8>, i64)> {
    if buffersize == 0 || buffersize > PROC_PIDPATHINFO_MAXSIZE {
        return Err(Errno::Einval);
    }
    let pb = row.exec_path.as_bytes();
    if pb.len() + 1 > buffersize {
        return Err(Errno::Enomem);
    }
    let mut buf = vec![0u8; pb.len() + 1];
    buf[..pb.len()].copy_from_slice(pb);
    Ok((buf, pb.len() as i64))
}

#[inline]
fn slice_or_probe(bytes: &[u8], buffersize: usize) -> BsdResult<(Vec<u8>, i64)> {
    if buffersize == 0 {
        Ok((Vec::new(), bytes.len() as i64))
    } else {
        let n = bytes.len().min(buffersize);
        Ok((bytes[..n].to_vec(), n as i64))
    }
}

/// Drop-in 1-line `#336 proc_info` dispatcher for `RamFs::query_proc_info_with_arg` covering
/// `PROC_LISTPIDS` (`1`) and `PROC_PIDINFO` (`2`: flavors `2`, `3`, `4`, `11`, `13`).
pub fn try_query_top_ps_proc_info(
    vfs: &RamFs,
    callnum: i32,
    pid_or_type: i32,
    flavor_or_typeinfo: i32,
    buffersize: usize,
) -> Option<BsdResult<(Vec<u8>, i64)>> {
    match callnum {
        PROC_INFO_CALL_LISTPIDS => Some(Ok(encode_proc_listpids(
            vfs,
            pid_or_type as u32,
            flavor_or_typeinfo as u32,
            buffersize,
        ))),
        PROC_INFO_CALL_PIDINFO => {
            if !matches!(
                flavor_or_typeinfo,
                PROC_PIDTASKALLINFO
                    | PROC_PIDTBSDINFO
                    | PROC_PIDTASKINFO
                    | PROC_PIDPATHINFO
                    | PROC_PIDT_SHORTBSDINFO
            ) {
                return None;
            }
            let row = match snapshot_single_live_proc(vfs, pid_or_type as u32) {
                Ok(r) => r,
                Err(e) => return Some(Err(e)),
            };
            let res = match flavor_or_typeinfo {
                PROC_PIDTBSDINFO => slice_or_probe(&encode_proc_bsdinfo_from_row(&row), buffersize),
                PROC_PIDTASKINFO => slice_or_probe(&encode_proc_taskinfo_from_row(&row), buffersize),
                PROC_PIDTASKALLINFO => {
                    slice_or_probe(&encode_proc_taskallinfo_from_row(&row), buffersize)
                }
                PROC_PIDPATHINFO => encode_proc_pidpathinfo_from_row(&row, buffersize),
                PROC_PIDT_SHORTBSDINFO => {
                    slice_or_probe(&encode_proc_shortbsdinfo_from_row(&row), buffersize)
                }
                _ => unreachable!(),
            };
            Some(res)
        }
        _ => None,
    }
}
