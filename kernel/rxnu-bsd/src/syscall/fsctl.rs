#![forbid(unsafe_code)]

//! Stage M48 (`v8.3.0`), Phase LIII (`M261`), Phase LXIV (`M316`, `v63.0.0` GA), &
//! Phase LXV (`M321`, `v64.0.0` GA) — Darwin 25 `fsctl` (`#242`) & `ffsctl` (`#245`) Multiplexer
//! for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`: `APFSIOC_GET_DEV_BY_ROLE`,
//! `APFSIOC_GET_VOLUME_INFO`, `APFSIOC_GET_CLONE_INFO`, `APFSIOC_IS_SPARSE`,
//! `APFSIOC_GET_NEAR_LOW_DISK`, `APFSIOC_SET_NEAR_LOW_DISK`, `APFSIOC_GET_DIR_STATS_EXT`,
//! `HFSIOC_VOLUME_STATUS`, `FSIOC_SYNC_VOLUME`, `FSIOC_FIOSEEKHOLE`, `FSIOC_FIOSEEKDATA`,
//! `APFSIOC_GET_PURGEABLE_FILE_FLAGS`, `FSIOC_GET_GRAFT_INFO`, `FSIOC_CAS_BSDFLAGS`,
//! `SPOTLIGHT_IOC_GET_MOUNT_TIME`).

use super::fsctl_consts::*;
use super::*;
use crate::vfs::fsctl_apfs_vol_p64::{
    ApfsCloneInfoWire, ApfsDirStatsExtWire, APFS_DIR_STATS_EXT_WIRE_SIZE,
};
use rxnu_apfs::{APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};

fn try_handle_p64_fsctl(
    proc: &BsdProcess,
    target_path: &str,
    cmd: u64,
    data_va: u64,
) -> Option<BsdResult<i64>> {
    let vfs = &proc.vfs;
    match cmd {
        FSIOC_FIOSEEKHOLE | FSIOC_FIOSEEKDATA => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let mut raw = [0u8; 8];
            proc.task
                .vm
                .lock()
                .read_user_into(data_va, &mut raw)
                .map_err(Errno::from_kern_return)?;
            let start_off = i64::from_le_bytes(raw);
            let next_off = vfs.eval_fio_seek_hole_data(
                target_path,
                start_off,
                cmd == FSIOC_FIOSEEKHOLE,
            )?;
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &next_off.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        })()),
        APFSIOC_GET_CLONE_INFO => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let st = vfs.stat_path_ex(target_path, false)?;
            let cloned = vfs.is_path_cow_cloned(target_path, st.ino);
            let wire = ApfsCloneInfoWire {
                private_id: st.ino,
                clone_flags: if cloned { APFS_CLONE_INFO_FLAG_CLONED } else { 0 },
            };
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &wire.encode_le())
                .map_err(Errno::from_kern_return)?;
            vfs.fsctl_apfs_vol.clone_info_queries.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        })()),
        APFSIOC_IS_SPARSE => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let st = vfs.stat_path_ex(target_path, false)?;
            let flag = u32::from(vfs.is_path_sparse(target_path, &st));
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &flag.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            vfs.fsctl_apfs_vol.sparse_queries.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        })()),
        APFSIOC_GET_NEAR_LOW_DISK => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let wm = vfs.near_low_disk_watermark_for_path(target_path);
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &wm.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            vfs.fsctl_apfs_vol.near_low_disk_gets.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        })()),
        APFSIOC_SET_NEAR_LOW_DISK => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let mut raw = [0u8; 8];
            proc.task
                .vm
                .lock()
                .read_user_into(data_va, &mut raw)
                .map_err(Errno::from_kern_return)?;
            vfs.set_near_low_disk_watermark_for_path(target_path, u64::from_le_bytes(raw));
            vfs.fsctl_apfs_vol.near_low_disk_sets.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        })()),
        HFSIOC_VOLUME_STATUS => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let status = vfs.evaluate_hfsioc_volume_status_for_path(target_path);
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &status.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            vfs.fsctl_apfs_vol.volume_status_queries.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        })()),
        APFSIOC_GET_DIR_STATS_EXT => Some((|| {
            if data_va == 0 {
                return Err(Errno::Efault);
            }
            let st = vfs.stat_path_ex(target_path, false)?;
            if (st.mode & 0o170000) != 0o040000 {
                return Err(Errno::Enotdir);
            }
            let mut raw = [0u8; APFS_DIR_STATS_EXT_WIRE_SIZE];
            proc.task
                .vm
                .lock()
                .read_user_into(data_va, &mut raw)
                .map_err(Errno::from_kern_return)?;
            let req = ApfsDirStatsExtWire::decode_le(&raw);
            let out = vfs.compute_apfs_dir_stats_ext(target_path, &req)?;
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &out.encode_le())
                .map_err(Errno::from_kern_return)?;
            vfs.fsctl_apfs_vol.dir_stats_queries.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        })()),
        _ => None,
    }
}

pub(super) fn handle_fsctl_or_ffsctl(
    proc: &BsdProcess,
    frame: &SyscallFrame,
    is_fd: bool,
) -> BsdResult<i64> {
    let target_path = if is_fd {
        proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?
    } else {
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(frame.arg0_rdi, 1024)
            .map_err(Errno::from_kern_return)?;
        let cwd = proc.cwd.lock().clone();
        let norm = resolve_cwd_path(&cwd, &raw_path)?;
        let follow = (frame.arg3_r10 as u32 & FSOPT_NOFOLLOW) == 0;
        proc.vfs.resolve_path_with_symlinks(&norm, follow)?
    };
    let _ = proc.vfs.stat_path_ex(&target_path, false)?;

    let cmd = frame.arg1_rsi & 0xFFFF_FFFF;
    let data_va = frame.arg2_rdx;
    let ioc_len = ((cmd >> 16) & 0x1FFF) as usize;
    let base_cmd = cmd & 0xFFFF;

    if let Some(res) = try_handle_p64_fsctl(proc, &target_path, cmd, data_va) {
        return res;
    }

    if cmd == FSIOC_SYNC_VOLUME {
        proc.vfs.flush_mounted_volumes()?;
        return Ok(0);
    }

    if cmd == APFSIOC_GET_DEV_BY_ROLE
        || cmd == APFSIOC_GET_DEV_BY_ROLE_72
        || (base_cmd == APFSIOC_GET_DEV_BY_ROLE_BASECMD && ioc_len >= 16)
    {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let buf_len = ioc_len.clamp(16, 256);
        let raw = proc.task.vm.lock().read_user_bytes(data_va, 4).map_err(Errno::from_kern_return)?;
        let req_role = u16::from_le_bytes([raw[0], raw[1]]);
        let resolved_dev = match req_role {
            APFS_VOL_ROLE_DATA => {
                if let Some((bsd, ..)) = proc.vfs.apfs_data_volume_telemetry() {
                    alloc::format!("/dev/{}", bsd)
                } else if proc.vfs.has_data_volume_firmlinks() {
                    String::from("/dev/disk1s1")
                } else {
                    return Err(Errno::Enoent);
                }
            }
            APFS_VOL_ROLE_SYSTEM => {
                if proc.vfs.mounted_hfsplus_root().is_some() {
                    String::from("/dev/disk0s2")
                } else if proc.vfs.mounted_apfs_root().is_some() {
                    String::from("/dev/disk4s1")
                } else {
                    String::from("/dev/disk0s1")
                }
            }
            _ => return Err(Errno::Enoent),
        };
        let mut out = vec![0u8; buf_len];
        out[0..4].copy_from_slice(&raw);
        let dev_bytes = resolved_dev.as_bytes();
        let copy_n = dev_bytes.len().min(buf_len.saturating_sub(5));
        out[4..4 + copy_n].copy_from_slice(&dev_bytes[..copy_n]);
        proc.task.vm.lock().write_user_bytes(data_va, &out).map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    if cmd == APFSIOC_GET_VOLUME_INFO {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let (_bsd, xid, used, total, _free, _inos, role) =
            proc.vfs.apfs_data_volume_telemetry().ok_or(Errno::Enotsup)?;
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&xid.to_le_bytes());
        out[8..16].copy_from_slice(&used.to_le_bytes());
        out[16..24].copy_from_slice(&total.to_le_bytes());
        out[24..32].copy_from_slice(&(role as u64).to_le_bytes());
        proc.task.vm.lock().write_user_bytes(data_va, &out).map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    if cmd == APFSIOC_GET_PURGEABLE_FILE_FLAGS {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        proc.task.vm.lock().write_user_bytes(data_va, &0u64.to_le_bytes()).map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    if cmd == FSIOC_GET_GRAFT_INFO {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        proc.task.vm.lock().write_user_bytes(data_va, &[0u8; 16]).map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    if cmd == FSIOC_CAS_BSDFLAGS {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc.task.vm.lock().read_user_bytes(data_va, 12).map_err(Errno::from_kern_return)?;
        let expected = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let next = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let _ = proc.vfs.stat_path_ex(&target_path, true)?;
        let cur = proc.vfs.get_path_bsd_flags(&target_path, true);
        if cur == expected {
            proc.vfs.set_path_bsd_flags(&target_path, next, true)?;
        }
        raw[8..12].copy_from_slice(&cur.to_le_bytes());
        proc.task.vm.lock().write_user_bytes(data_va, &raw).map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    if cmd == FSIOC_FD_ONLY_OPEN_ONCE {
        if data_va != 0 {
            proc.task.vm.lock().write_user_bytes(data_va, &1u32.to_le_bytes()).map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }

    if cmd == SPOTLIGHT_IOC_GET_MOUNT_TIME || cmd == SPOTLIGHT_IOC_GET_LAST_MTIME {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let (sec, _) = rxnu_hal::time::wall_clock_unix_us();
        proc.task.vm.lock().write_user_bytes(data_va, &(sec as u32).to_le_bytes()).map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    if cmd == APFSIOC_FIRMLINK_CTL {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        return Ok(0);
    }

    Err(Errno::Enotsup)
}
