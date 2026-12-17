#![forbid(unsafe_code)]

//! Stage M48 (`v8.3.0`) & Phase LIII (`M261`, `v52.0.0`) — Darwin `fsctl` (`#242`) & `ffsctl` (`#245`)
//! Evaluator (`APFSIOC_GET_DEV_BY_ROLE`, `APFSIOC_GET_VOLUME_INFO`, `FSIOC_SYNC_VOLUME`,
//! `APFSIOC_GET_PURGEABLE_FILE_FLAGS`, `FSIOC_GET_GRAFT_INFO`, `FSIOC_CAS_BSDFLAGS`,
//! `SPOTLIGHT_IOC_GET_MOUNT_TIME`).

use super::fsctl_consts::*;
use super::*;
use rxnu_apfs::{APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};

pub(super) fn handle_fsctl_or_ffsctl(
    proc: &BsdProcess,
    frame: &SyscallFrame,
    is_fd: bool,
) -> BsdResult<i64> {
    let target_path = if is_fd {
        let fd = frame.arg0_rdi as i32;
        proc.fds.lock().get_fd_path(fd)?
    } else {
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(frame.arg0_rdi, 1024)
            .map_err(Errno::from_kern_return)?;
        let cwd = proc.cwd.lock().clone();
        let norm = resolve_cwd_path(&cwd, &raw_path)?;
        let follow = (frame.arg3_r10 as u32 & 0x1) == 0; // FSOPT_NOFOLLOW = 0x1
        proc.vfs.resolve_path_with_symlinks(&norm, follow)?
    };
    let _ = proc.vfs.stat_path_ex(&target_path, false)?;

    let cmd = frame.arg1_rsi & 0xFFFF_FFFF;
    let data_va = frame.arg2_rdx;
    let ioc_len = ((cmd >> 16) & 0x1FFF) as usize;
    let base_cmd = cmd & 0xFFFF;

    // 1. `FSIOC_SYNC_VOLUME` (`_IOW('A', 1, uint32_t)`)
    if cmd == FSIOC_SYNC_VOLUME {
        proc.vfs.flush_mounted_volumes()?;
        return Ok(0);
    }

    // 2. `APFSIOC_GET_DEV_BY_ROLE` (`_IOWR('J', 69, apfs_dev_by_role_t)`)
    if cmd == APFSIOC_GET_DEV_BY_ROLE
        || cmd == APFSIOC_GET_DEV_BY_ROLE_72
        || (base_cmd == APFSIOC_GET_DEV_BY_ROLE_BASECMD && ioc_len >= 16)
    {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let buf_len = ioc_len.clamp(16, 256);
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(data_va, 4)
            .map_err(Errno::from_kern_return)?;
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
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &out)
            .map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    // 3. `APFSIOC_GET_VOLUME_INFO` (`_IOR('J', 70, [u64; 4])`)
    if cmd == APFSIOC_GET_VOLUME_INFO {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let (_bsd, xid, used, total, _free, _inos, role) = proc
            .vfs
            .apfs_data_volume_telemetry()
            .ok_or(Errno::Enotsup)?;
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&xid.to_le_bytes());
        out[8..16].copy_from_slice(&used.to_le_bytes());
        out[16..24].copy_from_slice(&total.to_le_bytes());
        out[24..32].copy_from_slice(&(role as u64).to_le_bytes());
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &out)
            .map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    // 4. `APFSIOC_GET_PURGEABLE_FILE_FLAGS` (`0x4008_4A47`)
    if cmd == APFSIOC_GET_PURGEABLE_FILE_FLAGS {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &0u64.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    // 5. `FSIOC_GET_GRAFT_INFO` (`0xC010_4A66`)
    if cmd == FSIOC_GET_GRAFT_INFO {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &[0u8; 16])
            .map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    // 6. `FSIOC_CAS_BSDFLAGS` (`0xC00C_4114`)
    if cmd == FSIOC_CAS_BSDFLAGS {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let mut raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(data_va, 12)
            .map_err(Errno::from_kern_return)?;
        let expected = [raw[0], raw[1], raw[2], raw[3]];
        raw[8..12].copy_from_slice(&expected);
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &raw)
            .map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    // 7. `FSIOC_FD_ONLY_OPEN_ONCE` (`0xC004_4115`)
    if cmd == FSIOC_FD_ONLY_OPEN_ONCE {
        if data_va != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(data_va, &1u32.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }

    // 8. `SPOTLIGHT_IOC_GET_MOUNT_TIME` / `SPOTLIGHT_IOC_GET_LAST_MTIME`
    if cmd == SPOTLIGHT_IOC_GET_MOUNT_TIME || cmd == SPOTLIGHT_IOC_GET_LAST_MTIME {
        if data_va == 0 {
            return Err(Errno::Efault);
        }
        let (sec, _) = rxnu_hal::time::wall_clock_unix_us();
        proc.task
            .vm
            .lock()
            .write_user_bytes(data_va, &(sec as u32).to_le_bytes())
            .map_err(Errno::from_kern_return)?;
        return Ok(0);
    }

    // 9. `APFSIOC_FIRMLINK_CTL` (`0xC408_4A3C`)
    if cmd == APFSIOC_FIRMLINK_CTL {
        return Ok(0);
    }

    Err(Errno::Enotsup)
}
