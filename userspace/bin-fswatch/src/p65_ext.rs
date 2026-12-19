//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-fswatch`.

use super::*;

pub(super) unsafe fn run_fsevents_and_vnode_selftest(base_path: &[u8]) -> i32 {
    let mut target_c = [0u8; 512];
    let mut renamed_c = [0u8; 512];
    let mut parent_c = [0u8; 512];
    if copy_cstr_with_suffix(&mut target_c, base_path, b"").is_none() {
        bsd_write(2, b"fswatch: path too long\n");
        return 1;
    }
    if copy_cstr_with_suffix(&mut renamed_c, base_path, b".moved").is_none() {
        bsd_write(2, b"fswatch: moved path too long\n");
        return 1;
    }
    let last_slash = base_path.iter().rposition(|&b| b == b'/').unwrap_or(0);
    let parent_slice = if last_slash == 0 {
        &b"/"[..]
    } else {
        &base_path[..last_slash]
    };
    if copy_cstr_with_suffix(&mut parent_c, parent_slice, b"").is_none() {
        return 1;
    }

    let dev_fse = b"/dev/fsevents\0";
    let ctrl_fd = match bsd_syscall6(SYS_OPEN, dev_fse.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: open /dev/fsevents failed\n");
            return 1;
        }
    };
    let mask = [FSE_REPORT; FSE_MAX_EVENTS];
    let mut clone_fd: i32 = -1;
    let clone_args = FsEventCloneArgs {
        event_list: mask.as_ptr(),
        num_events: FSE_MAX_EVENTS as i32,
        event_queue_depth: 128,
        fd: &mut clone_fd,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        ctrl_fd as u64,
        FSEVENTS_CLONE,
        (&clone_args as *const FsEventCloneArgs) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || clone_fd < 0
    {
        bsd_write(2, b"fswatch: ioctl FSEVENTS_CLONE failed\n");
        return 1;
    }
    let _ = bsd_syscall6(SYS_CLOSE, ctrl_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_FCNTL, clone_fd as u64, F_SETFL, O_NONBLOCK, 0, 0, 0);

    let kq_fd = match bsd_syscall6(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: kqueue failed\n");
            return 1;
        }
    };
    let dir_fd = match bsd_syscall6(SYS_OPEN, parent_c.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: open parent dir failed\n");
            return 1;
        }
    };
    let file_fd = match bsd_syscall6(
        SYS_OPEN,
        target_c.as_ptr() as u64,
        O_RDWR | O_CREAT | O_TRUNC,
        0o644,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: create target failed\n");
            return 1;
        }
    };

    let watch_mask = NOTE_DELETE
        | NOTE_WRITE
        | NOTE_EXTEND
        | NOTE_ATTRIB
        | NOTE_LINK
        | NOTE_RENAME
        | NOTE_REVOKE
        | NOTE_FUNLOCK;
    let mut ch_buf = [0u8; 64];
    let mut ch0 = [0u8; 32];
    let mut ch1 = [0u8; 32];
    encode_kevent32(
        &mut ch0,
        file_fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_CLEAR,
        watch_mask,
        0,
        1,
    );
    encode_kevent32(
        &mut ch1,
        dir_fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_CLEAR,
        NOTE_WRITE | NOTE_LINK,
        0,
        2,
    );
    ch_buf[0..32].copy_from_slice(&ch0);
    ch_buf[32..64].copy_from_slice(&ch1);

    let zero_ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if bsd_syscall6(
        SYS_KEVENT,
        kq_fd as u64,
        ch_buf.as_ptr() as u64,
        2,
        0,
        0,
        (&zero_ts as *const Timespec) as u64,
    )
    .is_err()
    {
        bsd_write(2, b"fswatch: register EVFILT_VNODE failed\n");
        return 1;
    }

    let payload = b"RXNU_M52_EVFILT_VNODE_AND_FSEVENTS_OK\n";
    let _ = bsd_syscall6(
        SYS_WRITE,
        file_fd as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CHMOD, target_c.as_ptr() as u64, 0o640, 0, 0, 0, 0);
    let xattr_name = b"com.rxnu.m52\0";
    let xattr_val = b"FSEVENTS_XATTR_OK";
    let _ = bsd_syscall6(
        SYS_SETXATTR,
        target_c.as_ptr() as u64,
        xattr_name.as_ptr() as u64,
        xattr_val.as_ptr() as u64,
        xattr_val.len() as u64,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_FLOCK, file_fd as u64, LOCK_EX, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_FLOCK, file_fd as u64, LOCK_UN, 0, 0, 0, 0);
    let _ = bsd_syscall6(
        SYS_RENAME,
        target_c.as_ptr() as u64,
        renamed_c.as_ptr() as u64,
        0,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_UNLINK, renamed_c.as_ptr() as u64, 0, 0, 0, 0, 0);

    let mut ev_buf = [0u8; 128];
    let nev = match bsd_syscall6(
        SYS_KEVENT,
        kq_fd as u64,
        0,
        0,
        ev_buf.as_mut_ptr() as u64,
        4,
        (&zero_ts as *const Timespec) as u64,
    ) {
        Ok(n) => n as usize,
        Err(_) => 0,
    };

    let mut file_fflags = 0u32;
    let mut dir_fflags = 0u32;
    let mut idx = 0usize;
    while idx < nev {
        let (ident, filt, ff) = decode_kevent32(&ev_buf[idx * 32..(idx + 1) * 32]);
        if filt == EVFILT_VNODE {
            if ident == (file_fd as u64) {
                file_fflags |= ff;
            } else if ident == (dir_fd as u64) {
                dir_fflags |= ff;
            }
        }
        idx += 1;
    }

    let mut fse_wire = [0u8; 4096];
    let mut total_pkts = 0usize;
    while let Ok(n) = bsd_syscall6(
        SYS_READ,
        clone_fd as u64,
        fse_wire.as_mut_ptr() as u64,
        fse_wire.len() as u64,
        0,
        0,
        0,
    ) {
        let nb = n as usize;
        if nb == 0 {
            break;
        }
        match count_kfs_event_packets(&fse_wire[..nb]) {
            Some(c) => total_pkts += c,
            None => {
                bsd_write(2, b"fswatch: malformed kfs_event TLV stream\n");
                return 1;
            }
        }
    }

    let mut cur_id: u64 = 0;
    let _ = bsd_syscall6(
        SYS_IOCTL,
        clone_fd as u64,
        FSEVENTS_GET_CURRENT_ID,
        (&mut cur_id as *mut u64) as u64,
        0,
        0,
        0,
    );

    let _ = bsd_syscall6(SYS_CLOSE, file_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, dir_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, kq_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, clone_fd as u64, 0, 0, 0, 0, 0);

    let required_file_notes =
        NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_FUNLOCK | NOTE_RENAME | NOTE_DELETE;
    let ok = (file_fflags & required_file_notes) == required_file_notes
        && (dir_fflags & NOTE_WRITE) != 0
        && total_pkts >= 6
        && cur_id >= 6;

    bsd_write(1, b"fswatch: vnode_fflags=");
    write_u32_hex(1, file_fflags);
    bsd_write(1, b" dir_fflags=");
    write_u32_hex(1, dir_fflags);
    bsd_write(1, b" fsevents_packets=");
    write_u64_dec(1, total_pkts as u64);
    bsd_write(1, b" current_id=");
    write_u64_dec(1, cur_id);
    if ok {
        bsd_write(1, b" status=OK\n");
        0
    } else {
        bsd_write(1, b" status=FAIL\n");
        1
    }
}
