#![no_std]
#![no_main]

//! `/usr/bin/quotactl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility for Stage M112 (`v21.2.0`):
//! 1. Enables user quota via `#165 quotactl("/", QCMD(Q_QUOTAON, USRQUOTA), 0, 0)`, configures a
//!    64-byte `DqBlk64Wire` for UID `501` (`bhardlimit = 1_048_576`) via `Q_SETQUOTA`, reads it back
//!    via `Q_GETQUOTA` verifying `bhardlimit == 1_048_576`, and disables via `Q_QUOTAOFF`.
//! 2. Creates `/tmp/m112_whiteout.txt` (`"WHITEOUT_RECOVER_OK"`), calls `#226 delete`, verifies
//!    `open` fails with `ENOENT`, calls `#205 undelete`, and verifies `"WHITEOUT_RECOVER_OK"`.
//! 3. Opens `"/tmp"` and calls `#196 getdirentries(dirfd, &mut buf, 512, &mut base)` verifying `> 0`,
//!    then unlinks `/tmp/m112_whiteout.txt`.
//! 4. Queries `sysctl [1, 193]` (`kern.vfs_quota_summary`) and prints:
//!    `quotactl_lite: dqblk_rw=OK undelete=OK direntries=OK <summary> status=OK\n`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn quotactl_lite_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    cleanup_whiteout_file();

    // 1. Exercise `#165 quotactl` (`Q_QUOTAON` -> `Q_SETQUOTA` -> `Q_GETQUOTA` -> `Q_QUOTAOFF`)
    if !matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_QUOTAON, USRQUOTA),
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"quotactl_lite: #165 quotactl Q_QUOTAON failed\n");
        return 1;
    }

    let mut dq_in = [0u8; DQBLK64_WIRE_LEN];
    dq_in[0..8].copy_from_slice(&TARGET_BHARDLIMIT.to_le_bytes());
    dq_in[8..16].copy_from_slice(&(TARGET_BHARDLIMIT / 2).to_le_bytes());
    dq_in[24..28].copy_from_slice(&1024u32.to_le_bytes());
    dq_in[28..32].copy_from_slice(&512u32.to_le_bytes());
    dq_in[44..48].copy_from_slice(&(TARGET_QUOTA_UID as u32).to_le_bytes());

    if !matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_SETQUOTA, USRQUOTA),
            TARGET_QUOTA_UID,
            dq_in.as_ptr() as u64,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_QUOTAOFF, USRQUOTA),
            0,
            0,
            0,
            0,
        );
        write_all(2, b"quotactl_lite: #165 quotactl Q_SETQUOTA failed\n");
        return 2;
    }

    let mut dq_out = [0u8; DQBLK64_WIRE_LEN];
    let get_ok = matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_GETQUOTA, USRQUOTA),
            TARGET_QUOTA_UID,
            dq_out.as_mut_ptr() as u64,
            0,
            0,
        ),
        Ok((0, _))
    );
    let readback_bhard = u64::from_le_bytes([
        dq_out[0], dq_out[1], dq_out[2], dq_out[3], dq_out[4], dq_out[5], dq_out[6], dq_out[7],
    ]);

    let off_ok = matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_QUOTAOFF, USRQUOTA),
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    );

    if !get_ok || readback_bhard != TARGET_BHARDLIMIT || !off_ok {
        write_all(2, b"quotactl_lite: #165 quotactl dqblk verification failed\n");
        return 3;
    }

    // 2. Create `/tmp/m112_whiteout.txt`, `#226 delete`, verify `ENOENT`, `#205 undelete`, verify payload
    if !write_file_trunc(WHITEOUT_PATH_CS, WHITEOUT_PAYLOAD) {
        write_all(2, b"quotactl_lite: stage /tmp/m112_whiteout.txt failed\n");
        return 4;
    }

    if !matches!(
        bsd_syscall6(SYS_DELETE, WHITEOUT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        cleanup_whiteout_file();
        write_all(2, b"quotactl_lite: #226 delete failed\n");
        return 5;
    }

    match bsd_syscall6(SYS_OPEN, WHITEOUT_PATH_CS.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
        Err(ENOENT_CODE) => {}
        Ok((fd, _)) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            cleanup_whiteout_file();
            write_all(2, b"quotactl_lite: deleted file unexpectedly still visible\n");
            return 6;
        }
        Err(_) => {
            cleanup_whiteout_file();
            write_all(2, b"quotactl_lite: open after delete did not return ENOENT\n");
            return 7;
        }
    }

    if !matches!(
        bsd_syscall6(SYS_UNDELETE, WHITEOUT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) || !verify_file_exact(WHITEOUT_PATH_CS, WHITEOUT_PAYLOAD)
    {
        cleanup_whiteout_file();
        write_all(2, b"quotactl_lite: #205 undelete recovery verification failed\n");
        return 8;
    }

    // 3. Open `"/tmp"` while recovered file is present & verify `#196 getdirentries` returns `> 0`, then unlink
    let Ok((dirfd, _)) = bsd_syscall6(
        SYS_OPEN,
        TMP_DIR_CS.as_ptr() as u64,
        O_RDONLY | O_DIRECTORY,
        0,
        0,
        0,
        0,
    ) else {
        cleanup_whiteout_file();
        write_all(2, b"quotactl_lite: open /tmp dirfd failed\n");
        return 9;
    };

    let mut dir_buf = [0u8; 512];
    let mut base: u64 = 0;
    let dirent_res = bsd_syscall6(
        SYS_GETDIRENTRIES,
        dirfd,
        dir_buf.as_mut_ptr() as u64,
        dir_buf.len() as u64,
        (&mut base as *mut u64) as u64,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, dirfd, 0, 0, 0, 0, 0);
    cleanup_whiteout_file();

    if !matches!(dirent_res, Ok((n, _)) if (n as i64) > 0) {
        write_all(2, b"quotactl_lite: #196 getdirentries returned <= 0\n");
        return 10;
    }

    // 4. Query `sysctl [1, 193]` (`kern.vfs_quota_summary`)
    let mib: [i32; 2] = [1, KERN_VFS_QUOTA_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"quotactl_lite: sysctl [1, 193] failed\n");
        return 11;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"quotactl_calls=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"direntries_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"whiteouts=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"undeletes=").unwrap_or(0) < 1
    {
        write_all(2, b"quotactl_lite: unexpected vfs_quota_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"quotactl_lite: dqblk_rw=OK undelete=OK direntries=OK ",
    );
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
