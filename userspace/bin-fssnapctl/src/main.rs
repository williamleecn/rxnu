#![no_std]
#![no_main]

//! `/usr/bin/fssnapctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M107 (`v20.2.0`) Generic VFS Point-in-Time Snapshots (`#518 fs_snapshot`),
//! `#223 exchangedata`, `#225 searchfs`, `#227 copyfile`, & `sysctl kern.vfs_snapshot_summary` (`[1, 188]`):
//! 1. Creates `/tmp/m107_snapdir`, writes `/tmp/m107_snapdir/alpha.txt` (`"SNAP_V1"`), opens `dirfd`,
//!    and creates `"snap_base"` via `#518 fs_snapshot(SNAPSHOT_OP_CREATE, dirfd, "snap_base", 0, 0, 0)`.
//! 2. Mutates `alpha.txt` to `"MUTATED"`, reverts via `SNAPSHOT_OP_REVERT`, verifies `"SNAP_V1"`,
//!    and deletes `"snap_base"` via `SNAPSHOT_OP_DELETE`.
//! 3. Copies `alpha.txt` to `beta.txt` via `#227 copyfile(..., COPYFILE_ALL)`, writes `"SWAP_B"` to
//!    `beta.txt`, and calls `#223 exchangedata("alpha.txt", "beta.txt", 0)` verifying atomic swap.
//! 4. Searches `/tmp/m107_snapdir` for `"beta"` via `#225 searchfs` verifying `match_cnt == 1`.
//! 5. Cleans up `/tmp/m107_snapdir`, queries `sysctl [1, 188]`, prints verification line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_MKDIR: u32 = 136;
const SYS_RMDIR: u32 = 137;
const SYS_SYSCTL: u32 = 202;
const SYS_EXCHANGEDATA: u32 = 223;
const SYS_SEARCHFS: u32 = 225;
const SYS_COPYFILE: u32 = 227;
const SYS_FS_SNAPSHOT: u32 = 518;

const O_RDONLY: u64 = 0x0000;
const O_RDWR: u64 = 0x0002;
const O_CREAT: u64 = 0x0200;
const O_TRUNC: u64 = 0x0400;
const O_DIRECTORY: u64 = 0x0010_0000;

const SNAPSHOT_OP_CREATE: u64 = 0x01;
const SNAPSHOT_OP_DELETE: u64 = 0x02;
const SNAPSHOT_OP_REVERT: u64 = 0x05;
const COPYFILE_ALL: u64 = 0x0F;
const SEARCHFS_MATCH_WIRE_LEN: usize = 64;
const KERN_VFS_SNAPSHOT_SUMMARY_OID: i32 = 188;

const SNAP_DIR_CS: &[u8] = b"/tmp/m107_snapdir\0";
const ALPHA_PATH_CS: &[u8] = b"/tmp/m107_snapdir/alpha.txt\0";
const BETA_PATH_CS: &[u8] = b"/tmp/m107_snapdir/beta.txt\0";
const SNAP_NAME_CS: &[u8] = b"snap_base\0";
const NEEDLE_BETA: &[u8] = b"beta";

const PAYLOAD_SNAP_V1: &[u8] = b"SNAP_V1";
const PAYLOAD_MUTATED: &[u8] = b"MUTATED";
const PAYLOAD_SWAP_B: &[u8] = b"SWAP_B";

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fssnapctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok((rax, rdx))
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

unsafe fn write_file_trunc(path_cs: &[u8], payload: &[u8]) -> bool {
    let Ok((fd, _)) = bsd_syscall6(
        SYS_OPEN,
        path_cs.as_ptr() as u64,
        O_CREAT | O_TRUNC | O_RDWR,
        0o644,
        0,
        0,
        0,
    ) else {
        return false;
    };
    let ok = matches!(
        bsd_syscall6(
            SYS_WRITE,
            fd,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        ),
        Ok((n, _)) if n == payload.len() as u64
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    ok
}

unsafe fn verify_file_exact(path_cs: &[u8], expected: &[u8]) -> bool {
    let Ok((fd, _)) = bsd_syscall6(SYS_OPEN, path_cs.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let rd = bsd_syscall6(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    matches!(rd, Ok((n, _)) if (n as usize) == expected.len() && &buf[..expected.len()] == expected)
}

fn cleanup_snapdir() {
    unsafe {
        let _ = bsd_syscall6(SYS_UNLINK, ALPHA_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_UNLINK, BETA_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_RMDIR, SNAP_DIR_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
    }
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn fssnapctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    cleanup_snapdir();

    // 1. Create `/tmp/m107_snapdir`, stage `alpha.txt` ("SNAP_V1"), open `dirfd`, & `SNAPSHOT_OP_CREATE`
    if bsd_syscall6(SYS_MKDIR, SNAP_DIR_CS.as_ptr() as u64, 0o755, 0, 0, 0, 0).is_err() {
        write_all(2, b"fssnapctl: mkdir /tmp/m107_snapdir failed\n");
        return 1;
    }
    if !write_file_trunc(ALPHA_PATH_CS, PAYLOAD_SNAP_V1) {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: write initial alpha.txt failed\n");
        return 2;
    }

    let Ok((dirfd, _)) = bsd_syscall6(
        SYS_OPEN,
        SNAP_DIR_CS.as_ptr() as u64,
        O_RDONLY | O_DIRECTORY,
        0,
        0,
        0,
        0,
    ) else {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: open dirfd /tmp/m107_snapdir failed\n");
        return 3;
    };

    if !matches!(
        bsd_syscall6(
            SYS_FS_SNAPSHOT,
            SNAPSHOT_OP_CREATE,
            dirfd,
            SNAP_NAME_CS.as_ptr() as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, dirfd, 0, 0, 0, 0, 0);
        cleanup_snapdir();
        write_all(2, b"fssnapctl: #518 fs_snapshot CREATE failed\n");
        return 4;
    }

    // 2. Overwrite `alpha.txt` with "MUTATED", revert via `SNAPSHOT_OP_REVERT`, verify "SNAP_V1", then `SNAPSHOT_OP_DELETE`
    if !write_file_trunc(ALPHA_PATH_CS, PAYLOAD_MUTATED) {
        let _ = bsd_syscall6(
            SYS_FS_SNAPSHOT,
            SNAPSHOT_OP_DELETE,
            dirfd,
            SNAP_NAME_CS.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, dirfd, 0, 0, 0, 0, 0);
        cleanup_snapdir();
        write_all(2, b"fssnapctl: mutate alpha.txt failed\n");
        return 5;
    }

    if !matches!(
        bsd_syscall6(
            SYS_FS_SNAPSHOT,
            SNAPSHOT_OP_REVERT,
            dirfd,
            SNAP_NAME_CS.as_ptr() as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(
            SYS_FS_SNAPSHOT,
            SNAPSHOT_OP_DELETE,
            dirfd,
            SNAP_NAME_CS.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, dirfd, 0, 0, 0, 0, 0);
        cleanup_snapdir();
        write_all(2, b"fssnapctl: #518 fs_snapshot REVERT failed\n");
        return 6;
    }

    let reverted_ok = verify_file_exact(ALPHA_PATH_CS, PAYLOAD_SNAP_V1);
    let deleted_ok = matches!(
        bsd_syscall6(
            SYS_FS_SNAPSHOT,
            SNAPSHOT_OP_DELETE,
            dirfd,
            SNAP_NAME_CS.as_ptr() as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    );
    let _ = bsd_syscall6(SYS_CLOSE, dirfd, 0, 0, 0, 0, 0);

    if !reverted_ok || !deleted_ok {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: snapshot revert verification or delete failed\n");
        return 7;
    }

    // 3. `#227 copyfile("alpha.txt", "beta.txt", 0, COPYFILE_ALL)` + `#223 exchangedata`
    if !matches!(
        bsd_syscall6(
            SYS_COPYFILE,
            ALPHA_PATH_CS.as_ptr() as u64,
            BETA_PATH_CS.as_ptr() as u64,
            0,
            COPYFILE_ALL,
            0,
            0,
        ),
        Ok((0, _))
    ) || !verify_file_exact(BETA_PATH_CS, PAYLOAD_SNAP_V1)
    {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: #227 copyfile failed\n");
        return 8;
    }

    if !write_file_trunc(BETA_PATH_CS, PAYLOAD_SWAP_B) {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: write SWAP_B to beta.txt failed\n");
        return 9;
    }

    if !matches!(
        bsd_syscall6(
            SYS_EXCHANGEDATA,
            ALPHA_PATH_CS.as_ptr() as u64,
            BETA_PATH_CS.as_ptr() as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) || !verify_file_exact(ALPHA_PATH_CS, PAYLOAD_SWAP_B)
        || !verify_file_exact(BETA_PATH_CS, PAYLOAD_SNAP_V1)
    {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: #223 exchangedata verification failed\n");
        return 10;
    }

    // 4. `#225 searchfs("/tmp/m107_snapdir", "beta", 4, &mut match_buf, 4, &mut match_cnt)`
    let mut match_buf = [0u8; 4 * SEARCHFS_MATCH_WIRE_LEN];
    let mut match_cnt: u32 = 0;
    if !matches!(
        bsd_syscall6(
            SYS_SEARCHFS,
            SNAP_DIR_CS.as_ptr() as u64,
            NEEDLE_BETA.as_ptr() as u64,
            NEEDLE_BETA.len() as u64,
            match_buf.as_mut_ptr() as u64,
            4,
            (&mut match_cnt as *mut u32) as u64,
        ),
        Ok((0, _))
    ) || match_cnt != 1
    {
        cleanup_snapdir();
        write_all(2, b"fssnapctl: #225 searchfs match_cnt != 1\n");
        return 11;
    }

    // 5. Cleanup `/tmp/m107_snapdir` & query `sysctl [1, 188]` (`kern.vfs_snapshot_summary`)
    cleanup_snapdir();

    let mib: [i32; 2] = [1, KERN_VFS_SNAPSHOT_SUMMARY_OID];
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
        write_all(2, b"fssnapctl: sysctl [1, 188] failed\n");
        return 12;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"create_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"revert_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"delete_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"exchange_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"searchfs_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"copyfile_ops=").unwrap_or(0) < 1
    {
        write_all(2, b"fssnapctl: unexpected vfs_snapshot_summary telemetry\n");
        return 13;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"fssnapctl: snap_revert=OK exchangedata=OK copyfile=OK searchfs=1 ",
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
