#![no_std]
#![no_main]

//! `/usr/bin/graftpgoctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M95 (`v18.0.0` GA) macOS 15 Sequoia `#549 graftdmg` / `#555 ungraftdmg`
//! Cryptex/Image Overlay Graft Mounts, `#553 mkfifoat` / `#554 mknodat` Relative Special-Node
//! Creation, `#493 grab_pgo_data` Binary LLVM PGO Profile Exporter, & `sysctl [1, 176]`:
//! 1. Creates `/tmp/m95_mnt` (`mkdir`) and `/tmp/m95_cryptex.dmg` (`open O_CREAT|O_RDWR`), mounts
//!    via `#549 graftdmg(dmg_fd, "/tmp/m95_mnt", 1, 0)`, verifies `/tmp/m95_mnt/.graft_manifest`
//!    exists, and detaches via `#555 ungraftdmg("/tmp/m95_mnt", 0)`.
//! 2. Creates `/tmp/m95_pipe.fifo` via `#553 mkfifoat(-2, ...)` and `/tmp/m95_chr0` via
//!    `#554 mknodat(-2, ..., 0o020600, 0x0101)`.
//! 3. Exports 64-byte LLVM raw PGO snapshot via `#493 grab_pgo_data(0, 0, pgo_buf, 64)` verifying
//!    return `== 64` and `u64` magic `== 0xFF6C_7072_6F66_7281`.
//! 4. Queries `sysctl [1, 176]` (`kern.graft_pgo_summary`), prints status line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_ACCESS: u32 = 33;
const SYS_MKDIR: u32 = 136;
const SYS_SYSCTL: u32 = 202;
const SYS_GRAB_PGO_DATA: u32 = 493;
const SYS_GRAFTDMG: u32 = 549;
const SYS_MKFIFOAT: u32 = 553;
const SYS_MKNODAT: u32 = 554;
const SYS_UNGRAFTDMG: u32 = 555;

const O_RDWR: u64 = 0x0002;
const O_CREAT: u64 = 0x0200;
const F_OK: u64 = 0;
const EEXIST: u64 = 17;

const AT_FDCWD_DARWIN_ARG: u64 = (-2i64) as u64;
const GRAFTDMG_TYPE_CRYPTEX_PAYLOAD: u64 = 1;
const FIFO_DEFAULT_MODE: u64 = 0o644;
const CHR_NODE_MODE: u64 = 0o020600;
const CHR_NODE_DEV: u64 = 0x0101;

const PGO_EXPORT_WIRE_LEN: usize = 64;
const LLVM_INSTR_PROF_RAW_MAGIC_64: u64 = 0xFF6C_7072_6F66_7281;
const KERN_GRAFT_PGO_SUMMARY_OID: i32 = 176;

const MNT_DIR_CS: &[u8] = b"/tmp/m95_mnt\0";
const MANIFEST_CS: &[u8] = b"/tmp/m95_mnt/.graft_manifest\0";
const DMG_PATH_CS: &[u8] = b"/tmp/m95_cryptex.dmg\0";
const FIFO_PATH_CS: &[u8] = b"/tmp/m95_pipe.fifo\0";
const CHR_PATH_CS: &[u8] = b"/tmp/m95_chr0\0";

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call graftpgoctl_entry",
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
pub unsafe extern "C" fn graftpgoctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create `/tmp/m95_mnt` and `/tmp/m95_cryptex.dmg`, exercise `#549 graftdmg` & `#555 ungraftdmg`
    match bsd_syscall6(SYS_MKDIR, MNT_DIR_CS.as_ptr() as u64, 0o755, 0, 0, 0, 0) {
        Ok(_) | Err(EEXIST) => {}
        Err(_) => {
            write_all(2, b"graftpgoctl: mkdir /tmp/m95_mnt failed\n");
            return 1;
        }
    }

    let Ok((dmg_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        DMG_PATH_CS.as_ptr() as u64,
        O_CREAT | O_RDWR,
        0o644,
        0,
        0,
        0,
    ) else {
        write_all(2, b"graftpgoctl: open /tmp/m95_cryptex.dmg failed\n");
        return 2;
    };

    if !matches!(
        bsd_syscall6(
            SYS_GRAFTDMG,
            dmg_fd,
            MNT_DIR_CS.as_ptr() as u64,
            GRAFTDMG_TYPE_CRYPTEX_PAYLOAD,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, dmg_fd, 0, 0, 0, 0, 0);
        write_all(2, b"graftpgoctl: #549 graftdmg failed\n");
        return 3;
    }

    if bsd_syscall6(SYS_ACCESS, MANIFEST_CS.as_ptr() as u64, F_OK, 0, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, dmg_fd, 0, 0, 0, 0, 0);
        write_all(2, b"graftpgoctl: .graft_manifest missing after graftdmg\n");
        return 4;
    }

    if !matches!(
        bsd_syscall6(SYS_UNGRAFTDMG, MNT_DIR_CS.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, dmg_fd, 0, 0, 0, 0, 0);
        write_all(2, b"graftpgoctl: #555 ungraftdmg failed\n");
        return 5;
    }
    let _ = bsd_syscall6(SYS_CLOSE, dmg_fd, 0, 0, 0, 0, 0);

    // 2. `#553 mkfifoat(-2, "/tmp/m95_pipe.fifo", 0o644)` & `#554 mknodat(-2, "/tmp/m95_chr0", 0o020600, 0x0101)`
    if !matches!(
        bsd_syscall6(
            SYS_MKFIFOAT,
            AT_FDCWD_DARWIN_ARG,
            FIFO_PATH_CS.as_ptr() as u64,
            FIFO_DEFAULT_MODE,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"graftpgoctl: #553 mkfifoat failed\n");
        return 6;
    }

    if !matches!(
        bsd_syscall6(
            SYS_MKNODAT,
            AT_FDCWD_DARWIN_ARG,
            CHR_PATH_CS.as_ptr() as u64,
            CHR_NODE_MODE,
            CHR_NODE_DEV,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"graftpgoctl: #554 mknodat failed\n");
        return 7;
    }

    // 3. `#493 grab_pgo_data(0, 0, pgo_buf, 64)` -> return 64 & LLVM raw PGO magic 0xFF6C_7072_6F66_7281
    let mut pgo_buf = [0u8; PGO_EXPORT_WIRE_LEN];
    let Ok((pgo_ret, _)) = bsd_syscall6(
        SYS_GRAB_PGO_DATA,
        0,
        0,
        pgo_buf.as_mut_ptr() as u64,
        PGO_EXPORT_WIRE_LEN as u64,
        0,
        0,
    ) else {
        write_all(2, b"graftpgoctl: #493 grab_pgo_data failed\n");
        return 8;
    };
    if pgo_ret != PGO_EXPORT_WIRE_LEN as u64 {
        write_all(2, b"graftpgoctl: grab_pgo_data unexpected byte count\n");
        return 9;
    }
    let pgo_magic = u64::from_le_bytes([
        pgo_buf[0], pgo_buf[1], pgo_buf[2], pgo_buf[3], pgo_buf[4], pgo_buf[5], pgo_buf[6],
        pgo_buf[7],
    ]);
    if pgo_magic != LLVM_INSTR_PROF_RAW_MAGIC_64 {
        write_all(2, b"graftpgoctl: invalid LLVM raw PGO magic\n");
        return 10;
    }

    // 4. Query `sysctl [1, 176]` (`kern.graft_pgo_summary`) and emit verification status
    let mib: [i32; 2] = [1, KERN_GRAFT_PGO_SUMMARY_OID];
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
        write_all(2, b"graftpgoctl: sysctl [1, 176] failed\n");
        return 11;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"graft_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ungraft_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fifos=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"special_nodes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pgo_exports=").unwrap_or(0) < 1
    {
        write_all(2, b"graftpgoctl: unexpected graft_pgo_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"graftpgoctl: graft_cycle=OK mkfifoat=OK pgo_magic=0xff6c70726f667281 ",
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
