#![no_std]
#![no_main]

//! `/usr/bin/stackshotctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M88 (`v16.3.0`) Darwin `#491 stack_snapshot_with_config` & `#492 microstackshot`:
//! 1. `#491 stack_snapshot_with_config(1, &cfg, 32)` (`target_pid = -1`, `STACKSHOT_FLAG_KCDATA_FORMAT`,
//!    `4096`-byte buffer) verifying `0` return, `written_size >= 128`, first `u32 == 0x59A2_5807`
//!    (`KCDATA_BUFFER_BEGIN_STACKSHOT`), and last item `u32 == 0xF191_58ED` (`KCDATA_TYPE_BUFFER_END`).
//! 2. `#491 stack_snapshot_with_config` with nonexistent `target_pid = 999999` -> `ESRCH (3)`.
//! 3. `#492 microstackshot(pmu_buf, 128, 0)` verifying return `>= 32` and `magic == 0x5553_5348`.
//! 4. `sysctl` `[1, 169]` (`kern.stackshot_summary`) telemetry verification.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_STACK_SNAPSHOT_WITH_CONFIG: u32 = 491;
const SYS_MICROSTACKSHOT: u32 = 492;

const ESRCH: u64 = 3;

const STACKSHOT_CONFIG_VERSION: u64 = 1;
const STACKSHOT_CONFIG_WIRE_LEN: usize = 32;
const STACKSHOT_FLAG_KCDATA_FORMAT: u32 = 0x01;

const KCDATA_ITEM_HEADER_LEN: usize = 16;
const KCDATA_BUFFER_BEGIN_STACKSHOT: u32 = 0x59A2_5807;
const KCDATA_TYPE_TASK_SNAPSHOT: u32 = 0x0902;
const KCDATA_TYPE_THREAD_SNAPSHOT: u32 = 0x0903;
const KCDATA_TYPE_BUFFER_END: u32 = 0xF191_58ED;

const MICROSTACKSHOT_MAGIC: u32 = 0x5553_5348;
const MICROSTACKSHOT_RECORD_LEN: usize = 32;

const KERN_STACKSHOT_SUMMARY_OID: i32 = 169;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call stackshotctl_entry",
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

fn append_hex_u32(buf: &mut [u8], pos: &mut usize, val: u32) {
    append_bytes(buf, pos, b"0x");
    let mut digits = [0u8; 8];
    let mut i = 0usize;
    while i < 8 {
        let shift = (7 - i) * 4;
        let nib = ((val >> shift) & 0xF) as u8;
        digits[i] = if nib < 10 {
            b'0' + nib
        } else {
            b'a' + (nib - 10)
        };
        i += 1;
    }
    append_bytes(buf, pos, &digits);
}

fn append_dec_u64(buf: &mut [u8], pos: &mut usize, val: u64) {
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    let mut cur = val;
    while cur != 0 {
        digits[19 - n] = b'0' + ((cur % 10) as u8);
        n += 1;
        cur /= 10;
    }
    append_bytes(buf, pos, &digits[20 - n..]);
}

fn encode_stackshot_cfg(
    target_pid: i32,
    flags: u32,
    out_buffer_va: u64,
    out_buffer_size: u32,
    out_size_ptr_va: u64,
) -> [u8; STACKSHOT_CONFIG_WIRE_LEN] {
    let mut raw = [0u8; STACKSHOT_CONFIG_WIRE_LEN];
    raw[0..4].copy_from_slice(&target_pid.to_le_bytes());
    raw[4..8].copy_from_slice(&flags.to_le_bytes());
    raw[8..16].copy_from_slice(&out_buffer_va.to_le_bytes());
    raw[16..20].copy_from_slice(&out_buffer_size.to_le_bytes());
    raw[20..24].copy_from_slice(&0u32.to_le_bytes());
    raw[24..32].copy_from_slice(&out_size_ptr_va.to_le_bytes());
    raw
}

fn verify_kcdata_stream(buf: &[u8]) -> Option<(u32, u32, usize, usize)> {
    if buf.len() < KCDATA_ITEM_HEADER_LEN * 2 {
        return None;
    }
    let first_u32 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let first_sz = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if first_u32 != KCDATA_BUFFER_BEGIN_STACKSHOT {
        return None;
    }
    let mut offset = KCDATA_ITEM_HEADER_LEN.checked_add(first_sz)?;
    if offset > buf.len() {
        return None;
    }

    let mut tasks = 0usize;
    let mut threads = 0usize;

    while offset < buf.len() {
        let hdr_end = offset.checked_add(KCDATA_ITEM_HEADER_LEN)?;
        if hdr_end > buf.len() {
            return None;
        }
        let item_type = u32::from_le_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let item_size = u32::from_le_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        let payload_end = hdr_end.checked_add(item_size)?;
        if payload_end > buf.len() {
            return None;
        }

        if item_type == KCDATA_TYPE_TASK_SNAPSHOT {
            tasks += 1;
        } else if item_type == KCDATA_TYPE_THREAD_SNAPSHOT {
            threads += 1;
        } else if item_type == KCDATA_TYPE_BUFFER_END {
            if item_size != 0 || payload_end != buf.len() {
                return None;
            }
            return Some((first_u32, item_type, tasks, threads));
        }

        offset = payload_end;
    }

    None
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
pub unsafe extern "C" fn stackshotctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1) `#491 stack_snapshot_with_config(1, &cfg, 32)` across all live tasks (`target_pid = -1`)
    let mut kcdata_buf = [0u8; 4096];
    let mut written_size: u32 = 0;
    let cfg = encode_stackshot_cfg(
        -1,
        STACKSHOT_FLAG_KCDATA_FORMAT,
        kcdata_buf.as_mut_ptr() as u64,
        kcdata_buf.len() as u32,
        (&mut written_size as *mut u32) as u64,
    );

    let Ok((snap_rc, _)) = bsd_syscall6(
        SYS_STACK_SNAPSHOT_WITH_CONFIG,
        STACKSHOT_CONFIG_VERSION,
        cfg.as_ptr() as u64,
        STACKSHOT_CONFIG_WIRE_LEN as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"stackshotctl: stack_snapshot_with_config(-1) failed\n");
        return 1;
    };
    if snap_rc != 0 || written_size < 128 || (written_size as usize) > kcdata_buf.len() {
        write_all(2, b"stackshotctl: invalid stackshot return or written_size\n");
        return 2;
    }

    let kcdata_slice = &kcdata_buf[..written_size as usize];
    let Some((first_magic, last_magic, task_cnt, thread_cnt)) = verify_kcdata_stream(kcdata_slice)
    else {
        write_all(2, b"stackshotctl: malformed KCData framing\n");
        return 3;
    };
    if first_magic != KCDATA_BUFFER_BEGIN_STACKSHOT
        || last_magic != KCDATA_TYPE_BUFFER_END
        || task_cnt < 1
        || thread_cnt < 1
    {
        write_all(2, b"stackshotctl: KCData magic or task/thread count mismatch\n");
        return 4;
    }

    // 2) `#491 stack_snapshot_with_config` with nonexistent `target_pid = 999999` -> `ESRCH (3)`
    let mut dummy_written: u32 = 0;
    let bad_cfg = encode_stackshot_cfg(
        999_999,
        STACKSHOT_FLAG_KCDATA_FORMAT,
        kcdata_buf.as_mut_ptr() as u64,
        kcdata_buf.len() as u32,
        (&mut dummy_written as *mut u32) as u64,
    );
    if bsd_syscall6(
        SYS_STACK_SNAPSHOT_WITH_CONFIG,
        STACKSHOT_CONFIG_VERSION,
        bad_cfg.as_ptr() as u64,
        STACKSHOT_CONFIG_WIRE_LEN as u64,
        0,
        0,
        0,
    ) != Err(ESRCH)
    {
        write_all(2, b"stackshotctl: pid=999999 did not return ESRCH\n");
        return 5;
    }

    // 3) `#492 microstackshot(pmu_buf, 128, 0)` verifying return `>= 32` and `magic == 0x5553_5348`
    let mut pmu_buf = [0u8; 128];
    let Ok((pmu_bytes, _)) = bsd_syscall6(
        SYS_MICROSTACKSHOT,
        pmu_buf.as_mut_ptr() as u64,
        pmu_buf.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"stackshotctl: microstackshot failed\n");
        return 6;
    };
    let pmu_len = pmu_bytes as usize;
    if pmu_len < MICROSTACKSHOT_RECORD_LEN
        || pmu_len > pmu_buf.len()
        || (pmu_len % MICROSTACKSHOT_RECORD_LEN) != 0
    {
        write_all(2, b"stackshotctl: invalid microstackshot byte count\n");
        return 7;
    }
    let mut rec_off = 0usize;
    while rec_off < pmu_len {
        let rec_magic = u32::from_le_bytes([
            pmu_buf[rec_off],
            pmu_buf[rec_off + 1],
            pmu_buf[rec_off + 2],
            pmu_buf[rec_off + 3],
        ]);
        if rec_magic != MICROSTACKSHOT_MAGIC {
            write_all(2, b"stackshotctl: microstackshot record magic mismatch\n");
            return 8;
        }
        rec_off += MICROSTACKSHOT_RECORD_LEN;
    }

    // 4) Query `sysctl` `[1, 169]` (`kern.stackshot_summary`)
    let mib: [i32; 2] = [1, KERN_STACKSHOT_SUMMARY_OID];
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
        write_all(2, b"stackshotctl: sysctl [1, 169] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"stackshots=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"micro_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pmu_records=").unwrap_or(0) < 1
    {
        write_all(2, b"stackshotctl: unexpected stackshot_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"stackshotctl: kcdata_magic=");
    append_hex_u32(&mut out, &mut pos, first_magic);
    append_bytes(&mut out, &mut pos, b" esrch_probe=OK pmu_bytes=");
    append_dec_u64(&mut out, &mut pos, pmu_bytes);
    append_bytes(&mut out, &mut pos, b" ");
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
