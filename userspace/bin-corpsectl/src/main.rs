#![no_std]
#![no_main]

//! `/usr/bin/corpsectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M131 (`v25.1.0`) Darwin Mach 64-bit Exception State
//! Delivery (`MIG 3413..3416`, `mach_exc 2405..2409`, `x86_THREAD_STATE64` `168B`) &
//! `EXC_CORPSE_NOTIFY` KCData (`0x59A2_5803`) Forensic Snapshot Engine via `/dev/corpse` and
//! `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`):
//! 1. Opens `/dev/corpse` (`O_RDWR = 2`) and registers `EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY`
//!    (`X86_THREAD_STATE64_FLAVOR = 4`) via `CORPSE_IOC_SET_EXC_PORT` (`0x8010_4301`).
//! 2. Generates a forensic corpse snapshot via `CORPSE_IOC_GEN_CORPSE` (`0xC010_4302`).
//! 3. Reads back the KCData buffer via `CORPSE_IOC_READ_KCDATA` (`0xC010_4303`), verifying root
//!    magic `0x59A2_5803` (`KCDATA_BUFFER_BEGIN_CORPSE`), embedded `168B` `x86_THREAD_STATE64`
//!    frame, and trailer tag `0xF191_58ED` (`KCDATA_TYPE_BUFFER_END`).
//! 4. Reaps the corpse via `CORPSE_IOC_REAP` (`0x8004_4304`), closes `fd`, queries
//!    `sysctl [1, 212]`, prints:
//!    `corpsectl: kcdata_magic=0x59a25803 state64=168B reap=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_GETPID: u32 = 20;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const CORPSE_IOC_SET_EXC_PORT: u64 = 0x8010_4301;
const CORPSE_IOC_GEN_CORPSE: u64 = 0xC010_4302;
const CORPSE_IOC_READ_KCDATA: u64 = 0xC010_4303;
const CORPSE_IOC_REAP: u64 = 0x8004_4304;

const EXC_MASK_CRASH: u32 = 1 << 10;
const EXC_MASK_CORPSE_NOTIFY: u32 = 1 << 13;
const EXCEPTION_STATE_IDENTITY: u32 = 3;
const MACH_EXCEPTION_CODES: u32 = 0x8000_0000;
const X86_THREAD_STATE64_FLAVOR: i32 = 4;
const X86_THREAD_STATE64_WIRE_LEN: usize = 168;

const KCDATA_BUFFER_BEGIN_CORPSE: u32 = 0x59A2_5803;
const KCDATA_TYPE_BUFFER_END: u32 = 0xF191_58ED;
const KCDATA_ITEM_HEADER_LEN: usize = 16;

const TEST_EXC_PORT_NAME: u32 = 0x4301;
const TEST_CRASH_SIGSEGV: u32 = 11;
const FALLBACK_TARGET_PID: u32 = 200;

const KERN_MACH_CORPSE_KCDATA_SUMMARY_OID: i32 = 212;

#[repr(C)]
#[derive(Clone, Copy)]
struct CorpseExcPortWire {
    exc_mask: u32,
    port_name: u32,
    behavior: u32,
    flavor: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CorpseGenWire {
    target_pid: u32,
    crash_sig: u32,
    out_corpse_id: u32,
    out_kcdata_bytes: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CorpseReadWire {
    corpse_id: u32,
    max_bytes: u32,
    user_buf_va: u64,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call corpsectl_entry",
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

fn verify_kcdata_corpse_stream(buf: &[u8]) -> bool {
    if buf.len() < KCDATA_ITEM_HEADER_LEN * 2 + X86_THREAD_STATE64_WIRE_LEN {
        return false;
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic != KCDATA_BUFFER_BEGIN_CORPSE {
        return false;
    }
    let end_off = buf.len() - KCDATA_ITEM_HEADER_LEN;
    let end_tag = u32::from_le_bytes([
        buf[end_off],
        buf[end_off + 1],
        buf[end_off + 2],
        buf[end_off + 3],
    ]);
    if end_tag != KCDATA_TYPE_BUFFER_END {
        return false;
    }

    let mut pos = 0usize;
    let mut saw_state64 = false;
    let mut saw_end = false;
    while pos + KCDATA_ITEM_HEADER_LEN <= buf.len() {
        let tag = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        let sz =
            u32::from_le_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        pos += KCDATA_ITEM_HEADER_LEN;
        if pos + sz > buf.len() {
            return false;
        }
        if sz == X86_THREAD_STATE64_WIRE_LEN {
            saw_state64 = true;
        }
        if tag == KCDATA_TYPE_BUFFER_END {
            saw_end = pos == buf.len() && sz == 0;
            break;
        }
        pos += sz;
    }
    saw_state64 && saw_end
}

unsafe fn query_corpse_kcdata_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_MACH_CORPSE_KCDATA_SUMMARY_OID];
    let mut len: usize = buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return None;
    }
    let mut valid_len = len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    Some(&buf[..valid_len])
}

#[no_mangle]
pub unsafe extern "C" fn corpsectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/corpse` (`O_RDWR = 2`).
    let Ok((fd, _)) = bsd_syscall6(
        SYS_OPEN,
        b"/dev/corpse\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"corpsectl: open /dev/corpse failed\n");
        return 1;
    };

    // 2. Register `EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY` (`x86_THREAD_STATE64 = 4`).
    let exc_req = CorpseExcPortWire {
        exc_mask: EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY,
        port_name: TEST_EXC_PORT_NAME,
        behavior: EXCEPTION_STATE_IDENTITY | MACH_EXCEPTION_CODES,
        flavor: X86_THREAD_STATE64_FLAVOR,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CORPSE_IOC_SET_EXC_PORT,
        (&exc_req as *const CorpseExcPortWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"corpsectl: CORPSE_IOC_SET_EXC_PORT failed\n");
        return 2;
    }

    // 3. Generate a forensic corpse snapshot via `CORPSE_IOC_GEN_CORPSE`.
    let my_pid = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0)
        .map(|(p, _)| p as u32)
        .unwrap_or(FALLBACK_TARGET_PID);
    let target_pid = if my_pid > 1 {
        my_pid
    } else {
        FALLBACK_TARGET_PID
    };
    let mut gen_req = CorpseGenWire {
        target_pid,
        crash_sig: TEST_CRASH_SIGSEGV,
        out_corpse_id: 0,
        out_kcdata_bytes: 0,
    };
    let mut kcdata_buf = [0u8; 512];
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CORPSE_IOC_GEN_CORPSE,
        (&mut gen_req as *mut CorpseGenWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || gen_req.out_corpse_id == 0
        || gen_req.out_kcdata_bytes == 0
        || (gen_req.out_kcdata_bytes as usize) > kcdata_buf.len()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"corpsectl: CORPSE_IOC_GEN_CORPSE failed\n");
        return 3;
    }
    let corpse_id = gen_req.out_corpse_id;
    let kcdata_len = gen_req.out_kcdata_bytes as usize;

    // 4. Read back KCData blob via `CORPSE_IOC_READ_KCDATA` and verify magic, 168B state64 & end tag.
    let read_req = CorpseReadWire {
        corpse_id,
        max_bytes: kcdata_buf.len() as u32,
        user_buf_va: kcdata_buf.as_mut_ptr() as u64,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CORPSE_IOC_READ_KCDATA,
        (&read_req as *const CorpseReadWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || !verify_kcdata_corpse_stream(&kcdata_buf[..kcdata_len])
    {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            CORPSE_IOC_REAP,
            (&corpse_id as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"corpsectl: CORPSE_IOC_READ_KCDATA verification failed\n");
        return 4;
    }

    // 5. Reap corpse via `CORPSE_IOC_REAP` and close `/dev/corpse`.
    let reap_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        CORPSE_IOC_REAP,
        (&corpse_id as *const u32) as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if reap_res.is_err() || close_res.is_err() {
        write_all(2, b"corpsectl: CORPSE_IOC_REAP or close failed\n");
        return 5;
    }

    // 6. Query `sysctl [1, 212]` (`kern.mach_corpse_kcdata_summary`) and emit verification line.
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_corpse_kcdata_summary(&mut sum_buf) else {
        write_all(2, b"corpsectl: sysctl [1, 212] query failed\n");
        return 6;
    };

    if parse_kv_u64(summary, b"active_corpses=").is_none()
        || parse_kv_u64(summary, b"exc_port_sets=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"exc_deliveries=").is_none()
        || parse_kv_u64(summary, b"corpses_gen=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"corpses_reaped=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"kcdata_bytes=").unwrap_or(0) < (X86_THREAD_STATE64_WIRE_LEN as u64)
    {
        write_all(2, b"corpsectl: unexpected mach_corpse_kcdata_summary telemetry\n");
        return 7;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"corpsectl: kcdata_magic=0x59a25803 state64=168B reap=OK ",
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
