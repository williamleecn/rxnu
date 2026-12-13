#![no_std]
#![no_main]

//! `/usr/bin/fqcodelctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M152 (`v29.2.0`, Phase XXXI) Darwin `IFCQ` 10-Class `FQ-CoDel`
//! (RFC 8290 Fair-Queue Controlled Delay AQM & RFC 3168 `ECN` `CE` In-Place Congestion Marking),
//! `dummynet` (`/dev/dummynet` Token-Bucket Bandwidth/Delay Shaper Pipe), and `sysctl [1, 233]`
//! (`kern.dummynet_fqcodel_summary`):
//! 1. Opens `/dev/dummynet` (`O_RDWR = 2`).
//! 2. Configures `dummynet` `pipe 1` (`100_000 kbps`, `10ms` delay, `64` pkts queue limit).
//! 3. Verifies `2ms` sojourn -> `FQCODEL_ACTION_PASS` (`1`).
//! 4. Verifies `15ms` `IP_ECN_ECT0` (`0b10`) -> `FQCODEL_ACTION_ECN_CE_MARKED` (`2`, `out_ecn_bits == 0b11`).
//! 5. Verifies `25ms` `IP_ECN_NOT_ECT` (`0b00`) -> `FQCODEL_ACTION_AQM_DROPPED` (`3`).
//! 6. Deletes `pipe 1`, closes `fd`, queries `sysctl [1, 233]`, prints
//!    `fqcodelctl: ecn_ce_mark=OK dummynet_pipe=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const IFCQ_SC_BK: u8 = 1;
const IFCQ_SC_BE: u8 = 2;
const IFCQ_SC_VI: u8 = 7;

const IP_ECN_NOT_ECT: u8 = 0b00;
const IP_ECN_ECT0: u8 = 0b10;
const IP_ECN_CE: u8 = 0b11;

const FQCODEL_ACTION_PASS: u8 = 1;
const FQCODEL_ACTION_ECN_CE_MARKED: u8 = 2;
const FQCODEL_ACTION_AQM_DROPPED: u8 = 3;

const DNET_PIPE_OP_CFG: u32 = 1;
const DNET_PIPE_OP_DEL: u32 = 2;

const DNET_IOC_CFG_PIPE: u64 = 0xC018_4401;
const DNET_IOC_ENQ_DEQ_FQCODEL: u64 = 0xC020_4402;

const CTL_KERN: i32 = 1;
const KERN_DUMMYNET_FQCODEL_SUMMARY_OID: i32 = 233;

const DEV_DUMMYNET_CSTR: &[u8] = b"/dev/dummynet\0";

fn encode_pipe_wire(
    op: u32,
    pipe_id: u32,
    bw_kbps: u32,
    delay_ms: u32,
    queue_limit_pkts: u32,
    out_active_pipes: u32,
) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&pipe_id.to_le_bytes());
    out[8..12].copy_from_slice(&bw_kbps.to_le_bytes());
    out[12..16].copy_from_slice(&delay_ms.to_le_bytes());
    out[16..20].copy_from_slice(&queue_limit_pkts.to_le_bytes());
    out[20..24].copy_from_slice(&out_active_pipes.to_le_bytes());
    out
}

fn decode_out_active_pipes(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

fn encode_fqcodel_pkt(
    flow_hash: u32,
    svc_class: u8,
    ecn_bits: u8,
    pkt_bytes: u32,
    sojourn_ns: u64,
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&flow_hash.to_le_bytes());
    out[4] = svc_class;
    out[5] = ecn_bits;
    out[6] = 0;
    out[7] = 0;
    out[8..12].copy_from_slice(&pkt_bytes.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out[16..24].copy_from_slice(&sojourn_ns.to_le_bytes());
    out[24..32].copy_from_slice(&0u64.to_le_bytes());
    out
}

fn decode_out_action(raw: &[u8; 32]) -> u8 {
    raw[6]
}

fn decode_out_ecn_bits(raw: &[u8; 32]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fqcodelctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    nr: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (nr as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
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
        Ok(rax)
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
    let mut i = 0usize;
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
pub unsafe extern "C" fn fqcodelctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/dummynet` (`O_RDWR = 2`)
    let Ok(fd) = bsd_syscall6(
        SYS_OPEN,
        DEV_DUMMYNET_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"fqcodelctl: open(/dev/dummynet, O_RDWR) failed\n");
        return 1;
    };

    // 2. Configure `dummynet` `pipe 1` (`100_000 kbps`, `10ms`, `64` pkts)
    let mut pipe_cfg = encode_pipe_wire(DNET_PIPE_OP_CFG, 1, 100_000, 10, 64, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DNET_IOC_CFG_PIPE,
        pipe_cfg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_active_pipes(&pipe_cfg) < 1
    {
        write_all(2, b"fqcodelctl: ioctl(DNET_IOC_CFG_PIPE, pipe=1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Verify `2ms` sojourn -> `FQCODEL_ACTION_PASS`
    let mut pkt_pass = encode_fqcodel_pkt(0x1001_0001, IFCQ_SC_BE, IP_ECN_ECT0, 1_200, 2_000_000);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DNET_IOC_ENQ_DEQ_FQCODEL,
        pkt_pass.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_action(&pkt_pass) != FQCODEL_ACTION_PASS
        || decode_out_ecn_bits(&pkt_pass) != u64::from(IP_ECN_ECT0)
    {
        write_all(2, b"fqcodelctl: 2ms sojourn did not return FQCODEL_ACTION_PASS\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 4. Verify `15ms` `IP_ECN_ECT0` -> `FQCODEL_ACTION_ECN_CE_MARKED` (`out_ecn_bits == 0b11`)
    let mut pkt_ce = encode_fqcodel_pkt(0x1001_0002, IFCQ_SC_VI, IP_ECN_ECT0, 1_400, 15_000_000);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DNET_IOC_ENQ_DEQ_FQCODEL,
        pkt_ce.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_action(&pkt_ce) != FQCODEL_ACTION_ECN_CE_MARKED
        || decode_out_ecn_bits(&pkt_ce) != u64::from(IP_ECN_CE)
    {
        write_all(
            2,
            b"fqcodelctl: 15ms ECT(0) sojourn did not mark IP_ECN_CE (0b11)\n",
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 5. Verify `25ms` `IP_ECN_NOT_ECT` -> `FQCODEL_ACTION_AQM_DROPPED`
    let mut pkt_drop =
        encode_fqcodel_pkt(0x1001_0003, IFCQ_SC_BK, IP_ECN_NOT_ECT, 1_400, 25_000_000);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DNET_IOC_ENQ_DEQ_FQCODEL,
        pkt_drop.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_action(&pkt_drop) != FQCODEL_ACTION_AQM_DROPPED
        || decode_out_ecn_bits(&pkt_drop) != u64::from(IP_ECN_NOT_ECT)
    {
        write_all(
            2,
            b"fqcodelctl: 25ms Not-ECT sojourn did not return FQCODEL_ACTION_AQM_DROPPED\n",
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    // 6. Delete `pipe 1` and close `fd`
    let mut pipe_del = encode_pipe_wire(DNET_PIPE_OP_DEL, 1, 0, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DNET_IOC_CFG_PIPE,
        pipe_del.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"fqcodelctl: ioctl(DNET_PIPE_OP_DEL, pipe=1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"fqcodelctl: close(fd) failed\n");
        return 7;
    }

    // 7. Query `sysctl [1, 233]` (`kern.dummynet_fqcodel_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_DUMMYNET_FQCODEL_SUMMARY_OID];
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
        write_all(2, b"fqcodelctl: sysctl [1, 233] failed\n");
        return 8;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"active_pipes=").is_none()
        || parse_kv_u64(summary, b"passed_pkts=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"ecn_ce_marks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"aqm_drops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"passed_bytes=").unwrap_or(0) < 2_600
    {
        write_all(
            2,
            b"fqcodelctl: unexpected dummynet_fqcodel_summary telemetry\n",
        );
        return 9;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"fqcodelctl: ecn_ce_mark=OK dummynet_pipe=OK ",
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
