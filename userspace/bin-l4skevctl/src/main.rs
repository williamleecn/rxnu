#![no_std]
#![no_main]

//! `/usr/bin/l4skevctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M162 (`v31.2.0`, Phase XXXIII) Darwin `L4S` Dual-Queue Coupled AQM
//! (RFC 9330 / RFC 9331 `ECT(1)` `1 ms` Shallow Sojourn Threshold & `AccECN` CEP Counter),
//! `PF_SYSTEM` `SYSPROTO_EVENT` (`KEV_NETWORK_CLASS` Kernel Network Event Bus `/dev/l4skev`),
//! and `sysctl [1, 243]` (`kern.l4s_kev_net_summary`):
//! 1. Opens `/dev/l4skev` (`O_RDWR = 2`).
//! 2. Verifies an `ECT(1)` (`0b01`) packet at `2 ms` (`2_000_000 ns`) selects `DUALQ_QUEUE_L4S (2)`
//!    and is marked `CE (0b11)` un-dropped with `out_accecn_cep >= 1`.
//! 3. Verifies a Classic `NOT_ECT` (`0b00`) packet at `2 ms` selects `DUALQ_QUEUE_CLASSIC (1)` and
//!    passes un-dropped, while at `20 ms` (`20_000_000 ns`) it is dropped (`out_dropped == 1`).
//! 4. Posts and dequeues a `KEV_NETWORK_CLASS` (`KEV_DL_SUBCLASS`, `KEV_DL_LINK_ON`) event.
//! 5. Closes `fd`, queries `sysctl [1, 243]`, prints
//!    `l4skevctl: dualq_l4s_1ms=OK kev_net_bus=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const L4S_ECN_NOT_ECT: u8 = 0b00;
const L4S_ECN_ECT1: u8 = 0b01;
const L4S_ECN_CE: u8 = 0b11;

const DUALQ_QUEUE_CLASSIC: u8 = 1;
const DUALQ_QUEUE_L4S: u8 = 2;

const KEV_NETWORK_CLASS: u32 = 1;
const KEV_DL_SUBCLASS: u32 = 2;
const KEV_DL_LINK_ON: u32 = 13;

const KEV_NET_OP_POST_EVENT: u32 = 1;
const KEV_NET_OP_DEQUEUE_EVENT: u32 = 2;

const L4S_IOC_EVAL_DUALQ: u64 = 0xC020_4E01;
const L4S_IOC_KEV_EVENT: u64 = 0xC018_4E02;

const CTL_KERN: i32 = 1;
const KERN_L4S_KEV_NET_SUMMARY_OID: i32 = 243;

const DEV_L4SKEV_CSTR: &[u8] = b"/dev/l4skev\0";

fn encode_dualq_packet_wire(
    flow_hash: u32,
    pkt_bytes: u32,
    sojourn_ns: u64,
    ecn_in: u8,
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&flow_hash.to_le_bytes());
    out[4..8].copy_from_slice(&pkt_bytes.to_le_bytes());
    out[8..16].copy_from_slice(&sojourn_ns.to_le_bytes());
    out[16] = ecn_in;
    out
}

fn decode_dualq_out_queue_sel(raw: &[u8; 32]) -> u8 {
    raw[17]
}

fn decode_dualq_out_ecn(raw: &[u8; 32]) -> u8 {
    raw[18]
}

fn decode_dualq_out_dropped(raw: &[u8; 32]) -> u8 {
    raw[19]
}

fn decode_dualq_out_accecn_cep(raw: &[u8; 32]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

fn encode_kev_event_wire(
    op: u32,
    kev_class: u32,
    kev_subclass: u32,
    event_code: u32,
    if_unit: u32,
) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&kev_class.to_le_bytes());
    out[8..12].copy_from_slice(&kev_subclass.to_le_bytes());
    out[12..16].copy_from_slice(&event_code.to_le_bytes());
    out[16..20].copy_from_slice(&if_unit.to_le_bytes());
    out
}

fn decode_kev_class(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

fn decode_kev_subclass(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]])
}

fn decode_kev_event_code(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
}

fn decode_kev_if_unit(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

fn decode_kev_out_queued(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call l4skevctl_entry",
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
pub unsafe extern "C" fn l4skevctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/l4skev` (`O_RDWR = 2`)
    let Ok(fd) = bsd_syscall6(
        SYS_OPEN,
        DEV_L4SKEV_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"l4skevctl: open(/dev/l4skev, O_RDWR) failed\n");
        return 1;
    };

    // 2. Verify `ECT(1)` packet at `2 ms` (`2_000_000 ns`) selects `DUALQ_QUEUE_L4S (2)` & marks `CE (0b11)`
    let mut l4s_pkt = encode_dualq_packet_wire(0x1620_0001, 1200, 2_000_000, L4S_ECN_ECT1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        L4S_IOC_EVAL_DUALQ,
        l4s_pkt.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_dualq_out_queue_sel(&l4s_pkt) != DUALQ_QUEUE_L4S
        || decode_dualq_out_ecn(&l4s_pkt) != L4S_ECN_CE
        || decode_dualq_out_dropped(&l4s_pkt) != 0
        || decode_dualq_out_accecn_cep(&l4s_pkt) < 1
    {
        write_all(2, b"l4skevctl: L4S ECT(1) 2ms DualQ evaluation failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Verify Classic `NOT_ECT` packet at `2 ms` selects `DUALQ_QUEUE_CLASSIC (1)` & passes un-dropped
    let mut classic_pass = encode_dualq_packet_wire(0x1620_0002, 1200, 2_000_000, L4S_ECN_NOT_ECT);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        L4S_IOC_EVAL_DUALQ,
        classic_pass.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_dualq_out_queue_sel(&classic_pass) != DUALQ_QUEUE_CLASSIC
        || decode_dualq_out_ecn(&classic_pass) != L4S_ECN_NOT_ECT
        || decode_dualq_out_dropped(&classic_pass) != 0
    {
        write_all(2, b"l4skevctl: Classic NOT_ECT 2ms pass failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 4. Verify Classic `NOT_ECT` packet at `20 ms` (`20_000_000 ns`) is dropped
    let mut classic_drop =
        encode_dualq_packet_wire(0x1620_0002, 1200, 20_000_000, L4S_ECN_NOT_ECT);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        L4S_IOC_EVAL_DUALQ,
        classic_drop.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_dualq_out_queue_sel(&classic_drop) != DUALQ_QUEUE_CLASSIC
        || decode_dualq_out_dropped(&classic_drop) != 1
    {
        write_all(2, b"l4skevctl: Classic NOT_ECT 20ms AQM drop failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 5. Post a `KEV_NETWORK_CLASS` (`KEV_DL_SUBCLASS`, `KEV_DL_LINK_ON`) event
    let mut post_kev = encode_kev_event_wire(
        KEV_NET_OP_POST_EVENT,
        KEV_NETWORK_CLASS,
        KEV_DL_SUBCLASS,
        KEV_DL_LINK_ON,
        1,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        L4S_IOC_KEV_EVENT,
        post_kev.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"l4skevctl: ioctl(L4S_IOC_KEV_EVENT post) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }
    let queued_after_post = decode_kev_out_queued(&post_kev);
    if queued_after_post < 1 {
        write_all(2, b"l4skevctl: KEV_NETWORK_CLASS post depth < 1\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    // 6. Dequeue a `KEV_NETWORK_CLASS` event
    let mut deq_kev = encode_kev_event_wire(KEV_NET_OP_DEQUEUE_EVENT, 0, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        L4S_IOC_KEV_EVENT,
        deq_kev.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_kev_class(&deq_kev) != KEV_NETWORK_CLASS
        || decode_kev_event_code(&deq_kev) == 0
        || (queued_after_post == 1
            && (decode_kev_subclass(&deq_kev) != KEV_DL_SUBCLASS
                || decode_kev_event_code(&deq_kev) != KEV_DL_LINK_ON
                || decode_kev_if_unit(&deq_kev) != 1))
    {
        write_all(2, b"l4skevctl: ioctl(L4S_IOC_KEV_EVENT dequeue) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    }

    // 7. Close `fd`
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"l4skevctl: close(fd) failed\n");
        return 8;
    }

    // 8. Query `sysctl [1, 243]` (`kern.l4s_kev_net_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_L4S_KEV_NET_SUMMARY_OID];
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
        write_all(2, b"l4skevctl: sysctl [1, 243] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"kev_queued=").is_none()
        || parse_kv_u64(summary, b"l4s_pkts=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"l4s_ce=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"classic_drops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"kev_posted=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"kev_delivered=").unwrap_or(0) < 1
    {
        write_all(2, b"l4skevctl: unexpected l4s_kev_net_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"l4skevctl: dualq_l4s_1ms=OK kev_net_bus=OK ",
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
