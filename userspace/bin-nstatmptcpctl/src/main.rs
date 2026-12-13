#![no_std]
#![no_main]

//! `/usr/bin/nstatmptcpctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M137 (`v26.2.0`) Darwin `NSTAT` Flow Telemetry (`/dev/nstat`),
//! `AF_MULTIPATH` (`39`) RFC 8684 `MPTCP` Multi-Subflow Failover, and `sysctl [1, 218]`
//! (`kern.nstat_mptcp_summary`):
//! 1. Opens `/dev/nstat` (`O_RDWR = 2`).
//! 2. Registers an `NSTAT_PROVIDER_TCP_KERNEL` (`2`) source via `NSTAT_IOC_ADD_SRC` (`0xC010_4E01`)
//!    and queries counters via `NSTAT_IOC_QUERY_COUNTS` (`0xC020_4E02`).
//! 3. Creates an `AF_MULTIPATH` (`39`) `MPTCP` session (`op = 1`), joins `if_idx = 1` & `if_idx = 2`
//!    (`op = 2`), marks `if_idx = 1` lossy & schedules a `512B` failover send onto `if_idx = 2`
//!    (`op = 3`), and closes the session (`op = 4`) via `NSTAT_IOC_MPTCP_SUBFLOW` (`0xC018_4E03`).
//! 4. Closes `fd`, queries `sysctl [1, 218]`, prints:
//!    `nstatmptcpctl: nstat_tcp=OK mptcp_af39=OK failover_if=2 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const AF_MULTIPATH_DARWIN: u32 = 39;
const NSTAT_PROVIDER_TCP_KERNEL: u32 = 2;

const NSTAT_IOC_ADD_SRC: u64 = 0xC010_4E01;
const NSTAT_IOC_QUERY_COUNTS: u64 = 0xC020_4E02;
const NSTAT_IOC_MPTCP_SUBFLOW: u64 = 0xC018_4E03;

const MPTCP_OP_CREATE_SESSION: u32 = 1;
const MPTCP_OP_JOIN_SUBFLOW: u32 = 2;
const MPTCP_OP_FAILOVER_SEND: u32 = 3;
const MPTCP_OP_CLOSE: u32 = 4;

const FAILOVER_PAYLOAD_BYTES: u32 = 512;
const EXPECTED_FAILOVER_IF: u32 = 2;

const CTL_KERN: i32 = 1;
const KERN_NSTAT_MPTCP_SUMMARY_OID: i32 = 218;

const DEV_NSTAT_CSTR: &[u8] = b"/dev/nstat\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct NstatSrcAddWire {
    provider_id: u32,
    if_index: u32,
    out_src_ref: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NstatCountsWire {
    src_ref: u64,
    rx_packets: u64,
    rx_bytes: u64,
    tx_packets: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MptcpSubflowWire {
    session_id: u32,
    op: u32,
    subflow_if_idx: u32,
    payload_bytes: u32,
    out_active_subflows: u32,
    out_selected_if: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call nstatmptcpctl_entry",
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

fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
        tmp[..n].reverse();
    }
    append_bytes(buf, pos, &tmp[..n]);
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
pub unsafe extern "C" fn nstatmptcpctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/nstat` (`O_RDWR = 2`)
    let Ok(fd) = bsd_syscall6(SYS_OPEN, DEV_NSTAT_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) else {
        write_all(2, b"nstatmptcpctl: open(/dev/nstat, O_RDWR) failed\n");
        return 1;
    };

    // 2. Add `NSTAT_PROVIDER_TCP_KERNEL` (`2`) source on `if_index = 1`
    let mut src_add = NstatSrcAddWire {
        provider_id: NSTAT_PROVIDER_TCP_KERNEL,
        if_index: 1,
        out_src_ref: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_ADD_SRC,
        (&mut src_add as *mut NstatSrcAddWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || src_add.out_src_ref == 0
    {
        write_all(2, b"nstatmptcpctl: ioctl(NSTAT_IOC_ADD_SRC) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Query `NSTAT_IOC_QUERY_COUNTS` for `src_ref`
    let mut counts = NstatCountsWire {
        src_ref: src_add.out_src_ref,
        rx_packets: 0,
        rx_bytes: 0,
        tx_packets: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_QUERY_COUNTS,
        (&mut counts as *mut NstatCountsWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || counts.rx_packets < 1
        || counts.rx_bytes < 64
        || counts.tx_packets < 1
    {
        write_all(2, b"nstatmptcpctl: ioctl(NSTAT_IOC_QUERY_COUNTS) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 4. Create `AF_MULTIPATH` (`39`) MPTCP session (`op = 1`)
    let mut mp_create = MptcpSubflowWire {
        session_id: 0,
        op: MPTCP_OP_CREATE_SESSION,
        subflow_if_idx: 0,
        payload_bytes: 0,
        out_active_subflows: 0,
        out_selected_if: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_MPTCP_SUBFLOW,
        (&mut mp_create as *mut MptcpSubflowWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || mp_create.session_id == 0
    {
        write_all(2, b"nstatmptcpctl: ioctl(MPTCP_OP_CREATE_SESSION) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }
    let session_id = mp_create.session_id;

    // 5. Join `if_idx = 1` and `if_idx = 2` (`op = 2`)
    let mut mp_join1 = MptcpSubflowWire {
        session_id,
        op: MPTCP_OP_JOIN_SUBFLOW,
        subflow_if_idx: 1,
        payload_bytes: 0,
        out_active_subflows: 0,
        out_selected_if: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_MPTCP_SUBFLOW,
        (&mut mp_join1 as *mut MptcpSubflowWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || mp_join1.out_active_subflows != 1
    {
        write_all(2, b"nstatmptcpctl: ioctl(MPTCP_OP_JOIN_SUBFLOW, if=1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    let mut mp_join2 = MptcpSubflowWire {
        session_id,
        op: MPTCP_OP_JOIN_SUBFLOW,
        subflow_if_idx: 2,
        payload_bytes: 0,
        out_active_subflows: 0,
        out_selected_if: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_MPTCP_SUBFLOW,
        (&mut mp_join2 as *mut MptcpSubflowWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || mp_join2.out_active_subflows != 2
    {
        write_all(2, b"nstatmptcpctl: ioctl(MPTCP_OP_JOIN_SUBFLOW, if=2) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    // 6. Mark `if_idx = 1` lossy & schedule a `512B` failover send onto `if_idx = 2` (`op = 3`)
    let mut mp_failover = MptcpSubflowWire {
        session_id,
        op: MPTCP_OP_FAILOVER_SEND,
        subflow_if_idx: 1,
        payload_bytes: FAILOVER_PAYLOAD_BYTES,
        out_active_subflows: 0,
        out_selected_if: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_MPTCP_SUBFLOW,
        (&mut mp_failover as *mut MptcpSubflowWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || mp_failover.out_selected_if != EXPECTED_FAILOVER_IF
    {
        write_all(2, b"nstatmptcpctl: ioctl(MPTCP_OP_FAILOVER_SEND) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    }

    // 7. Close MPTCP session (`op = 4`) & close `fd`
    let mut mp_close = MptcpSubflowWire {
        session_id,
        op: MPTCP_OP_CLOSE,
        subflow_if_idx: 0,
        payload_bytes: 0,
        out_active_subflows: 0,
        out_selected_if: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NSTAT_IOC_MPTCP_SUBFLOW,
        (&mut mp_close as *mut MptcpSubflowWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"nstatmptcpctl: ioctl(MPTCP_OP_CLOSE) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 8;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"nstatmptcpctl: close(fd) failed\n");
        return 9;
    }

    // 8. Query `sysctl [1, 218]` (`kern.nstat_mptcp_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_NSTAT_MPTCP_SUMMARY_OID];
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
        write_all(2, b"nstatmptcpctl: sysctl [1, 218] failed\n");
        return 10;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"active_nstat_srcs=").is_none()
        || parse_kv_u64(summary, b"nstat_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"subflows_joined=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"mptcp_failovers=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mptcp_tx_bytes=").unwrap_or(0) < FAILOVER_PAYLOAD_BYTES as u64
    {
        write_all(2, b"nstatmptcpctl: unexpected nstat_mptcp_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"nstatmptcpctl: nstat_tcp=OK mptcp_af");
    append_u64(&mut out, &mut pos, AF_MULTIPATH_DARWIN as u64);
    append_bytes(&mut out, &mut pos, b"=OK failover_if=");
    append_u64(&mut out, &mut pos, mp_failover.out_selected_if as u64);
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
