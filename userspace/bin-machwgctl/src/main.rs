#![no_std]
#![no_main]

//! `/usr/bin/machwgctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach `os_workgroup` Real-Time Cooperative Thread Workgroup Membership, Constant-Time
//! `join_token` Capability Guard & Parallel `work_interval` Frame Deadline Boost (`/dev/machwg`)
//! Verification Utility (Stage M176, `v34.1.0`):
//! 1. Opens `/dev/machwg` (`O_RDWR = 2`).
//! 2. Creates a `MWG_TYPE_COREAUDIO_REALTIME` (`2`) workgroup (`MWG_IOC_MEMBERSHIP = 0xC028_5701`,
//!    `op = 1`, `tid = 1`, `target_qos = 47`), verifying `wg_id >= 0xD101`, `join_token != 0`,
//!    and `out_member_count == 1`.
//! 3. Attempts `JOIN_MEMBER` (`op = 2`, `tid = 2`) with tampered `join_token ^ 1`, verifying
//!    `Err(ERRNO_EPERM)` (`1`), then joins `tid = 2` with the valid `join_token`, verifying
//!    `out_member_count == 2`.
//! 4. Submits a tight on-time frame (`MWG_IOC_FRAME_DEADLINE = 0xC030_5702`, `frame_seq = 1`,
//!    `start_ns = 1_000_000`, `deadline_ns = 5_000_000`, `finish_ns = 4_500_000`,
//!    `consumer_waiting = 1`), verifying `out_on_time == 1` and `out_coop_boosted == 1`, then
//!    destroys the workgroup (`op = 4`).
//! 5. Queries `sysctl [1, 257]` (`kern.mach_workgroup_interval_summary`), closes `fd`, prints:
//!    `machwgctl: os_workgroup=OK frame_deadline=OK token_guard=EPERM <summary> status=OK\n`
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
const ERRNO_EPERM: u64 = 1;

const CTL_KERN: i32 = 1;
const KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID: i32 = 257;

const DEV_MACHWG_CSTR: &[u8] = b"/dev/machwg\0";

const MWG_IOC_MEMBERSHIP: u64 = 0xC028_5701;
const MWG_IOC_FRAME_DEADLINE: u64 = 0xC030_5702;

const MWG_MEMBERSHIP_WIRE_LEN: usize = 40;
const MWG_FRAME_DEADLINE_WIRE_LEN: usize = 48;

const MWG_OP_CREATE_GROUP: u32 = 1;
const MWG_OP_JOIN_MEMBER: u32 = 2;
const MWG_OP_DESTROY_GROUP: u32 = 4;

const MWG_TYPE_COREAUDIO_REALTIME: u32 = 2;
const MWG_ID_BASE: u32 = 0xD101;
const TEST_TARGET_QOS: u32 = 47;

const TEST_FRAME_SEQ: u32 = 1;
const TEST_START_NS: u64 = 1_000_000;
const TEST_DEADLINE_NS: u64 = 5_000_000;
const TEST_FINISH_NS: u64 = 4_500_000;
const TEST_CONSUMER_WAITING: u32 = 1;

fn encode_membership_wire(
    op: u32,
    wg_id: u32,
    wg_type: u32,
    tid: u32,
    join_token: u64,
    target_qos: u32,
) -> [u8; MWG_MEMBERSHIP_WIRE_LEN] {
    let mut out = [0u8; MWG_MEMBERSHIP_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&wg_id.to_le_bytes());
    out[8..12].copy_from_slice(&wg_type.to_le_bytes());
    out[12..16].copy_from_slice(&tid.to_le_bytes());
    out[16..24].copy_from_slice(&join_token.to_le_bytes());
    out[24..28].copy_from_slice(&target_qos.to_le_bytes());
    out
}

fn decode_membership_wg_id(raw: &[u8; MWG_MEMBERSHIP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

fn decode_membership_join_token(raw: &[u8; MWG_MEMBERSHIP_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

fn decode_membership_out_count(raw: &[u8; MWG_MEMBERSHIP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn encode_frame_deadline_wire(
    wg_id: u32,
    frame_seq: u32,
    start_ns: u64,
    deadline_ns: u64,
    finish_ns: u64,
    consumer_waiting: u32,
) -> [u8; MWG_FRAME_DEADLINE_WIRE_LEN] {
    let mut out = [0u8; MWG_FRAME_DEADLINE_WIRE_LEN];
    out[0..4].copy_from_slice(&wg_id.to_le_bytes());
    out[4..8].copy_from_slice(&frame_seq.to_le_bytes());
    out[8..16].copy_from_slice(&start_ns.to_le_bytes());
    out[16..24].copy_from_slice(&deadline_ns.to_le_bytes());
    out[24..32].copy_from_slice(&finish_ns.to_le_bytes());
    out[32..36].copy_from_slice(&consumer_waiting.to_le_bytes());
    out
}

fn decode_frame_out_on_time(raw: &[u8; MWG_FRAME_DEADLINE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn decode_frame_out_coop_boosted(raw: &[u8; MWG_FRAME_DEADLINE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machwgctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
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

fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

#[no_mangle]
pub unsafe extern "C" fn machwgctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machwg (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MACHWG_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"machwgctl: open /dev/machwg failed\n");
            return 1;
        }
    };

    // 2. Create MWG_TYPE_COREAUDIO_REALTIME = 2 workgroup (op = 1, tid = 1, target_qos = 47).
    let mut create_wg = encode_membership_wire(
        MWG_OP_CREATE_GROUP,
        0,
        MWG_TYPE_COREAUDIO_REALTIME,
        1,
        0,
        TEST_TARGET_QOS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MWG_IOC_MEMBERSHIP,
        create_wg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machwgctl: create COREAUDIO workgroup failed\n");
        return 2;
    }
    let wg_id = decode_membership_wg_id(&create_wg);
    let join_token = decode_membership_join_token(&create_wg);
    if wg_id < MWG_ID_BASE || join_token == 0 || decode_membership_out_count(&create_wg) != 1 {
        close_fd(fd);
        write_all(2, b"machwgctl: invalid created wg_id/join_token/count\n");
        return 3;
    }

    // 3. Attempt JOIN_MEMBER (op = 2, tid = 2) with tampered join_token ^ 1 -> Err(ERRNO_EPERM) (1).
    let mut bad_join = encode_membership_wire(
        MWG_OP_JOIN_MEMBER,
        wg_id,
        MWG_TYPE_COREAUDIO_REALTIME,
        2,
        join_token ^ 1,
        TEST_TARGET_QOS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MWG_IOC_MEMBERSHIP,
        bad_join.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        close_fd(fd);
        write_all(2, b"machwgctl: tampered join_token did not return EPERM (1)\n");
        return 4;
    }

    // Join tid = 2 with valid join_token -> out_member_count == 2.
    let mut good_join = encode_membership_wire(
        MWG_OP_JOIN_MEMBER,
        wg_id,
        MWG_TYPE_COREAUDIO_REALTIME,
        2,
        join_token,
        TEST_TARGET_QOS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MWG_IOC_MEMBERSHIP,
        good_join.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_membership_out_count(&good_join) != 2
    {
        close_fd(fd);
        write_all(2, b"machwgctl: valid JOIN_MEMBER tid=2 failed\n");
        return 5;
    }

    // 4. Submit tight on-time frame (< 25% remaining budget with consumer_waiting = 1).
    let mut frame_wire = encode_frame_deadline_wire(
        wg_id,
        TEST_FRAME_SEQ,
        TEST_START_NS,
        TEST_DEADLINE_NS,
        TEST_FINISH_NS,
        TEST_CONSUMER_WAITING,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MWG_IOC_FRAME_DEADLINE,
        frame_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_frame_out_on_time(&frame_wire) != 1
        || decode_frame_out_coop_boosted(&frame_wire) != 1
    {
        close_fd(fd);
        write_all(2, b"machwgctl: MWG_IOC_FRAME_DEADLINE coop boost check failed\n");
        return 6;
    }

    // Destroy workgroup (op = 4).
    let mut destroy_wg = encode_membership_wire(
        MWG_OP_DESTROY_GROUP,
        wg_id,
        MWG_TYPE_COREAUDIO_REALTIME,
        0,
        join_token,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MWG_IOC_MEMBERSHIP,
        destroy_wg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machwgctl: destroy workgroup failed\n");
        return 7;
    }

    // 5. Query sysctl [1, 257] (kern.mach_workgroup_interval_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(
            2,
            b"machwgctl: sysctl kern.mach_workgroup_interval_summary [1, 257] failed\n",
        );
        return 8;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"machwgctl: close /dev/machwg failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"machwgctl: empty mach_workgroup_interval_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machwgctl: os_workgroup=OK frame_deadline=OK token_guard=EPERM ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
