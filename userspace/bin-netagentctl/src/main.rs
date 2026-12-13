#![no_std]
#![no_main]

//! `/usr/bin/netagentctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin `NetworkAgent` On-Demand Kernel Assertion Bus (`com.apple.net.netagent`) & IETF RFC 8305
//! `Happy Eyeballs v2` Dual-Stack Connection Race (`/dev/netagent`) Verification Utility
//! (Stage M172, `v33.2.0`):
//! 1. Opens `/dev/netagent` (`O_RDWR = 2`).
//! 2. Registers a voluntary agent (`NAGENT_IOC_CONTROL = 0xC030_4101`, `op = 1`, `flags = 0x10`,
//!    `if_index = 1`, non-zero 16B UUID), asserts (`op = 3`), verifies
//!    `(out_effective_flags & 0x06) == 0x06` (`ACTIVE | KERNEL_ACTIVATED`) and `out_triggers == 1`,
//!    then unasserts (`op = 4`) and unregisters (`op = 2`).
//! 3. Evaluates RFC 8305 `Happy Eyeballs v2` Race #1 (`NAGENT_IOC_EYEBALLS_RACE = 0xC028_4102`,
//!    `v6_if = 1`, `v4_if = 2`, `v6_srtt = 18_000`, `v4_srtt = 15_000`, `budget = 250_000`),
//!    verifying IPv6 wins (`out_winner_family == 30`, `out_v4_fb == 0`).
//! 4. Evaluates Race #2 (`v6_srtt = 600_000`, `v4_srtt = 20_000`, `budget = 250_000`), verifying
//!    IPv4 fallback wins (`out_winner_family == 2`, `out_v4_fb == 1`).
//! 5. Queries `sysctl [1, 253]` (`kern.net_agent_eyeballs_summary`), closes `fd`, prints:
//!    `netagentctl: netagent_assert=OK hev2_rfc8305=OK <summary> status=OK\n`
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

const CTL_KERN: i32 = 1;
const KERN_NET_AGENT_EYEBALLS_SUMMARY_OID: i32 = 253;

const DEV_NETAGENT_CSTR: &[u8] = b"/dev/netagent\0";

const NAGENT_IOC_CONTROL: u64 = 0xC030_4101;
const NAGENT_IOC_EYEBALLS_RACE: u64 = 0xC028_4102;

const NAGENT_CONTROL_WIRE_LEN: usize = 48;
const NAGENT_RACE_WIRE_LEN: usize = 40;

const NETAGENT_MSG_REGISTER: u32 = 1;
const NETAGENT_MSG_UNREGISTER: u32 = 2;
const NETAGENT_MSG_ASSERT: u32 = 3;
const NETAGENT_MSG_UNASSERT: u32 = 4;

const NETAGENT_FLAG_VOLUNTARY: u32 = 0x10;
const NETAGENT_ACTIVE_KERNEL_MASK: u32 = 0x06;

const TEST_V6_IF_INDEX: u32 = 1;
const TEST_V4_IF_INDEX: u32 = 2;
const TEST_AGENT_UUID: [u8; 16] = [
    0x52, 0x58, 0x4E, 0x55, 0x00, 0x35, 0x01, 0x72, 0x4E, 0x45, 0x54, 0x41, 0x47, 0x45, 0x4E, 0x54,
];

const HEV2_DELAY_BUDGET_US: u32 = 250_000;
const RACE1_V6_SRTT_US: u32 = 18_000;
const RACE1_V4_SRTT_US: u32 = 15_000;
const RACE2_V6_SRTT_US: u32 = 600_000;
const RACE2_V4_SRTT_US: u32 = 20_000;

const AF_INET6_DARWIN: u32 = 30;
const AF_INET_DARWIN: u32 = 2;

fn encode_control_wire(
    op: u32,
    agent_id: u32,
    flags: u32,
    if_index: u32,
    uuid: &[u8; 16],
) -> [u8; NAGENT_CONTROL_WIRE_LEN] {
    let mut out = [0u8; NAGENT_CONTROL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&agent_id.to_le_bytes());
    out[8..12].copy_from_slice(&flags.to_le_bytes());
    out[12..16].copy_from_slice(&if_index.to_le_bytes());
    out[16..32].copy_from_slice(uuid);
    out
}

fn decode_ctrl_agent_id(raw: &[u8; NAGENT_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

fn decode_ctrl_out_effective_flags(raw: &[u8; NAGENT_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_ctrl_out_triggers(raw: &[u8; NAGENT_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

#[allow(clippy::too_many_arguments)]
fn encode_eyeballs_race_wire(
    v6_if: u32,
    v4_if: u32,
    v6_srtt_us: u32,
    v4_srtt_us: u32,
    v6_reach: u8,
    v4_reach: u8,
    clat: u8,
    budget: u32,
) -> [u8; NAGENT_RACE_WIRE_LEN] {
    let mut out = [0u8; NAGENT_RACE_WIRE_LEN];
    out[0..4].copy_from_slice(&v6_if.to_le_bytes());
    out[4..8].copy_from_slice(&v4_if.to_le_bytes());
    out[8..12].copy_from_slice(&v6_srtt_us.to_le_bytes());
    out[12..16].copy_from_slice(&v4_srtt_us.to_le_bytes());
    out[16] = v6_reach;
    out[17] = v4_reach;
    out[18] = clat;
    out[20..24].copy_from_slice(&budget.to_le_bytes());
    out
}

fn decode_race_out_winner_family(raw: &[u8; NAGENT_RACE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_race_out_v4_fb(raw: &[u8; NAGENT_RACE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call netagentctl_entry",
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
pub unsafe extern "C" fn netagentctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/netagent (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_NETAGENT_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"netagentctl: open /dev/netagent failed\n");
            return 1;
        }
    };

    // 2. Register voluntary agent (op = 1, flags = 0x10, if_index = 1, non-zero 16B UUID).
    let zero_uuid = [0u8; 16];
    let mut reg_wire = encode_control_wire(
        NETAGENT_MSG_REGISTER,
        0,
        NETAGENT_FLAG_VOLUNTARY,
        TEST_V6_IF_INDEX,
        &TEST_AGENT_UUID,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NAGENT_IOC_CONTROL,
        reg_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"netagentctl: NAGENT_IOC_CONTROL register failed\n");
        return 2;
    }
    let agent_id = decode_ctrl_agent_id(&reg_wire);
    if agent_id < 1 {
        close_fd(fd);
        write_all(2, b"netagentctl: invalid registered agent_id\n");
        return 3;
    }

    // 3. Assert agent (op = 3), verify (out_effective_flags & 0x06) == 0x06 and out_triggers == 1.
    let mut assert_wire = encode_control_wire(NETAGENT_MSG_ASSERT, agent_id, 0, 0, &zero_uuid);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NAGENT_IOC_CONTROL,
        assert_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || (decode_ctrl_out_effective_flags(&assert_wire) & NETAGENT_ACTIVE_KERNEL_MASK)
            != NETAGENT_ACTIVE_KERNEL_MASK
        || decode_ctrl_out_triggers(&assert_wire) != 1
    {
        close_fd(fd);
        write_all(2, b"netagentctl: NAGENT_IOC_CONTROL assert check failed\n");
        return 4;
    }

    // 4. Unassert (op = 4) and unregister (op = 2).
    let mut unassert_wire = encode_control_wire(NETAGENT_MSG_UNASSERT, agent_id, 0, 0, &zero_uuid);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NAGENT_IOC_CONTROL,
        unassert_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"netagentctl: NAGENT_IOC_CONTROL unassert failed\n");
        return 5;
    }

    let mut unreg_wire = encode_control_wire(NETAGENT_MSG_UNREGISTER, agent_id, 0, 0, &zero_uuid);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NAGENT_IOC_CONTROL,
        unreg_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"netagentctl: NAGENT_IOC_CONTROL unregister failed\n");
        return 6;
    }

    // 5. Happy Eyeballs v2 Race #1: v6_srtt=18_000, v4_srtt=15_000 -> IPv6 wins (30, v4_fb=0).
    let mut race1 = encode_eyeballs_race_wire(
        TEST_V6_IF_INDEX,
        TEST_V4_IF_INDEX,
        RACE1_V6_SRTT_US,
        RACE1_V4_SRTT_US,
        1,
        1,
        0,
        HEV2_DELAY_BUDGET_US,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NAGENT_IOC_EYEBALLS_RACE,
        race1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_race_out_winner_family(&race1) != AF_INET6_DARWIN
        || decode_race_out_v4_fb(&race1) != 0
    {
        close_fd(fd);
        write_all(2, b"netagentctl: HEv2 Race #1 IPv6 preference failed\n");
        return 7;
    }

    // 6. Happy Eyeballs v2 Race #2: v6_srtt=600_000, v4_srtt=20_000 -> IPv4 fallback wins (2, v4_fb=1).
    let mut race2 = encode_eyeballs_race_wire(
        TEST_V6_IF_INDEX,
        TEST_V4_IF_INDEX,
        RACE2_V6_SRTT_US,
        RACE2_V4_SRTT_US,
        1,
        1,
        0,
        HEV2_DELAY_BUDGET_US,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        NAGENT_IOC_EYEBALLS_RACE,
        race2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_race_out_winner_family(&race2) != AF_INET_DARWIN
        || decode_race_out_v4_fb(&race2) != 1
    {
        close_fd(fd);
        write_all(2, b"netagentctl: HEv2 Race #2 IPv4 fallback failed\n");
        return 8;
    }

    // 7. Query sysctl [1, 253] (kern.net_agent_eyeballs_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_NET_AGENT_EYEBALLS_SUMMARY_OID];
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
            b"netagentctl: sysctl kern.net_agent_eyeballs_summary [1, 253] failed\n",
        );
        return 9;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"netagentctl: close /dev/netagent failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"netagentctl: empty net_agent_eyeballs_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"netagentctl: netagent_assert=OK hev2_rfc8305=OK ",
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
