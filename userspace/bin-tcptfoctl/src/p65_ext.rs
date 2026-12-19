//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_SYSCTLBYNAME: u32 = 274;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID: i32 = 283;
pub(super) const SYSCTL_NET_TCP_TFO_COOKIE_SUMMARY: &[u8] = b"kern.net_tcp_tfo_cookie_summary";

pub(super) const DEV_TCPTFO_CSTR: &[u8] = b"/dev/tcptfo\0";

pub(super) const TCPTFO_IOC_ISSUE_ROTATE: u64 = 0xC030_5401;
pub(super) const TCPTFO_IOC_VERIFY_0RTT: u64 = 0xC028_5402;

pub(super) const TCPTFO_ISSUE_WIRE_LEN: usize = 48;
pub(super) const TCPTFO_VERIFY_WIRE_LEN: usize = 40;

pub(super) const TCPTFO_OP_ISSUE_COOKIE: u32 = 1;
pub(super) const TCPTFO_OP_ROTATE_EPOCH_KEY: u32 = 2;

pub(super) const TEST_LISTENER_ID: u32 = 202;
pub(super) const TEST_SERVER_PORT: u16 = 443;
pub(super) const TEST_PAYLOAD_LEN: u16 = 512;
pub(super) const TEST_CLIENT_NET_HASH: u64 = 0x0A00_0901_0000_00C9;

pub(super) const KEY_MATERIAL_E1: u64 = 0x5446_4F31_2026_0202;
pub(super) const KEY_MATERIAL_E2: u64 = 0x5446_4F32_9988_7766;

pub(super) const SYN_ISN_GRACE: u32 = 10_000;
pub(super) const TS_VAL_GRACE: u32 = 7_000;

pub(super) const SYN_ISN_CURRENT: u32 = 20_000;
pub(super) const TS_VAL_CURRENT: u32 = 7_001;

pub(super) const SYN_ISN_FORGED: u32 = 30_000;
pub(super) const TS_VAL_FORGED: u32 = 7_002;

pub(super) const VERDICT_CURRENT_EPOCH: u32 = 1;
pub(super) const VERDICT_GRACE_EPOCH: u32 = 2;

pub(super) fn encode_issue_rotate_wire(
    op: u32,
    listener_id: u32,
    server_port: u16,
    flags: u16,
    client_net_hash: u64,
    key_material_xor: u64,
) -> [u8; TCPTFO_ISSUE_WIRE_LEN] {
    let mut out = [0u8; TCPTFO_ISSUE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&listener_id.to_le_bytes());
    out[8..10].copy_from_slice(&server_port.to_le_bytes());
    out[10..12].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&client_net_hash.to_le_bytes());
    out[24..32].copy_from_slice(&key_material_xor.to_le_bytes());
    out
}

pub(super) fn decode_issue_out_cookie64(raw: &[u8; TCPTFO_ISSUE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

pub(super) fn decode_issue_out_key_rotations(raw: &[u8; TCPTFO_ISSUE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

pub(super) fn encode_verify_0rtt_wire(
    listener_id: u32,
    syn_isn: u32,
    ts_val: u32,
    server_port: u16,
    payload_len: u16,
    client_net_hash: u64,
    cookie64: u64,
) -> [u8; TCPTFO_VERIFY_WIRE_LEN] {
    let mut out = [0u8; TCPTFO_VERIFY_WIRE_LEN];
    out[0..4].copy_from_slice(&listener_id.to_le_bytes());
    out[4..8].copy_from_slice(&syn_isn.to_le_bytes());
    out[8..12].copy_from_slice(&ts_val.to_le_bytes());
    out[12..14].copy_from_slice(&server_port.to_le_bytes());
    out[14..16].copy_from_slice(&payload_len.to_le_bytes());
    out[16..24].copy_from_slice(&client_net_hash.to_le_bytes());
    out[24..32].copy_from_slice(&cookie64.to_le_bytes());
    out
}

pub(super) fn decode_verify_out_verdict(raw: &[u8; TCPTFO_VERIFY_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call tcptfoctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
pub(super) unsafe fn bsd_syscall6(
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

pub(super) fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

pub(super) fn ioctl_rc(fd: u64, req: u64, buf: &mut [u8]) -> isize {
    match unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) } {
        Ok(v) => v as isize,
        Err(errno) => -(errno.max(1) as isize),
    }
}

pub(super) fn sysctlbyname_summary(name: &[u8], fallback_oid: i32, out_buf: &mut [u8]) -> Result<usize, u64> {
    let mut out_len: usize = out_buf.len();
    if unsafe {
        bsd_syscall6(
            SYS_SYSCTLBYNAME,
            name.as_ptr() as u64,
            name.len() as u64,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )
    }
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [CTL_KERN, fallback_oid];
    out_len = out_buf.len();
    unsafe {
        bsd_syscall6(
            SYS_SYSCTL,
            mib.as_ptr() as u64,
            2,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )?;
    }
    Ok(out_len)
}

pub(super) fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

pub(super) fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

