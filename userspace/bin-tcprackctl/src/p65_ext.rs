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
pub(super) const KERN_NET_TCP_RACK_TLP_SUMMARY_OID: i32 = 268;
pub(super) const SYSCTL_NET_TCP_RACK_TLP_SUMMARY: &[u8] = b"kern.net_tcp_rack_tlp_summary";

pub(super) const DEV_TCPRACK_CSTR: &[u8] = b"/dev/tcprack\0";

pub(super) const TRACK_IOC_RECORD_ACK: u64 = 0xC030_5201;
pub(super) const TRACK_IOC_EVAL_TLP: u64 = 0xC028_5202;

pub(super) const TRACK_RECORD_ACK_WIRE_LEN: usize = 48;
pub(super) const TRACK_EVAL_TLP_WIRE_LEN: usize = 40;

pub(super) const TRACK_OP_SEND_SEG: u32 = 1;
pub(super) const TRACK_OP_PROCESS_ACK: u32 = 2;

pub(super) const TRACK_FLAG_NONE: u32 = 0;
pub(super) const TRACK_FLAG_IS_DSACK: u32 = 1;

pub(super) const TEST_FLOW_ID: u32 = 9;
pub(super) const TEST_MIN_RTT_US: u32 = 20_000;
pub(super) const TEST_RACK_RTT_US: u32 = 20_000;

pub(super) const XMIT_SEQ0_US: u64 = 100_000;
pub(super) const XMIT_SEQ1_US: u64 = 102_000;
pub(super) const SACK_NOW_US: u64 = 140_000;
pub(super) const DSACK_NOW_US: u64 = 145_000;
pub(super) const EXPECTED_DSACK_REO_WND_US: u32 = 20_000;

pub(super) const TLP_FLIGHT_SEGS_SINGLE: u32 = 1;
pub(super) const TLP_SRTT_US: u32 = 15_000;
pub(super) const TLP_WC_DELACK_US: u32 = 5_000;
pub(super) const TLP_ELAPSED_IDLE_US: u64 = 40_000;
pub(super) const EXPECTED_TLP_PTO_US: u64 = 35_000;

pub(super) fn encode_record_ack_wire(
    op: u32,
    flow_id: u32,
    seq_idx: u32,
    flags: u32,
    xmit_or_now_us: u64,
    min_rtt_us: u32,
    rack_rtt_us: u32,
) -> [u8; TRACK_RECORD_ACK_WIRE_LEN] {
    let mut out = [0u8; TRACK_RECORD_ACK_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&flow_id.to_le_bytes());
    out[8..12].copy_from_slice(&seq_idx.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&xmit_or_now_us.to_le_bytes());
    out[24..28].copy_from_slice(&min_rtt_us.to_le_bytes());
    out[28..32].copy_from_slice(&rack_rtt_us.to_le_bytes());
    out
}

pub(super) fn decode_record_out_reo_wnd_us(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

pub(super) fn decode_record_out_newly_lost_segs(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

pub(super) fn decode_record_out_loss_recoveries(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

pub(super) fn decode_record_out_dsack_adaptations(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

pub(super) fn encode_eval_tlp_wire(
    flow_id: u32,
    flight_segs: u32,
    srtt_us: u32,
    wc_delack_us: u32,
    elapsed_idle_us: u64,
) -> [u8; TRACK_EVAL_TLP_WIRE_LEN] {
    let mut out = [0u8; TRACK_EVAL_TLP_WIRE_LEN];
    out[0..4].copy_from_slice(&flow_id.to_le_bytes());
    out[4..8].copy_from_slice(&flight_segs.to_le_bytes());
    out[8..12].copy_from_slice(&srtt_us.to_le_bytes());
    out[12..16].copy_from_slice(&wc_delack_us.to_le_bytes());
    out[16..24].copy_from_slice(&elapsed_idle_us.to_le_bytes());
    out
}

pub(super) fn decode_tlp_out_pto_us(raw: &[u8; TRACK_EVAL_TLP_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

pub(super) fn decode_tlp_out_tlp_fired(raw: &[u8; TRACK_EVAL_TLP_WIRE_LEN]) -> u32 {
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
    "call tcprackctl_entry",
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

pub(super) fn ioctl_buf(fd: u64, req: u64, buf: &mut [u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) }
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

