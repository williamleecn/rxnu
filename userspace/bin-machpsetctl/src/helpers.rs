//! `/dev/machportset` wire codecs and Darwin BSD `#![no_std]` syscall helpers for `machpsetctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const KERN_MACH_PORT_SET_SUMMARY_OID: i32 = 252;

pub(crate) const DEV_MACHPORTSET_CSTR: &[u8] = b"/dev/machportset\0";

pub(crate) const MPSET_IOC_MEMBER_OP: u64 = 0xC020_5301;
pub(crate) const MPSET_IOC_MUX_SYNC_RCV: u64 = 0xC020_5302;

const MPSET_MEMBER_WIRE_LEN: usize = 32;
const MPSET_MUX_WIRE_LEN: usize = 32;

pub(crate) const MPSET_OP_ALLOC_SET: u32 = 1;
pub(crate) const MPSET_OP_ALLOC_PORT: u32 = 2;
pub(crate) const MPSET_OP_MOVE_MEMBER: u32 = 3;
pub(crate) const MPSET_OP_ENQUEUE_MSG: u32 = 5;

pub(crate) const MPSET_MUX_OP_DEQUEUE_RR: u32 = 1;
pub(crate) const MPSET_MUX_OP_ARM_SYNC_WAIT: u32 = 2;
pub(crate) const MPSET_MUX_OP_COMPLETE_SYNC_WAIT: u32 = 3;

pub(crate) const MPSET_NAME_BASE: u32 = 0xB101;
pub(crate) const MPSET_PORT_BASE: u32 = 0xC101;

pub(crate) const MSG_TAG_A1: u32 = 0x11;
pub(crate) const MSG_TAG_A2: u32 = 0x12;
pub(crate) const MSG_TAG_B1: u32 = 0x21;

pub(crate) const TEST_RECEIVER_QOS: u32 = 33;
pub(crate) const TEST_SENDER_QOS: u32 = 17;

pub(crate) fn encode_member_op_wire(
    op: u32,
    pset_name: u32,
    port_name: u32,
    msg_tag: u32,
) -> [u8; MPSET_MEMBER_WIRE_LEN] {
    let mut out = [0u8; MPSET_MEMBER_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&pset_name.to_le_bytes());
    out[8..12].copy_from_slice(&port_name.to_le_bytes());
    out[12..16].copy_from_slice(&msg_tag.to_le_bytes());
    out
}

pub(crate) fn decode_member_pset_name(raw: &[u8; MPSET_MEMBER_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

pub(crate) fn decode_member_port_name(raw: &[u8; MPSET_MEMBER_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]])
}

pub(crate) fn decode_member_out_count(raw: &[u8; MPSET_MEMBER_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

pub(crate) fn decode_member_out_port_queued(raw: &[u8; MPSET_MEMBER_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(crate) fn decode_member_out_total_queued(raw: &[u8; MPSET_MEMBER_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(crate) fn encode_mux_sync_rcv_wire(
    op: u32,
    pset_or_port: u32,
    receiver_qos: u32,
    sender_qos: u32,
) -> [u8; MPSET_MUX_WIRE_LEN] {
    let mut out = [0u8; MPSET_MUX_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&pset_or_port.to_le_bytes());
    out[8..12].copy_from_slice(&receiver_qos.to_le_bytes());
    out[12..16].copy_from_slice(&sender_qos.to_le_bytes());
    out
}

pub(crate) fn decode_mux_out_selected_port(raw: &[u8; MPSET_MUX_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

pub(crate) fn decode_mux_out_msg_tag(raw: &[u8; MPSET_MUX_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(crate) fn decode_mux_out_boosted_qos(raw: &[u8; MPSET_MUX_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(crate) fn decode_mux_out_restored_qos(raw: &[u8; MPSET_MUX_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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
