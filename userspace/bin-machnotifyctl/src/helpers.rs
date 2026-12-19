//! Syscall wrappers, wire constants, and formatting helpers for `bin-machnotifyctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EAGAIN: u64 = 35;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const KERN_MACH_PORT_NOTIFY_SUMMARY_OID: i32 = 247;

pub(crate) const DEV_MACHNOTIFY_CSTR: &[u8] = b"/dev/machnotify\0";

pub(crate) const MNOTIFY_IOC_REQUEST: u64 = 0xC020_4D01;
pub(crate) const MNOTIFY_IOC_QUEUE_OP: u64 = 0xC018_4D02;

pub(crate) const MNOTIFY_REQUEST_WIRE_LEN: usize = 32;
pub(crate) const MNOTIFY_QUEUE_OP_WIRE_LEN: usize = 24;

pub(crate) const MNOTIFY_REQ_OP_ALLOC_PORT: u32 = 1;
pub(crate) const MNOTIFY_REQ_OP_ARM_NOTIFY: u32 = 2;
pub(crate) const MNOTIFY_REQ_OP_DROP_SRIGHT: u32 = 3;
pub(crate) const MNOTIFY_REQ_OP_DESTROY_PORT: u32 = 4;

pub(crate) const MNOTIFY_QOP_SET_QLIMIT: u32 = 1;
pub(crate) const MNOTIFY_QOP_ENQUEUE_NONBLOCK: u32 = 2;

pub(crate) const MACH_NOTIFY_PORT_BASE: u32 = 0xA101;
pub(crate) const NOTIFY_DEST_NO_SENDERS: u32 = 0xB001;
pub(crate) const NOTIFY_DEST_DEAD_NAME: u32 = 0xB002;

pub(crate) const MACH_NOTIFY_NO_SENDERS: u32 = 70;
pub(crate) const MACH_NOTIFY_DEAD_NAME: u32 = 72;

pub(crate) fn encode_notify_request_wire(
    op: u32,
    port_name: u32,
    notify_port: u32,
    notify_msgid: u32,
    sync_or_srights: u32,
) -> [u8; MNOTIFY_REQUEST_WIRE_LEN] {
    let mut out = [0u8; MNOTIFY_REQUEST_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&port_name.to_le_bytes());
    out[8..12].copy_from_slice(&notify_port.to_le_bytes());
    out[12..16].copy_from_slice(&notify_msgid.to_le_bytes());
    out[16..20].copy_from_slice(&sync_or_srights.to_le_bytes());
    out
}

pub(crate) fn decode_req_port_name(raw: &[u8; MNOTIFY_REQUEST_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

pub(crate) fn decode_req_out_mscount(raw: &[u8; MNOTIFY_REQUEST_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(crate) fn decode_req_out_delivered_msgid(raw: &[u8; MNOTIFY_REQUEST_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(crate) fn decode_req_out_srights_rem(raw: &[u8; MNOTIFY_REQUEST_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

pub(crate) fn encode_queue_op_wire(
    op: u32,
    port_name: u32,
    qlimit_in: u32,
) -> [u8; MNOTIFY_QUEUE_OP_WIRE_LEN] {
    let mut out = [0u8; MNOTIFY_QUEUE_OP_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&port_name.to_le_bytes());
    out[8..12].copy_from_slice(&qlimit_in.to_le_bytes());
    out
}

pub(crate) fn decode_qop_out_qlimit(raw: &[u8; MNOTIFY_QUEUE_OP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
}

pub(crate) fn decode_qop_out_queued_msgs(raw: &[u8; MNOTIFY_QUEUE_OP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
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
