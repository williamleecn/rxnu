//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-machqlimctl`.

use super::*;

pub(super) fn encode_config_port_wire(
    op: u32,
    port_id: u32,
    qlimit: u16,
    per_sender_cap: u16,
    context_cookie: u64,
) -> [u8; MQLIM_CONFIG_WIRE_LEN] {
    let mut out = [0u8; MQLIM_CONFIG_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&port_id.to_le_bytes());
    out[8..10].copy_from_slice(&qlimit.to_le_bytes());
    out[10..12].copy_from_slice(&per_sender_cap.to_le_bytes());
    out[16..24].copy_from_slice(&context_cookie.to_le_bytes());
    out
}

pub(super) fn decode_config_out_woken_sender_tid(raw: &[u8; MQLIM_CONFIG_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

pub(super) fn encode_enqueue_arbitrate_wire(
    port_id: u32,
    sender_tid: u32,
    send_flags: u32,
    qos_tier: u8,
    rel_prio: u8,
    msg_bytes: u16,
    msg_tag: u64,
) -> [u8; MQLIM_ENQUEUE_WIRE_LEN] {
    let mut out = [0u8; MQLIM_ENQUEUE_WIRE_LEN];
    out[0..4].copy_from_slice(&port_id.to_le_bytes());
    out[4..8].copy_from_slice(&sender_tid.to_le_bytes());
    out[8..12].copy_from_slice(&send_flags.to_le_bytes());
    out[12] = qos_tier;
    out[13] = rel_prio;
    out[14..16].copy_from_slice(&msg_bytes.to_le_bytes());
    out[16..24].copy_from_slice(&msg_tag.to_le_bytes());
    out
}

pub(super) fn decode_enqueue_out_verdict(raw: &[u8; MQLIM_ENQUEUE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(super) fn decode_enqueue_out_inherited_qos(raw: &[u8; MQLIM_ENQUEUE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}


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
