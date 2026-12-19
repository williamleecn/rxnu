//! SipHash-2-4 `TCP-AO` MAC computation, `ioctl` wire codecs, and BSD syscall/sysctl
//! helpers for `/usr/bin/tcpaoctl`.

use core::arch::asm;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;
const CTL_KERN: i32 = 1;

pub(crate) const KERN_NET_TCP_AO_PAWS_SUMMARY_OID: i32 = 278;
pub(crate) const SYSCTL_NET_TCP_AO_PAWS_SUMMARY: &[u8] = b"kern.net_tcp_ao_paws_summary";
pub(crate) const DEV_TCPAO_CSTR: &[u8] = b"/dev/tcpao\0";

pub(crate) const TCPAO_IOC_MKT_CONTROL: u64 = 0xC030_4101;
pub(crate) const TCPAO_IOC_VERIFY_SEGMENT: u64 = 0xC028_4102;

pub(crate) const TCPAO_MKT_WIRE_LEN: usize = 48;
pub(crate) const TCPAO_VERIFY_WIRE_LEN: usize = 40;

pub(crate) const TCPAO_OP_INSTALL_MKT: u32 = 1;
pub(crate) const TCPAO_OP_ROTATE_RNEXT: u32 = 2;

const TCPAO_KIND_OPT: u8 = 29;
const SHA256_MIX_C0: u64 = 0x6a09_e667_bb67_ae85;
const SHA256_MIX_C1: u64 = 0x3c6e_f372_a54f_f53a;

pub(crate) const TEST_CONN_ID: u32 = 197;
pub(crate) const TEST_SNE_EPOCH: u32 = 1;
pub(crate) const TEST_TCP_SEQ: u32 = 1_000;
pub(crate) const TEST_TS_VAL: u32 = 5_000;
pub(crate) const STALE_PAWS_TS_VAL: u32 = 4_999;
pub(crate) const TEST_RCV_NXT: u32 = 1_000;

pub(crate) const KEY_ID_1: u8 = 1;
pub(crate) const KEY_ID_2: u8 = 2;

pub(crate) const MKT1_SECRET_LO: u64 = 0x1122_3344_5566_7788;
pub(crate) const MKT1_SECRET_HI: u64 = 0x99AA_BBCC_DDEE_FF01;

pub(crate) const MKT2_SECRET_LO: u64 = 0xA1B2_C3D4_E5F6_0718;
pub(crate) const MKT2_SECRET_HI: u64 = 0x192A_3B4C_5D6E_7F80;

#[inline]
const fn sipround(mut v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64, u64, u64) {
    v0 = v0.wrapping_add(v1);
    v1 = v1.rotate_left(13);
    v1 ^= v0;
    v0 = v0.rotate_left(32);

    v2 = v2.wrapping_add(v3);
    v3 = v3.rotate_left(16);
    v3 ^= v2;

    v0 = v0.wrapping_add(v3);
    v3 = v3.rotate_left(21);
    v3 ^= v0;

    v2 = v2.wrapping_add(v1);
    v1 = v1.rotate_left(17);
    v1 ^= v2;
    v2 = v2.rotate_left(32);

    (v0, v1, v2, v3)
}

const fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let len = msg.len();
    let full_end = len & !7;
    let mut offset = 0usize;

    while offset < full_end {
        let m = (msg[offset] as u64)
            | ((msg[offset + 1] as u64) << 8)
            | ((msg[offset + 2] as u64) << 16)
            | ((msg[offset + 3] as u64) << 24)
            | ((msg[offset + 4] as u64) << 32)
            | ((msg[offset + 5] as u64) << 40)
            | ((msg[offset + 6] as u64) << 48)
            | ((msg[offset + 7] as u64) << 56);
        v3 ^= m;
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
        v0 ^= m;
        offset += 8;
    }

    let mut b = ((len & 0xff) as u64) << 56;
    let rem = len - full_end;
    let mut idx = 0usize;
    while idx < rem {
        b |= (msg[full_end + idx] as u64) << (idx * 8);
        idx += 1;
    }

    v3 ^= b;
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xff;
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[allow(clippy::too_many_arguments)]
pub(crate) const fn compute_tcpao_mac64(
    secret_lo: u64,
    secret_hi: u64,
    conn_id: u32,
    sne_epoch: u32,
    key_id: u8,
    tcp_seq: u32,
    ts_val: u32,
    seg_flags: u8,
) -> u64 {
    let cid = conn_id.to_le_bytes();
    let sne = sne_epoch.to_le_bytes();
    let seq = tcp_seq.to_le_bytes();
    let tsv = ts_val.to_le_bytes();

    let frame: [u8; 19] = [
        TCPAO_KIND_OPT,
        key_id,
        seg_flags,
        cid[0],
        cid[1],
        cid[2],
        cid[3],
        sne[0],
        sne[1],
        sne[2],
        sne[3],
        seq[0],
        seq[1],
        seq[2],
        seq[3],
        tsv[0],
        tsv[1],
        tsv[2],
        tsv[3],
    ];

    let inner = siphash24(secret_lo, secret_hi, &frame);
    let outer_k0 = secret_hi.wrapping_add(SHA256_MIX_C0) ^ inner.rotate_left(17);
    let outer_k1 = secret_lo.wrapping_add(SHA256_MIX_C1) ^ inner;
    let p = inner.to_le_bytes();
    let outer_frame: [u8; 27] = [
        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], frame[0], frame[1], frame[2], frame[3],
        frame[4], frame[5], frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
        frame[12], frame[13], frame[14], frame[15], frame[16], frame[17], frame[18],
    ];
    let tag = siphash24(outer_k0, outer_k1, &outer_frame);
    if tag == 0 {
        1
    } else {
        tag
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_mkt_control_wire(
    op: u32,
    conn_id: u32,
    send_key_id: u8,
    rnext_key_id: u8,
    sample_seg_flags: u16,
    sne_epoch: u32,
    mkt_secret_lo: u64,
    mkt_secret_hi: u64,
) -> [u8; TCPAO_MKT_WIRE_LEN] {
    let mut out = [0u8; TCPAO_MKT_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&conn_id.to_le_bytes());
    out[8] = send_key_id;
    out[9] = rnext_key_id;
    out[10..12].copy_from_slice(&sample_seg_flags.to_le_bytes());
    out[12..16].copy_from_slice(&sne_epoch.to_le_bytes());
    out[16..24].copy_from_slice(&mkt_secret_lo.to_le_bytes());
    out[24..32].copy_from_slice(&mkt_secret_hi.to_le_bytes());
    out
}

pub(crate) fn decode_mkt_out_sample_mac64(raw: &[u8; TCPAO_MKT_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

pub(crate) fn decode_mkt_out_mkt_rotations(raw: &[u8; TCPAO_MKT_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

pub(crate) fn encode_verify_segment_wire(
    conn_id: u32,
    tcp_seq: u32,
    ts_val: u32,
    key_id: u8,
    seg_flags: u8,
    mac64: u64,
    rcv_nxt: u32,
) -> [u8; TCPAO_VERIFY_WIRE_LEN] {
    let mut out = [0u8; TCPAO_VERIFY_WIRE_LEN];
    out[0..4].copy_from_slice(&conn_id.to_le_bytes());
    out[4..8].copy_from_slice(&tcp_seq.to_le_bytes());
    out[8..12].copy_from_slice(&ts_val.to_le_bytes());
    out[12] = key_id;
    out[13] = seg_flags;
    out[16..24].copy_from_slice(&mac64.to_le_bytes());
    out[24..28].copy_from_slice(&rcv_nxt.to_le_bytes());
    out
}

pub(crate) fn decode_verify_out_accepted(raw: &[u8; TCPAO_VERIFY_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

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

pub(crate) fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

pub(crate) fn ioctl_rc(fd: u64, req: u64, buf: &mut [u8]) -> isize {
    match unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) } {
        Ok(v) => v as isize,
        Err(errno) => -(errno.max(1) as isize),
    }
}

pub(crate) fn sysctlbyname_summary(
    name: &[u8],
    fallback_oid: i32,
    out_buf: &mut [u8],
) -> Result<usize, u64> {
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

pub(crate) fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

pub(crate) fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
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
