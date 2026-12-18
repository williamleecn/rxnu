//! Low-level Darwin `x86_64` BSD syscall wrappers, `/dev/pf` `ioctl` constants,
//! PF rule wire builders, and `sockaddr_in` / `sockaddr_in6` encoders for `bin-pfctl-lite`.

use core::arch::asm;

const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_RECVFROM: u32 = 29;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SOCKET: u32 = 97;
pub(crate) const SYS_BIND: u32 = 104;
pub(crate) const SYS_SENDTO: u32 = 133;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const AF_INET: u8 = 2;
pub(crate) const AF_INET6: u8 = 30;
pub(crate) const SOCK_DGRAM: u64 = 2;
pub(crate) const IPPROTO_UDP: u8 = 17;
pub(crate) const IPPROTO_ICMPV6: u8 = 58;

pub(crate) const PF_PASS: u8 = 0;
pub(crate) const PF_DROP: u8 = 1;
pub(crate) const PF_IN: u8 = 1;
pub(crate) const PF_OUT: u8 = 2;
pub(crate) const PF_STATE_NONE: u8 = 0;
pub(crate) const PF_STATE_NORMAL: u8 = 1;
pub(crate) const PFRULE_QUICK: u8 = 0x01;

pub(crate) const DIOCSTART: u64 = 0x2000_4401;
pub(crate) const DIOCSTOP: u64 = 0x2000_4402;
pub(crate) const DIOCGETSTATUS: u64 = 0xC1B8_4415;
pub(crate) const DIOCADDRULE_LITE: u64 = 0xC060_4404;
pub(crate) const DIOCGETRULES_LITE: u64 = 0xC060_4406;
pub(crate) const DIOCGETRULE_LITE: u64 = 0xC060_4407;
pub(crate) const DIOCCLRSTATES_LITE: u64 = 0xC008_4412;
pub(crate) const DIOCGETSTATES_LITE: u64 = 0xC010_4419;
pub(crate) const DIOCBEGINRULES_LITE: u64 = 0xC008_4451;
pub(crate) const DIOCCOMMITRULES_LITE: u64 = 0x8008_4452;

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

#[inline(always)]
pub(crate) unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

pub(crate) fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + ((val % 10) as u8);
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

pub(crate) unsafe fn cstr_eq(mut p: *const u8, lit: &[u8]) -> bool {
    if p.is_null() {
        return false;
    }
    for &b in lit {
        if *p != b {
            return false;
        }
        p = p.add(1);
    }
    *p == 0
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rule_wire(
    ticket: u32,
    action: u8,
    direction: u8,
    af: u8,
    proto: u8,
    keep_state: u8,
    dst_prefix_len: u8,
    flags: u8,
    dst_port: u16,
    dst_addr: [u8; 16],
) -> [u8; 96] {
    let mut r = [0u8; 96];
    r[0..4].copy_from_slice(&ticket.to_le_bytes());
    r[8] = action;
    r[9] = direction;
    r[10] = af;
    r[11] = proto;
    r[12] = keep_state;
    r[14] = dst_prefix_len;
    r[15] = flags;
    r[20..22].copy_from_slice(&dst_port.to_le_bytes());
    r[22..24].copy_from_slice(&dst_port.to_le_bytes());
    r[40..56].copy_from_slice(&dst_addr);
    r
}

pub(crate) fn encode_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET;
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

pub(crate) fn encode_sockaddr_in6_loopback() -> [u8; 28] {
    let mut sa6 = [0u8; 28];
    sa6[0] = 28;
    sa6[1] = AF_INET6;
    sa6[23] = 1; // ::1
    sa6
}
