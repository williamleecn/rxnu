//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::asm;

pub(super) const SYS_READ: u32 = 3;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_ACCEPT: u32 = 30;
pub(super) const SYS_GETPEERNAME: u32 = 31;
pub(super) const SYS_GETSOCKNAME: u32 = 32;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SOCKET: u32 = 97;
pub(super) const SYS_CONNECT: u32 = 98;
pub(super) const SYS_BIND: u32 = 104;
pub(super) const SYS_LISTEN: u32 = 106;
pub(super) const SYS_SHUTDOWN: u32 = 134;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDONLY: u64 = 0;
pub(super) const AF_VSOCK: u64 = 40;
pub(super) const SOCK_STREAM: u64 = 1;
pub(super) const SHUT_WR: u64 = 1;
pub(super) const IOCTL_VM_SOCKETS_GET_LOCAL_CID: u64 = 0x07B9;
pub(super) const VSOCK_ECHO_PORT: u32 = 9040;

pub(super) const PING_MSG: &[u8] = b"RXNU_M74_VSOCK_PING";
pub(super) const PONG_MSG: &[u8] = b"RXNU_M74_VSOCK_PONG";

#[inline(always)]
pub(super) unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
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
        Ok((rax, rdx))
    }
}

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn encode_sockaddr_vm(cid: u32, port: u32) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_VSOCK as u8;
    sa[4..8].copy_from_slice(&port.to_le_bytes());
    sa[8..12].copy_from_slice(&cid.to_le_bytes());
    sa
}

pub(super) fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

pub(super) fn parse_key_u64(hay: &[u8], key: &[u8]) -> Option<u64> {
    if hay.len() < key.len() {
        return None;
    }
    let mut i = 0;
    while i + key.len() <= hay.len() {
        if &hay[i..i + key.len()] == key {
            let mut p = i + key.len();
            let mut v = 0u64;
            let mut any = false;
            while p < hay.len() && hay[p].is_ascii_digit() {
                v = v * 10 + (hay[p] - b'0') as u64;
                any = true;
                p += 1;
            }
            return if any { Some(v) } else { None };
        }
        i += 1;
    }
    None
}

