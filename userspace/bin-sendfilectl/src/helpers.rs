//! Syscall wrappers, wire constants, and formatting helpers for `bin-sendfilectl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_SOCKETPAIR: u32 = 135;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_MSGCTL: u32 = 258;
pub(crate) const SYS_MSGGET: u32 = 259;
pub(crate) const SYS_MSGSND: u32 = 260;
pub(crate) const SYS_MSGRCV: u32 = 261;
pub(crate) const SYS_SENDFILE: u32 = 337;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const KERN_SYSV_MSG_SENDFILE_SUMMARY_OID: i32 = 178;

pub(crate) const IPC_PRIVATE: u64 = 0;
pub(crate) const IPC_CREAT: u64 = 0o01000;
pub(crate) const IPC_NOWAIT: u64 = 0o04000;
pub(crate) const IPC_RMID: u64 = 0;
pub(crate) const IPC_STAT: u64 = 2;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const O_CREAT: u64 = 0x0200;
pub(crate) const O_TRUNC: u64 = 0x0400;

pub(crate) const AF_UNIX: u64 = 1;
pub(crate) const SOCK_STREAM: u64 = 1;

pub(crate) const MSQID_DS64_LEN: usize = 120;
pub(crate) const MSQID_DS64_OFF_QNUM: usize = 48;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SysvMsgBuf16 {
    pub(crate) mtype: i64,
    pub(crate) mtext: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct IoVec64 {
    pub(crate) iov_base: u64,
    pub(crate) iov_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SfHdtr64 {
    pub(crate) headers: u64,
    pub(crate) hdr_cnt: i32,
    pub(crate) _pad0: i32,
    pub(crate) trailers: u64,
    pub(crate) trl_cnt: i32,
    pub(crate) _pad1: i32,
}

const _: [(); 24] = [(); core::mem::size_of::<SysvMsgBuf16>()];
const _: [(); 16] = [(); core::mem::size_of::<IoVec64>()];
const _: [(); 32] = [(); core::mem::size_of::<SfHdtr64>()];

impl SysvMsgBuf16 {
    pub(crate) fn from_payload(mtype: i64, payload: &[u8]) -> Self {
        let mut mtext = [0u8; 16];
        let n = payload.len().min(mtext.len());
        mtext[..n].copy_from_slice(&payload[..n]);
        Self { mtype, mtext }
    }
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

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}
