//! Low-level Darwin `x86_64` BSD syscall wrappers, `kevent` wire codecs, and
//! `/dev/fsevents` binary `kfs_event` TLV frame verifier for `bin-fswatch`.

use core::arch::asm;

pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_CHMOD: u32 = 15;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_FCNTL: u32 = 92;
pub(crate) const SYS_RENAME: u32 = 128;
pub(crate) const SYS_FLOCK: u32 = 131;
pub(crate) const SYS_SETXATTR: u32 = 236;
pub(crate) const SYS_SEMWAIT_SIGNAL: u32 = 334;
pub(crate) const SYS_KQUEUE: u32 = 362;
pub(crate) const SYS_KEVENT: u32 = 363;

pub(crate) const O_RDONLY: u64 = 0x0000;
pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const O_NONBLOCK: u64 = 0x0004;
pub(crate) const O_CREAT: u64 = 0x0200;
pub(crate) const O_TRUNC: u64 = 0x0400;
pub(crate) const F_SETFL: u64 = 4;

pub(crate) const LOCK_EX: u64 = 0x02;
pub(crate) const LOCK_UN: u64 = 0x08;

pub(crate) const EVFILT_VNODE: i16 = -4;
pub(crate) const EV_ADD: u16 = 0x0001;
pub(crate) const EV_ONESHOT: u16 = 0x0010;
pub(crate) const EV_CLEAR: u16 = 0x0020;

pub(crate) const NOTE_DELETE: u32 = 0x0001;
pub(crate) const NOTE_WRITE: u32 = 0x0002;
pub(crate) const NOTE_EXTEND: u32 = 0x0004;
pub(crate) const NOTE_ATTRIB: u32 = 0x0008;
pub(crate) const NOTE_LINK: u32 = 0x0010;
pub(crate) const NOTE_RENAME: u32 = 0x0020;
pub(crate) const NOTE_REVOKE: u32 = 0x0040;
pub(crate) const NOTE_FUNLOCK: u32 = 0x0100;

pub(crate) const FSEVENTS_CLONE: u64 = 0x8018_7301;
pub(crate) const FSEVENTS_GET_CURRENT_ID: u64 = 0x4008_7367;
pub(crate) const FSE_REPORT: i8 = 1;
pub(crate) const FSE_MAX_EVENTS: usize = 16;
const FSE_EVENTS_DROPPED: i32 = 999;
const FSE_ARG_DONE: u16 = 0xB33F;

#[repr(C)]
pub(crate) struct FsEventCloneArgs {
    pub(crate) event_list: *const i8,
    pub(crate) num_events: i32,
    pub(crate) event_queue_depth: i32,
    pub(crate) fd: *mut i32,
}

#[repr(C)]
pub(crate) struct Timespec {
    pub(crate) tv_sec: i64,
    pub(crate) tv_nsec: i64,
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
        in("rdx") a2,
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

pub(crate) unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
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
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

pub(crate) fn write_u32_hex(fd: i32, mut val: u32) {
    let hex = b"0123456789abcdef";
    unsafe { bsd_write(fd, b"0x") };
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut buf = [0u8; 8];
    let mut i = 8usize;
    while val > 0 {
        i -= 1;
        buf[i] = hex[(val & 0xF) as usize];
        val >>= 4;
    }
    unsafe { bsd_write(fd, &buf[i..8]) };
}

pub(crate) fn encode_kevent32(
    out: &mut [u8; 32],
    ident: u64,
    filter: i16,
    flags: u16,
    fflags: u32,
    data: i64,
    udata: u64,
) {
    out[0..8].copy_from_slice(&ident.to_le_bytes());
    out[8..10].copy_from_slice(&filter.to_le_bytes());
    out[10..12].copy_from_slice(&flags.to_le_bytes());
    out[12..16].copy_from_slice(&fflags.to_le_bytes());
    out[16..24].copy_from_slice(&data.to_le_bytes());
    out[24..32].copy_from_slice(&udata.to_le_bytes());
}

pub(crate) fn decode_kevent32(raw: &[u8]) -> (u64, i16, u32) {
    let ident = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let filter = i16::from_le_bytes([raw[8], raw[9]]);
    let fflags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (ident, filter, fflags)
}

/// Counts complete binary `kfs_event` records in `buf[..n]`, verifying `FSE_ARG_DONE (0xb33f)` framing.
pub(crate) fn count_kfs_event_packets(buf: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    let mut count = 0usize;
    while off < buf.len() {
        if off + 8 > buf.len() {
            return None;
        }
        let ev_type = i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        off += 8; // type (4B) + pid (4B)
        if ev_type == FSE_EVENTS_DROPPED {
            if off + 2 > buf.len() {
                return None;
            }
            let done = u16::from_le_bytes([buf[off], buf[off + 1]]);
            if done != FSE_ARG_DONE {
                return None;
            }
            off += 2;
            count += 1;
            continue;
        }
        let mut saw_done = false;
        while off + 2 <= buf.len() {
            let tag = u16::from_le_bytes([buf[off], buf[off + 1]]);
            if tag == FSE_ARG_DONE {
                off += 2;
                saw_done = true;
                break;
            }
            if off + 4 > buf.len() {
                return None;
            }
            let alen = u16::from_le_bytes([buf[off + 2], buf[off + 3]]) as usize;
            off += 4;
            if off + alen > buf.len() {
                return None;
            }
            off += alen;
        }
        if !saw_done {
            return None;
        }
        count += 1;
    }
    Some(count)
}

pub(crate) fn copy_cstr_with_suffix(dst: &mut [u8], base: &[u8], suffix: &[u8]) -> Option<usize> {
    let total = base.len().saturating_add(suffix.len());
    if total + 1 > dst.len() {
        return None;
    }
    dst[..base.len()].copy_from_slice(base);
    dst[base.len()..total].copy_from_slice(suffix);
    dst[total] = 0;
    Some(total)
}
