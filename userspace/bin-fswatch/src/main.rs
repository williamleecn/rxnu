#![no_std]
#![no_main]

//! `/usr/bin/fswatch` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising real-time XNU `kqueue` `EVFILT_VNODE` (`-4`) and `/dev/fsevents` (`FSEVENTS_CLONE`,
//! `FSEVENTS_GET_CURRENT_ID`, binary `kfs_event` + `FSE_ARG_DONE = 0xb33f` TLV packets).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_CHMOD: u32 = 15;
const SYS_IOCTL: u32 = 54;
const SYS_FCNTL: u32 = 92;
const SYS_RENAME: u32 = 128;
const SYS_FLOCK: u32 = 131;
const SYS_SETXATTR: u32 = 236;
const SYS_NANOSLEEP: u32 = 240;
const SYS_KQUEUE: u32 = 362;
const SYS_KEVENT: u32 = 363;

const O_RDONLY: u64 = 0x0000;
const O_RDWR: u64 = 0x0002;
const O_NONBLOCK: u64 = 0x0004;
const O_CREAT: u64 = 0x0200;
const O_TRUNC: u64 = 0x0400;
const F_SETFL: u64 = 4;

const LOCK_EX: u64 = 0x02;
const LOCK_UN: u64 = 0x08;

const EVFILT_VNODE: i16 = -4;
const EV_ADD: u16 = 0x0001;
const EV_ONESHOT: u16 = 0x0010;
const EV_CLEAR: u16 = 0x0020;

const NOTE_DELETE: u32 = 0x0001;
const NOTE_WRITE: u32 = 0x0002;
const NOTE_EXTEND: u32 = 0x0004;
const NOTE_ATTRIB: u32 = 0x0008;
const NOTE_LINK: u32 = 0x0010;
const NOTE_RENAME: u32 = 0x0020;
const NOTE_REVOKE: u32 = 0x0040;
const NOTE_FUNLOCK: u32 = 0x0100;

const FSEVENTS_CLONE: u64 = 0x8018_7301;
const FSEVENTS_GET_CURRENT_ID: u64 = 0x4008_7367;
const FSE_REPORT: i8 = 1;
const FSE_MAX_EVENTS: usize = 16;
const FSE_EVENTS_DROPPED: i32 = 999;
const FSE_ARG_DONE: u16 = 0xB33F;

#[repr(C)]
struct FsEventCloneArgs {
    event_list: *const i8,
    num_events: i32,
    event_queue_depth: i32,
    fd: *mut i32,
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fswatch_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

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
unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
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

unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

fn write_u64_dec(fd: i32, mut val: u64) {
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

fn write_u32_hex(fd: i32, mut val: u32) {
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

fn encode_kevent32(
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

fn decode_kevent32(raw: &[u8]) -> (u64, i16, u32) {
    let ident = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let filter = i16::from_le_bytes([raw[8], raw[9]]);
    let fflags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (ident, filter, fflags)
}

/// Counts complete binary `kfs_event` records in `buf[..n]`, verifying `FSE_ARG_DONE (0xb33f)` framing.
fn count_kfs_event_packets(buf: &[u8]) -> Option<usize> {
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

fn copy_cstr_with_suffix(dst: &mut [u8], base: &[u8], suffix: &[u8]) -> Option<usize> {
    let total = base.len().saturating_add(suffix.len());
    if total + 1 > dst.len() {
        return None;
    }
    dst[..base.len()].copy_from_slice(base);
    dst[base.len()..total].copy_from_slice(suffix);
    dst[total] = 0;
    Some(total)
}

unsafe fn run_fsevents_and_vnode_selftest(base_path: &[u8]) -> i32 {
    let mut target_c = [0u8; 512];
    let mut renamed_c = [0u8; 512];
    let mut parent_c = [0u8; 512];
    if copy_cstr_with_suffix(&mut target_c, base_path, b"").is_none() {
        bsd_write(2, b"fswatch: path too long\n");
        return 1;
    }
    if copy_cstr_with_suffix(&mut renamed_c, base_path, b".moved").is_none() {
        bsd_write(2, b"fswatch: moved path too long\n");
        return 1;
    }
    let last_slash = base_path.iter().rposition(|&b| b == b'/').unwrap_or(0);
    let parent_slice = if last_slash == 0 {
        &b"/"[..]
    } else {
        &base_path[..last_slash]
    };
    if copy_cstr_with_suffix(&mut parent_c, parent_slice, b"").is_none() {
        return 1;
    }

    let dev_fse = b"/dev/fsevents\0";
    let ctrl_fd = match bsd_syscall6(SYS_OPEN, dev_fse.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: open /dev/fsevents failed\n");
            return 1;
        }
    };
    let mask = [FSE_REPORT; FSE_MAX_EVENTS];
    let mut clone_fd: i32 = -1;
    let clone_args = FsEventCloneArgs {
        event_list: mask.as_ptr(),
        num_events: FSE_MAX_EVENTS as i32,
        event_queue_depth: 128,
        fd: &mut clone_fd,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        ctrl_fd as u64,
        FSEVENTS_CLONE,
        (&clone_args as *const FsEventCloneArgs) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || clone_fd < 0
    {
        bsd_write(2, b"fswatch: ioctl FSEVENTS_CLONE failed\n");
        return 1;
    }
    let _ = bsd_syscall6(SYS_CLOSE, ctrl_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_FCNTL, clone_fd as u64, F_SETFL, O_NONBLOCK, 0, 0, 0);

    let kq_fd = match bsd_syscall6(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: kqueue failed\n");
            return 1;
        }
    };
    let dir_fd = match bsd_syscall6(SYS_OPEN, parent_c.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: open parent dir failed\n");
            return 1;
        }
    };
    let file_fd = match bsd_syscall6(
        SYS_OPEN,
        target_c.as_ptr() as u64,
        O_RDWR | O_CREAT | O_TRUNC,
        0o644,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: create target failed\n");
            return 1;
        }
    };

    let watch_mask = NOTE_DELETE
        | NOTE_WRITE
        | NOTE_EXTEND
        | NOTE_ATTRIB
        | NOTE_LINK
        | NOTE_RENAME
        | NOTE_REVOKE
        | NOTE_FUNLOCK;
    let mut ch_buf = [0u8; 64];
    let mut ch0 = [0u8; 32];
    let mut ch1 = [0u8; 32];
    encode_kevent32(
        &mut ch0,
        file_fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_CLEAR,
        watch_mask,
        0,
        1,
    );
    encode_kevent32(
        &mut ch1,
        dir_fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_CLEAR,
        NOTE_WRITE | NOTE_LINK,
        0,
        2,
    );
    ch_buf[0..32].copy_from_slice(&ch0);
    ch_buf[32..64].copy_from_slice(&ch1);

    let zero_ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if bsd_syscall6(
        SYS_KEVENT,
        kq_fd as u64,
        ch_buf.as_ptr() as u64,
        2,
        0,
        0,
        (&zero_ts as *const Timespec) as u64,
    )
    .is_err()
    {
        bsd_write(2, b"fswatch: register EVFILT_VNODE failed\n");
        return 1;
    }

    let payload = b"RXNU_M52_EVFILT_VNODE_AND_FSEVENTS_OK\n";
    let _ = bsd_syscall6(
        SYS_WRITE,
        file_fd as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CHMOD, target_c.as_ptr() as u64, 0o640, 0, 0, 0, 0);
    let xattr_name = b"com.rxnu.m52\0";
    let xattr_val = b"FSEVENTS_XATTR_OK";
    let _ = bsd_syscall6(
        SYS_SETXATTR,
        target_c.as_ptr() as u64,
        xattr_name.as_ptr() as u64,
        xattr_val.as_ptr() as u64,
        xattr_val.len() as u64,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_FLOCK, file_fd as u64, LOCK_EX, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_FLOCK, file_fd as u64, LOCK_UN, 0, 0, 0, 0);
    let _ = bsd_syscall6(
        SYS_RENAME,
        target_c.as_ptr() as u64,
        renamed_c.as_ptr() as u64,
        0,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_UNLINK, renamed_c.as_ptr() as u64, 0, 0, 0, 0, 0);

    let mut ev_buf = [0u8; 128];
    let nev = match bsd_syscall6(
        SYS_KEVENT,
        kq_fd as u64,
        0,
        0,
        ev_buf.as_mut_ptr() as u64,
        4,
        (&zero_ts as *const Timespec) as u64,
    ) {
        Ok(n) => n as usize,
        Err(_) => 0,
    };

    let mut file_fflags = 0u32;
    let mut dir_fflags = 0u32;
    let mut idx = 0usize;
    while idx < nev {
        let (ident, filt, ff) = decode_kevent32(&ev_buf[idx * 32..(idx + 1) * 32]);
        if filt == EVFILT_VNODE {
            if ident == (file_fd as u64) {
                file_fflags |= ff;
            } else if ident == (dir_fd as u64) {
                dir_fflags |= ff;
            }
        }
        idx += 1;
    }

    let mut fse_wire = [0u8; 4096];
    let mut total_pkts = 0usize;
    while let Ok(n) = bsd_syscall6(
        SYS_READ,
        clone_fd as u64,
        fse_wire.as_mut_ptr() as u64,
        fse_wire.len() as u64,
        0,
        0,
        0,
    ) {
        let nb = n as usize;
        if nb == 0 {
            break;
        }
        match count_kfs_event_packets(&fse_wire[..nb]) {
            Some(c) => total_pkts += c,
            None => {
                bsd_write(2, b"fswatch: malformed kfs_event TLV stream\n");
                return 1;
            }
        }
    }

    let mut cur_id: u64 = 0;
    let _ = bsd_syscall6(
        SYS_IOCTL,
        clone_fd as u64,
        FSEVENTS_GET_CURRENT_ID,
        (&mut cur_id as *mut u64) as u64,
        0,
        0,
        0,
    );

    let _ = bsd_syscall6(SYS_CLOSE, file_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, dir_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, kq_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, clone_fd as u64, 0, 0, 0, 0, 0);

    let required_file_notes =
        NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_FUNLOCK | NOTE_RENAME | NOTE_DELETE;
    let ok = (file_fflags & required_file_notes) == required_file_notes
        && (dir_fflags & NOTE_WRITE) != 0
        && total_pkts >= 6
        && cur_id >= 6;

    bsd_write(1, b"fswatch: vnode_fflags=");
    write_u32_hex(1, file_fflags);
    bsd_write(1, b" dir_fflags=");
    write_u32_hex(1, dir_fflags);
    bsd_write(1, b" fsevents_packets=");
    write_u64_dec(1, total_pkts as u64);
    bsd_write(1, b" current_id=");
    write_u64_dec(1, cur_id);
    if ok {
        bsd_write(1, b" status=OK\n");
        0
    } else {
        bsd_write(1, b" status=FAIL\n");
        1
    }
}

unsafe fn run_oneshot_watch(path_cptr: *const u8, path_bytes: &[u8]) -> i32 {
    let fd = match bsd_syscall6(SYS_OPEN, path_cptr as u64, O_RDONLY, 0, 0, 0, 0) {
        Ok(v) => v as i32,
        Err(_) => {
            bsd_write(2, b"fswatch: open target failed\n");
            return 1;
        }
    };
    let kq = match bsd_syscall6(SYS_KQUEUE, 0, 0, 0, 0, 0, 0) {
        Ok(v) => v as i32,
        Err(_) => return 1,
    };
    let mut ch = [0u8; 32];
    encode_kevent32(
        &mut ch,
        fd as u64,
        EVFILT_VNODE,
        EV_ADD | EV_ONESHOT,
        0x01FF,
        0,
        0,
    );
    let zero_ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if bsd_syscall6(
        SYS_KEVENT,
        kq as u64,
        ch.as_ptr() as u64,
        1,
        0,
        0,
        (&zero_ts as *const Timespec) as u64,
    )
    .is_err()
    {
        return 1;
    }
    let nap = Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    let mut ev = [0u8; 32];
    for _ in 0..500 {
        if let Ok(n) = bsd_syscall6(
            SYS_KEVENT,
            kq as u64,
            0,
            0,
            ev.as_mut_ptr() as u64,
            1,
            (&zero_ts as *const Timespec) as u64,
        ) {
            if n > 0 {
                let (_, _, ff) = decode_kevent32(&ev);
                bsd_write(1, b"fswatch: event path=");
                bsd_write(1, path_bytes);
                bsd_write(1, b" fflags=");
                write_u32_hex(1, ff);
                bsd_write(1, b"\n");
                let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
                let _ = bsd_syscall6(SYS_CLOSE, kq as u64, 0, 0, 0, 0, 0);
                return 0;
            }
        }
        let _ = bsd_syscall6(
            SYS_NANOSLEEP,
            (&nap as *const Timespec) as u64,
            0,
            0,
            0,
            0,
            0,
        );
    }
    let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, kq as u64, 0, 0, 0, 0, 0);
    bsd_write(2, b"fswatch: timed out waiting for vnode event\n");
    1
}

#[no_mangle]
pub unsafe extern "C" fn fswatch_entry(argc: usize, argv: *const *const u8) -> i32 {
    if argc < 3 {
        bsd_write(
            2,
            b"usage: fswatch [--selftest <path> | -1 <existing_path>]\n",
        );
        return 1;
    }
    let mode = cstr_slice(*argv.add(1));
    let arg_ptr = *argv.add(2);
    let arg_bytes = cstr_slice(arg_ptr);
    if mode == b"--selftest" {
        run_fsevents_and_vnode_selftest(arg_bytes)
    } else if mode == b"-1" {
        run_oneshot_watch(arg_ptr, arg_bytes)
    } else {
        bsd_write(2, b"fswatch: unknown option\n");
        1
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let _ = bsd_syscall6(1, 99, 0, 0, 0, 0, 0);
        asm!("ud2", options(noreturn));
    }
}
