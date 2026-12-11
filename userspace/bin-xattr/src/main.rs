#![no_std]
#![no_main]

//! `/usr/bin/xattr` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! supporting Apple `xattr(1)` extended attribute commands (`-w`, `-p`, `-d`, `-l`, default list)
//! plus `--apfs-role-dev <role_dec> <path>` exercising live `#242 fsctl` (`APFSIOC_GET_DEV_BY_ROLE`,
//! `APFSIOC_GET_VOLUME_INFO`, `FSIOC_SYNC_VOLUME`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_GETXATTR: u32 = 234;
const SYS_SETXATTR: u32 = 236;
const SYS_REMOVEXATTR: u32 = 238;
const SYS_LISTXATTR: u32 = 240;
const SYS_FSCTL: u32 = 242;

const FSIOC_SYNC_VOLUME: u64 = 0x8004_4101;
const APFSIOC_GET_DEV_BY_ROLE: u64 = 0xC084_4A45;
const APFSIOC_GET_VOLUME_INFO: u64 = 0x4020_4A46;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call xattr_entry",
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

fn parse_u16_dec(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if !(b'0'..=b'9').contains(&b) {
            return None;
        }
        v = v.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    u16::try_from(v).ok()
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

#[no_mangle]
pub unsafe extern "C" fn xattr_entry(argc: usize, argv: *const *const u8) -> i32 {
    if argc < 2 {
        bsd_write(2, b"usage: xattr [-l] [-w attr val] [-p attr] [-d attr] file\n");
        return 1;
    }

    let a1 = cstr_slice(*argv.add(1));
    if a1 == b"-w" {
        if argc < 5 {
            bsd_write(2, b"xattr: -w requires attr_name attr_value file\n");
            return 1;
        }
        let attr_p = *argv.add(2);
        let val_s = cstr_slice(*argv.add(3));
        let file_p = *argv.add(4);
        match bsd_syscall6(
            SYS_SETXATTR,
            file_p as u64,
            attr_p as u64,
            val_s.as_ptr() as u64,
            val_s.len() as u64,
            0,
            0,
        ) {
            Ok(_) => 0,
            Err(_) => {
                bsd_write(2, b"xattr: setxattr failed\n");
                1
            }
        }
    } else if a1 == b"-p" {
        if argc < 4 {
            bsd_write(2, b"xattr: -p requires attr_name file\n");
            return 1;
        }
        let attr_p = *argv.add(2);
        let file_p = *argv.add(3);
        let mut buf = [0u8; 4096];
        match bsd_syscall6(
            SYS_GETXATTR,
            file_p as u64,
            attr_p as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            0,
            0,
        ) {
            Ok(n) => {
                let take = (n as usize).min(buf.len());
                bsd_write(1, &buf[..take]);
                bsd_write(1, b"\n");
                0
            }
            Err(_) => {
                bsd_write(2, b"xattr: No such xattr\n");
                1
            }
        }
    } else if a1 == b"-d" {
        if argc < 4 {
            bsd_write(2, b"xattr: -d requires attr_name file\n");
            return 1;
        }
        let attr_p = *argv.add(2);
        let file_p = *argv.add(3);
        match bsd_syscall6(SYS_REMOVEXATTR, file_p as u64, attr_p as u64, 0, 0, 0, 0) {
            Ok(_) => 0,
            Err(_) => {
                bsd_write(2, b"xattr: removexattr failed\n");
                1
            }
        }
    } else if a1 == b"--apfs-role-dev" {
        if argc < 4 {
            bsd_write(2, b"xattr: --apfs-role-dev <role> <path>\n");
            return 1;
        }
        let Some(role) = parse_u16_dec(cstr_slice(*argv.add(2))) else {
            bsd_write(2, b"xattr: invalid role\n");
            return 1;
        };
        let path_p = *argv.add(3);
        let mut req = [0u8; 132];
        req[0..2].copy_from_slice(&role.to_le_bytes());
        if bsd_syscall6(
            SYS_FSCTL,
            path_p as u64,
            APFSIOC_GET_DEV_BY_ROLE,
            req.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
        .is_err()
        {
            bsd_write(2, b"xattr: APFSIOC_GET_DEV_BY_ROLE failed\n");
            return 1;
        }
        let mut dlen = 0usize;
        while 4 + dlen < req.len() && req[4 + dlen] != 0 {
            dlen += 1;
        }
        let sync_flag: u32 = 1;
        let _ = bsd_syscall6(
            SYS_FSCTL,
            path_p as u64,
            FSIOC_SYNC_VOLUME,
            (&sync_flag as *const u32) as u64,
            0,
            0,
            0,
        );
        let mut vinfo = [0u8; 32];
        let xid = if bsd_syscall6(
            SYS_FSCTL,
            path_p as u64,
            APFSIOC_GET_VOLUME_INFO,
            vinfo.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
        .is_ok()
        {
            u64::from_le_bytes([
                vinfo[0], vinfo[1], vinfo[2], vinfo[3], vinfo[4], vinfo[5], vinfo[6], vinfo[7],
            ])
        } else {
            0
        };
        bsd_write(1, b"APFS_ROLE_DEV=");
        bsd_write(1, &req[4..4 + dlen]);
        bsd_write(1, b" XID=");
        write_u64_dec(1, xid);
        bsd_write(1, b"\n");
        0
    } else {
        let show_vals = a1 == b"-l";
        let file_idx = if show_vals { 2 } else { 1 };
        if file_idx >= argc {
            return 1;
        }
        let file_p = *argv.add(file_idx);
        let mut names = [0u8; 4096];
        let Ok(nbytes) = bsd_syscall6(
            SYS_LISTXATTR,
            file_p as u64,
            names.as_mut_ptr() as u64,
            names.len() as u64,
            0,
            0,
            0,
        ) else {
            bsd_write(2, b"xattr: listxattr failed\n");
            return 1;
        };
        let total = (nbytes as usize).min(names.len());
        let mut pos = 0usize;
        while pos < total {
            let start = pos;
            while pos < total && names[pos] != 0 {
                pos += 1;
            }
            if pos > start {
                let aname = &names[start..pos];
                bsd_write(1, aname);
                if show_vals && pos < names.len() {
                    bsd_write(1, b": ");
                    let mut vbuf = [0u8; 1024];
                    if let Ok(vn) = bsd_syscall6(
                        SYS_GETXATTR,
                        file_p as u64,
                        names.as_ptr().add(start) as u64,
                        vbuf.as_mut_ptr() as u64,
                        vbuf.len() as u64,
                        0,
                        0,
                    ) {
                        bsd_write(1, &vbuf[..(vn as usize).min(vbuf.len())]);
                    }
                }
                bsd_write(1, b"\n");
            }
            pos += 1;
        }
        0
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        asm!(
            "mov edi, 2",
            "mov eax, 0x02000001",
            "syscall",
            "ud2",
            options(noreturn)
        );
    }
}
