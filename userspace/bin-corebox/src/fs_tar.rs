//! Directory traversal (`ls`, `find`) and IEEE POSIX.1 USTAR `tar` archive engine for `/bin/corebox`.

use core::ptr::read_volatile;

use crate::{
    contains_subslice, make_cpath, read_file_or_stdin, write_all, DynBuf, FnClose, FnGetdents,
    FnMkdir, FnOpen, FnStat64, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, __imp__close,
    __imp__getdirentries64, __imp__mkdir, __imp__open, __imp__stat64,
};

pub(crate) unsafe fn cmd_ls(args: &[&[u8]]) -> i32 {
    let dir = args.first().copied().unwrap_or(b".");
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_getdents: FnGetdents =
        core::mem::transmute(read_volatile(&raw const __imp__getdirentries64));
    let mut cbuf = [0u8; 512];
    let fd = fn_open(make_cpath(dir, &mut cbuf), O_RDONLY, 0);
    if fd < 0 {
        return 1;
    }
    let mut dbuf = [0u8; 2048];
    let mut basep = 0u64;
    let n = fn_getdents(fd, dbuf.as_mut_ptr(), dbuf.len(), &mut basep);
    let _ = fn_close(fd);
    if n > 0 {
        let mut off = 0usize;
        while off + 21 <= (n as usize) {
            let reclen = u16::from_le_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
            let namlen = u16::from_le_bytes([dbuf[off + 18], dbuf[off + 19]]) as usize;
            if reclen < 24 || off + 21 + namlen > (n as usize) {
                break;
            }
            write_all(1, &dbuf[off + 21..off + 21 + namlen]);
            write_all(1, b"\n");
            off += reclen;
        }
    }
    0
}

pub(crate) unsafe fn cmd_find_walk(dir: &[u8], pattern: Option<&[u8]>) {
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_getdents: FnGetdents =
        core::mem::transmute(read_volatile(&raw const __imp__getdirentries64));
    let fn_stat64: FnStat64 = core::mem::transmute(read_volatile(&raw const __imp__stat64));

    let mut cbuf = [0u8; 512];
    let fd = fn_open(make_cpath(dir, &mut cbuf), O_RDONLY, 0);
    if fd < 0 {
        return;
    }
    let mut dbuf = [0u8; 2048];
    let mut basep = 0u64;
    let n = fn_getdents(fd, dbuf.as_mut_ptr(), dbuf.len(), &mut basep);
    let _ = fn_close(fd);
    if n <= 0 {
        return;
    }
    let mut off = 0usize;
    while off + 21 <= (n as usize) {
        let reclen = u16::from_le_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
        let namlen = u16::from_le_bytes([dbuf[off + 18], dbuf[off + 19]]) as usize;
        if reclen < 24 || off + 21 + namlen > (n as usize) {
            break;
        }
        let name = &dbuf[off + 21..off + 21 + namlen];
        let mut full = [0u8; 512];
        let mut flen = 0usize;
        let dcopy = dir.len().min(480);
        full[..dcopy].copy_from_slice(&dir[..dcopy]);
        flen += dcopy;
        if flen == 0 || full[flen - 1] != b'/' {
            full[flen] = b'/';
            flen += 1;
        }
        let ncopy = name.len().min(510 - flen);
        full[flen..flen + ncopy].copy_from_slice(&name[..ncopy]);
        flen += ncopy;
        full[flen] = 0;

        let matched = match pattern {
            Some(pat) => contains_subslice(name, pat),
            None => true,
        };
        if matched {
            write_all(1, &full[..flen]);
            write_all(1, b"\n");
        }

        let mut st = [0u8; 144];
        if fn_stat64(full.as_ptr(), st.as_mut_ptr()) == 0 {
            let mode = u16::from_le_bytes([st[4], st[5]]);
            if (mode & 0o170000) == 0o040000 {
                cmd_find_walk(&full[..flen], pattern);
            }
        }
        off += reclen;
    }
}

fn write_octal(field: &mut [u8], mut val: u64) {
    let width = field.len();
    field[width - 1] = 0;
    for i in (0..width - 1).rev() {
        field[i] = b'0' + ((val & 7) as u8);
        val >>= 3;
    }
}

fn parse_octal(field: &[u8]) -> usize {
    let mut val = 0usize;
    for &b in field {
        if (b'0'..=b'7').contains(&b) {
            val = (val << 3) | ((b - b'0') as usize);
        } else if b == 0 {
            break;
        }
    }
    val
}

unsafe fn ensure_parent_dirs(path: &[u8]) {
    let fn_mkdir: FnMkdir = core::mem::transmute(read_volatile(&raw const __imp__mkdir));
    let mut tmp = [0u8; 512];
    for i in 1..path.len().min(510) {
        if path[i] == b'/' {
            tmp[..i].copy_from_slice(&path[..i]);
            tmp[i] = 0;
            let _ = fn_mkdir(tmp.as_ptr(), 0o755);
        }
    }
}

pub(crate) unsafe fn cmd_tar(args: &[&[u8]]) -> i32 {
    if args.len() < 2 {
        return 1;
    }
    let mode = args[0];
    let archive_path = args[1];
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));

    if mode == b"-cf" {
        let mut out_tar = DynBuf::new(4096);
        for &member in &args[2..] {
            let Some(data) = read_file_or_stdin(Some(member)) else {
                return 2;
            };
            let bytes = data.as_slice();
            let mut hdr = [0u8; 512];
            let rel = if member.first() == Some(&b'/') {
                &member[1..]
            } else {
                member
            };
            let nlen = rel.len().min(99);
            hdr[..nlen].copy_from_slice(&rel[..nlen]);
            write_octal(&mut hdr[100..108], 0o644);
            write_octal(&mut hdr[108..116], 0);
            write_octal(&mut hdr[116..124], 0);
            write_octal(&mut hdr[124..136], bytes.len() as u64);
            write_octal(&mut hdr[136..148], 1_796_560_000);
            hdr[148..156].fill(b' ');
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let csum: u64 = hdr.iter().map(|&b| b as u64).sum();
            write_octal(&mut hdr[148..155], csum);
            hdr[155] = b' ';

            let _ = out_tar.push_slice(&hdr);
            let _ = out_tar.push_slice(bytes);
            let pad = (512 - (bytes.len() % 512)) % 512;
            if pad > 0 {
                let zeros = [0u8; 512];
                let _ = out_tar.push_slice(&zeros[..pad]);
            }
        }
        let eof_blocks = [0u8; 1024];
        let _ = out_tar.push_slice(&eof_blocks);

        let mut cbuf = [0u8; 512];
        let fd = fn_open(
            make_cpath(archive_path, &mut cbuf),
            O_CREAT | O_RDWR | O_TRUNC,
            0o644,
        );
        if fd < 0 {
            return 3;
        }
        write_all(fd, out_tar.as_slice());
        let _ = fn_close(fd);
        0
    } else if mode == b"-xf" || mode == b"-tf" {
        let mut dest_dir: &[u8] = b".";
        if args.len() >= 4 && args[2] == b"-C" {
            dest_dir = args[3];
        }
        let Some(tar_buf) = read_file_or_stdin(Some(archive_path)) else {
            return 2;
        };
        let raw = tar_buf.as_slice();
        let mut pos = 0usize;
        while pos + 512 <= raw.len() {
            let hdr = &raw[pos..pos + 512];
            if hdr[0] == 0 {
                break;
            }
            let mut nlen = 0usize;
            while nlen < 100 && hdr[nlen] != 0 {
                nlen += 1;
            }
            let name = &hdr[..nlen];
            let sz = parse_octal(&hdr[124..136]);
            pos += 512;
            if pos + sz > raw.len() {
                break;
            }
            if mode == b"-tf" {
                write_all(1, name);
                write_all(1, b"\n");
            } else {
                let mut full = [0u8; 512];
                let mut flen = 0usize;
                let dlen = dest_dir.len().min(240);
                full[..dlen].copy_from_slice(&dest_dir[..dlen]);
                flen += dlen;
                if flen == 0 || full[flen - 1] != b'/' {
                    full[flen] = b'/';
                    flen += 1;
                }
                let mlen = name.len().min(510 - flen);
                full[flen..flen + mlen].copy_from_slice(&name[..mlen]);
                flen += mlen;
                ensure_parent_dirs(&full[..flen]);
                let mut cbuf = [0u8; 512];
                let fd = fn_open(
                    make_cpath(&full[..flen], &mut cbuf),
                    O_CREAT | O_RDWR | O_TRUNC,
                    0o644,
                );
                if fd >= 0 {
                    write_all(fd, &raw[pos..pos + sz]);
                    let _ = fn_close(fd);
                }
            }
            pos += (sz + 511) & !511usize;
        }
        0
    } else {
        1
    }
}
