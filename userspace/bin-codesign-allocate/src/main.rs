#![no_std]
#![no_main]

//! `/usr/bin/codesign_allocate` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE`
//! Mach-O & Universal Fat (`0xCAFEBABE`) Code Signature Space Allocator (`Stage M46` — `v8.1.0`).
//! Supports `-i <in> [-a <arch> <size> | -A <cputype> <cpusubtype> <size> | -r] [-p] -o <out>`.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call codesign_alloc_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "sysv64" fn codesign_alloc_entry(
    argc: usize,
    argv: *const *const u8,
) -> i32 {
    if argc < 5 || argv.is_null() {
        return 1;
    }
    let mut in_cstr: *const u8 = core::ptr::null();
    let mut out_cstr: *const u8 = core::ptr::null();
    let mut remove = false;
    let mut specs = [ArchSpec {
        cputype: 0,
        cpusubtype: 0,
        match_sub: false,
        alloc_size: 0,
    }; 8];
    let mut spec_cnt = 0usize;

    let mut i = 1usize;
    while i < argc {
        let arg = cstr_to_bytes(*argv.add(i));
        match arg {
            b"-i" if i + 1 < argc => {
                in_cstr = *argv.add(i + 1);
                i += 2;
            }
            b"-o" if i + 1 < argc => {
                out_cstr = *argv.add(i + 1);
                i += 2;
            }
            b"-r" => {
                remove = true;
                i += 1;
            }
            b"-p" => {
                i += 1;
            }
            b"-a" if i + 2 < argc && spec_cnt < specs.len() => {
                let arch_b = cstr_to_bytes(*argv.add(i + 1));
                let sz_b = cstr_to_bytes(*argv.add(i + 2));
                let Some((ct, cs, ms)) = parse_arch_bytes(arch_b) else {
                    return 1;
                };
                let Some(sz) = parse_u32_bytes(sz_b) else {
                    return 1;
                };
                if (sz & 15) != 0 {
                    return 1;
                }
                specs[spec_cnt] = ArchSpec {
                    cputype: ct,
                    cpusubtype: cs,
                    match_sub: ms,
                    alloc_size: sz as usize,
                };
                spec_cnt += 1;
                i += 3;
            }
            b"-A" if i + 3 < argc && spec_cnt < specs.len() => {
                let Some(ct) = parse_u32_bytes(cstr_to_bytes(*argv.add(i + 1))) else {
                    return 1;
                };
                let Some(cs) = parse_u32_bytes(cstr_to_bytes(*argv.add(i + 2))) else {
                    return 1;
                };
                let Some(sz) = parse_u32_bytes(cstr_to_bytes(*argv.add(i + 3))) else {
                    return 1;
                };
                if (sz & 15) != 0 {
                    return 1;
                }
                specs[spec_cnt] = ArchSpec {
                    cputype: ct,
                    cpusubtype: cs & 0x00FF_FFFF,
                    match_sub: true,
                    alloc_size: sz as usize,
                };
                spec_cnt += 1;
                i += 4;
            }
            _ => return 1,
        }
    }

    if in_cstr.is_null() || out_cstr.is_null() || (!remove && spec_cnt == 0) {
        return 1;
    }

    let Ok(in_fd) = bsd_syscall6(SYS_OPEN, in_cstr as u64, O_RDONLY as u64, 0, 0, 0, 0) else {
        return 1;
    };
    let in_fd = in_fd as i32;

    let mut st_buf = [0u8; 144];
    let mut mode: u32 = 0o755;
    let mut file_sz: usize = 0;
    if bsd_syscall6(SYS_FSTAT64, in_fd as u64, st_buf.as_mut_ptr() as u64, 0, 0, 0, 0).is_ok() {
        mode = (u16::from_le_bytes([st_buf[4], st_buf[5]]) & 0o7777) as u32;
        file_sz = u64::from_le_bytes(st_buf[96..104].try_into().unwrap_or([0; 8])) as usize;
    }
    let read_cap = file_sz.max(65536) + 65536;
    let Some(in_buf) = mmap_anon(read_cap) else {
        let _ = bsd_syscall6(SYS_CLOSE, in_fd as u64, 0, 0, 0, 0, 0);
        return 1;
    };
    let mut total_read = 0usize;
    while total_read < in_buf.len() {
        match bsd_syscall6(
            SYS_READ,
            in_fd as u64,
            in_buf.as_mut_ptr().add(total_read) as u64,
            (in_buf.len() - total_read) as u64,
            0,
            0,
            0,
        ) {
            Ok(0) => break,
            Ok(n) => total_read += n as usize,
            Err(_) => {
                let _ = bsd_syscall6(SYS_CLOSE, in_fd as u64, 0, 0, 0, 0, 0);
                return 1;
            }
        }
    }
    let _ = bsd_syscall6(SYS_CLOSE, in_fd as u64, 0, 0, 0, 0, 0);
    if total_read < 32 {
        return 1;
    }
    let src = &in_buf[..total_read];

    let mut max_extra = 65536usize;
    for sp in &specs[..spec_cnt] {
        max_extra = max_extra.saturating_add(sp.alloc_size + 32768);
    }
    let Some(out_buf) = mmap_anon(total_read + max_extra) else {
        return 1;
    };

    let find_spec = |ct: u32, cs: u32| -> Option<usize> {
        let clean = cs & 0x00FF_FFFF;
        for sp in &specs[..spec_cnt] {
            if sp.cputype == ct && sp.match_sub && sp.cpusubtype == clean {
                return Some(sp.alloc_size);
            }
        }
        for sp in &specs[..spec_cnt] {
            if sp.cputype == ct {
                return Some(sp.alloc_size);
            }
        }
        None
    };

    let out_len = if u32::from_be_bytes([src[0], src[1], src[2], src[3]]) == FAT_MAGIC_BE {
        let nfat = u32::from_be_bytes([src[4], src[5], src[6], src[7]]) as usize;
        let hdr_end = 8 + nfat * 20;
        if nfat == 0 || nfat > 8 || hdr_end > src.len() {
            return 1;
        }
        out_buf[..hdr_end].copy_from_slice(&src[..hdr_end]);
        let mut cursor = hdr_end;
        for idx in 0..nfat {
            let r = &src[8 + idx * 20..8 + (idx + 1) * 20];
            let ct = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
            let cs = u32::from_be_bytes([r[4], r[5], r[6], r[7]]);
            let soff = u32::from_be_bytes([r[8], r[9], r[10], r[11]]) as usize;
            let ssz = u32::from_be_bytes([r[12], r[13], r[14], r[15]]) as usize;
            let apow = u32::from_be_bytes([r[16], r[17], r[18], r[19]]).clamp(14, 20);
            if soff.saturating_add(ssz) > src.len() {
                return 1;
            }
            let slice_src = &src[soff..soff + ssz];
            let aligned_off = align_up(cursor, 1usize << (apow as usize));
            if aligned_off > out_buf.len() {
                return 1;
            }
            out_buf[cursor..aligned_off].fill(0);
            let new_sz = if remove {
                transform_macho64_slice(slice_src, &mut out_buf[aligned_off..], true, 0)
                    .unwrap_or_else(|| {
                        out_buf[aligned_off..aligned_off + ssz].copy_from_slice(slice_src);
                        ssz
                    })
            } else if let Some(asz) = find_spec(ct, cs) {
                let Some(ns) =
                    transform_macho64_slice(slice_src, &mut out_buf[aligned_off..], false, asz)
                else {
                    return 1;
                };
                ns
            } else {
                out_buf[aligned_off..aligned_off + ssz].copy_from_slice(slice_src);
                ssz
            };
            let wrec = &mut out_buf[8 + idx * 20..8 + (idx + 1) * 20];
            wrec[8..12].copy_from_slice(&(aligned_off as u32).to_be_bytes());
            wrec[12..16].copy_from_slice(&(new_sz as u32).to_be_bytes());
            wrec[16..20].copy_from_slice(&apow.to_be_bytes());
            cursor = aligned_off + new_sz;
        }
        cursor
    } else {
        let ct = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
        let cs = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        let asz = if remove {
            0
        } else {
            let Some(s) = find_spec(ct, cs) else {
                return 1;
            };
            s
        };
        let Some(n) = transform_macho64_slice(src, out_buf, remove, asz) else {
            return 1;
        };
        n
    };

    let Ok(out_fd) = bsd_syscall6(
        SYS_OPEN,
        out_cstr as u64,
        (O_WRONLY | O_CREAT | O_TRUNC) as u64,
        mode as u64,
        0,
        0,
        0,
    ) else {
        return 1;
    };
    let out_fd = out_fd as i32;
    let mut written = 0usize;
    while written < out_len {
        match bsd_syscall6(
            SYS_WRITE,
            out_fd as u64,
            out_buf.as_ptr().add(written) as u64,
            (out_len - written) as u64,
            0,
            0,
            0,
        ) {
            Ok(0) | Err(_) => {
                let _ = bsd_syscall6(SYS_CLOSE, out_fd as u64, 0, 0, 0, 0, 0);
                return 1;
            }
            Ok(n) => written += n as usize,
        }
    }
    let _ = bsd_syscall6(SYS_CLOSE, out_fd as u64, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CHMOD, out_cstr as u64, mode as u64, 0, 0, 0, 0);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let _ = bsd_syscall6(SYS_EXIT, 126, 0, 0, 0, 0, 0);
        loop {
            asm!("ud2", options(nomem, nostack));
        }
    }
}
