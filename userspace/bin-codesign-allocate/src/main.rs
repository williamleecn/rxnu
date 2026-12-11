#![no_std]
#![no_main]

//! `/usr/bin/codesign_allocate` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE`
//! Mach-O & Universal Fat (`0xCAFEBABE`) Code Signature Space Allocator (`Stage M46` — `v8.1.0`).
//! Supports `-i <in> [-a <arch> <size> | -A <cputype> <cpusubtype> <size> | -r] [-p] -o <out>`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_CHMOD: u32 = 15;
const SYS_MMAP: u32 = 197;
const SYS_FSTAT64: u32 = 339;

const O_RDONLY: i32 = 0x0000;
const O_WRONLY: i32 = 0x0001;
const O_CREAT: i32 = 0x0200;
const O_TRUNC: i32 = 0x0400;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const FAT_MAGIC_BE: u32 = 0xCAFE_BABE;
const LC_SEGMENT_64: u32 = 0x0000_0019;
const LC_CODE_SIGNATURE: u32 = 0x0000_001D;

const CPU_TYPE_I386: u32 = 0x0000_0007;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;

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

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, i32> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let err: u8;
    asm!(
        "syscall",
        "setc {err}",
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        err = out(reg_byte) err,
        options(nostack),
    );
    if err != 0 {
        Err(rax as i32)
    } else {
        Ok(rax)
    }
}

unsafe fn mmap_anon(size: usize) -> Option<&'static mut [u8]> {
    let len = (size.max(4096) + 4095) & !4095usize;
    let va = bsd_syscall6(SYS_MMAP, 0, len as u64, 0x03, 0x1002, (-1i32) as u64, 0).ok()?;
    if va == 0 {
        return None;
    }
    Some(core::slice::from_raw_parts_mut(va as *mut u8, len))
}

unsafe fn cstr_to_bytes<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0usize;
    while *p.add(n) != 0 && n < 1024 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n)
}

fn parse_u32_bytes(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    if s.len() > 2 && s[0] == b'0' && (s[1] == b'x' || s[1] == b'X') {
        let mut v = 0u32;
        for &c in &s[2..] {
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u32,
                b'a'..=b'f' => (c - b'a' + 10) as u32,
                b'A'..=b'F' => (c - b'A' + 10) as u32,
                _ => return None,
            };
            v = v.checked_mul(16)?.checked_add(d)?;
        }
        Some(v)
    } else {
        let mut v = 0u32;
        for &c in s {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v.checked_mul(10)?.checked_add((c - b'0') as u32)?;
        }
        Some(v)
    }
}

fn parse_arch_bytes(name: &[u8]) -> Option<(u32, u32, bool)> {
    match name {
        b"x86_64" => Some((CPU_TYPE_X86_64, 3, true)),
        b"x86_64h" => Some((CPU_TYPE_X86_64, 8, true)),
        b"arm64" => Some((CPU_TYPE_ARM64, 0, true)),
        b"arm64e" => Some((CPU_TYPE_ARM64, 2, true)),
        b"i386" => Some((CPU_TYPE_I386, 3, false)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct ArchSpec {
    cputype: u32,
    cpusubtype: u32,
    match_sub: bool,
    alloc_size: usize,
}

#[inline]
const fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

unsafe fn transform_macho64_slice(
    src: &[u8],
    dst: &mut [u8],
    remove: bool,
    alloc_size: usize,
) -> Option<usize> {
    if src.len() < 32 {
        return None;
    }
    let magic = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
    if magic != MH_MAGIC_64 {
        return None;
    }
    let ncmds = u32::from_le_bytes([src[16], src[17], src[18], src[19]]);
    let sizeofcmds = u32::from_le_bytes([src[20], src[21], src[22], src[23]]) as usize;
    let cmds_end = 32usize.checked_add(sizeofcmds)?;
    if cmds_end > src.len() || ncmds > 512 {
        return None;
    }

    let mut first_sect = src.len();
    let mut le_cmd_off: Option<usize> = None;
    let mut le_foff = 0u64;
    let mut le_fsz = 0u64;
    let mut cs_cmd_off: Option<usize> = None;
    let mut cs_dataoff: Option<usize> = None;

    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > cmds_end {
            return None;
        }
        let cmd = u32::from_le_bytes([src[off], src[off + 1], src[off + 2], src[off + 3]]);
        let cmdsz =
            u32::from_le_bytes([src[off + 4], src[off + 5], src[off + 6], src[off + 7]]) as usize;
        if cmdsz < 8 || off + cmdsz > cmds_end {
            return None;
        }
        if cmd == LC_SEGMENT_64 && cmdsz >= 72 {
            let seg = &src[off + 8..off + 24];
            let f_off = u64::from_le_bytes(src[off + 40..off + 48].try_into().ok()?);
            let f_sz = u64::from_le_bytes(src[off + 48..off + 56].try_into().ok()?);
            let nsects = u32::from_le_bytes(src[off + 64..off + 68].try_into().ok()?) as usize;
            if seg.starts_with(b"__LINKEDIT\0") {
                le_cmd_off = Some(off);
                le_foff = f_off;
                le_fsz = f_sz;
            }
            for s_idx in 0..nsects {
                let sp = off + 72 + s_idx * 80;
                if sp + 80 <= off + cmdsz {
                    let sfoff =
                        u32::from_le_bytes(src[sp + 48..sp + 52].try_into().ok()?) as usize;
                    let ssz = u64::from_le_bytes(src[sp + 40..sp + 48].try_into().ok()?);
                    if ssz > 0 && sfoff > cmds_end && sfoff < first_sect {
                        first_sect = sfoff;
                    }
                }
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsz == 16 {
            cs_cmd_off = Some(off);
            cs_dataoff = Some(u32::from_le_bytes(src[off + 8..off + 12].try_into().ok()?) as usize);
        } else if cmd == 0x8000_0028 && cmdsz >= 24 {
            let eoff = u64::from_le_bytes(src[off + 8..off + 16].try_into().ok()?) as usize;
            if eoff > cmds_end && eoff < first_sect {
                first_sect = eoff;
            }
        }
        off += cmdsz;
    }

    let le_pos = le_cmd_off?;
    if src.len() > dst.len() {
        return None;
    }
    dst[..src.len()].copy_from_slice(src);

    if remove {
        let (Some(cpos), Some(doff)) = (cs_cmd_off, cs_dataoff) else {
            return Some(src.len());
        };
        if cpos + 16 < cmds_end {
            dst.copy_within(cpos + 16..cmds_end, cpos);
        }
        dst[cmds_end - 16..cmds_end].fill(0);
        dst[16..20].copy_from_slice(&(ncmds - 1).to_le_bytes());
        dst[20..24].copy_from_slice(&((sizeofcmds - 16) as u32).to_le_bytes());
        let new_end = doff.min(src.len());
        let new_le_fsz = (new_end as u64).saturating_sub(le_foff);
        let new_le_vmsz = (new_le_fsz.max(1) + 0x3FFF) & !0x3FFFu64;
        dst[le_pos + 32..le_pos + 40].copy_from_slice(&new_le_vmsz.to_le_bytes());
        dst[le_pos + 48..le_pos + 56].copy_from_slice(&new_le_fsz.to_le_bytes());
        return Some(new_end);
    }

    let aligned_alloc = align_up(alloc_size, 16);
    let (cpos, sig_off) = if let (Some(cp), Some(doff)) = (cs_cmd_off, cs_dataoff) {
        let bo = if doff > 0 && doff <= src.len() {
            align_up(doff, 16)
        } else {
            align_up(src.len(), 16)
        };
        (cp, bo)
    } else {
        if cmds_end + 16 > first_sect {
            return None;
        }
        let le_end = (le_foff.saturating_add(le_fsz) as usize).min(src.len());
        let bo = align_up(le_end, 16);
        dst[16..20].copy_from_slice(&(ncmds + 1).to_le_bytes());
        dst[20..24].copy_from_slice(&((sizeofcmds + 16) as u32).to_le_bytes());
        dst[cmds_end..cmds_end + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        dst[cmds_end + 4..cmds_end + 8].copy_from_slice(&16u32.to_le_bytes());
        (cmds_end, bo)
    };

    let new_end = sig_off.checked_add(aligned_alloc)?;
    if new_end > dst.len() {
        return None;
    }
    let clear_from = sig_off.min(src.len());
    dst[clear_from..new_end].fill(0);
    dst[cpos + 8..cpos + 12].copy_from_slice(&(sig_off as u32).to_le_bytes());
    dst[cpos + 12..cpos + 16].copy_from_slice(&(aligned_alloc as u32).to_le_bytes());

    let new_le_fsz = (new_end as u64).saturating_sub(le_foff);
    let new_le_vmsz = (new_le_fsz.max(1) + 0x3FFF) & !0x3FFFu64;
    dst[le_pos + 32..le_pos + 40].copy_from_slice(&new_le_vmsz.to_le_bytes());
    dst[le_pos + 48..le_pos + 56].copy_from_slice(&new_le_fsz.to_le_bytes());
    Some(new_end)
}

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
