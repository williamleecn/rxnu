//! Darwin BSD syscall wrappers, CLI argument parsers, and Mach-O 64 `LC_CODE_SIGNATURE` slice transformer.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_CHMOD: u32 = 15;
const SYS_MMAP: u32 = 197;
pub(crate) const SYS_FSTAT64: u32 = 339;

pub(crate) const O_RDONLY: i32 = 0x0000;
pub(crate) const O_WRONLY: i32 = 0x0001;
pub(crate) const O_CREAT: i32 = 0x0200;
pub(crate) const O_TRUNC: i32 = 0x0400;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub(crate) const FAT_MAGIC_BE: u32 = 0xCAFE_BABE;
const LC_SEGMENT_64: u32 = 0x0000_0019;
const LC_CODE_SIGNATURE: u32 = 0x0000_001D;

const CPU_TYPE_I386: u32 = 0x0000_0007;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;

#[derive(Clone, Copy)]
pub(crate) struct ArchSpec {
    pub(crate) cputype: u32,
    pub(crate) cpusubtype: u32,
    pub(crate) match_sub: bool,
    pub(crate) alloc_size: usize,
}

#[inline]
pub(crate) const fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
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

pub(crate) unsafe fn mmap_anon(size: usize) -> Option<&'static mut [u8]> {
    let len = (size.max(4096) + 4095) & !4095usize;
    let va = bsd_syscall6(SYS_MMAP, 0, len as u64, 0x03, 0x1002, (-1i32) as u64, 0).ok()?;
    if va == 0 {
        return None;
    }
    Some(core::slice::from_raw_parts_mut(va as *mut u8, len))
}

pub(crate) unsafe fn cstr_to_bytes<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0usize;
    while *p.add(n) != 0 && n < 1024 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n)
}

pub(crate) fn parse_u32_bytes(s: &[u8]) -> Option<u32> {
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

pub(crate) fn parse_arch_bytes(name: &[u8]) -> Option<(u32, u32, bool)> {
    match name {
        b"x86_64" => Some((CPU_TYPE_X86_64, 3, true)),
        b"x86_64h" => Some((CPU_TYPE_X86_64, 8, true)),
        b"arm64" => Some((CPU_TYPE_ARM64, 0, true)),
        b"arm64e" => Some((CPU_TYPE_ARM64, 2, true)),
        b"i386" => Some((CPU_TYPE_I386, 3, false)),
        _ => None,
    }
}

pub(crate) unsafe fn transform_macho64_slice(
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
