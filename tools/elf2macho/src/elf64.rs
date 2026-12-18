//! 64-bit Little-Endian ELF (`PT_LOAD`, `SHT_SYMTAB`, `SHT_RELA`) Parser.

const PT_LOAD: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const R_X86_64_RELATIVE: u32 = 8;
pub(crate) const STB_GLOBAL: u8 = 1;
pub(crate) const STT_FUNC: u8 = 2;

#[derive(Debug, Clone)]
pub(crate) struct ElfLoadSeg {
    pub(crate) vaddr: u64,
    pub(crate) memsz: u64,
    pub(crate) data: Vec<u8>,
    pub(crate) flags: u32, // PF_X=1, PF_W=2, PF_R=4
}

#[derive(Debug, Clone)]
pub(crate) struct ElfSym {
    pub(crate) name: String,
    pub(crate) value: u64,
    pub(crate) info: u8,
    pub(crate) shndx: u16,
}

#[derive(Debug)]
pub(crate) struct ParsedElf64 {
    pub(crate) loads: Vec<ElfLoadSeg>,
    pub(crate) syms: Vec<ElfSym>,
    pub(crate) relatives: Vec<(u64, u64)>,
}

fn u16_le(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b.get(off..off + 2).ok_or("ELF truncated u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b.get(off..off + 4).ok_or("ELF truncated u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u64_le(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b.get(off..off + 8).ok_or("ELF truncated u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub(crate) fn parse_elf64(bytes: &[u8]) -> Result<ParsedElf64, String> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7FELF" || bytes[4] != 2 || bytes[5] != 1 {
        return Err(String::from("Not a valid 64-bit little-endian ELF"));
    }
    let phoff = u64_le(bytes, 32)? as usize;
    let shoff = u64_le(bytes, 40)? as usize;
    let phentsize = u16_le(bytes, 54)? as usize;
    let phnum = u16_le(bytes, 56)? as usize;
    let shentsize = u16_le(bytes, 58)? as usize;
    let shnum = u16_le(bytes, 60)? as usize;

    let mut loads = Vec::new();
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let p_type = u32_le(bytes, off)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = u32_le(bytes, off + 4)?;
        let p_offset = u64_le(bytes, off + 8)? as usize;
        let p_vaddr = u64_le(bytes, off + 16)?;
        let p_filesz = u64_le(bytes, off + 32)? as usize;
        let p_memsz = u64_le(bytes, off + 40)?;
        let slice = bytes
            .get(p_offset..p_offset + p_filesz)
            .ok_or("PT_LOAD out of bounds")?;
        loads.push(ElfLoadSeg {
            vaddr: p_vaddr,
            memsz: p_memsz,
            data: slice.to_vec(),
            flags: p_flags,
        });
    }
    loads.sort_by_key(|s| s.vaddr);

    let mut syms = Vec::new();
    let mut relatives = Vec::new();
    for i in 0..shnum {
        let off = shoff + i * shentsize;
        let sh_type = u32_le(bytes, off + 4)?;
        if sh_type == SHT_RELA {
            let sh_offset = u64_le(bytes, off + 24)? as usize;
            let sh_size = u64_le(bytes, off + 32)? as usize;
            let sh_entsize = u64_le(bytes, off + 56)? as usize;
            if sh_entsize >= 24 {
                let count = sh_size / sh_entsize;
                for r_idx in 0..count {
                    let roff = sh_offset + r_idx * sh_entsize;
                    let r_offset = u64_le(bytes, roff)?;
                    let r_info = u64_le(bytes, roff + 8)?;
                    let r_addend = u64_le(bytes, roff + 16)?;
                    if (r_info as u32) == R_X86_64_RELATIVE {
                        relatives.push((r_offset, r_addend));
                    }
                }
            }
            continue;
        }
        if sh_type != SHT_SYMTAB {
            continue;
        }
        let sh_offset = u64_le(bytes, off + 24)? as usize;
        let sh_size = u64_le(bytes, off + 32)? as usize;
        let sh_link = u32_le(bytes, off + 40)? as usize;
        let sh_entsize = u64_le(bytes, off + 56)? as usize;
        if sh_entsize < 24 || sh_link >= shnum {
            continue;
        }

        let str_sh = shoff + sh_link * shentsize;
        let str_off = u64_le(bytes, str_sh + 24)? as usize;
        let str_sz = u64_le(bytes, str_sh + 32)? as usize;
        let strtab = bytes
            .get(str_off..str_off + str_sz)
            .ok_or("strtab out of bounds")?;

        let count = sh_size / sh_entsize;
        for s_idx in 0..count {
            let soff = sh_offset + s_idx * sh_entsize;
            let st_name = u32_le(bytes, soff)? as usize;
            let st_info = bytes[soff + 4];
            let st_shndx = u16_le(bytes, soff + 6)?;
            let st_value = u64_le(bytes, soff + 8)?;
            if st_name >= strtab.len() {
                continue;
            }
            let rem = &strtab[st_name..];
            let nul = rem.iter().position(|&c| c == 0).unwrap_or(rem.len());
            let name = std::str::from_utf8(&rem[..nul]).unwrap_or("").to_string();
            if !name.is_empty() {
                syms.push(ElfSym {
                    name,
                    value: st_value,
                    info: st_info,
                    shndx: st_shndx,
                });
            }
        }
    }

    Ok(ParsedElf64 {
        loads,
        syms,
        relatives,
    })
}
