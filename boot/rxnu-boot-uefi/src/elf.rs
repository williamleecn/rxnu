//! Minimal, bounds-checked ELF64 `PT_LOAD` parser for loading `rxnu-kernel`.

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EM_X86_64: u16 = 62;
pub const PT_LOAD: u32 = 1;

pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
#[allow(dead_code)]
pub const PF_R: u32 = 1 << 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Ehdr {
    pub e_ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Clone, Copy)]
pub struct LoadedSegment {
    pub vaddr_start: u64,
    pub phys_start: u64,
    pub num_pages: usize,
    pub flags: u32,
}

pub const MAX_KERNEL_SEGMENTS: usize = 16;

pub struct ParsedKernelElf {
    pub entry_vaddr: u64,
    pub min_vaddr: u64,
    pub max_vaddr: u64,
    pub phdrs_offset: usize,
    pub phentsize: usize,
    pub phnum: usize,
}

pub fn validate_elf64(image: &[u8]) -> Result<ParsedKernelElf, &'static str> {
    if image.len() < core::mem::size_of::<Elf64Ehdr>() {
        return Err("ELF image smaller than Elf64Ehdr");
    }
    let ehdr = unsafe { core::ptr::read_unaligned(image.as_ptr() as *const Elf64Ehdr) };
    if ehdr.e_ident[0..4] != ELF_MAGIC
        || ehdr.e_ident[4] != ELFCLASS64
        || ehdr.e_ident[5] != ELFDATA2LSB
        || ehdr.e_machine != EM_X86_64
    {
        return Err("Invalid x86_64 ELF64 header");
    }
    let phoff = ehdr.e_phoff as usize;
    let phentsize = ehdr.e_phentsize as usize;
    let phnum = ehdr.e_phnum as usize;
    if phentsize < core::mem::size_of::<Elf64Phdr>() {
        return Err("Invalid ELF64 phentsize");
    }
    if phoff.saturating_add(phentsize.saturating_mul(phnum)) > image.len() {
        return Err("ELF64 program headers exceed file size");
    }

    let mut min_vaddr = u64::MAX;
    let mut max_vaddr = 0u64;
    let mut load_count = 0usize;

    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let ph = unsafe { core::ptr::read_unaligned(image.as_ptr().add(off) as *const Elf64Phdr) };
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        let file_end = (ph.p_offset as usize).saturating_add(ph.p_filesz as usize);
        if file_end > image.len() || ph.p_filesz > ph.p_memsz {
            return Err("ELF64 PT_LOAD segment out of bounds");
        }
        let seg_start = ph.p_vaddr & !0xFFFu64;
        let seg_end = (ph.p_vaddr + ph.p_memsz + 0xFFF) & !0xFFFu64;
        if seg_start < min_vaddr {
            min_vaddr = seg_start;
        }
        if seg_end > max_vaddr {
            max_vaddr = seg_end;
        }
        load_count += 1;
    }

    if load_count == 0 || load_count > MAX_KERNEL_SEGMENTS {
        return Err("Unexpected number of ELF64 PT_LOAD segments");
    }

    Ok(ParsedKernelElf {
        entry_vaddr: ehdr.e_entry,
        min_vaddr,
        max_vaddr,
        phdrs_offset: phoff,
        phentsize,
        phnum,
    })
}

pub fn read_phdr(image: &[u8], parsed: &ParsedKernelElf, index: usize) -> Elf64Phdr {
    let off = parsed.phdrs_offset + index * parsed.phentsize;
    unsafe { core::ptr::read_unaligned(image.as_ptr().add(off) as *const Elf64Phdr) }
}
