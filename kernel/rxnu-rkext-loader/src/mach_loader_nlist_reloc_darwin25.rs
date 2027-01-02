#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `bsd/kern/mach_loader.h` load return codes,
//! `EXTERNAL_HEADERS/mach-o/loader.h` `LC_BUILD_VERSION` wire codec,
//! `nlist.h` `nlist_64` codec, and `reloc.h` / `x86_64/reloc.h` relocation entry codec.

use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// `bsd/kern/mach_loader.h` `load_return_t` codes (exact verbatim values)
// ---------------------------------------------------------------------------

pub const LOAD_SUCCESS: i32 = 0;
pub const LOAD_BADARCH: i32 = 1;
pub const LOAD_BADMACHO: i32 = 2;
pub const LOAD_SHLIB: i32 = 3;
pub const LOAD_FAILURE: i32 = 4;
pub const LOAD_NOSPACE: i32 = 5;
pub const LOAD_PROTECT: i32 = 6;
pub const LOAD_RESOURCE: i32 = 7;
pub const LOAD_ENOENT: i32 = 8;
pub const LOAD_IOERROR: i32 = 9;
pub const LOAD_DECRYPTFAIL: i32 = 10;
pub const LOAD_BADMACHO_UPX: i32 = 11;
pub const LOAD_BADARCH_X86: i32 = 12;

/// Maps a Darwin `load_return_t` to the corresponding BSD `errno` code.
pub const fn load_return_to_errno(code: i32) -> i32 {
    match code {
        LOAD_SUCCESS => 0,
        LOAD_BADARCH | LOAD_BADARCH_X86 => 86, // EBADARCH
        LOAD_BADMACHO | LOAD_BADMACHO_UPX => 88, // EBADMACHO
        LOAD_SHLIB => 87,                      // ESHLIBVERS
        LOAD_FAILURE => 85,                    // EBADEXEC
        LOAD_NOSPACE | LOAD_RESOURCE => 12,    // ENOMEM
        LOAD_PROTECT | LOAD_DECRYPTFAIL => 13, // EACCES
        LOAD_ENOENT => 2,                      // ENOENT
        LOAD_IOERROR => 5,                     // EIO
        _ => 22,                               // EINVAL
    }
}

// ---------------------------------------------------------------------------
// `EXTERNAL_HEADERS/mach-o/loader.h` `LC_BUILD_VERSION` (0x32)
// ---------------------------------------------------------------------------

pub const LC_BUILD_VERSION_CMD: u32 = 0x32;
pub const BUILD_VERSION_CMD_SIZE: usize = 24;
pub const BUILD_TOOL_VERSION_SIZE: usize = 8;

pub const PLATFORM_MACOS: u32 = 1;
pub const PLATFORM_IOS: u32 = 2;
pub const PLATFORM_TVOS: u32 = 3;
pub const PLATFORM_WATCHOS: u32 = 4;
pub const PLATFORM_BRIDGEOS: u32 = 5;
pub const PLATFORM_MACCATALYST: u32 = 6;
pub const PLATFORM_IOSSIMULATOR: u32 = 7;
pub const PLATFORM_TVOSSIMULATOR: u32 = 8;
pub const PLATFORM_WATCHOSSIMULATOR: u32 = 9;
pub const PLATFORM_DRIVERKIT: u32 = 10;
pub const PLATFORM_XROS: u32 = 11;
pub const PLATFORM_XROSSIMULATOR: u32 = 12;
pub const PLATFORM_MAX: u32 = PLATFORM_XROSSIMULATOR;

pub const TOOL_CLANG: u32 = 1;
pub const TOOL_SWIFT: u32 = 2;
pub const TOOL_LD: u32 = 3;
pub const TOOL_LLD: u32 = 4;

/// Packed Apple `XXXX.YY.ZZ` 32-bit version (`minos`, `sdk`, tool versions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackedMacosSemver {
    pub major: u16,
    pub minor: u8,
    pub patch: u8,
}

impl PackedMacosSemver {
    pub const fn new(major: u16, minor: u8, patch: u8) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    #[inline]
    pub const fn encode(self) -> u32 {
        ((self.major as u32) << 16) | ((self.minor as u32) << 8) | (self.patch as u32)
    }

    #[inline]
    pub const fn decode(raw: u32) -> Self {
        Self {
            major: (raw >> 16) as u16,
            minor: ((raw >> 8) & 0xFF) as u8,
            patch: (raw & 0xFF) as u8,
        }
    }
}

/// Wire layout for `struct build_tool_version` (8 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildToolVersionWire {
    pub tool: u32,
    pub version: u32,
}

impl BuildToolVersionWire {
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < BUILD_TOOL_VERSION_SIZE {
            return None;
        }
        Some(Self {
            tool: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            version: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }

    pub fn to_le_bytes(self) -> [u8; BUILD_TOOL_VERSION_SIZE] {
        let mut out = [0u8; BUILD_TOOL_VERSION_SIZE];
        out[0..4].copy_from_slice(&self.tool.to_le_bytes());
        out[4..8].copy_from_slice(&self.version.to_le_bytes());
        out
    }
}

/// Wire layout for `struct build_version_command` (24 bytes LE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildVersionCommandWire {
    pub cmd: u32,
    pub cmdsize: u32,
    pub platform: u32,
    pub minos: u32,
    pub sdk: u32,
    pub ntools: u32,
}

impl BuildVersionCommandWire {
    pub fn new(platform: u32, minos: PackedMacosSemver, sdk: PackedMacosSemver, ntools: u32) -> Self {
        let cmdsize = (BUILD_VERSION_CMD_SIZE as u32)
            .saturating_add(ntools.saturating_mul(BUILD_TOOL_VERSION_SIZE as u32));
        Self {
            cmd: LC_BUILD_VERSION_CMD,
            cmdsize,
            platform,
            minos: minos.encode(),
            sdk: sdk.encode(),
            ntools,
        }
    }

    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < BUILD_VERSION_CMD_SIZE {
            return None;
        }
        Some(Self {
            cmd: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            cmdsize: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            platform: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            minos: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            sdk: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            ntools: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
        })
    }

    pub fn to_le_bytes(self) -> [u8; BUILD_VERSION_CMD_SIZE] {
        let mut out = [0u8; BUILD_VERSION_CMD_SIZE];
        out[0..4].copy_from_slice(&self.cmd.to_le_bytes());
        out[4..8].copy_from_slice(&self.cmdsize.to_le_bytes());
        out[8..12].copy_from_slice(&self.platform.to_le_bytes());
        out[12..16].copy_from_slice(&self.minos.to_le_bytes());
        out[16..20].copy_from_slice(&self.sdk.to_le_bytes());
        out[20..24].copy_from_slice(&self.ntools.to_le_bytes());
        out
    }

    pub fn parse_with_tools(buf: &[u8]) -> Option<(Self, Vec<BuildToolVersionWire>)> {
        let hdr = Self::from_le_bytes(buf)?;
        if hdr.cmd != LC_BUILD_VERSION_CMD {
            return None;
        }
        let tools_bytes = (hdr.ntools as usize).checked_mul(BUILD_TOOL_VERSION_SIZE)?;
        let total = BUILD_VERSION_CMD_SIZE.checked_add(tools_bytes)?;
        if buf.len() < total || (hdr.cmdsize as usize) < total {
            return None;
        }
        let mut tools = Vec::with_capacity(hdr.ntools as usize);
        for i in 0..(hdr.ntools as usize) {
            let off = BUILD_VERSION_CMD_SIZE + i * BUILD_TOOL_VERSION_SIZE;
            tools.push(BuildToolVersionWire::from_le_bytes(&buf[off..])?);
        }
        Some((hdr, tools))
    }

    pub fn encode_with_tools(
        platform: u32,
        minos: PackedMacosSemver,
        sdk: PackedMacosSemver,
        tools: &[BuildToolVersionWire],
    ) -> Vec<u8> {
        let hdr = Self::new(platform, minos, sdk, tools.len() as u32);
        let mut out = Vec::with_capacity(hdr.cmdsize as usize);
        out.extend_from_slice(&hdr.to_le_bytes());
        for t in tools {
            out.extend_from_slice(&t.to_le_bytes());
        }
        out
    }
}

// ---------------------------------------------------------------------------
// `EXTERNAL_HEADERS/mach-o/nlist.h` (`struct nlist_64`, 16 bytes LE)
// ---------------------------------------------------------------------------

pub const NLIST_64_SIZE: usize = 16;

pub const N_STAB: u8 = 0xE0;
pub const N_PEXT: u8 = 0x10;
pub const N_TYPE: u8 = 0x0E;
pub const N_EXT: u8 = 0x01;

pub const N_UNDF: u8 = 0x0;
pub const N_ABS: u8 = 0x2;
pub const N_SECT: u8 = 0xE;
pub const N_PBUD: u8 = 0xC;
pub const N_INDR: u8 = 0xA;

pub const NO_SECT: u8 = 0;
pub const MAX_SECT: u8 = 255;

pub const SELF_LIBRARY_ORDINAL: u8 = 0x00;
pub const MAX_LIBRARY_ORDINAL: u8 = 0xFD;
pub const DYNAMIC_LOOKUP_ORDINAL: u8 = 0xFE;
pub const EXECUTABLE_ORDINAL: u8 = 0xFF;

pub const N_ARM_THUMB_DEF: u16 = 0x0008;
pub const REFERENCED_DYNAMICALLY: u16 = 0x0010;
pub const N_NO_DEAD_STRIP: u16 = 0x0020;
pub const N_WEAK_REF: u16 = 0x0040;
pub const N_WEAK_DEF: u16 = 0x0080;
pub const N_SYMBOL_RESOLVER: u16 = 0x0100;
pub const N_ALT_ENTRY: u16 = 0x0200;

#[inline]
pub const fn get_library_ordinal(n_desc: u16) -> u8 {
    ((n_desc >> 8) & 0xFF) as u8
}

#[inline]
pub const fn set_library_ordinal(n_desc: u16, ordinal: u8) -> u16 {
    (n_desc & 0x00FF) | ((ordinal as u16) << 8)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nlist64Wire {
    pub n_strx: u32,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub n_value: u64,
}

impl Nlist64Wire {
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < NLIST_64_SIZE {
            return None;
        }
        Some(Self {
            n_strx: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            n_type: buf[4],
            n_sect: buf[5],
            n_desc: u16::from_le_bytes([buf[6], buf[7]]),
            n_value: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }

    pub fn to_le_bytes(self) -> [u8; NLIST_64_SIZE] {
        let mut out = [0u8; NLIST_64_SIZE];
        out[0..4].copy_from_slice(&self.n_strx.to_le_bytes());
        out[4] = self.n_type;
        out[5] = self.n_sect;
        out[6..8].copy_from_slice(&self.n_desc.to_le_bytes());
        out[8..16].copy_from_slice(&self.n_value.to_le_bytes());
        out
    }

    #[inline]
    pub const fn sym_type(self) -> u8 {
        self.n_type & N_TYPE
    }

    #[inline]
    pub const fn is_stab(self) -> bool {
        (self.n_type & N_STAB) != 0
    }

    #[inline]
    pub const fn is_external(self) -> bool {
        (self.n_type & N_EXT) != 0
    }

    #[inline]
    pub const fn is_private_external(self) -> bool {
        (self.n_type & N_PEXT) != 0
    }

    #[inline]
    pub const fn is_weak_ref(self) -> bool {
        (self.n_desc & N_WEAK_REF) != 0
    }

    #[inline]
    pub const fn is_weak_def(self) -> bool {
        (self.n_desc & N_WEAK_DEF) != 0
    }

    #[inline]
    pub const fn is_symbol_resolver(self) -> bool {
        (self.n_desc & N_SYMBOL_RESOLVER) != 0
    }

    #[inline]
    pub const fn is_arm_thumb_def(self) -> bool {
        (self.n_desc & N_ARM_THUMB_DEF) != 0
    }

    #[inline]
    pub const fn library_ordinal(self) -> u8 {
        get_library_ordinal(self.n_desc)
    }
}

// ---------------------------------------------------------------------------
// `EXTERNAL_HEADERS/mach-o/reloc.h` + `x86_64/reloc.h` (`relocation_info`, 8B)
// ---------------------------------------------------------------------------

pub const RELOCATION_INFO_SIZE: usize = 8;
pub const R_ABS: u8 = 0;
pub const R_SCATTERED: u32 = 0x8000_0000;

pub const X86_64_RELOC_UNSIGNED: u8 = 0;
pub const X86_64_RELOC_SIGNED: u8 = 1;
pub const X86_64_RELOC_BRANCH: u8 = 2;
pub const X86_64_RELOC_GOT_LOAD: u8 = 3;
pub const X86_64_RELOC_GOT: u8 = 4;
pub const X86_64_RELOC_SUBTRACTOR: u8 = 5;
pub const X86_64_RELOC_SIGNED_1: u8 = 6;
pub const X86_64_RELOC_SIGNED_2: u8 = 7;
pub const X86_64_RELOC_SIGNED_4: u8 = 8;
pub const X86_64_RELOC_TLV: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationInfoWire {
    pub r_address: i32,
    pub r_symbolnum: u32,
    pub r_pcrel: bool,
    pub r_length: u8,
    pub r_extern: bool,
    pub r_type: u8,
}

impl RelocationInfoWire {
    pub fn from_le_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < RELOCATION_INFO_SIZE {
            return None;
        }
        let r_address = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let word = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        Some(Self {
            r_address,
            r_symbolnum: word & 0x00FF_FFFF,
            r_pcrel: ((word >> 24) & 0x1) != 0,
            r_length: ((word >> 25) & 0x3) as u8,
            r_extern: ((word >> 27) & 0x1) != 0,
            r_type: ((word >> 28) & 0xF) as u8,
        })
    }

    pub fn to_le_bytes(self) -> [u8; RELOCATION_INFO_SIZE] {
        let mut out = [0u8; RELOCATION_INFO_SIZE];
        let word = (self.r_symbolnum & 0x00FF_FFFF)
            | (u32::from(self.r_pcrel) << 24)
            | ((u32::from(self.r_length) & 0x3) << 25)
            | (u32::from(self.r_extern) << 27)
            | ((u32::from(self.r_type) & 0xF) << 28);
        out[0..4].copy_from_slice(&self.r_address.to_le_bytes());
        out[4..8].copy_from_slice(&word.to_le_bytes());
        out
    }

    #[inline]
    pub const fn is_scattered_raw(self) -> bool {
        ((self.r_address as u32) & R_SCATTERED) != 0
    }
}
