#![forbid(unsafe_code)]

//! Darwin 25 `LC_NOTE` (`0x31`), `LC_LINKER_OPTION` (`0x2D`), and `LC_ATOM_INFO` (`0x36`)
//! Mach-O metadata codec (`EXTERNAL_HEADERS/mach-o/loader.h`).

use alloc::string::String;
use alloc::vec::Vec;

pub const LC_LINKER_OPTION: u32 = 0x2D;
pub const LC_NOTE: u32 = 0x31;
pub const LC_ATOM_INFO: u32 = 0x36;

pub const NOTE_COMMAND_SIZE: usize = 40;
pub const NOTE_DATA_OWNER_LEN: usize = 16;
pub const LINKER_OPTION_HEADER_SIZE: usize = 12;
pub const LINKEDIT_DATA_COMMAND_SIZE: usize = 16;

pub const NOTE_OWNER_ADDRABLE_BITS: &str = "addrable bits";
pub const NOTE_OWNER_ALL_IMAGE_INFOS: &str = "all image infos";
pub const NOTE_OWNER_MAIN_BIN_SPEC: &str = "main bin spec";

pub const MAIN_BIN_TYPE_KERNEL: u32 = 0;
pub const MAIN_BIN_TYPE_STANDALONE: u32 = 1;
pub const MAIN_BIN_TYPE_FIRMWARE: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoMetaError {
    BufferTooShort,
    InvalidCommand(u32),
    InvalidCmdSize(u32),
    UnalignedCmdSize(u32),
    OutOfBounds,
    InvalidOwner,
    UnsupportedVersion(u32),
    InvalidUtf8,
    StringCountMismatch { expected: u32, found: u32 },
    InvalidBitWidth(u32),
}

/// `struct note_command` (40 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteCommand {
    pub data_owner: [u8; NOTE_DATA_OWNER_LEN],
    pub offset: u64,
    pub size: u64,
}

impl NoteCommand {
    pub fn new(owner: &str, offset: u64, size: u64) -> Result<Self, MachoMetaError> {
        if owner.len() > NOTE_DATA_OWNER_LEN {
            return Err(MachoMetaError::InvalidOwner);
        }
        let mut data_owner = [0u8; NOTE_DATA_OWNER_LEN];
        data_owner[..owner.len()].copy_from_slice(owner.as_bytes());
        Ok(Self { data_owner, offset, size })
    }

    pub fn owner_str(&self) -> Result<&str, MachoMetaError> {
        let nul = self.data_owner.iter().position(|&b| b == 0).unwrap_or(NOTE_DATA_OWNER_LEN);
        core::str::from_utf8(&self.data_owner[..nul]).map_err(|_| MachoMetaError::InvalidUtf8)
    }

    pub fn encode(&self) -> [u8; NOTE_COMMAND_SIZE] {
        let mut out = [0u8; NOTE_COMMAND_SIZE];
        out[0..4].copy_from_slice(&LC_NOTE.to_le_bytes());
        out[4..8].copy_from_slice(&(NOTE_COMMAND_SIZE as u32).to_le_bytes());
        out[8..24].copy_from_slice(&self.data_owner);
        out[24..32].copy_from_slice(&self.offset.to_le_bytes());
        out[32..40].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MachoMetaError> {
        if bytes.len() < NOTE_COMMAND_SIZE {
            return Err(MachoMetaError::BufferTooShort);
        }
        let cmd = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if cmd != LC_NOTE {
            return Err(MachoMetaError::InvalidCommand(cmd));
        }
        let cmdsize = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if cmdsize != NOTE_COMMAND_SIZE as u32 {
            return Err(MachoMetaError::InvalidCmdSize(cmdsize));
        }
        let mut data_owner = [0u8; NOTE_DATA_OWNER_LEN];
        data_owner.copy_from_slice(&bytes[8..24]);
        let offset = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        let size = u64::from_le_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);
        Ok(Self { data_owner, offset, size })
    }

    pub fn payload<'a>(&self, image: &'a [u8]) -> Result<&'a [u8], MachoMetaError> {
        let start = usize::try_from(self.offset).map_err(|_| MachoMetaError::OutOfBounds)?;
        let len = usize::try_from(self.size).map_err(|_| MachoMetaError::OutOfBounds)?;
        let end = start.checked_add(len).ok_or(MachoMetaError::OutOfBounds)?;
        image.get(start..end).ok_or(MachoMetaError::OutOfBounds)
    }
}

/// `"addrable bits"` LC_NOTE payload (version 3 or version 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrBitsNote {
    V3 { num_bits: u32 },
    V4 { lo_addr_num_bits: u32, hi_addr_num_bits: u32 },
}

impl AddrBitsNote {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        match *self {
            Self::V3 { num_bits } => {
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(&num_bits.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
            Self::V4 { lo_addr_num_bits, hi_addr_num_bits } => {
                out.extend_from_slice(&4u32.to_le_bytes());
                out.extend_from_slice(&lo_addr_num_bits.to_le_bytes());
                out.extend_from_slice(&hi_addr_num_bits.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MachoMetaError> {
        if bytes.len() < 8 {
            return Err(MachoMetaError::BufferTooShort);
        }
        let ver = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        match ver {
            3 => {
                let num_bits = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                validate_bits(num_bits)?;
                Ok(Self::V3 { num_bits })
            }
            4 => {
                if bytes.len() < 12 {
                    return Err(MachoMetaError::BufferTooShort);
                }
                let lo = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                let hi = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
                validate_bits(lo)?;
                validate_bits(hi)?;
                Ok(Self::V4 { lo_addr_num_bits: lo, hi_addr_num_bits: hi })
            }
            _ => Err(MachoMetaError::UnsupportedVersion(ver)),
        }
    }

    pub fn lo_mask(&self) -> u64 {
        let bits = match *self {
            Self::V3 { num_bits } => num_bits,
            Self::V4 { lo_addr_num_bits, .. } => lo_addr_num_bits,
        };
        bits_to_mask(bits)
    }

    pub fn hi_mask(&self) -> u64 {
        let bits = match *self {
            Self::V3 { num_bits } => num_bits,
            Self::V4 { hi_addr_num_bits, .. } => hi_addr_num_bits,
        };
        bits_to_mask(bits)
    }
}

fn validate_bits(bits: u32) -> Result<(), MachoMetaError> {
    if (1..=64).contains(&bits) {
        Ok(())
    } else {
        Err(MachoMetaError::InvalidBitWidth(bits))
    }
}

fn bits_to_mask(bits: u32) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

/// Entry descriptor inside `"all image infos"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageInfoEntry {
    pub load_address: u64,
    pub uuid: [u8; 16],
}

/// `"all image infos"` LC_NOTE header + entry array descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllImageInfosNote {
    pub version: u32,
    pub entries_fileoff: u64,
    pub entries: Vec<ImageInfoEntry>,
}

impl AllImageInfosNote {
    pub fn entries_size(&self) -> u64 {
        (self.entries.len() as u64) * 24
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.entries.len() * 24);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.entries_fileoff.to_le_bytes());
        out.extend_from_slice(&self.entries_size().to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.load_address.to_le_bytes());
            out.extend_from_slice(&e.uuid);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MachoMetaError> {
        if bytes.len() < 24 {
            return Err(MachoMetaError::BufferTooShort);
        }
        let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let count = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let entries_fileoff = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let entries_size = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let need = count.checked_mul(24).ok_or(MachoMetaError::OutOfBounds)?;
        if entries_size < need as u64 || bytes.len() < 24 + need {
            return Err(MachoMetaError::OutOfBounds);
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let off = 24 + i * 24;
            let load_address = u64::from_le_bytes([
                bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3],
                bytes[off + 4], bytes[off + 5], bytes[off + 6], bytes[off + 7],
            ]);
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&bytes[off + 8..off + 24]);
            entries.push(ImageInfoEntry { load_address, uuid });
        }
        Ok(Self { version, entries_fileoff, entries })
    }
}

/// `"main bin spec"` LC_NOTE payload (40 B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainBinSpecNote {
    pub version: u32,
    pub bin_type: u32,
    pub address: u64,
    pub slide: u64,
    pub uuid: [u8; 16],
}

impl MainBinSpecNote {
    pub fn encode(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.bin_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.address.to_le_bytes());
        out[16..24].copy_from_slice(&self.slide.to_le_bytes());
        out[24..40].copy_from_slice(&self.uuid);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MachoMetaError> {
        if bytes.len() < 40 {
            return Err(MachoMetaError::BufferTooShort);
        }
        let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let bin_type = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let address = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let slide = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&bytes[24..40]);
        Ok(Self { version, bin_type, address, slide, uuid })
    }
}

/// Encodes `LC_LINKER_OPTION` with 8-byte aligned `cmdsize`.
pub fn encode_linker_option_command(args: &[&str]) -> Vec<u8> {
    let mut body = Vec::new();
    for a in args {
        body.extend_from_slice(a.as_bytes());
        body.push(0);
    }
    let raw_size = LINKER_OPTION_HEADER_SIZE + body.len();
    let cmdsize = (raw_size + 7) & !7;
    let mut out = Vec::with_capacity(cmdsize);
    out.extend_from_slice(&LC_LINKER_OPTION.to_le_bytes());
    out.extend_from_slice(&(cmdsize as u32).to_le_bytes());
    out.extend_from_slice(&(args.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.resize(cmdsize, 0);
    out
}

/// Decodes and validates `LC_LINKER_OPTION` (`cmdsize` 8-byte alignment + exact string count).
pub fn decode_linker_option_command(bytes: &[u8]) -> Result<Vec<String>, MachoMetaError> {
    if bytes.len() < LINKER_OPTION_HEADER_SIZE {
        return Err(MachoMetaError::BufferTooShort);
    }
    let cmd = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if cmd != LC_LINKER_OPTION {
        return Err(MachoMetaError::InvalidCommand(cmd));
    }
    let cmdsize = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if (cmdsize as usize) < LINKER_OPTION_HEADER_SIZE || (cmdsize as usize) > bytes.len() {
        return Err(MachoMetaError::InvalidCmdSize(cmdsize));
    }
    if cmdsize % 8 != 0 {
        return Err(MachoMetaError::UnalignedCmdSize(cmdsize));
    }
    let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let tail = &bytes[LINKER_OPTION_HEADER_SIZE..cmdsize as usize];
    let mut out = Vec::with_capacity(count as usize);
    let mut pos = 0usize;
    while out.len() < count as usize {
        if pos >= tail.len() {
            return Err(MachoMetaError::StringCountMismatch { expected: count, found: out.len() as u32 });
        }
        let rel_nul = tail[pos..].iter().position(|&b| b == 0).ok_or(MachoMetaError::OutOfBounds)?;
        let s = core::str::from_utf8(&tail[pos..pos + rel_nul]).map_err(|_| MachoMetaError::InvalidUtf8)?;
        out.push(String::from(s));
        pos += rel_nul + 1;
    }
    if tail[pos..].iter().any(|&b| b != 0) {
        return Err(MachoMetaError::StringCountMismatch { expected: count, found: count + 1 });
    }
    Ok(out)
}

/// Validates an `LC_ATOM_INFO` (`0x36`) `linkedit_data_command` and its file bounds.
pub fn validate_atom_info_command(cmd_bytes: &[u8], file_len: usize) -> Result<(u32, u32), MachoMetaError> {
    if cmd_bytes.len() < LINKEDIT_DATA_COMMAND_SIZE {
        return Err(MachoMetaError::BufferTooShort);
    }
    let cmd = u32::from_le_bytes([cmd_bytes[0], cmd_bytes[1], cmd_bytes[2], cmd_bytes[3]]);
    if cmd != LC_ATOM_INFO {
        return Err(MachoMetaError::InvalidCommand(cmd));
    }
    let cmdsize = u32::from_le_bytes([cmd_bytes[4], cmd_bytes[5], cmd_bytes[6], cmd_bytes[7]]);
    if cmdsize != LINKEDIT_DATA_COMMAND_SIZE as u32 {
        return Err(MachoMetaError::InvalidCmdSize(cmdsize));
    }
    let dataoff = u32::from_le_bytes([cmd_bytes[8], cmd_bytes[9], cmd_bytes[10], cmd_bytes[11]]);
    let datasize = u32::from_le_bytes([cmd_bytes[12], cmd_bytes[13], cmd_bytes[14], cmd_bytes[15]]);
    let end = (dataoff as usize).checked_add(datasize as usize).ok_or(MachoMetaError::OutOfBounds)?;
    if end > file_len {
        return Err(MachoMetaError::OutOfBounds);
    }
    Ok((dataoff, datasize))
}
