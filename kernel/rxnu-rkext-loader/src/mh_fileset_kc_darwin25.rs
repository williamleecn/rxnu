#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `MH_FILESET` (`0xC`) & `LC_FILESET_ENTRY` (`0x80000035`)
//! `BootKC` / `AuxKC` Kernel Collection Mach-O Fileset parser, entry iterator, validator,
//! and deterministic synthetic builder.
//!
//! Reference: `EXTERNAL_HEADERS/mach-o/loader.h` (`struct mach_header_64`,
//! `struct fileset_entry_command`, `struct uuid_command`, `PLATFORM_MACOS`, `PLATFORM_DRIVERKIT`).

use alloc::vec::Vec;

pub use crate::{
    LC_BUILD_VERSION, LC_FILESET_ENTRY, LC_REQ_DYLD, LC_UUID, MH_EXECUTE, MH_FILESET,
    MH_KEXT_BUNDLE, MH_MAGIC_64,
};

/// Size of `struct mach_header_64` in bytes (`loader.h`).
pub const MACH_HEADER_64_SIZE: usize = 32;

/// Minimum size of any Mach-O `struct load_command` (`cmd: u32`, `cmdsize: u32`).
pub const LOAD_COMMAND_MIN_SIZE: usize = 8;

/// Size of `struct uuid_command` (`cmd: u32`, `cmdsize: u32`, `uuid: [u8; 16]`).
pub const UUID_CMD_SIZE: usize = 24;

/// Minimum fixed header size of `struct fileset_entry_command` before the `entry_id` C string:
/// `cmd: u32`, `cmdsize: u32`, `vmaddr: u64`, `fileoff: u64`, `entry_id_offset: u32`, `reserved: u32`.
pub const FILESET_ENTRY_CMD_MIN_SIZE: usize = 32;

/// Darwin 25 `PLATFORM_MACOS` from `LC_BUILD_VERSION`.
pub const PLATFORM_MACOS: u32 = 1;

/// Darwin 25 `PLATFORM_DRIVERKIT` from `LC_BUILD_VERSION`.
pub const PLATFORM_DRIVERKIT: u32 = 10;

/// Canonical bundle identifier for the embedded XNU kernel entry inside a BootKC fileset.
pub const KC_KERNEL_ENTRY_ID: &str = "com.apple.kernel";

/// Validation errors returned when parsing a Darwin 25 `MH_FILESET` kernel collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesetParseError {
    TruncatedHeader,
    InvalidMagic(u32),
    WrongFiletype(u32),
    SizeOfCmdsOutOfBounds,
    TruncatedLoadCommand,
    InvalidCommandSize(u32),
    UnalignedCommandSize(u32),
    InvalidEntryIdOffset(u32),
    MissingNulTerminator,
    InvalidUtf8EntryId,
    EmptyEntryId,
    IntegerOverflow,
}

/// Metadata extracted for a single `LC_FILESET_ENTRY` inside an `MH_FILESET` container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesetEntryMeta<'a> {
    pub entry_id: &'a str,
    pub vmaddr: u64,
    pub fileoff: u64,
    pub embedded_filetype: Option<u32>,
    pub embedded_uuid: Option<[u8; 16]>,
}

/// Summary of the outer `MH_FILESET` Mach-O 64-bit header and entry table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachOFilesetSummary {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub flags: u32,
    pub entry_count: usize,
    pub has_kernel_entry: bool,
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, FilesetParseError> {
    let end = off.checked_add(4).ok_or(FilesetParseError::IntegerOverflow)?;
    let slice = bytes.get(off..end).ok_or(FilesetParseError::TruncatedHeader)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, FilesetParseError> {
    let end = off.checked_add(8).ok_or(FilesetParseError::IntegerOverflow)?;
    let slice = bytes.get(off..end).ok_or(FilesetParseError::TruncatedHeader)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[inline]
fn align_up_8(value: usize) -> Option<usize> {
    value.checked_add(7).map(|v| v & !7)
}

/// Best-effort inspection of an embedded 64-bit Mach-O header and its `LC_UUID` at `fileoff`.
///
/// Returns `(None, None)` if `fileoff` is outside `image` or does not begin with `MH_MAGIC_64`.
fn inspect_embedded_macho(image: &[u8], fileoff: u64) -> (Option<u32>, Option<[u8; 16]>) {
    let Ok(base) = usize::try_from(fileoff) else {
        return (None, None);
    };
    let Some(header_end) = base.checked_add(MACH_HEADER_64_SIZE) else {
        return (None, None);
    };
    if header_end > image.len() {
        return (None, None);
    }

    let Ok(magic) = read_u32_le(image, base) else {
        return (None, None);
    };
    if magic != MH_MAGIC_64 {
        return (None, None);
    }

    let filetype = read_u32_le(image, base + 12).ok();
    let ncmds = read_u32_le(image, base + 16).unwrap_or(0);
    let sizeofcmds = read_u32_le(image, base + 20).unwrap_or(0) as usize;

    let Some(cmds_end) = header_end.checked_add(sizeofcmds) else {
        return (filetype, None);
    };
    if cmds_end > image.len() {
        return (filetype, None);
    }

    let mut cursor = header_end;
    let mut uuid = None;
    for _ in 0..ncmds {
        let Some(min_end) = cursor.checked_add(LOAD_COMMAND_MIN_SIZE) else {
            break;
        };
        if min_end > cmds_end {
            break;
        }
        let Ok(cmd) = read_u32_le(image, cursor) else {
            break;
        };
        let Ok(cmdsize) = read_u32_le(image, cursor + 4) else {
            break;
        };
        let cmdsize_usize = cmdsize as usize;
        if cmdsize_usize < LOAD_COMMAND_MIN_SIZE || (cmdsize_usize & 7) != 0 {
            break;
        }
        let Some(next) = cursor.checked_add(cmdsize_usize) else {
            break;
        };
        if next > cmds_end {
            break;
        }
        if cmd == LC_UUID && cmdsize_usize >= UUID_CMD_SIZE {
            if let Some(raw) = image.get(cursor + 8..cursor + UUID_CMD_SIZE) {
                let mut buf = [0u8; 16];
                buf.copy_from_slice(raw);
                uuid = Some(buf);
                break;
            }
        }
        cursor = next;
    }

    (filetype, uuid)
}

/// Parses a Darwin 25 `MH_FILESET` kernel collection (`BootKC` / `AuxKC`).
///
/// Validates:
/// - Outer `mach_header_64` size, `MH_MAGIC_64` magic, and `MH_FILESET` filetype (`0xC`).
/// - `sizeofcmds` bounds within `image`.
/// - 8-byte alignment and bounds of every load command (`cmdsize >= 8`).
/// - `LC_FILESET_ENTRY` (`0x80000035`) fixed header size (`>= 32`), `entry_id_offset`,
///   and NUL-terminated non-empty UTF-8 `entry_id` within `cmdsize`.
/// - Embedded `MH_MAGIC_64` filetype and optional `LC_UUID` extraction when `fileoff` lies in `image`.
pub fn parse_mh_fileset_kc<'a>(
    image: &'a [u8],
) -> Result<(MachOFilesetSummary, Vec<FilesetEntryMeta<'a>>), FilesetParseError> {
    if image.len() < MACH_HEADER_64_SIZE {
        return Err(FilesetParseError::TruncatedHeader);
    }

    let magic = read_u32_le(image, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(FilesetParseError::InvalidMagic(magic));
    }

    let cputype = read_u32_le(image, 4)?;
    let cpusubtype = read_u32_le(image, 8)?;
    let filetype = read_u32_le(image, 12)?;
    if filetype != MH_FILESET {
        return Err(FilesetParseError::WrongFiletype(filetype));
    }

    let ncmds = read_u32_le(image, 16)?;
    let sizeofcmds = read_u32_le(image, 20)?;
    let flags = read_u32_le(image, 24)?;

    let cmds_end = MACH_HEADER_64_SIZE
        .checked_add(sizeofcmds as usize)
        .ok_or(FilesetParseError::IntegerOverflow)?;
    if cmds_end > image.len() {
        return Err(FilesetParseError::SizeOfCmdsOutOfBounds);
    }

    let mut entries = Vec::new();
    let mut has_kernel_entry = false;
    let mut cursor = MACH_HEADER_64_SIZE;

    for _ in 0..ncmds {
        let min_end = cursor
            .checked_add(LOAD_COMMAND_MIN_SIZE)
            .ok_or(FilesetParseError::IntegerOverflow)?;
        if min_end > cmds_end {
            return Err(FilesetParseError::TruncatedLoadCommand);
        }

        let cmd = read_u32_le(image, cursor)?;
        let cmdsize = read_u32_le(image, cursor + 4)?;
        let cmdsize_usize = cmdsize as usize;
        if cmdsize_usize < LOAD_COMMAND_MIN_SIZE {
            return Err(FilesetParseError::InvalidCommandSize(cmdsize));
        }
        if (cmdsize_usize & 7) != 0 {
            return Err(FilesetParseError::UnalignedCommandSize(cmdsize));
        }

        let cmd_end = cursor
            .checked_add(cmdsize_usize)
            .ok_or(FilesetParseError::IntegerOverflow)?;
        if cmd_end > cmds_end {
            return Err(FilesetParseError::TruncatedLoadCommand);
        }

        if cmd == LC_FILESET_ENTRY {
            if cmdsize_usize < FILESET_ENTRY_CMD_MIN_SIZE {
                return Err(FilesetParseError::InvalidCommandSize(cmdsize));
            }
            let vmaddr = read_u64_le(image, cursor + 8)?;
            let fileoff = read_u64_le(image, cursor + 16)?;
            let entry_id_offset = read_u32_le(image, cursor + 24)?;
            let id_off_usize = entry_id_offset as usize;
            if id_off_usize < FILESET_ENTRY_CMD_MIN_SIZE || id_off_usize >= cmdsize_usize {
                return Err(FilesetParseError::InvalidEntryIdOffset(entry_id_offset));
            }

            let id_start = cursor
                .checked_add(id_off_usize)
                .ok_or(FilesetParseError::IntegerOverflow)?;
            let id_region = image
                .get(id_start..cmd_end)
                .ok_or(FilesetParseError::TruncatedLoadCommand)?;
            let nul_pos = id_region
                .iter()
                .position(|&b| b == 0)
                .ok_or(FilesetParseError::MissingNulTerminator)?;
            let entry_id = core::str::from_utf8(&id_region[..nul_pos])
                .map_err(|_| FilesetParseError::InvalidUtf8EntryId)?;
            if entry_id.is_empty() {
                return Err(FilesetParseError::EmptyEntryId);
            }

            let (embedded_filetype, embedded_uuid) = inspect_embedded_macho(image, fileoff);
            if entry_id == KC_KERNEL_ENTRY_ID {
                has_kernel_entry = true;
            }
            entries.push(FilesetEntryMeta {
                entry_id,
                vmaddr,
                fileoff,
                embedded_filetype,
                embedded_uuid,
            });
        }

        cursor = cmd_end;
    }

    let summary = MachOFilesetSummary {
        cputype,
        cpusubtype,
        flags,
        entry_count: entries.len(),
        has_kernel_entry,
    };
    Ok((summary, entries))
}

/// Finds a single `LC_FILESET_ENTRY` inside `image` by exact bundle identifier.
pub fn find_fileset_entry_by_bundle_id<'a>(
    image: &'a [u8],
    bundle_id: &str,
) -> Result<Option<FilesetEntryMeta<'a>>, FilesetParseError> {
    let (_, entries) = parse_mh_fileset_kc(image)?;
    Ok(entries.into_iter().find(|entry| entry.entry_id == bundle_id))
}

/// Builds a minimal, valid, 8-byte aligned synthetic `MH_FILESET` image for deterministic testing.
///
/// Each item in `entries` is `(entry_id, vmaddr, embedded_filetype, embedded_uuid)`.
pub fn build_minimal_mh_fileset_kc(
    cputype: u32,
    cpusubtype: u32,
    flags: u32,
    entries: &[(&str, u64, u32, Option<[u8; 16]>)],
) -> Vec<u8> {
    let mut cmd_sizes = Vec::with_capacity(entries.len());
    let mut sizeofcmds: usize = 0;

    for (entry_id, _, _, _) in entries {
        let raw_size = FILESET_ENTRY_CMD_MIN_SIZE + entry_id.len() + 1;
        let aligned = align_up_8(raw_size).expect("entry cmd size overflow");
        cmd_sizes.push(aligned);
        sizeofcmds += aligned;
    }

    let payload_start = MACH_HEADER_64_SIZE + sizeofcmds;
    let mut payload = Vec::new();
    let mut fileoffs = Vec::with_capacity(entries.len());

    for &(_, _, embedded_filetype, embedded_uuid) in entries {
        let off = payload_start + payload.len();
        fileoffs.push(off as u64);

        let (sub_ncmds, sub_sizeofcmds) = if embedded_uuid.is_some() {
            (1u32, UUID_CMD_SIZE as u32)
        } else {
            (0u32, 0u32)
        };

        payload.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        payload.extend_from_slice(&cputype.to_le_bytes());
        payload.extend_from_slice(&cpusubtype.to_le_bytes());
        payload.extend_from_slice(&embedded_filetype.to_le_bytes());
        payload.extend_from_slice(&sub_ncmds.to_le_bytes());
        payload.extend_from_slice(&sub_sizeofcmds.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes()); // flags
        payload.extend_from_slice(&0u32.to_le_bytes()); // reserved

        if let Some(uuid) = embedded_uuid {
            payload.extend_from_slice(&LC_UUID.to_le_bytes());
            payload.extend_from_slice(&(UUID_CMD_SIZE as u32).to_le_bytes());
            payload.extend_from_slice(&uuid);
        }
    }

    let mut out = Vec::with_capacity(payload_start + payload.len());
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&cpusubtype.to_le_bytes());
    out.extend_from_slice(&MH_FILESET.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved

    for (idx, &(entry_id, vmaddr, _, _)) in entries.iter().enumerate() {
        let cmdsize = cmd_sizes[idx];
        let fileoff = fileoffs[idx];

        out.extend_from_slice(&LC_FILESET_ENTRY.to_le_bytes());
        out.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        out.extend_from_slice(&vmaddr.to_le_bytes());
        out.extend_from_slice(&fileoff.to_le_bytes());
        out.extend_from_slice(&(FILESET_ENTRY_CMD_MIN_SIZE as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // reserved

        out.extend_from_slice(entry_id.as_bytes());
        let written = FILESET_ENTRY_CMD_MIN_SIZE + entry_id.len();
        out.resize(out.len() + (cmdsize - written), 0u8);
    }

    out.extend_from_slice(&payload);
    out
}
