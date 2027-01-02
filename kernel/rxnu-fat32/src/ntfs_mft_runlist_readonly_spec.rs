#![forbid(unsafe_code)]

//! Pure safe `#![no_std]` + `alloc` read-only Apple macOS `ntfs.kext` Bootcamp NTFS inspector:
//! `"NTFS    "` PBS parser, `$MFT` `FILE` record Update Sequence Array (`USA`) multi-sector fixup
//! validator, `$STANDARD_INFORMATION` (`0x10`), `$FILE_NAME` (`0x30` UTF-16LE), and `$DATA` (`0x80`)
//! resident + non-resident signed-delta Data Runlist decoder (`VCN -> LCN` + sparse holes).

use alloc::string::String;
use alloc::vec::Vec;

pub const NTFS_OEM_ID: [u8; 8] = *b"NTFS    ";
pub const NTFS_BOOT_SIGNATURE: [u8; 2] = [0x55, 0xAA];
pub const NTFS_MFT_RECORD_MAGIC: [u8; 4] = *b"FILE";

pub const NTFS_ATTR_STANDARD_INFO: u32 = 0x10;
pub const NTFS_ATTR_FILE_NAME: u32 = 0x30;
pub const NTFS_ATTR_DATA: u32 = 0x80;
pub const NTFS_ATTR_END_MARKER: u32 = 0xFFFF_FFFF;

pub const NTFS_FILE_REC_FLAG_IN_USE: u16 = 0x0001;
pub const NTFS_FILE_REC_FLAG_DIRECTORY: u16 = 0x0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtfsReadOnlyError {
    TruncatedInput,
    InvalidBootSignature,
    InvalidOemId,
    InvalidBytesPerSector(u16),
    InvalidSectorsPerCluster(u8),
    InvalidMftRecordSize(i8),
    InvalidMftMagic,
    InvalidUsaBounds,
    UsaFixupMismatch {
        sector_index: usize,
        expected: u16,
        actual: u16,
    },
    InvalidAttributeHeader,
    InvalidUtf16FileName,
    InvalidRunlistEncoding,
    RunlistLcnOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub bytes_per_cluster: u32,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirr_lcn: u64,
    pub clusters_per_mft_record_raw: i8,
    pub mft_record_size_bytes: u32,
    pub volume_serial_number: u64,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, NtfsReadOnlyError> {
    let slice = buf.get(off..off + 2).ok_or(NtfsReadOnlyError::TruncatedInput)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, NtfsReadOnlyError> {
    let slice = buf.get(off..off + 4).ok_or(NtfsReadOnlyError::TruncatedInput)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, NtfsReadOnlyError> {
    let slice = buf.get(off..off + 8).ok_or(NtfsReadOnlyError::TruncatedInput)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn decode_utf16le(bytes: &[u8]) -> Result<String, NtfsReadOnlyError> {
    if (bytes.len() & 1) != 0 {
        return Err(NtfsReadOnlyError::InvalidUtf16FileName);
    }
    let iter = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut s = String::new();
    for ch in char::decode_utf16(iter) {
        s.push(ch.map_err(|_| NtfsReadOnlyError::InvalidUtf16FileName)?);
    }
    Ok(s)
}

/// Parses a 512-byte NTFS Partition Boot Sector (`"NTFS    "` OEM ID).
pub fn parse_ntfs_boot_sector(sector: &[u8]) -> Result<NtfsBootSector, NtfsReadOnlyError> {
    if sector.len() < 512 {
        return Err(NtfsReadOnlyError::TruncatedInput);
    }
    if sector[3..11] != NTFS_OEM_ID {
        return Err(NtfsReadOnlyError::InvalidOemId);
    }
    if sector[510..512] != NTFS_BOOT_SIGNATURE {
        return Err(NtfsReadOnlyError::InvalidBootSignature);
    }
    let bytes_per_sector = read_u16_le(sector, 0x0B)?;
    if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return Err(NtfsReadOnlyError::InvalidBytesPerSector(bytes_per_sector));
    }
    let sectors_per_cluster = sector[0x0D];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return Err(NtfsReadOnlyError::InvalidSectorsPerCluster(
            sectors_per_cluster,
        ));
    }
    let bytes_per_cluster = (bytes_per_sector as u32)
        .checked_mul(sectors_per_cluster as u32)
        .ok_or(NtfsReadOnlyError::InvalidSectorsPerCluster(
            sectors_per_cluster,
        ))?;

    let total_sectors = read_u64_le(sector, 0x28)?;
    let mft_lcn = read_u64_le(sector, 0x30)?;
    let mft_mirr_lcn = read_u64_le(sector, 0x38)?;
    let clusters_per_mft_record_raw = sector[0x40] as i8;
    let mft_record_size_bytes = if clusters_per_mft_record_raw > 0 {
        (clusters_per_mft_record_raw as u32)
            .checked_mul(bytes_per_cluster)
            .ok_or(NtfsReadOnlyError::InvalidMftRecordSize(
                clusters_per_mft_record_raw,
            ))?
    } else if (-31..=-7).contains(&clusters_per_mft_record_raw) {
        1u32 << ((-clusters_per_mft_record_raw) as u32)
    } else {
        return Err(NtfsReadOnlyError::InvalidMftRecordSize(
            clusters_per_mft_record_raw,
        ));
    };
    let volume_serial_number = read_u64_le(sector, 0x48)?;

    Ok(NtfsBootSector {
        bytes_per_sector,
        sectors_per_cluster,
        bytes_per_cluster,
        total_sectors,
        mft_lcn,
        mft_mirr_lcn,
        clusters_per_mft_record_raw,
        mft_record_size_bytes,
        volume_serial_number,
    })
}

/// Validates and applies the NTFS Update Sequence Array (`USA`) multi-sector fixup in place.
/// Returns the verified 16-bit Update Sequence Number (`USN`), rejecting torn writes.
pub fn apply_usa_fixup(record: &mut [u8], sector_size: usize) -> Result<u16, NtfsReadOnlyError> {
    if record.len() < 48 {
        return Err(NtfsReadOnlyError::TruncatedInput);
    }
    if record[0..4] != NTFS_MFT_RECORD_MAGIC {
        return Err(NtfsReadOnlyError::InvalidMftMagic);
    }
    let usa_offset = read_u16_le(record, 0x04)? as usize;
    let usa_count = read_u16_le(record, 0x06)? as usize;
    if sector_size < 512
        || usa_count < 2
        || (record.len() % sector_size) != 0
        || (usa_count - 1) * sector_size != record.len()
    {
        return Err(NtfsReadOnlyError::InvalidUsaBounds);
    }
    let usa_bytes = usa_count
        .checked_mul(2)
        .ok_or(NtfsReadOnlyError::InvalidUsaBounds)?;
    let usa_end = usa_offset
        .checked_add(usa_bytes)
        .ok_or(NtfsReadOnlyError::InvalidUsaBounds)?;
    if usa_end > record.len() {
        return Err(NtfsReadOnlyError::InvalidUsaBounds);
    }

    let usn = read_u16_le(record, usa_offset)?;
    for sector_idx in 0..(usa_count - 1) {
        let tail_off = (sector_idx + 1) * sector_size - 2;
        let actual = read_u16_le(record, tail_off)?;
        if actual != usn {
            return Err(NtfsReadOnlyError::UsaFixupMismatch {
                sector_index: sector_idx,
                expected: usn,
                actual,
            });
        }
        let orig_lo = record[usa_offset + (sector_idx + 1) * 2];
        let orig_hi = record[usa_offset + (sector_idx + 1) * 2 + 1];
        record[tail_off] = orig_lo;
        record[tail_off + 1] = orig_hi;
    }
    Ok(usn)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsDataRun {
    pub vcn_start: u64,
    pub cluster_count: u64,
    /// `Some(lcn)` for allocated runs, `None` for sparse `0`-delta holes.
    pub lcn_start: Option<u64>,
}

/// Decodes a variable-length signed-delta NTFS non-resident Data Runlist into `VCN -> LCN` runs.
pub fn decode_data_runlist(runlist: &[u8]) -> Result<Vec<NtfsDataRun>, NtfsReadOnlyError> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut cur_vcn = 0u64;
    let mut cur_lcn = 0i64;

    while pos < runlist.len() {
        let hdr = runlist[pos];
        pos += 1;
        if hdr == 0x00 {
            break;
        }
        let len_bytes = (hdr & 0x0F) as usize;
        let off_bytes = ((hdr >> 4) & 0x0F) as usize;
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            return Err(NtfsReadOnlyError::InvalidRunlistEncoding);
        }
        if pos + len_bytes + off_bytes > runlist.len() {
            return Err(NtfsReadOnlyError::TruncatedInput);
        }
        let mut cluster_count = 0u64;
        for i in 0..len_bytes {
            cluster_count |= (runlist[pos + i] as u64) << (i * 8);
        }
        pos += len_bytes;
        if cluster_count == 0 {
            return Err(NtfsReadOnlyError::InvalidRunlistEncoding);
        }

        let lcn_start = if off_bytes == 0 {
            None
        } else {
            let mut raw = 0u64;
            for i in 0..off_bytes {
                raw |= (runlist[pos + i] as u64) << (i * 8);
            }
            pos += off_bytes;
            let sign_bit = 1u64 << (off_bytes * 8 - 1);
            let delta = if (raw & sign_bit) != 0 {
                let mask = if off_bytes == 8 {
                    0u64
                } else {
                    !((1u64 << (off_bytes * 8)) - 1)
                };
                (raw | mask) as i64
            } else {
                raw as i64
            };
            cur_lcn = cur_lcn
                .checked_add(delta)
                .ok_or(NtfsReadOnlyError::RunlistLcnOverflow)?;
            if cur_lcn < 0 {
                return Err(NtfsReadOnlyError::RunlistLcnOverflow);
            }
            Some(cur_lcn as u64)
        };

        runs.push(NtfsDataRun {
            vcn_start: cur_vcn,
            cluster_count,
            lcn_start,
        });
        cur_vcn = cur_vcn
            .checked_add(cluster_count)
            .ok_or(NtfsReadOnlyError::RunlistLcnOverflow)?;
    }

    Ok(runs)
}

/// Maps a logical `vcn` through decoded `NtfsDataRun` entries.
/// Returns `Some(Some(lcn))` if mapped, `Some(None)` if inside a sparse hole, or `None` if out of range.
pub fn resolve_vcn_to_lcn(runs: &[NtfsDataRun], vcn: u64) -> Option<Option<u64>> {
    for run in runs {
        let end = run.vcn_start.checked_add(run.cluster_count)?;
        if vcn >= run.vcn_start && vcn < end {
            let delta = vcn - run.vcn_start;
            return Some(run.lcn_start.map(|base| base + delta));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsStandardInfo {
    pub creation_time_100ns: u64,
    pub modification_time_100ns: u64,
    pub mft_change_time_100ns: u64,
    pub access_time_100ns: u64,
    pub file_attributes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsFileNameAttr {
    pub parent_record_ref: u64,
    pub namespace: u8,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsDataAttr {
    pub name: Option<String>,
    pub is_non_resident: bool,
    pub resident_bytes: Vec<u8>,
    pub start_vcn: u64,
    pub last_vcn: u64,
    pub data_size: u64,
    pub allocated_size: u64,
    pub runs: Vec<NtfsDataRun>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtfsMftFileRecord {
    pub usa_usn: u16,
    pub sequence_number: u16,
    pub hard_link_count: u16,
    pub first_attr_offset: u16,
    pub flags: u16,
    pub base_record_ref: u64,
    pub standard_info: Option<NtfsStandardInfo>,
    pub file_names: Vec<NtfsFileNameAttr>,
    pub data_attrs: Vec<NtfsDataAttr>,
}

/// Parses an NTFS `$MFT` `FILE` record (typically 1024 bytes), applying `USA` fixups and walking
/// `$STANDARD_INFORMATION` (`0x10`), `$FILE_NAME` (`0x30`), and `$DATA` (`0x80`).
pub fn parse_mft_file_record(
    raw: &[u8],
    sector_size: usize,
) -> Result<NtfsMftFileRecord, NtfsReadOnlyError> {
    let mut buf = raw.to_vec();
    let usa_usn = apply_usa_fixup(&mut buf, sector_size)?;
    let sequence_number = read_u16_le(&buf, 0x10)?;
    let hard_link_count = read_u16_le(&buf, 0x12)?;
    let first_attr_offset = read_u16_le(&buf, 0x14)?;
    let flags = read_u16_le(&buf, 0x16)?;
    let base_record_ref = read_u64_le(&buf, 0x20)?;

    let mut standard_info = None;
    let mut file_names = Vec::new();
    let mut data_attrs = Vec::new();

    let mut off = first_attr_offset as usize;
    while off + 4 <= buf.len() {
        let attr_type = read_u32_le(&buf, off)?;
        if attr_type == NTFS_ATTR_END_MARKER {
            break;
        }
        let attr_len = read_u32_le(&buf, off + 4)? as usize;
        if attr_len < 16 || off.saturating_add(attr_len) > buf.len() {
            return Err(NtfsReadOnlyError::InvalidAttributeHeader);
        }
        let attr = &buf[off..off + attr_len];
        let non_resident = attr[0x08] != 0;
        let name_len_chars = attr[0x09] as usize;
        let name_off = read_u16_le(attr, 0x0A)? as usize;
        let attr_name = if name_len_chars > 0 {
            let end = name_off
                .checked_add(name_len_chars * 2)
                .ok_or(NtfsReadOnlyError::InvalidAttributeHeader)?;
            if end > attr.len() {
                return Err(NtfsReadOnlyError::InvalidAttributeHeader);
            }
            Some(decode_utf16le(&attr[name_off..end])?)
        } else {
            None
        };

        match attr_type {
            NTFS_ATTR_STANDARD_INFO if !non_resident => {
                let val_len = read_u32_le(attr, 0x10)? as usize;
                let val_off = read_u16_le(attr, 0x14)? as usize;
                if val_len >= 36 && val_off + val_len <= attr.len() {
                    let v = &attr[val_off..val_off + val_len];
                    standard_info = Some(NtfsStandardInfo {
                        creation_time_100ns: read_u64_le(v, 0x00)?,
                        modification_time_100ns: read_u64_le(v, 0x08)?,
                        mft_change_time_100ns: read_u64_le(v, 0x10)?,
                        access_time_100ns: read_u64_le(v, 0x18)?,
                        file_attributes: read_u32_le(v, 0x20)?,
                    });
                }
            }
            NTFS_ATTR_FILE_NAME if !non_resident => {
                let val_len = read_u32_le(attr, 0x10)? as usize;
                let val_off = read_u16_le(attr, 0x14)? as usize;
                if val_len >= 66 && val_off + val_len <= attr.len() {
                    let v = &attr[val_off..val_off + val_len];
                    let parent_record_ref = read_u64_le(v, 0x00)?;
                    let fn_len_chars = v[0x40] as usize;
                    let namespace = v[0x41];
                    let fn_end = 0x42 + fn_len_chars * 2;
                    if fn_end <= v.len() {
                        let name = decode_utf16le(&v[0x42..fn_end])?;
                        file_names.push(NtfsFileNameAttr {
                            parent_record_ref,
                            namespace,
                            name,
                        });
                    }
                }
            }
            NTFS_ATTR_DATA => {
                if !non_resident {
                    let val_len = read_u32_le(attr, 0x10)? as usize;
                    let val_off = read_u16_le(attr, 0x14)? as usize;
                    if val_off + val_len > attr.len() {
                        return Err(NtfsReadOnlyError::InvalidAttributeHeader);
                    }
                    data_attrs.push(NtfsDataAttr {
                        name: attr_name,
                        is_non_resident: false,
                        resident_bytes: attr[val_off..val_off + val_len].to_vec(),
                        start_vcn: 0,
                        last_vcn: 0,
                        data_size: val_len as u64,
                        allocated_size: val_len as u64,
                        runs: Vec::new(),
                    });
                } else {
                    if attr.len() < 0x40 {
                        return Err(NtfsReadOnlyError::InvalidAttributeHeader);
                    }
                    let start_vcn = read_u64_le(attr, 0x10)?;
                    let last_vcn = read_u64_le(attr, 0x18)?;
                    let runlist_off = read_u16_le(attr, 0x20)? as usize;
                    let allocated_size = read_u64_le(attr, 0x28)?;
                    let data_size = read_u64_le(attr, 0x30)?;
                    if runlist_off > attr.len() {
                        return Err(NtfsReadOnlyError::InvalidAttributeHeader);
                    }
                    let runs = decode_data_runlist(&attr[runlist_off..])?;
                    data_attrs.push(NtfsDataAttr {
                        name: attr_name,
                        is_non_resident: true,
                        resident_bytes: Vec::new(),
                        start_vcn,
                        last_vcn,
                        data_size,
                        allocated_size,
                        runs,
                    });
                }
            }
            _ => {}
        }
        off += attr_len;
    }

    Ok(NtfsMftFileRecord {
        usa_usn,
        sequence_number,
        hard_link_count,
        first_attr_offset,
        flags,
        base_record_ref,
        standard_info,
        file_names,
        data_attrs,
    })
}
