#![forbid(unsafe_code)]

//! Hybrid Optical / macOS Installer DVD (`ISO 9660` + `Joliet` + `UDF 2.01` Bridge
//! + `Apple Partition Map` at 512B LBA `1..63`) Volume Priority & Multi-Session
//! Anchor Resolver following Darwin `cd9660` / `udf` / `hfs` mount precedence.

use alloc::string::String;
use alloc::vec::Vec;

pub const OPTICAL_SECTOR_SIZE: usize = 2048;
pub const APM_BLOCK_SIZE: usize = 512;
pub const ISO_SCAN_START_SECTOR: u64 = 16;
pub const ISO_SCAN_END_SECTOR: u64 = 32; // exclusive
pub const UDF_AVDP_TAG_ID: u16 = 2;
pub const UDF_PRIMARY_AVDP_OFFSET: u64 = 256;
pub const APM_ENTRY_SIGNATURE: u16 = 0x504D;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridMountKind {
    AppleHfs,
    UdfNsr03,
    UdfNsr02,
    JolietSvd,
    Iso9660Pvd,
    NoneFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridScanError {
    OutOfBounds,
    UnalignedSector,
}

/// Abstract read-only optical image backing store addressed in 2048-byte logical sectors.
pub trait OpticalMediaReader {
    fn total_optical_sectors(&self) -> u64;
    fn read_optical_sector(&self, lba_2048: u64, dst: &mut [u8; OPTICAL_SECTOR_SIZE]) -> Result<(), HybridScanError>;
}

/// Discovered hybrid volume components inside a single optical session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridVolumeReport {
    pub session_base_lba: u64,
    pub selected_mount: HybridMountKind,
    pub has_iso_pvd: bool,
    pub has_joliet_svd: bool,
    pub joliet_level: Option<u8>,
    pub has_bea01: bool,
    pub has_nsr02: bool,
    pub has_nsr03: bool,
    pub has_tea01: bool,
    pub udf_avdp_lba: Option<u64>,
    pub apm_partitions: Vec<String>,
    pub has_apple_hfs: bool,
    pub has_apple_iso: bool,
}

fn is_joliet_escape(esc: &[u8]) -> Option<u8> {
    if esc.len() < 3 || esc[0] != 0x25 || esc[1] != 0x2F {
        return None;
    }
    match esc[2] {
        0x40 => Some(1),
        0x43 => Some(2),
        0x45 => Some(3),
        _ => None,
    }
}

fn read_apm_cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from(core::str::from_utf8(&buf[..end]).unwrap_or("").trim())
}

/// Selects the effective mount filesystem following Darwin precedence:
/// `Apple_HFS` partition > `NSR03` UDF > `NSR02` UDF > Joliet UCS-2BE SVD > ISO 9660 PVD.
pub const fn select_darwin_mount_precedence(
    has_apple_hfs: bool,
    has_nsr03: bool,
    has_nsr02: bool,
    has_joliet_svd: bool,
    has_iso_pvd: bool,
) -> HybridMountKind {
    if has_apple_hfs {
        HybridMountKind::AppleHfs
    } else if has_nsr03 {
        HybridMountKind::UdfNsr03
    } else if has_nsr02 {
        HybridMountKind::UdfNsr02
    } else if has_joliet_svd {
        HybridMountKind::JolietSvd
    } else if has_iso_pvd {
        HybridMountKind::Iso9660Pvd
    } else {
        HybridMountKind::NoneFound
    }
}

/// Checks whether a 2048-byte sector holds a valid UDF Anchor Volume Descriptor Pointer
/// (`TagIdentifier == 2`, `tag.location` matching either session-relative or absolute LBA).
pub fn is_udf_avdp_sector(sec: &[u8; OPTICAL_SECTOR_SIZE], expected_rel_lba: u64, abs_lba: u64) -> bool {
    let tag_id = u16::from_le_bytes([sec[0], sec[1]]);
    if tag_id != UDF_AVDP_TAG_ID {
        return false;
    }
    let tag_loc = u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]) as u64;
    tag_loc == expected_rel_lba || tag_loc == abs_lba
}

/// Scans an optical image (or multi-session track starting at `session_base_lba`)
/// across ISO 9660/Joliet/UDF VRS descriptors (`16..32`), UDF AVDP anchors
/// (`session_base + 256`, `total - 257`, `total - 1`), and optional 512-byte APM
/// entries at 512B LBAs `1..63` (located inside optical sectors `0..16`).
pub fn resolve_hybrid_optical_volume<R: OpticalMediaReader>(
    reader: &R,
    session_base_lba: u64,
) -> Result<HybridVolumeReport, HybridScanError> {
    let total = reader.total_optical_sectors();
    if session_base_lba >= total {
        return Err(HybridScanError::OutOfBounds);
    }

    let mut report = HybridVolumeReport {
        session_base_lba,
        selected_mount: HybridMountKind::NoneFound,
        has_iso_pvd: false,
        has_joliet_svd: false,
        joliet_level: None,
        has_bea01: false,
        has_nsr02: false,
        has_nsr03: false,
        has_tea01: false,
        udf_avdp_lba: None,
        apm_partitions: Vec::new(),
        has_apple_hfs: false,
        has_apple_iso: false,
    };

    let mut sec = [0u8; OPTICAL_SECTOR_SIZE];

    // 1. Scan 512-byte Apple Partition Map entries at LBA 1..63 (if session_base == 0).
    if session_base_lba == 0 {
        let mut apm_total = 0u32;
        let mut lba512 = 1u64;
        while lba512 < 64 {
            let opt_lba = lba512 / 4;
            if opt_lba >= total {
                break;
            }
            reader.read_optical_sector(opt_lba, &mut sec)?;
            let sub = ((lba512 % 4) as usize) * APM_BLOCK_SIZE;
            let entry = &sec[sub..sub + APM_BLOCK_SIZE];
            let sig = u16::from_be_bytes([entry[0], entry[1]]);
            if sig != APM_ENTRY_SIGNATURE {
                break;
            }
            if apm_total == 0 {
                apm_total = u32::from_be_bytes([entry[4], entry[5], entry[6], entry[7]]);
            }
            let ptype = read_apm_cstr(&entry[48..80]);
            if ptype == "Apple_HFS" || ptype == "Apple_HFSX" {
                report.has_apple_hfs = true;
            } else if ptype == "Apple_ISO" {
                report.has_apple_iso = true;
            }
            report.apm_partitions.push(ptype);
            if apm_total > 0 && lba512 >= apm_total as u64 {
                break;
            }
            lba512 += 1;
        }
    }

    // 2. Scan ISO 9660 Volume Descriptors & UDF Volume Recognition Sequence in [16..32).
    for rel in ISO_SCAN_START_SECTOR..ISO_SCAN_END_SECTOR {
        let lba = session_base_lba.saturating_add(rel);
        if lba >= total {
            break;
        }
        reader.read_optical_sector(lba, &mut sec)?;
        let std_id = &sec[1..6];
        match std_id {
            b"CD001" => match sec[0] {
                1 => report.has_iso_pvd = true,
                2 => {
                    if let Some(lvl) = is_joliet_escape(&sec[88..91]) {
                        report.has_joliet_svd = true;
                        report.joliet_level = Some(report.joliet_level.map_or(lvl, |p| p.max(lvl)));
                    }
                }
                _ => {}
            },
            b"BEA01" => report.has_bea01 = true,
            b"NSR02" => report.has_nsr02 = true,
            b"NSR03" => report.has_nsr03 = true,
            b"TEA01" => report.has_tea01 = true,
            _ => {}
        }
    }

    // 3. Locate UDF Anchor Volume Descriptor Pointer (AVDP) at session+256, N-257, or N-1.
    let mut anchors: Vec<(u64, u64)> = Vec::new();
    let a256 = session_base_lba.saturating_add(UDF_PRIMARY_AVDP_OFFSET);
    if a256 < total {
        anchors.push((a256, UDF_PRIMARY_AVDP_OFFSET));
    }
    if total > 257 {
        let a_n257 = total - 257;
        let rel = a_n257.saturating_sub(session_base_lba);
        anchors.push((a_n257, rel));
    }
    if total > 1 {
        let a_last = total - 1;
        let rel = a_last.saturating_sub(session_base_lba);
        anchors.push((a_last, rel));
    }
    for (abs_lba, rel_lba) in anchors {
        if abs_lba >= session_base_lba && abs_lba < total {
            reader.read_optical_sector(abs_lba, &mut sec)?;
            if is_udf_avdp_sector(&sec, rel_lba, abs_lba) {
                report.udf_avdp_lba = Some(abs_lba);
                break;
            }
        }
    }

    let udf_nsr03 = report.has_nsr03 && report.udf_avdp_lba.is_some();
    let udf_nsr02 = report.has_nsr02 && report.udf_avdp_lba.is_some();
    report.selected_mount = select_darwin_mount_precedence(
        report.has_apple_hfs,
        udf_nsr03,
        udf_nsr02,
        report.has_joliet_svd,
        report.has_iso_pvd,
    );

    Ok(report)
}
