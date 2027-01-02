#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rxnu_fat32::iso_udf_hybrid_bridge_spec::{
    resolve_hybrid_optical_volume, select_darwin_mount_precedence, HybridMountKind,
    HybridScanError, OpticalMediaReader, APM_BLOCK_SIZE, APM_ENTRY_SIGNATURE, OPTICAL_SECTOR_SIZE,
    UDF_AVDP_TAG_ID,
};

struct MemOptical {
    total: u64,
    sectors: BTreeMap<u64, [u8; OPTICAL_SECTOR_SIZE]>,
}

impl MemOptical {
    fn new(total: u64) -> Self {
        Self { total, sectors: BTreeMap::new() }
    }

    fn set_iso(&mut self, lba: u64, vd_type: u8, escape: Option<&[u8; 3]>) {
        let mut s = [0u8; OPTICAL_SECTOR_SIZE];
        s[0] = vd_type;
        s[1..6].copy_from_slice(b"CD001");
        s[6] = 1;
        if let Some(esc) = escape {
            s[88..91].copy_from_slice(esc);
        }
        self.sectors.insert(lba, s);
    }

    fn set_vrs(&mut self, lba: u64, id: &[u8; 5]) {
        let mut s = [0u8; OPTICAL_SECTOR_SIZE];
        s[1..6].copy_from_slice(id);
        self.sectors.insert(lba, s);
    }

    fn set_avdp(&mut self, lba: u64, tag_loc: u32) {
        let mut s = [0u8; OPTICAL_SECTOR_SIZE];
        s[0..2].copy_from_slice(&UDF_AVDP_TAG_ID.to_le_bytes());
        s[12..16].copy_from_slice(&tag_loc.to_le_bytes());
        self.sectors.insert(lba, s);
    }

    fn set_apm_entry(&mut self, lba512: u64, total_entries: u32, ptype: &str) {
        let opt_lba = lba512 / 4;
        let sub = ((lba512 % 4) as usize) * APM_BLOCK_SIZE;
        let sec = self.sectors.entry(opt_lba).or_insert([0u8; OPTICAL_SECTOR_SIZE]);
        sec[sub..sub + 2].copy_from_slice(&APM_ENTRY_SIGNATURE.to_be_bytes());
        sec[sub + 4..sub + 8].copy_from_slice(&total_entries.to_be_bytes());
        let bytes = ptype.as_bytes();
        sec[sub + 48..sub + 48 + bytes.len()].copy_from_slice(bytes);
    }
}

impl OpticalMediaReader for MemOptical {
    fn total_optical_sectors(&self) -> u64 {
        self.total
    }

    fn read_optical_sector(&self, lba_2048: u64, dst: &mut [u8; OPTICAL_SECTOR_SIZE]) -> Result<(), HybridScanError> {
        if lba_2048 >= self.total {
            return Err(HybridScanError::OutOfBounds);
        }
        if let Some(s) = self.sectors.get(&lba_2048) {
            dst.copy_from_slice(s);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

#[test]
fn hybrid_darwin_precedence_matrix() {
    assert_eq!(select_darwin_mount_precedence(true, true, true, true, true), HybridMountKind::AppleHfs);
    assert_eq!(select_darwin_mount_precedence(false, true, true, true, true), HybridMountKind::UdfNsr03);
    assert_eq!(select_darwin_mount_precedence(false, false, true, true, true), HybridMountKind::UdfNsr02);
    assert_eq!(select_darwin_mount_precedence(false, false, false, true, true), HybridMountKind::JolietSvd);
    assert_eq!(select_darwin_mount_precedence(false, false, false, false, true), HybridMountKind::Iso9660Pvd);
    assert_eq!(select_darwin_mount_precedence(false, false, false, false, false), HybridMountKind::NoneFound);
}

#[test]
fn hybrid_macos_installer_dvd_prefers_apple_hfs_over_udf_and_iso() {
    let mut media = MemOptical::new(600);
    media.set_apm_entry(1, 2, "Apple_partition_map");
    media.set_apm_entry(2, 2, "Apple_HFS");
    media.set_iso(16, 1, None);
    media.set_iso(17, 2, Some(&[0x25, 0x2F, 0x45])); // Joliet Level 3
    media.set_vrs(18, b"BEA01");
    media.set_vrs(19, b"NSR03");
    media.set_vrs(20, b"TEA01");
    media.set_avdp(256, 256);

    let rep = resolve_hybrid_optical_volume(&media, 0).unwrap();
    assert_eq!(rep.selected_mount, HybridMountKind::AppleHfs);
    assert!(rep.has_apple_hfs);
    assert!(rep.has_nsr03);
    assert_eq!(rep.joliet_level, Some(3));
    assert_eq!(rep.udf_avdp_lba, Some(256));
}

#[test]
fn hybrid_udf_bridge_without_apm_selects_nsr02_and_fallback_anchor() {
    let mut media = MemOptical::new(400);
    media.set_iso(16, 1, None);
    media.set_vrs(17, b"BEA01");
    media.set_vrs(18, b"NSR02");
    media.set_vrs(19, b"TEA01");
    // Place AVDP only at trailing anchor N - 1.
    media.set_avdp(399, 399);

    let rep = resolve_hybrid_optical_volume(&media, 0).unwrap();
    assert_eq!(rep.selected_mount, HybridMountKind::UdfNsr02);
    assert_eq!(rep.udf_avdp_lba, Some(399));
}

#[test]
fn hybrid_multisession_relocated_base_lba_finds_udf_nsr03() {
    let session_base = 1000u64;
    let mut media = MemOptical::new(1600);
    media.set_iso(session_base + 16, 1, None);
    media.set_vrs(session_base + 17, b"BEA01");
    media.set_vrs(session_base + 18, b"NSR03");
    media.set_vrs(session_base + 19, b"TEA01");
    media.set_avdp(session_base + 256, 256); // session-relative tag location

    let rep = resolve_hybrid_optical_volume(&media, session_base).unwrap();
    assert_eq!(rep.session_base_lba, session_base);
    assert_eq!(rep.selected_mount, HybridMountKind::UdfNsr03);
    assert_eq!(rep.udf_avdp_lba, Some(session_base + 256));
}

#[test]
fn hybrid_rejects_out_of_bounds_session_base() {
    let media = MemOptical::new(100);
    assert_eq!(
        resolve_hybrid_optical_volume(&media, 100),
        Err(HybridScanError::OutOfBounds)
    );
}
