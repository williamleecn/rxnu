#![forbid(unsafe_code)]

//! Wave 42 Track 5 (Phase 303): Apple TN1150 `HFSX` (`"HX"` v5) Dual-Mode
//! (`kHFSBinaryCompare = 0xBC` case-sensitive vs `kHFSCaseFolding = 0xCF` case-insensitive)
//! Catalog Directory Engine & `HFSPlusVolumeHeader` / `BTHeaderRec` mode validator.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;

pub use crate::consts::{
    CNID_ROOT_FOLDER, HFSX_BINARY_COMPARE, HFSX_CASE_FOLDING, HFSX_SIGNATURE, HFSX_VERSION,
    HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION, VOLUME_HEADER_SIZE,
};
use crate::unicode_decomp_keycmp_spec::{
    compare_catalog_keys, decompose_utf8_to_hfs_nfd, fast_unicode_case_fold,
};

pub const BT_HEADER_KEY_COMPARE_TYPE_OFFSET: usize = 37;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsxCatalogError {
    BufferTooShort,
    InvalidSignature { signature: u16, version: u16 },
    InvalidKeyCompareType(u8),
    HfsPlusCannotUseBinaryCompare,
    DuplicateEntry,
    NotFound,
    NotADirectory,
    InvalidPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsVolumeMode {
    /// `"H+"` v4: always forced to `kHFSCaseFolding` (`0xCF`).
    HfsPlusCaseInsensitive,
    /// `"HX"` v5 with `keyCompareType == 0xCF`.
    HfsxCaseInsensitive,
    /// `"HX"` v5 with `keyCompareType == 0xBC`.
    HfsxCaseSensitive,
}

impl HfsVolumeMode {
    #[inline]
    pub const fn key_compare_type(self) -> u8 {
        match self {
            Self::HfsPlusCaseInsensitive | Self::HfsxCaseInsensitive => HFSX_CASE_FOLDING,
            Self::HfsxCaseSensitive => HFSX_BINARY_COMPARE,
        }
    }

    #[inline]
    pub const fn is_case_sensitive(self) -> bool {
        matches!(self, Self::HfsxCaseSensitive)
    }
}

/// Validates `HFSPlusVolumeHeader` (`signature`, `version`) against `BTHeaderRec.keyCompareType`
/// at byte offset `37`. Rejects `"H+"` v4 headers claiming `0xBC`.
pub fn parse_volume_header_mode(
    volume_header: &[u8],
    bt_header_rec: &[u8],
) -> Result<HfsVolumeMode, HfsxCatalogError> {
    if volume_header.len() < 4 || bt_header_rec.len() <= BT_HEADER_KEY_COMPARE_TYPE_OFFSET {
        return Err(HfsxCatalogError::BufferTooShort);
    }
    let sig = u16::from_be_bytes([volume_header[0], volume_header[1]]);
    let ver = u16::from_be_bytes([volume_header[2], volume_header[3]]);
    let cmp_ty = bt_header_rec[BT_HEADER_KEY_COMPARE_TYPE_OFFSET];

    match (sig, ver) {
        (HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION) => match cmp_ty {
            0 | HFSX_CASE_FOLDING => Ok(HfsVolumeMode::HfsPlusCaseInsensitive),
            HFSX_BINARY_COMPARE => Err(HfsxCatalogError::HfsPlusCannotUseBinaryCompare),
            other => Err(HfsxCatalogError::InvalidKeyCompareType(other)),
        },
        (HFSX_SIGNATURE, HFSX_VERSION) => match cmp_ty {
            HFSX_CASE_FOLDING => Ok(HfsVolumeMode::HfsxCaseInsensitive),
            HFSX_BINARY_COMPARE => Ok(HfsVolumeMode::HfsxCaseSensitive),
            other => Err(HfsxCatalogError::InvalidKeyCompareType(other)),
        },
        _ => Err(HfsxCatalogError::InvalidSignature {
            signature: sig,
            version: ver,
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsxEntryKind {
    Folder,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsxEntry {
    pub cnid: u32,
    pub parent_cnid: u32,
    pub name: String,
    pub kind: HfsxEntryKind,
}

/// Dual-mode `HFS+` / `HFSX` Catalog Directory Engine supporting coexistence of
/// `"Makefile"` and `"makefile"` exclusively in `0xBC` `HFSX` mode.
#[derive(Debug, Clone)]
pub struct HfsxCatalogEngine {
    mode: HfsVolumeMode,
    entries: BTreeMap<(u32, Vec<u16>), HfsxEntry>,
}

impl HfsxCatalogEngine {
    pub fn new(mode: HfsVolumeMode) -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(
            (0, Vec::new()),
            HfsxEntry {
                cnid: CNID_ROOT_FOLDER,
                parent_cnid: 1,
                name: String::from("/"),
                kind: HfsxEntryKind::Folder,
            },
        );
        Self { mode, entries }
    }

    pub const fn mode(&self) -> HfsVolumeMode {
        self.mode
    }

    fn canonical_key(&self, parent_cnid: u32, name: &str) -> (u32, Vec<u16>) {
        let mut nfd = decompose_utf8_to_hfs_nfd(name);
        if !self.mode.is_case_sensitive() {
            for u in &mut nfd {
                *u = fast_unicode_case_fold(*u);
            }
        }
        (parent_cnid, nfd)
    }

    pub fn insert_folder(
        &mut self,
        parent_cnid: u32,
        name: &str,
        cnid: u32,
    ) -> Result<(), HfsxCatalogError> {
        self.insert_entry(parent_cnid, name, cnid, HfsxEntryKind::Folder)
    }

    pub fn insert_file(
        &mut self,
        parent_cnid: u32,
        name: &str,
        cnid: u32,
    ) -> Result<(), HfsxCatalogError> {
        self.insert_entry(parent_cnid, name, cnid, HfsxEntryKind::File)
    }

    fn insert_entry(
        &mut self,
        parent_cnid: u32,
        name: &str,
        cnid: u32,
        kind: HfsxEntryKind,
    ) -> Result<(), HfsxCatalogError> {
        if name.is_empty() || name.contains('/') {
            return Err(HfsxCatalogError::InvalidPath);
        }
        let key = self.canonical_key(parent_cnid, name);
        if self.entries.contains_key(&key) {
            return Err(HfsxCatalogError::DuplicateEntry);
        }
        self.entries.insert(
            key,
            HfsxEntry {
                cnid,
                parent_cnid,
                name: String::from(name),
                kind,
            },
        );
        Ok(())
    }

    pub fn lookup_child(&self, parent_cnid: u32, name: &str) -> Option<&HfsxEntry> {
        let key = self.canonical_key(parent_cnid, name);
        self.entries.get(&key)
    }

    pub fn compare_names(&self, a: &str, b: &str) -> Ordering {
        let ua = decompose_utf8_to_hfs_nfd(a);
        let ub = decompose_utf8_to_hfs_nfd(b);
        compare_catalog_keys(0, &ua, 0, &ub, self.mode.key_compare_type())
            .unwrap_or(Ordering::Equal)
    }

    /// Resolves an absolute POSIX path such as `"/System/Library/Kernels/kernel"`.
    pub fn resolve_hfsx_path(&self, path: &str) -> Result<&HfsxEntry, HfsxCatalogError> {
        if !path.starts_with('/') {
            return Err(HfsxCatalogError::InvalidPath);
        }
        let mut cur = self
            .entries
            .get(&(0, Vec::new()))
            .ok_or(HfsxCatalogError::NotFound)?;

        for comp in path.split('/').filter(|s| !s.is_empty()) {
            if cur.kind != HfsxEntryKind::Folder {
                return Err(HfsxCatalogError::NotADirectory);
            }
            cur = self
                .lookup_child(cur.cnid, comp)
                .ok_or(HfsxCatalogError::NotFound)?;
        }
        Ok(cur)
    }
}
