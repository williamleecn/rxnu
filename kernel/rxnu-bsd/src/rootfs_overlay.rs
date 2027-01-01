#![forbid(unsafe_code)]

//! Declarative Cross-Platform RootFS Overlay (`RXNUOVL1`) Partition Loader.
//!
//! Decouples userland configuration files, `launchd` plists, daemon allowlists,
//! whiteouts, and runtime data (e.g., `/usr/share/vim`) from the RXNU kernel by
//! reading GPT Partition 2 (`RXNU_OVERLAY_PART_TYPE_GUID`, magic `RXNUOVL1`)
//! directly from the rebuilt `BaseSystem_15.2_rxnu.img` disk image.
//!
//! - Small/mutable configuration files (`FLAG_EAGER`) are hydrated into `RamFs`.
//! - Read-only runtime assets (`!FLAG_EAGER`) are mounted demand-paged via
//!   `OverlaySlicePageSource` with zero upfront guest RAM allocation.

use alloc::{collections::BTreeSet, format, string::String, sync::Arc, vec, vec::Vec};
use rxnu_mach::{
    vm::{alloc_file_page_cache_id, FilePageSource},
    KernReturn,
};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, SECTOR_SIZE};

use crate::vfs::RamFs;
use core::sync::atomic::{AtomicBool, Ordering};

static ACTIVE_OVERLAY_GUI_MODE: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn is_gui_overlay_active() -> bool {
    ACTIVE_OVERLAY_GUI_MODE.load(Ordering::Acquire)
}

pub const RXNU_OVERLAY_MAGIC: &[u8; 8] = b"RXNUOVL1";
pub const RXNU_OVERLAY_VERSION_V1: u32 = 1;

pub const ENTRY_KIND_FILE: u8 = 1;
pub const ENTRY_KIND_DIR: u8 = 2;
pub const ENTRY_KIND_SYMLINK: u8 = 3;
pub const ENTRY_KIND_WHITEOUT: u8 = 4;
pub const ENTRY_KIND_PRUNE_DIR_EXCEPT: u8 = 5;
pub const ENTRY_KIND_EXIT0_STUB: u8 = 6;

pub const PROFILE_COMMON: u8 = 0;
pub const PROFILE_CLI: u8 = 1;
pub const PROFILE_GUI: u8 = 2;

pub const FLAG_EAGER: u16 = 0x0001;
pub const FLAG_VERIFY_AMFI: u16 = 0x0002;

const RECORD_HEADER_BYTES: usize = 32;
const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_EAGER_FILE_BYTES: usize = 8 * 1024 * 1024;
const DMA_BATCH_SECTORS: usize = 128;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayMountStats {
    pub eager_files: usize,
    pub lazy_files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub whiteouts: usize,
    pub pruned_entries: usize,
    pub exit0_stubs: usize,
    pub lazy_logical_bytes: u64,
}

#[inline]
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Demand-paged zero-RAM `FilePageSource` backed by a contiguous sector slice inside `RXNUOVL1`.
pub struct OverlaySlicePageSource {
    cache_id: u64,
    part_dev: Arc<dyn BlockDevice>,
    start_lba: u64,
    file_size: u64,
}

impl OverlaySlicePageSource {
    pub fn new(part_dev: Arc<dyn BlockDevice>, start_lba: u64, file_size: u64) -> Arc<Self> {
        Arc::new(Self {
            cache_id: alloc_file_page_cache_id(),
            part_dev,
            start_lba,
            file_size,
        })
    }
}

impl FilePageSource for OverlaySlicePageSource {
    #[inline]
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    #[inline]
    fn file_len(&self) -> u64 {
        self.file_size
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if file_offset >= self.file_size || dst.is_empty() {
            return Ok(0);
        }
        let total_want = ((self.file_size - file_offset) as usize).min(dst.len());
        let max_batch_bytes = DMA_BATCH_SECTORS * SECTOR_SIZE;
        let mut copied = 0usize;

        while copied < total_want {
            let cur_off = file_offset + (copied as u64);
            let lba = self.start_lba + (cur_off / (SECTOR_SIZE as u64));
            let in_sec = (cur_off % (SECTOR_SIZE as u64)) as usize;
            let rem = total_want - copied;

            if in_sec == 0 && rem >= SECTOR_SIZE {
                let aligned = (rem.min(max_batch_bytes) / SECTOR_SIZE) * SECTOR_SIZE;
                self.part_dev
                    .read_sectors(lba, &mut dst[copied..copied + aligned])
                    .map_err(|_| KernReturn::Failure)?;
                copied += aligned;
            } else {
                let mut sec = [0u8; SECTOR_SIZE];
                self.part_dev
                    .read_sectors(lba, &mut sec)
                    .map_err(|_| KernReturn::Failure)?;
                let take = (SECTOR_SIZE - in_sec).min(rem);
                dst[copied..copied + take].copy_from_slice(&sec[in_sec..in_sec + take]);
                copied += take;
            }
        }
        Ok(copied)
    }
}

fn read_exact_bytes(
    dev: &dyn BlockDevice,
    start_lba: u64,
    byte_len: usize,
) -> Result<Vec<u8>, &'static str> {
    if byte_len == 0 {
        return Ok(Vec::new());
    }
    let sectors = byte_len.div_ceil(SECTOR_SIZE);
    if start_lba.saturating_add(sectors as u64) > dev.total_sectors() {
        return Err("RXNUOVL1 payload exceeds partition bounds");
    }
    let mut raw = vec![0u8; sectors * SECTOR_SIZE];
    let mut done_sec = 0usize;
    while done_sec < sectors {
        let batch = (sectors - done_sec).min(DMA_BATCH_SECTORS);
        let byte_off = done_sec * SECTOR_SIZE;
        dev.read_sectors(
            start_lba + (done_sec as u64),
            &mut raw[byte_off..byte_off + batch * SECTOR_SIZE],
        )
        .map_err(|_| "RXNUOVL1 block read failed")?;
        done_sec += batch;
    }
    raw.truncate(byte_len);
    Ok(raw)
}

fn mkdir_parents_and_leaf(vfs: &RamFs, path: &str, mode: u16) {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return;
    }
    let mut cur = String::new();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        let _ = vfs.mkdir(&cur);
    }
    if mode != 0 {
        let _ = vfs.chmod_path(trimmed, mode & 0o7777, false);
        let _ = vfs.set_dir_mode_override(trimmed, mode & 0o7777, false);
    }
}

/// Applies an `RXNUOVL1` partition (`BlockDevice`) to `vfs` for `active_profile`
/// (`PROFILE_CLI` or `PROFILE_GUI`, always including `PROFILE_COMMON`).
pub fn apply_rxnu_overlay_partition(
    vfs: &RamFs,
    part_dev: Arc<dyn BlockDevice>,
    active_profile: u8,
) -> Result<OverlayMountStats, &'static str> {
    if part_dev.total_sectors() < 2 {
        return Err("RXNUOVL1 partition too small");
    }
    let mut sb = [0u8; SECTOR_SIZE];
    part_dev
        .read_sectors(0, &mut sb)
        .map_err(|_| "RXNUOVL1 superblock read failed")?;
    if &sb[0..8] != RXNU_OVERLAY_MAGIC {
        return Err("RXNUOVL1 magic mismatch");
    }
    let version = u32::from_le_bytes(sb[8..12].try_into().unwrap());
    if version != RXNU_OVERLAY_VERSION_V1 {
        return Err("RXNUOVL1 unsupported version");
    }
    let entry_count = u32::from_le_bytes(sb[12..16].try_into().unwrap()) as usize;
    let table_lba = u32::from_le_bytes(sb[16..20].try_into().unwrap()) as u64;
    let table_bytes = u32::from_le_bytes(sb[20..24].try_into().unwrap()) as usize;
    let expected_table_hash = u64::from_le_bytes(sb[24..32].try_into().unwrap());
    let sb_total_sectors = u64::from_le_bytes(sb[32..40].try_into().unwrap());

    if table_bytes > MAX_TABLE_BYTES || sb_total_sectors > part_dev.total_sectors() {
        return Err("RXNUOVL1 table or partition size out of range");
    }
    let table = read_exact_bytes(part_dev.as_ref(), table_lba, table_bytes)?;
    if fnv1a64(&table) != expected_table_hash {
        return Err("RXNUOVL1 entry table checksum mismatch");
    }

    let mut stats = OverlayMountStats::default();
    let mut cached_exit0: Option<Vec<u8>> = None;
    let mut cursor = 0usize;

    for _ in 0..entry_count {
        if cursor + RECORD_HEADER_BYTES > table.len() {
            return Err("RXNUOVL1 truncated record header");
        }
        let kind = table[cursor];
        let profile = table[cursor + 1];
        let mode = u16::from_le_bytes([table[cursor + 2], table[cursor + 3]]);
        let flags = u16::from_le_bytes([table[cursor + 4], table[cursor + 5]]);
        let path_len = u16::from_le_bytes([table[cursor + 6], table[cursor + 7]]) as usize;
        let data_lba = u64::from_le_bytes(table[cursor + 8..cursor + 16].try_into().unwrap());
        let data_len = u64::from_le_bytes(table[cursor + 16..cursor + 24].try_into().unwrap());
        let data_hash = u64::from_le_bytes(table[cursor + 24..cursor + 32].try_into().unwrap());

        let path_end = cursor + RECORD_HEADER_BYTES + path_len;
        if path_end > table.len() {
            return Err("RXNUOVL1 truncated record path");
        }
        let path = core::str::from_utf8(&table[cursor + RECORD_HEADER_BYTES..path_end])
            .map_err(|_| "RXNUOVL1 invalid UTF-8 path")?;
        cursor = (path_end + 3) & !3;

        if profile != PROFILE_COMMON && profile != active_profile {
            continue;
        }

        match kind {
            ENTRY_KIND_WHITEOUT => {
                let _ = vfs.unlink(path);
                stats.whiteouts += 1;
            }
            ENTRY_KIND_PRUNE_DIR_EXCEPT => {
                let payload = read_exact_bytes(part_dev.as_ref(), data_lba, data_len as usize)?;
                if fnv1a64(&payload) != data_hash {
                    return Err("RXNUOVL1 prune allowlist checksum mismatch");
                }
                let allow_txt =
                    core::str::from_utf8(&payload).map_err(|_| "RXNUOVL1 invalid allowlist UTF-8")?;
                let keep: BTreeSet<&str> = allow_txt
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                if let Some(hfs) = vfs.mounted_hfsplus_root() {
                    if let Ok(entries) = hfs.readdir(path) {
                        for ent in entries {
                            if !keep.contains(ent.name.as_str()) {
                                let child = format!("{}/{}", path.trim_end_matches('/'), ent.name);
                                let _ = vfs.unlink(&child);
                                stats.pruned_entries += 1;
                            }
                        }
                    }
                } else if let Some(apfs) = vfs.mounted_apfs_root() {
                    let entries_opt = apfs.vol.with_shared(|vg| vg.readdir_entries_shared(path).ok());
                    if let Some(entries) = entries_opt {
                        for ent in entries.iter() {
                            if !keep.contains(ent.name.as_str()) {
                                let child = format!("{}/{}", path.trim_end_matches('/'), ent.name);
                                let _ = vfs.unlink(&child);
                                stats.pruned_entries += 1;
                            }
                        }
                    }
                }
            }
            ENTRY_KIND_DIR => {
                mkdir_parents_and_leaf(vfs, path, mode);
                if path.starts_with("/private/var/folders/zz/zyxvpxvq") {
                    let _ = vfs.set_path_bsd_flags(
                        path,
                        crate::vfs::consts::UF_NOUNLINK_DARWIN,
                        false,
                    );
                }
                stats.dirs += 1;
            }
            ENTRY_KIND_EXIT0_STUB => {
                let stub = cached_exit0.get_or_insert_with(|| {
                    crate::amfi::build_adhoc_signed_static_exit0_macho("com.apple.rxnu.bootstub")
                        .unwrap_or_else(|_| b"#!/bin/sh\nexit 0\n".to_vec())
                });
                let perm = if mode == 0 { 0o100755 } else { 0o100000 | (mode & 0o7777) };
                let _ = vfs.insert_file_with_mode(path, perm, stub.clone());
                if !crate::codesign::is_cs_crypto_verify_disabled() {
                    let _ = crate::amfi::verify_and_cache_macho_path(vfs, path);
                }
                stats.exit0_stubs += 1;
            }
            ENTRY_KIND_SYMLINK => {
                let payload = read_exact_bytes(part_dev.as_ref(), data_lba, data_len as usize)?;
                if fnv1a64(&payload) != data_hash {
                    return Err("RXNUOVL1 symlink target checksum mismatch");
                }
                let target =
                    core::str::from_utf8(&payload).map_err(|_| "RXNUOVL1 invalid symlink UTF-8")?;
                let _ = vfs.insert_symlink(path, target);
                stats.symlinks += 1;
            }
            ENTRY_KIND_FILE => {
                let perm = if mode == 0 { 0o100644 } else { 0o100000 | (mode & 0o7777) };
                if (flags & FLAG_EAGER) != 0 || data_len == 0 {
                    if (data_len as usize) > MAX_EAGER_FILE_BYTES {
                        return Err("RXNUOVL1 eager file exceeds size limit");
                    }
                    let payload =
                        read_exact_bytes(part_dev.as_ref(), data_lba, data_len as usize)?;
                    if fnv1a64(&payload) != data_hash {
                        return Err("RXNUOVL1 eager file checksum mismatch");
                    }
                    let _ = vfs.insert_file_with_mode(path, perm, payload);
                    stats.eager_files += 1;
                } else {
                    let end_lba = data_lba.saturating_add(data_len.div_ceil(SECTOR_SIZE as u64));
                    if end_lba > part_dev.total_sectors() {
                        return Err("RXNUOVL1 lazy file exceeds partition bounds");
                    }
                    let src = OverlaySlicePageSource::new(Arc::clone(&part_dev), data_lba, data_len);
                    let _ = vfs.insert_lazy_page_source(path, perm, src);
                    stats.lazy_files += 1;
                    stats.lazy_logical_bytes = stats.lazy_logical_bytes.saturating_add(data_len);
                }
                if (flags & FLAG_VERIFY_AMFI) != 0 && !crate::codesign::is_cs_crypto_verify_disabled() {
                    let _ = crate::amfi::verify_and_cache_macho_path(vfs, path);
                }
            }
            _ => return Err("RXNUOVL1 unknown entry kind"),
        }
    }

    Ok(stats)
}

/// Probes GPT Partition 2 (`RXNU_OVERLAY_PART_TYPE_GUID`, `RXNUOVL1`) on `root_disk` and mounts it.
pub fn mount_gpt_rootfs_overlay(
    vfs: &RamFs,
    root_disk: &Arc<dyn BlockDevice>,
    gui_mode: bool,
) -> Result<OverlayMountStats, &'static str> {
    let gpt = parse_gpt_from_device(root_disk.as_ref()).map_err(|_| "root disk has no valid GPT")?;
    let ovl_part = gpt
        .partitions
        .iter()
        .find(|p| p.is_rxnu_overlay())
        .ok_or("no RXNUOVL1 overlay partition on root disk")?;
    let slice = PartitionSlice::new(Arc::clone(root_disk), ovl_part.first_lba, ovl_part.last_lba)
        .map_err(|_| "RXNUOVL1 partition slice out of bounds")?;
    ACTIVE_OVERLAY_GUI_MODE.store(gui_mode, Ordering::Release);
    let active_profile = if gui_mode { PROFILE_GUI } else { PROFILE_CLI };
    let stats = apply_rxnu_overlay_partition(vfs, slice, active_profile)?;
    if gui_mode && vfs.mounted_apfs_root().is_some() {
        const SAFEEJECTGPU_DYLIB_PATH: &str =
            "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A/SafeEjectGPU";
        const RECAP_DYLIB_PATH: &str =
            "/System/Library/PrivateFrameworks/RecapPerformanceTesting.framework/Versions/A/RecapPerformanceTesting";
        const OPEN_AND_SAVE_PANEL_XPC_PATH: &str =
            "/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc";
        const FINDERKIT_FRAMEWORK_PATH: &str =
            "/System/Library/PrivateFrameworks/FinderKit.framework";
        if vfs.stat_path_ex(FINDERKIT_FRAMEWORK_PATH, true).is_err() {
            let _ = vfs.unlink(OPEN_AND_SAVE_PANEL_XPC_PATH);
        }
        let seg_dylib = crate::amfi::build_adhoc_signed_nil_safeejectgpu_dylib()
            .map_err(|_| "failed building ad-hoc signed SafeEjectGPU dylib")?;
        let recap_dylib = crate::amfi::build_adhoc_signed_nil_recap_dylib()
            .map_err(|_| "failed building ad-hoc signed RecapPerformanceTesting dylib")?;
        for (dst_path, bytes) in [
            (SAFEEJECTGPU_DYLIB_PATH, seg_dylib),
            (RECAP_DYLIB_PATH, recap_dylib),
        ] {
            vfs.insert_file_with_mode(dst_path, 0o100755, bytes)
                .map_err(|_| "failed inserting synthesized compat stub dylib into RamFs overlay")?;
            if !crate::codesign::is_cs_crypto_verify_disabled() {
                crate::amfi::verify_and_cache_macho_path(vfs, dst_path)
                    .map_err(|_| "failed verifying ad-hoc signed compat stub dylib")?;
            }
        }
    }
    Ok(stats)
}
