#![forbid(unsafe_code)]

//! Wave 2 Track 4 & Wave 4 Track 8 — Demand-Paged `/usr/local` `RXNUDEV1` FAT32 Toolchain Mounter &
//! RecoveryOS Graphical (`WindowServer` -> `recoveryosd` -> `Recovery Springboard.app`) `launchd` Overlay.
//!
//! ### Required 11-Line `RamFs` Hook (`kernel/rxnu-bsd/src/vfs/apfs_mount.rs`)
//! **Zero** edits needed in `rxnu-fat32`. Add to `impl RamFs` in `kernel/rxnu-bsd/src/vfs/apfs_mount.rs`:
//! ```ignore
//! pub fn insert_lazy_page_source(&self, path: &str, mode: u16, source: Arc<dyn FilePageSource>) -> BsdResult<()> {
//!     let mut g = self.files.lock();
//!     let norm = self.resolve_with_mounts(&g, path, false)?;
//!     Self::ensure_parent_dirs_pub(&mut g, &norm);
//!     self.hfs_whiteouts.lock().remove(&norm);
//!     g.insert(norm.clone(), VfsEntry::StreamingApfsFile { path: norm, source, mode: 0o100000 | (mode & 0o7777) });
//!     Ok(())
//! }
//! ```

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use rxnu_bsd::{codesign::MachOCodeSignature, errno::BsdResult, vfs::RamFs};
use rxnu_fat32::consts::{
    ATTR_DIRECTORY, ATTR_LONG_NAME, ATTR_LONG_NAME_MASK, ATTR_VOLUME_ID, DIR_ENTRY_END,
    DIR_ENTRY_FREE, DIR_ENTRY_SIZE, FAT32_BOOT_SIG, FAT32_CLUSTER_EOC_MIN,
    FAT32_CLUSTER_MIN_VALID, FAT32_ENTRY_MASK, FAT32_SECTOR_SIZE, LFN_LAST_LONG_ENTRY,
    MAX_FAT_CHAIN_CLUSTERS,
};
use rxnu_fat32::lfn::{decode_lfn_entry_utf16, decode_short_name_8_3, vfat_short_name_checksum};
use rxnu_hal::kprintln;
use rxnu_mach::{vm::{alloc_file_page_cache_id, FilePageSource}, KernReturn};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, SECTOR_SIZE};

#[path = "devtools_gui_boot_ext.rs"]
mod devtools_gui_boot_ext;
pub(crate) use devtools_gui_boot_ext::{
    bootstrap_external_disks_and_launchd, register_tahoe_hdix_and_dirhelper_hooks,
};
#[allow(unused_imports)]
pub use devtools_gui_boot_ext::{
    darwin_var_folder_for_uid, darwin_var_folder_for_uuid_uid,
    provision_darwin_var_folders_for_uids, DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS,
};

#[allow(dead_code)]
pub const RXNUDEV1_VOLUME_LABEL: &str = "RXNUDEV1";
#[allow(dead_code)]
pub const USR_LOCAL_MOUNT_POINT: &str = "/usr/local";
#[allow(dead_code)]
pub const RXNUDEV1_DEFAULT_SATA_PORT_IDX: u64 = 5;
#[allow(dead_code)]
pub const RXNUDEV1_MIN_WINDOW_SECTORS: u64 = 2_097_152;

const MAX_MOUNT_FAT_SECTORS: u32 = 16_384;
const DMA_BATCH_SECTORS: usize = 128;

/// Contiguous run of FAT32 clusters mapped to `[start_lba .. start_lba + cluster_count * spc)`.
#[derive(Debug, Clone, Copy)]
pub struct Fat32ExtentRun {
    pub file_cluster_idx: u32,
    pub cluster_count: u32,
    pub start_lba: u64,
}

/// Zero-preload demand-paged `FilePageSource` backed by compressed FAT32 cluster extent runs.
pub struct Fat32ClusterPageSource {
    cache_id: u64,
    part_dev: Arc<dyn BlockDevice>,
    file_size: u64,
    sectors_per_cluster: u32,
    runs: Box<[Fat32ExtentRun]>,
}

impl Fat32ClusterPageSource {
    pub fn new(part_dev: Arc<dyn BlockDevice>, file_size: u64, sectors_per_cluster: u32, runs: Box<[Fat32ExtentRun]>) -> Arc<Self> {
        Arc::new(Self { cache_id: alloc_file_page_cache_id(), part_dev, file_size, sectors_per_cluster, runs })
    }

    #[inline]
    #[allow(dead_code)]
    pub fn extent_run_count(&self) -> usize {
        self.runs.len()
    }
}

impl FilePageSource for Fat32ClusterPageSource {
    #[inline]
    fn cache_id(&self) -> u64 { self.cache_id }
    #[inline]
    fn file_len(&self) -> u64 { self.file_size }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if file_offset >= self.file_size || dst.is_empty() {
            return Ok(0);
        }
        let total_want = ((self.file_size - file_offset) as usize).min(dst.len());
        if self.runs.is_empty() {
            return Err(KernReturn::Failure);
        }
        let cluster_bytes = (self.sectors_per_cluster as u64) * (SECTOR_SIZE as u64);
        let max_batch_bytes = DMA_BATCH_SECTORS * SECTOR_SIZE;
        let mut copied = 0usize;

        while copied < total_want {
            let cur_off = file_offset + (copied as u64);
            let (file_clus_idx, in_clus_off) = ((cur_off / cluster_bytes) as u32, cur_off % cluster_bytes);
            let run_idx = self.runs.partition_point(|r| r.file_cluster_idx <= file_clus_idx)
                .checked_sub(1).ok_or(KernReturn::Failure)?;
            let run = &self.runs[run_idx];
            let delta_clus = file_clus_idx.saturating_sub(run.file_cluster_idx);
            if delta_clus >= run.cluster_count {
                return Err(KernReturn::Failure);
            }
            let run_byte_off = (delta_clus as u64) * cluster_bytes + in_clus_off;
            let run_avail = ((run.cluster_count - delta_clus) as u64) * cluster_bytes - in_clus_off;
            let chunk_want = ((total_want - copied) as u64).min(run_avail) as usize;
            let (lba, in_sec) = (run.start_lba + (run_byte_off / (SECTOR_SIZE as u64)), (run_byte_off % (SECTOR_SIZE as u64)) as usize);

            if in_sec == 0 && chunk_want >= SECTOR_SIZE {
                let aligned = (chunk_want.min(max_batch_bytes) / SECTOR_SIZE) * SECTOR_SIZE;
                self.part_dev.read_sectors(lba, &mut dst[copied..copied + aligned]).map_err(|_| KernReturn::Failure)?;
                copied += aligned;
            } else {
                let mut sec = [0u8; SECTOR_SIZE];
                self.part_dev.read_sectors(lba, &mut sec).map_err(|_| KernReturn::Failure)?;
                let take = (SECTOR_SIZE - in_sec).min(chunk_want);
                dst[copied..copied + take].copy_from_slice(&sec[in_sec..in_sec + take]);
                copied += take;
            }
        }
        Ok(copied)
    }
}

struct ParsedBpb {
    sectors_per_cluster: u32,
    reserved_sectors: u32,
    sectors_per_fat: u32,
    root_cluster: u32,
    data_start_lba: u64,
    total_clusters: u32,
}

impl ParsedBpb {
    #[inline]
    fn cluster_bytes(&self) -> usize { (self.sectors_per_cluster as usize) * FAT32_SECTOR_SIZE }
    #[inline]
    fn cluster_to_lba(&self, cluster: u32) -> u64 { self.data_start_lba + ((cluster - 2) as u64) * (self.sectors_per_cluster as u64) }
}

struct DirRecordLite {
    name: String,
    is_dir: bool,
    size_bytes: u32,
    first_cluster: u32,
}

fn parse_rxnudev1_bpb(dev: &dyn BlockDevice) -> Result<ParsedBpb, &'static str> {
    let mut bpb = [0u8; FAT32_SECTOR_SIZE];
    dev.read_sectors(0, &mut bpb).map_err(|_| "failed to read FAT32 BPB sector 0")?;
    if u16::from_le_bytes([bpb[510], bpb[511]]) != FAT32_BOOT_SIG {
        return Err("missing 0xAA55 FAT32 boot signature");
    }
    let bps = u16::from_le_bytes([bpb[11], bpb[12]]) as usize;
    let (spc, reserved_sectors, num_fats) = (bpb[13] as u32, u16::from_le_bytes([bpb[14], bpb[15]]) as u32, bpb[16] as u32);
    let root_ent_16 = u16::from_le_bytes([bpb[17], bpb[18]]);
    let total_sec16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u32;
    let total_sec32 = u32::from_le_bytes([bpb[32], bpb[33], bpb[34], bpb[35]]);
    let total_sectors = if total_sec16 != 0 { total_sec16 } else { total_sec32 };
    let sectors_per_fat = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]);
    let root_cluster = u32::from_le_bytes([bpb[44], bpb[45], bpb[46], bpb[47]]) & FAT32_ENTRY_MASK;

    if bps != FAT32_SECTOR_SIZE || spc == 0 || !spc.is_power_of_two() || reserved_sectors == 0
        || num_fats == 0 || root_ent_16 != 0 || sectors_per_fat == 0
        || sectors_per_fat > MAX_MOUNT_FAT_SECTORS || root_cluster < FAT32_CLUSTER_MIN_VALID
    {
        return Err("invalid or out-of-bounds FAT32 BPB geometry");
    }
    if !core::str::from_utf8(&bpb[71..82]).unwrap_or("").trim().eq_ignore_ascii_case(RXNUDEV1_VOLUME_LABEL) {
        return Err("FAT32 BPB volume label is not RXNUDEV1");
    }
    let data_start_sec = reserved_sectors.saturating_add(num_fats.saturating_mul(sectors_per_fat));
    if total_sectors <= data_start_sec {
        return Err("FAT32 total_sectors smaller than metadata region");
    }
    Ok(ParsedBpb {
        sectors_per_cluster: spc,
        reserved_sectors,
        sectors_per_fat,
        root_cluster,
        data_start_lba: data_start_sec as u64,
        total_clusters: (total_sectors - data_start_sec) / spc,
    })
}

fn resolve_rxnudev1_partition(disk: Arc<dyn BlockDevice>) -> Result<(Arc<dyn BlockDevice>, ParsedBpb), &'static str> {
    if let Ok(gpt) = parse_gpt_from_device(disk.as_ref()) {
        for part in &gpt.partitions {
            if !part.is_fat32_data() && !part.is_efi_system() && !part.name.eq_ignore_ascii_case(RXNUDEV1_VOLUME_LABEL) {
                continue;
            }
            if let Ok(slice) = PartitionSlice::new(Arc::clone(&disk), part.first_lba, part.last_lba) {
                if let Ok(bpb) = parse_rxnudev1_bpb(slice.as_ref()) {
                    let dev: Arc<dyn BlockDevice> = slice;
                    return Ok((dev, bpb));
                }
            }
        }
    }
    let bpb = parse_rxnudev1_bpb(disk.as_ref())?;
    Ok((disk, bpb))
}

fn load_fat1_table_bytes(dev: &dyn BlockDevice, bpb: &ParsedBpb) -> Result<Vec<u8>, &'static str> {
    let total_secs = bpb.sectors_per_fat as usize;
    let mut fat = vec![0u8; total_secs * FAT32_SECTOR_SIZE];
    let mut sec_done = 0usize;
    while sec_done < total_secs {
        let take_secs = (total_secs - sec_done).min(DMA_BATCH_SECTORS);
        let s = sec_done * FAT32_SECTOR_SIZE;
        dev.read_sectors((bpb.reserved_sectors as u64) + (sec_done as u64), &mut fat[s..s + take_secs * FAT32_SECTOR_SIZE])
            .map_err(|_| "DMA read failure while loading FAT1 table")?;
        sec_done += take_secs;
    }
    Ok(fat)
}

#[inline]
fn fat_next_cluster(fat_bytes: &[u8], cluster: u32) -> Option<u32> {
    let off = (cluster as usize).checked_mul(4)?;
    Some(u32::from_le_bytes(fat_bytes.get(off..off + 4)?.try_into().ok()?) & FAT32_ENTRY_MASK)
}

fn build_compressed_extent_runs(bpb: &ParsedBpb, fat_bytes: &[u8], first_cluster: u32, size_bytes: u32) -> Result<Box<[Fat32ExtentRun]>, &'static str> {
    if size_bytes == 0 || first_cluster < FAT32_CLUSTER_MIN_VALID {
        return Ok(Box::new([]));
    }
    let (max_valid_cluster, needed_clusters) = (bpb.total_clusters.saturating_add(2), (size_bytes as usize).div_ceil(bpb.cluster_bytes()));
    let mut runs: Vec<Fat32ExtentRun> = Vec::new();
    let (mut cur, mut prev_cluster, mut file_clus_idx) = (first_cluster, None, 0u32);

    while cur >= FAT32_CLUSTER_MIN_VALID && cur < FAT32_CLUSTER_EOC_MIN && (file_clus_idx as usize) < needed_clusters {
        if cur >= max_valid_cluster || (file_clus_idx as usize) >= MAX_FAT_CHAIN_CLUSTERS {
            return Err("corrupt FAT32 cluster chain on RXNUDEV1");
        }
        match (prev_cluster, runs.last_mut()) {
            (Some(prev), Some(last_run)) if cur == prev + 1 => last_run.cluster_count += 1,
            _ => runs.push(Fat32ExtentRun { file_cluster_idx: file_clus_idx, cluster_count: 1, start_lba: bpb.cluster_to_lba(cur) }),
        }
        prev_cluster = Some(cur);
        file_clus_idx += 1;
        cur = fat_next_cluster(fat_bytes, cur).ok_or("FAT32 entry out of FAT1 bounds")?;
    }
    if (file_clus_idx as usize) < needed_clusters {
        return Err("truncated FAT32 cluster chain for file size");
    }
    Ok(runs.into_boxed_slice())
}

fn read_directory_records_cached_fat(dev: &dyn BlockDevice, bpb: &ParsedBpb, fat_bytes: &[u8], dir_cluster: u32) -> Result<Vec<DirRecordLite>, &'static str> {
    let (cb, max_valid) = (bpb.cluster_bytes(), bpb.total_clusters.saturating_add(2));
    let (mut raw, mut cur, mut hops) = (Vec::new(), dir_cluster, 0usize);
    while cur >= FAT32_CLUSTER_MIN_VALID && cur < FAT32_CLUSTER_EOC_MIN {
        if cur >= max_valid || hops >= 4096 {
            return Err("corrupt directory cluster chain on RXNUDEV1");
        }
        let old = raw.len();
        raw.resize(old + cb, 0);
        dev.read_sectors(bpb.cluster_to_lba(cur), &mut raw[old..old + cb]).map_err(|_| "failed reading FAT32 directory cluster")?;
        cur = fat_next_cluster(fat_bytes, cur).ok_or("directory FAT entry out of bounds")?;
        hops += 1;
    }

    let (mut out, mut lfn_parts, mut lfn_checksum, mut off) = (Vec::new(), Vec::<(u8, Vec<u16>)>::new(), None, 0usize);
    while off + DIR_ENTRY_SIZE <= raw.len() {
        let ent: &[u8; 32] = raw[off..off + 32].try_into().unwrap();
        if ent[0] == DIR_ENTRY_END {
            break;
        }
        let attr = ent[11];
        if ent[0] == DIR_ENTRY_FREE || ((attr & ATTR_VOLUME_ID) != 0 && (attr & ATTR_LONG_NAME_MASK) != ATTR_LONG_NAME) {
            lfn_parts.clear();
            lfn_checksum = None;
            off += DIR_ENTRY_SIZE;
            continue;
        }
        if (attr & ATTR_LONG_NAME_MASK) == ATTR_LONG_NAME {
            if (ent[0] & LFN_LAST_LONG_ENTRY) != 0 {
                lfn_parts.clear();
                lfn_checksum = Some(ent[13]);
            }
            lfn_parts.push((ent[0] & 0x3F, decode_lfn_entry_utf16(ent)));
            off += DIR_ENTRY_SIZE;
            continue;
        }

        let short_name: [u8; 11] = ent[0..11].try_into().unwrap();
        let name = if lfn_checksum == Some(vfat_short_name_checksum(&short_name)) && !lfn_parts.is_empty() {
            lfn_parts.sort_by_key(|(ord, _)| *ord);
            let mut units = Vec::new();
            for (_, part) in &lfn_parts { units.extend_from_slice(part); }
            String::from_utf16_lossy(&units)
        } else {
            decode_short_name_8_3(&short_name, ent[12])
        };

        let first_cluster = (((u16::from_le_bytes([ent[20], ent[21]]) as u32) << 16) | (u16::from_le_bytes([ent[26], ent[27]]) as u32)) & FAT32_ENTRY_MASK;
        let size_bytes = u32::from_le_bytes([ent[28], ent[29], ent[30], ent[31]]);
        if name != "." && name != ".." && !name.is_empty() {
            out.push(DirRecordLite { name, is_dir: (attr & ATTR_DIRECTORY) != 0, size_bytes, first_cluster });
        }
        lfn_parts.clear();
        lfn_checksum = None;
        off += DIR_ENTRY_SIZE;
    }
    Ok(out)
}

#[inline]
fn classify_usr_local_mode_and_prewarm(vfs_path: &str) -> (u16, bool) {
    if vfs_path.starts_with("/usr/local/bin/")
        || vfs_path.starts_with("/usr/local/libexec/git-core/")
        || vfs_path.starts_with("/usr/local/pkg/tool/darwin_amd64/")
    {
        return (0o100755, true);
    }
    if vfs_path.starts_with("/usr/local/lib/") {
        if vfs_path.ends_with(".dylib") {
            return (0o100755, !vfs_path["/usr/local/lib/".len()..].contains('/'));
        }
        if vfs_path.ends_with(".so") {
            return (0o100755, false);
        }
    }
    (0o100644, false)
}

fn install_usr_local_convenience_symlinks(vfs: &RamFs) {
    for &(link_path, target_path) in &[
        ("/usr/local/bin/cc", "/usr/local/bin/clang"),
        ("/usr/local/bin/c++", "/usr/local/bin/clang++"),
        ("/usr/local/bin/ld.lld", "/usr/local/bin/lld"),
        ("/usr/local/bin/ld", "/usr/local/bin/ld64.lld"),
        ("/usr/local/bin/python", "/usr/local/bin/python3"),
        ("/usr/bin/top", "/usr/local/bin/top"),
        ("/usr/lib/libsbuf.dylib", "/usr/local/lib/libsbuf.dylib"),
        ("/usr/local/sdk/MacOSX26.sdk", "/usr/local/sdk/MacOSX26.7.sdk"),
        ("/usr/local/sdk/MacOSX15.2.sdk", "/usr/local/sdk/MacOSX26.7.sdk"),
        ("/usr/local/go", "/usr/local"),
        ("/Library/Developer/CommandLineTools/SDKs/MacOSX26.7.sdk", "/usr/local/sdk/MacOSX26.7.sdk"),
        ("/Library/Developer/CommandLineTools/SDKs/MacOSX26.sdk", "/usr/local/sdk/MacOSX26.7.sdk"),
        ("/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk", "/usr/local/sdk/MacOSX26.7.sdk"),
        ("/Library/Developer/CommandLineTools/SDKs/MacOSX15.2.sdk", "/usr/local/sdk/MacOSX26.7.sdk"),
    ] {
        if vfs.lookup_ex(target_path, false).is_ok() && vfs.lookup_ex(link_path, false).is_err() {
            let _ = vfs.insert_symlink(link_path, target_path);
        }
    }

    // Ensure `python3` / `_curses_panel` always resolves `/usr/lib/libpanel.5.4.dylib` across v1 & v2 RXNUDEV1 disks.
    if vfs.lookup_ex("/usr/lib/libpanel.5.4.dylib", false).is_err() {
        if vfs.lookup_ex("/usr/local/lib/libpanel.5.4.dylib", false).is_ok() {
            let _ = vfs.insert_symlink("/usr/lib/libpanel.5.4.dylib", "/usr/local/lib/libpanel.5.4.dylib");
        } else if vfs.lookup_ex("/usr/local/lib/libpanelw.6.dylib", false).is_ok() {
            let _ = vfs.insert_symlink("/usr/lib/libpanel.5.4.dylib", "/usr/local/lib/libpanelw.6.dylib");
        }
    }
}

/// Demand-mounts the external `RXNUDEV1` GPT+FAT32 (or superfloppy FAT32) macOS `x86_64` developer
/// toolchain disk at `/usr/local` with **zero** file-data preload (`~350 MiB` stays on disk).
#[allow(dead_code)]
pub fn mount_external_macos_devtools_disk(vfs: &RamFs, disk: Arc<dyn BlockDevice>) -> Result<usize, &'static str> {
    mount_external_macos_devtools_disk_with_sink(vfs, disk, |v, path, mode, src| v.insert_lazy_page_source(path, mode, src))
}

/// Generic demand-paged `/usr/local` `RXNUDEV1` mount driver parameterized by the VFS page-source sink.
#[allow(dead_code)]
pub fn mount_external_macos_devtools_disk_with_sink<F>(
    vfs: &RamFs,
    disk: Arc<dyn BlockDevice>,
    mut register_lazy_file: F,
) -> Result<usize, &'static str>
where
    F: FnMut(&RamFs, &str, u16, Arc<dyn FilePageSource>) -> BsdResult<()>,
{
    let (part_dev, bpb) = resolve_rxnudev1_partition(disk)?;
    let fat1_bytes = load_fat1_table_bytes(part_dev.as_ref(), &bpb)?;
    for dir in ["/usr", USR_LOCAL_MOUNT_POINT, "/Library", "/Library/Developer", "/Library/Developer/CommandLineTools", "/Library/Developer/CommandLineTools/SDKs"] {
        let _ = vfs.mkdir(dir);
    }

    let (mut mounted_nodes, mut amfi_prewarmed, mut total_logical_bytes) = (0usize, 0usize, 0u64);
    let mut dir_stack = vec![(bpb.root_cluster, String::from(USR_LOCAL_MOUNT_POINT))];

    while let Some((dir_clus, vfs_dir)) = dir_stack.pop() {
        for child in read_directory_records_cached_fat(part_dev.as_ref(), &bpb, &fat1_bytes, dir_clus)? {
            let full_path = format!("{}/{}", vfs_dir, child.name);
            if child.is_dir {
                let _ = vfs.mkdir(&full_path);
                mounted_nodes += 1;
                if child.first_cluster >= FAT32_CLUSTER_MIN_VALID {
                    dir_stack.push((child.first_cluster, full_path));
                }
            } else {
                let runs = build_compressed_extent_runs(&bpb, &fat1_bytes, child.first_cluster, child.size_bytes)?;
                let (mode, prewarm_cs) = classify_usr_local_mode_and_prewarm(&full_path);
                let src: Arc<dyn FilePageSource> = Fat32ClusterPageSource::new(Arc::clone(&part_dev), child.size_bytes as u64, bpb.sectors_per_cluster, runs);
                register_lazy_file(vfs, &full_path, mode, Arc::clone(&src)).map_err(|_| "failed registering lazy FAT32 FilePageSource in RamFs")?;
                if prewarm_cs && child.size_bytes >= 64 && MachOCodeSignature::verify_page0_and_extract(&src, true).is_ok() {
                    amfi_prewarmed += 1;
                }
                total_logical_bytes += child.size_bytes as u64;
                mounted_nodes += 1;
            }
        }
    }

    drop(fat1_bytes);
    install_usr_local_convenience_symlinks(vfs);
    kprintln!(
        "[pid 0: kernel_task] Mounted demand-paged RXNUDEV1 FAT32 '/usr/local' ({} nodes, {} MiB logical, 0 MiB preloaded, {} Mach-O CDHashes cached)",
        mounted_nodes, total_logical_bytes / (1024 * 1024), amfi_prewarmed
    );
    Ok(mounted_nodes)
}
