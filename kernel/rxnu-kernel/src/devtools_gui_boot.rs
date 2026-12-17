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

/// Verified Darwin 24 (`macOS 15.2`) `/private/var/folders/<2>/<30>` system & console UID table
/// matching `libsystem_info` (`_mbr_uid_to_uuid @ 0x1223`) and `libsystem_coreservices` (`___user_local_dirname @ 0x14ab`).
pub const DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS: &[(u32, &str)] = &[
    (0, "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000"),
    (55, "/private/var/folders/zz/zyxvpxvq6csfxvn_n000006w00001q"),
    (65, "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000084000021"),
    (88, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r"),
    (89, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b400002s"),
    (92, ""),
    (200, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000s0000068"),
    (202, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000s800006_"),
    (205, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000sm00006d"),
    (208, ""),
    (240, ""),
    (241, ""),
    (242, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000y800007k"),
    (261, ""),
    (282, ""),
    (501, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00001ym0000gn"),
];

/// Computes `/private/var/folders/<2>/<30>` matching Darwin `libsystem_info` (`_mbr_uid_to_uuid`)
/// and `libsystem_coreservices` (`___user_local_dirname @ 0x14ab`) bit-for-bit.
#[allow(dead_code)]
pub fn darwin_var_folder_for_uid(uid: u32) -> String {
    let be = uid.to_be_bytes();
    let uuid = [
        0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC,
        0xBB, 0xBB, 0xAA, 0xAA, be[0], be[1], be[2], be[3],
    ];
    darwin_var_folder_for_uuid_uid(uuid, uid)
}

/// Encodes `(uuid[0..16] || uid.to_be_bytes()[0..4])` (`160` bits = `32 x 5`-bit MSB-first symbols)
/// with Apple's vowel-free alphabet `"0123456789_bcdfghjklmnpqrstvwxyz"` into `/private/var/folders/<2>/<30>`.
#[allow(dead_code)]
pub fn darwin_var_folder_for_uuid_uid(uuid: [u8; 16], uid: u32) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789_bcdfghjklmnpqrstvwxyz";
    let mut raw = [0u8; 20];
    raw[..16].copy_from_slice(&uuid);
    raw[16..20].copy_slice_be_u32_fallback(uid);
    let mut out = String::with_capacity(54);
    out.push_str("/private/var/folders/");
    for chunk_idx in 0..4 {
        let b = &raw[chunk_idx * 5..chunk_idx * 5 + 5];
        let v = ((b[0] as u64) << 32)
            | ((b[1] as u64) << 24)
            | ((b[2] as u64) << 16)
            | ((b[3] as u64) << 8)
            | (b[4] as u64);
        for step in 0..8 {
            let idx = ((v >> (35 - step * 5)) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
            if chunk_idx == 0 && step == 1 {
                out.push('/');
            }
        }
    }
    out
}

trait CopyBeU32Ext {
    fn copy_slice_be_u32_fallback(&mut self, val: u32);
}

impl CopyBeU32Ext for [u8] {
    #[inline]
    fn copy_slice_be_u32_fallback(&mut self, val: u32) {
        self.copy_from_slice(&val.to_be_bytes());
    }
}

#[inline]
fn mkdir_with_mode(vfs: &RamFs, path: &str, mode: u16) {
    let _ = vfs.mkdir(path);
    let _ = vfs.chmod_path(path, mode, false);
}

/// Pre-creates Darwin `bsd.dirhelper` `/private/var/folders/<2>/<30>/{0,T,C,X,"Cleanup At Startup"}`
/// hierarchies with exact `0o0755` bucket/leaf permissions and `0o0700` private subdirectory permissions
/// so `libsystem_coreservices` (`__dirhelper_internal` & `___create_or_fix_relative_directory`) succeeds
/// in-process without `com.apple.bsd.dirhelper` Mach IPC roundtrips.
#[allow(dead_code)]
pub fn provision_darwin_var_folders_for_uids(vfs: &RamFs, entries: &[(u32, &str)]) {
    let _ = vfs.mkdir("/private");
    let _ = vfs.mkdir("/private/var");
    mkdir_with_mode(vfs, "/private/var/folders", 0o0755);

    for &(uid, raw_spec) in entries {
        let trimmed = raw_spec.trim_matches('/');
        let base = if trimmed.is_empty() {
            darwin_var_folder_for_uid(uid)
        } else if let Some(rest) = raw_spec.strip_prefix("/private/var/folders/") {
            let clean = rest.trim_matches('/');
            if clean.is_empty() { darwin_var_folder_for_uid(uid) } else { format!("/private/var/folders/{}", clean) }
        } else if let Some(rest) = raw_spec.strip_prefix("/var/folders/") {
            let clean = rest.trim_matches('/');
            if clean.is_empty() { darwin_var_folder_for_uid(uid) } else { format!("/private/var/folders/{}", clean) }
        } else if trimmed.contains('/') {
            format!("/private/var/folders/{}", trimmed)
        } else if trimmed.len() >= 2 {
            format!("/private/var/folders/{}/{}", &trimmed[..2], trimmed)
        } else {
            darwin_var_folder_for_uid(uid)
        };

        if let Some(parent_slash) = base.rfind('/') {
            if parent_slash > "/private/var/folders".len() {
                mkdir_with_mode(vfs, &base[..parent_slash], 0o0755);
            }
        }
        mkdir_with_mode(vfs, &base, 0o0755);

        for sub in ["0", "T", "C", "X"] {
            mkdir_with_mode(vfs, &format!("{}/{}", base, sub), 0o0700);
        }
        mkdir_with_mode(vfs, &format!("{}/Cleanup At Startup", base), 0o0755);

        if uid == 88 {
            mkdir_with_mode(vfs, &format!("{}/T/com.apple.WindowServer", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/C/com.apple.WindowServer", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/T/WindowServer", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/C/WindowServer", base), 0o0700);
        } else if uid == 0 {
            mkdir_with_mode(vfs, &format!("{}/T/com.apple.tccd", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/C/com.apple.tccd", base), 0o0700);
        }
    }
}

fn prewarm_gui_recovery_cdhashes(vfs: &RamFs) {
    for gui_bin in [
        "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
        "/usr/libexec/hidd", "/usr/libexec/recoveryosd", "/usr/sbin/securityd",
        "/usr/libexec/runningboardd", "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
        "/System/Library/CoreServices/RecoveryOS Agent.app/Contents/MacOS/RecoveryOS Agent",
        "/System/Library/CoreServices/Language Chooser.app/Contents/MacOS/Language Chooser",
        "/System/Installation/CDIS/Recovery Springboard.app/Contents/MacOS/Recovery Springboard",
        "/System/Installation/CDIS/launchprogresswindow",
        "/usr/sbin/systemkeychain",
    ] {
        if let Ok(src) = vfs.open_file_page_source(gui_bin) {
            let _ = MachOCodeSignature::verify_page0_and_extract(&src, true);
        }
    }
}

/// Mounts SATA Port 4 `RXNUTD01` test/sentinel disk, applies the declarative `RXNUOVL1`
/// GPT Partition 2 rootfs overlay from `BaseSystem_15.2_rxnu.img` (selecting CLI vs GUI
/// profile via `/usr/bin/rxnu_gui_mode`), provisions Darwin `/private/var/folders`, and
/// demand-mounts SATA Port 5 `RXNUDEV1` macOS `x86_64` DevTools at `/usr/local`.
pub(crate) fn bootstrap_external_disks_and_launchd(
    vfs: &RamFs,
    root_disk: Option<Arc<dyn BlockDevice>>,
    ahci_uc: Option<Arc<dyn rio_kit::UserClient>>,
) -> bool {
    if let Some(ref uc) = ahci_uc {
        let test_disk = crate::production_boot::ProdSataBlockDevice {
            uc: Arc::clone(uc),
            port_idx: rxnu_bsd::test_tools_disk_consts::RXTD_SATA_PORT_IDX,
            total_sectors: 65_536,
            dma_reads: core::sync::atomic::AtomicU64::new(0),
        };
        let _ = crate::staged_tools_boot::mount_external_test_tools_disk(vfs, &test_disk);
    }
    let no_cs_verify_sentinel = vfs.lookup_ex("/usr/bin/rxnu_no_cs_verify", false).is_ok();
    if no_cs_verify_sentinel && !rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
        rxnu_bsd::codesign::set_cs_crypto_verify_disabled(true);
        kprintln!(
            "[pid 0: kernel_task] Fast-dev switch active (/usr/bin/rxnu_no_cs_verify): cryptographic code-signature SHA-256 verification disabled"
        );
    }
    let gui_mode = vfs.lookup_ex("/usr/bin/rxnu_gui_mode", false).is_ok();
    if gui_mode {
        kprintln!("[pid 0: kernel_task] RXNU Graphical RecoveryOS mode active (/usr/bin/rxnu_gui_mode)");
    }

    if let Some(ref disk) = root_disk {
        match rxnu_bsd::rootfs_overlay::mount_gpt_rootfs_overlay(vfs, disk, gui_mode) {
            Ok(stats) => {
                kprintln!(
                    "[pid 0: kernel_task] Mounted RXNUOVL1 rootfs overlay (profile={}, eager={} files, lazy={} files / {} MiB demand-paged, dirs={}, whiteouts={}, pruned={}, stubs={})",
                    if gui_mode { "gui" } else { "cli" },
                    stats.eager_files,
                    stats.lazy_files,
                    stats.lazy_logical_bytes / (1024 * 1024),
                    stats.dirs,
                    stats.whiteouts,
                    stats.pruned_entries,
                    stats.exit0_stubs
                );
            }
            Err(reason) => {
                kprintln!(
                    "[pid 0: kernel_task] WARNING: RXNUOVL1 rootfs overlay not mounted ({}) — rebuild root image with `python3 scripts/build_rxnu_rootfs_img.py`!",
                    reason
                );
            }
        }
    }

    provision_darwin_var_folders_for_uids(vfs, DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS);
    crate::staged_tools_boot::provision_staged_rxnu_tools(vfs);
    vfs.enable_oslog_device();
    if gui_mode && !rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
        prewarm_gui_recovery_cdhashes(vfs);
    }

    if let Some(uc) = ahci_uc {
        let devtools_disk: Arc<dyn BlockDevice> = Arc::new(crate::production_boot::ProdSataBlockDevice {
            uc,
            port_idx: RXNUDEV1_DEFAULT_SATA_PORT_IDX,
            total_sectors: RXNUDEV1_MIN_WINDOW_SECTORS,
            dma_reads: core::sync::atomic::AtomicU64::new(0),
        });
        let _ = mount_external_macos_devtools_disk(vfs, devtools_disk);
    }
    gui_mode
}

static PROD_TAHOE_HOOK_CTX: rxnu_hal::sync::IrqSpinLock<
    Option<(Arc<rio_kit::IoRegistry>, Arc<RamFs>)>,
> = rxnu_hal::sync::IrqSpinLock::new(None);

fn prod_hdix_attach_hook(req: rio_kit::HdixRamDiskRequest) -> Result<u32, rxnu_mach::KernReturn> {
    let ctx_opt = PROD_TAHOE_HOOK_CTX.lock().clone();
    let Some((reg, vfs)) = ctx_opt else {
        return Err(rxnu_mach::KernReturn::Failure);
    };
    let (bsd_unit, _bsd_name, _blk_dev) =
        rxnu_bsd::vfs::hdix_ramdisk::provision_dynamic_ramdisk_in_vfs(
            &vfs,
            req.sectors_512,
            req.block_size,
        )
        .map_err(|_| rxnu_mach::KernReturn::NoSpace)?;
    rio_kit::attach_hdix_iomedia_subtree(
        &req.hdix_entry,
        &reg,
        bsd_unit,
        bsd_unit,
        req.sectors_512.saturating_mul(512),
        req.block_size,
        &req.unique_id,
        &req.image_path_bytes,
        req.autodiskmount,
        req.system_image,
    );
    Ok(bsd_unit)
}

fn prod_dirhelper_mkdir_hook(uid: u32, subdir: &str) {
    let ctx_opt = PROD_TAHOE_HOOK_CTX.lock().clone();
    let Some((_reg, vfs)) = ctx_opt else {
        return;
    };
    let spec = DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS
        .iter()
        .find(|&&(u, s)| u == uid && !s.is_empty())
        .map(|&(_, s)| s)
        .unwrap_or("");
    provision_darwin_var_folders_for_uids(&vfs, &[(uid, spec)]);
    let clean = subdir.trim_matches('/');
    if !clean.is_empty() && !clean.contains("..") {
        let base = if spec.is_empty() {
            darwin_var_folder_for_uid(uid)
        } else {
            String::from(spec)
        };
        for bucket in ["0", "T", "C"] {
            mkdir_with_mode(&vfs, &format!("{}/{}/{}", base, bucket, clean), 0o0700);
        }
    }
}

pub(crate) fn register_tahoe_hdix_and_dirhelper_hooks(
    registry: &Arc<rio_kit::IoRegistry>,
    vfs: &Arc<RamFs>,
) {
    *PROD_TAHOE_HOOK_CTX.lock() = Some((Arc::clone(registry), Arc::clone(vfs)));
    let _ = rio_kit::publish_io_hdix_controller(registry);
    rio_kit::register_hdix_attach_hook(prod_hdix_attach_hook);
    rxnu_mig_iokit::IokitMigServer::register_dirhelper_mkdir_hook(prod_dirhelper_mkdir_hook);
}
