#![forbid(unsafe_code)]

use super::*;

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
