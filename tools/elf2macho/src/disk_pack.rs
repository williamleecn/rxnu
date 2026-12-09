//! Disk & Bootable USB GPT Image Packager (`APFS`, `FAT32`, and 3-Partition UEFI Bootable USB).

use rxnu_apfs::ApfsImageBuilder;
use rxnu_fat32::{format_fat32_volume, Fat32Volume};
use rxnu_storage::{
    build_gpt_disk_with_apfs_partition, build_gpt_disk_with_fat32_partition,
    build_multi_partition_gpt_disk, GptPartitionBuildSpec, RamBlockDevice,
    APPLE_APFS_PART_TYPE_GUID, EFI_SYSTEM_PART_TYPE_GUID, MSFT_BASIC_DATA_PART_TYPE_GUID,
};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

const MACOS_ROOTFS_DISK_BYTES: u64 = 512 * 1024 * 1024;

pub fn walk_host_rootfs_recursive(
    host_dir: &Path,
    vfs_prefix: &str,
    builder: &mut ApfsImageBuilder,
    file_cnt: &mut usize,
    symlink_cnt: &mut usize,
    dir_cnt: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let rd = fs::read_dir(host_dir)
        .map_err(|e| format!("Failed to read directory '{}': {}", host_dir.display(), e))?;
    let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|e| format!("Dir entry error: {}", e))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| String::from("Non-UTF8 filename in rootfs"))?;
        if name == ".DS_Store" {
            continue;
        }
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, child_host) in entries {
        let child_vfs = format!("{}/{}", vfs_prefix, name);
        let meta = fs::symlink_metadata(&child_host)
            .map_err(|e| format!("symlink_metadata '{}' failed: {}", child_host.display(), e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target = fs::read_link(&child_host)
                .map_err(|e| format!("read_link '{}' failed: {}", child_host.display(), e))?;
            let target_str = link_target
                .to_str()
                .ok_or_else(|| format!("Non-UTF8 symlink target in '{}'", child_host.display()))?;
            builder.add_symlink(&child_vfs, target_str);
            *symlink_cnt += 1;
        } else if ft.is_dir() {
            builder.add_dir(&child_vfs);
            *dir_cnt += 1;
            walk_host_rootfs_recursive(
                &child_host,
                &child_vfs,
                builder,
                file_cnt,
                symlink_cnt,
                dir_cnt,
                total_bytes,
            )?;
        } else if ft.is_file() {
            let perm = (meta.permissions().mode() & 0o7777) as u16;
            let bytes = fs::read(&child_host)
                .map_err(|e| format!("Failed to read '{}': {}", child_host.display(), e))?;
            *total_bytes += bytes.len() as u64;
            builder.add_file_with_mode(&child_vfs, perm, bytes);
            *file_cnt += 1;
        }
    }
    Ok(())
}

fn ensure_fat32_parent_dirs(vol: &Fat32Volume, vfs_path: &str) -> Result<(), String> {
    let trimmed = vfs_path.trim_matches('/');
    let segs: Vec<&str> = trimmed.split('/').collect();
    if segs.len() <= 1 {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in &segs[..segs.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        if vol.stat_path(&cur).is_err() {
            vol.mkdir(&cur)
                .map_err(|e| format!("FAT32 mkdir '{}' failed: {:?}", cur, e))?;
        }
    }
    Ok(())
}

fn populate_fat32_from_host_dir(
    host_dir: &Path,
    vfs_prefix: &str,
    vol: &Fat32Volume,
) -> Result<usize, String> {
    let rd = fs::read_dir(host_dir)
        .map_err(|e| format!("Failed to read ESP dir '{}': {}", host_dir.display(), e))?;
    let mut count = 0usize;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| format!("ESP entry error: {}", e))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| String::from("Non-UTF8 filename in ESP"))?;
        let child_host = entry.path();
        let child_vfs = format!("{}/{}", vfs_prefix, name);
        let ft = entry.file_type().map_err(|e| format!("ft error: {}", e))?;
        if ft.is_dir() {
            let _ = vol.mkdir(&child_vfs);
            count += populate_fat32_from_host_dir(&child_host, &child_vfs, vol)?;
        } else if ft.is_file() {
            let bytes = fs::read(&child_host)
                .map_err(|e| format!("Failed to read '{}': {}", child_host.display(), e))?;
            ensure_fat32_parent_dirs(vol, &child_vfs)?;
            vol.write_file(&child_vfs, &bytes)
                .map_err(|e| format!("FAT32 write '{}' failed: {:?}", child_vfs, e))?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn build_fat32_image_bytes(
    label: &str,
    sectors: u64,
    pack_specs: &[(String, String)],
    host_dir_opt: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let ram = RamBlockDevice::new_zeroed(sectors.max(4096));
    format_fat32_volume(ram.as_ref(), label)
        .map_err(|e| format!("format_fat32_volume failed: {:?}", e))?;
    let vol = Fat32Volume::mount(Arc::clone(&ram) as Arc<dyn rxnu_storage::BlockDevice>)
        .map_err(|e| format!("Fat32Volume::mount failed: {:?}", e))?;

    if let Some(hdir) = host_dir_opt {
        populate_fat32_from_host_dir(hdir, "", &vol)?;
    }
    for (vfs_path, host_path) in pack_specs {
        let bytes =
            fs::read(host_path).map_err(|e| format!("Failed to read {}: {}", host_path, e))?;
        let norm = if vfs_path.starts_with('/') {
            vfs_path.clone()
        } else {
            format!("/{}", vfs_path)
        };
        ensure_fat32_parent_dirs(&vol, &norm)?;
        vol.write_file(&norm, &bytes)
            .map_err(|e| format!("FAT32 write '{}' failed: {:?}", norm, e))?;
    }
    Ok(ram.snapshot_bytes())
}

pub fn run_pack_gpt_apfs(out_path: &str, pack_specs: &[(String, String)]) -> Result<(), String> {
    let mut builder = ApfsImageBuilder::new_multilevel("UserlandHD", 300);
    for (vfs_path, host_path) in pack_specs {
        let bytes =
            fs::read(host_path).map_err(|e| format!("Failed to read {}: {}", host_path, e))?;
        builder.add_file(vfs_path, bytes);
    }
    let apfs_img = builder.build();
    let mut gpt_disk = build_gpt_disk_with_apfs_partition("RXNU UserlandHD", &apfs_img, 96);
    if gpt_disk.len() < 8192 * 512 {
        gpt_disk.resize(8192 * 512, 0);
    }
    fs::write(out_path, &gpt_disk).map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
    println!(
        "  [elf2macho] Packed {} Mach-O files into GPT+APFS disk '{}' ({} KiB)",
        pack_specs.len(),
        out_path,
        gpt_disk.len() / 1024
    );
    Ok(())
}

pub fn run_pack_macos_rootfs(rootfs_dir: &str, out_path: &str) -> Result<(), String> {
    if rootfs_dir.is_empty() || out_path.is_empty() {
        return Err(String::from(
            "pack-macos-rootfs requires --dir <rootfs_dir> and --out <disk.img>",
        ));
    }
    let root_path = Path::new(rootfs_dir);
    if !root_path.is_dir() {
        return Err(format!("Rootfs directory '{}' does not exist", rootfs_dir));
    }
    let mut builder = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2400);
    let mut file_cnt = 0usize;
    let mut symlink_cnt = 0usize;
    let mut dir_cnt = 0usize;
    let mut total_bytes = 0u64;
    walk_host_rootfs_recursive(
        root_path,
        "",
        &mut builder,
        &mut file_cnt,
        &mut symlink_cnt,
        &mut dir_cnt,
        &mut total_bytes,
    )?;
    let apfs_img = builder.build();
    let apfs_len = apfs_img.len();
    let gpt_disk = build_gpt_disk_with_apfs_partition("macOS 15.2 BaseHD", &apfs_img, 2048);
    drop(apfs_img);

    let mut out_file =
        fs::File::create(out_path).map_err(|e| format!("Failed to create {}: {}", out_path, e))?;
    out_file
        .write_all(&gpt_disk)
        .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
    if (gpt_disk.len() as u64) < MACOS_ROOTFS_DISK_BYTES {
        out_file
            .set_len(MACOS_ROOTFS_DISK_BYTES)
            .map_err(|e| format!("Failed to set_len on {}: {}", out_path, e))?;
    }
    println!(
        "  [elf2macho] Packed macOS 15.2 rootfs ({} regular files, {} symlinks, {} dirs, {:.2} MiB payload -> {:.2} MiB APFS) into 512 MiB GPT+APFS disk '{}'",
        file_cnt,
        symlink_cnt,
        dir_cnt,
        (total_bytes as f64) / (1024.0 * 1024.0),
        (apfs_len as f64) / (1024.0 * 1024.0),
        out_path
    );
    Ok(())
}

pub fn run_pack_gpt_fat32(
    label: &str,
    sectors: u64,
    out_path: &str,
    pack_specs: &[(String, String)],
) -> Result<(), String> {
    let fat_bytes = build_fat32_image_bytes(label, sectors, pack_specs, None)?;
    let gpt_disk = build_gpt_disk_with_fat32_partition("RXNU USB FAT32", &fat_bytes, 16);
    fs::write(out_path, &gpt_disk).map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
    println!(
        "  [elf2macho] Packed {} files into GPT+FAT32 USB disk '{}' ({} KiB, label='{}')",
        pack_specs.len(),
        out_path,
        gpt_disk.len() / 1024,
        label
    );
    Ok(())
}

pub fn run_pack_bootable_usb(
    esp_dir: &str,
    rootfs_dir: &str,
    data_sectors: u64,
    out_path: &str,
    pack_specs: &[(String, String)],
) -> Result<(), String> {
    let esp_path = Path::new(esp_dir);
    if !esp_path.is_dir() {
        return Err(format!("ESP directory '{}' does not exist", esp_dir));
    }
    let esp_fat = build_fat32_image_bytes("EFI", 16_384, &[], Some(esp_path))?;

    let apfs_img = if !rootfs_dir.is_empty() && Path::new(rootfs_dir).is_dir() {
        let mut builder = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2400);
        let (mut fc, mut sc, mut dc, mut tb) = (0, 0, 0, 0);
        walk_host_rootfs_recursive(
            Path::new(rootfs_dir),
            "",
            &mut builder,
            &mut fc,
            &mut sc,
            &mut dc,
            &mut tb,
        )?;
        builder.build()
    } else {
        let mut builder = ApfsImageBuilder::new_multilevel("RXNUSystemHD", 300);
        for (vp, hp) in pack_specs {
            let bytes = fs::read(hp).map_err(|e| format!("Failed to read {}: {}", hp, e))?;
            builder.add_file(vp, bytes);
        }
        builder.build()
    };

    let data_fat = build_fat32_image_bytes("RXNU_DATA", data_sectors.max(8192), &[], None)?;
    let usb_gpt = build_multi_partition_gpt_disk(&[
        GptPartitionBuildSpec {
            name: "EFI System Partition",
            type_guid: EFI_SYSTEM_PART_TYPE_GUID,
            payload: &esp_fat,
            extra_blocks_4k: 16,
        },
        GptPartitionBuildSpec {
            name: "RXNU APFS System",
            type_guid: APPLE_APFS_PART_TYPE_GUID,
            payload: &apfs_img,
            extra_blocks_4k: 128,
        },
        GptPartitionBuildSpec {
            name: "RXNU Writable Data",
            type_guid: MSFT_BASIC_DATA_PART_TYPE_GUID,
            payload: &data_fat,
            extra_blocks_4k: 16,
        },
    ]);

    fs::write(out_path, &usb_gpt).map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
    println!(
        "  [elf2macho] Synthesized 3-Partition UEFI Bootable USB GPT Image '{}' ({:.2} MiB: ESP FAT32 + APFS Root + RW FAT32 Data)",
        out_path,
        (usb_gpt.len() as f64) / (1024.0 * 1024.0)
    );
    Ok(())
}
