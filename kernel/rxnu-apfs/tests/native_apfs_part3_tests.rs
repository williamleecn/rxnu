//! Native Apple APFS Integration Tests (Part 3: RXNU Format + CoW Write, GPT+APFS Packaging,
//! `/sbin/fsck_apfs -n -s -W`, and macOS `apfs.kext` Mount Verification).

#[cfg(target_os = "macos")]
use rxnu_apfs::*;
#[cfg(target_os = "macos")]
use rxnu_storage::{BlockDevice, RamBlockDevice, APPLE_APFS_PART_TYPE_GUID, SECTOR_SIZE};

/// Build a valid GPT disk image wrapping an APFS partition starting at LBA 40 (`20480` bytes).
#[cfg(target_os = "macos")]
fn wrap_apfs_in_gpt(apfs_bytes: &[u8]) -> Vec<u8> {
    let part_start_lba: u64 = 40;
    let part_sectors: u64 = (apfs_bytes.len() / SECTOR_SIZE) as u64;
    let total_sectors: u64 = part_start_lba + part_sectors + 34;
    let mut disk = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];

    // Protective MBR at LBA 0
    disk[446 + 4] = 0xEE;
    disk[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_secs = (total_sectors - 1).min(u32::MAX as u64) as u32;
    disk[446 + 12..446 + 16].copy_from_slice(&mbr_secs.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    // Partition Entry Array at LBA 2 (128 entries * 128 bytes = 16384 bytes = 32 sectors)
    let entries_off = 2 * SECTOR_SIZE;
    disk[entries_off..entries_off + 16].copy_from_slice(&APPLE_APFS_PART_TYPE_GUID);
    let unique_guid: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
        0x01,
    ];
    disk[entries_off + 16..entries_off + 32].copy_from_slice(&unique_guid);
    let first_lba = part_start_lba;
    let last_lba = part_start_lba + part_sectors - 1;
    disk[entries_off + 32..entries_off + 40].copy_from_slice(&first_lba.to_le_bytes());
    disk[entries_off + 40..entries_off + 48].copy_from_slice(&last_lba.to_le_bytes());
    for (i, ch) in "RXNU-APFS".encode_utf16().enumerate() {
        disk[entries_off + 56 + i * 2..entries_off + 58 + i * 2]
            .copy_from_slice(&ch.to_le_bytes());
    }
    let entries_crc = crc32_ieee(&disk[entries_off..entries_off + 128 * 128]);

    // Copy Backup Partition Entry Array before Backup GPT Header
    let backup_entries_lba = total_sectors - 33;
    let backup_entries_off = (backup_entries_lba as usize) * SECTOR_SIZE;
    let entries_copy = disk[entries_off..entries_off + 128 * 128].to_vec();
    disk[backup_entries_off..backup_entries_off + 128 * 128].copy_from_slice(&entries_copy);

    let disk_guid: [u8; 16] = [
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x43, 0x33, 0x94, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
        0x00,
    ];

    // Primary GPT Header at LBA 1
    write_gpt_header(
        &mut disk[SECTOR_SIZE..2 * SECTOR_SIZE],
        1,
        total_sectors - 1,
        34,
        total_sectors - 34,
        &disk_guid,
        2,
        entries_crc,
    );

    // Backup GPT Header at last LBA
    let backup_hdr_off = ((total_sectors - 1) as usize) * SECTOR_SIZE;
    write_gpt_header(
        &mut disk[backup_hdr_off..backup_hdr_off + SECTOR_SIZE],
        total_sectors - 1,
        1,
        34,
        total_sectors - 34,
        &disk_guid,
        backup_entries_lba,
        entries_crc,
    );

    // Copy APFS container payload into Partition 0
    let data_off = (part_start_lba as usize) * SECTOR_SIZE;
    disk[data_off..data_off + apfs_bytes.len()].copy_from_slice(apfs_bytes);
    disk
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn write_gpt_header(
    hdr: &mut [u8],
    my_lba: u64,
    alt_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: &[u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) {
    hdr.fill(0);
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&128u32.to_le_bytes());
    hdr[84..88].copy_from_slice(&128u32.to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let hdr_crc = crc32_ieee(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
}

#[cfg(target_os = "macos")]
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(target_os = "macos")]
#[test]
fn test_native_apfs_format_cow_fsck_and_kext_mount() {
    use std::process::Command;

    // Format + CoW-write with `rxnu-apfs` -> Verify with macOS `/sbin/fsck_apfs -n` & `apfs.kext`!
    let total_blocks: u64 = 4096; // 16 MiB container
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE]);
    let mut vol = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "RXNUNative",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format native APFS");

    vol.mkdir_all_cow("/Users/test/sub", 0o755).unwrap();
    vol.write_file_cow("/hello.txt", b"Created by RXNU Native APFS!\n", 0o644)
        .unwrap();
    vol.write_file_cow("/Users/test/sub/中文.txt", "RXNU原生APFS测试\n".as_bytes(), 0o644)
        .unwrap();
    let big_payload: Vec<u8> = (0..65536).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    vol.write_file_cow("/big.bin", &big_payload, 0o644).unwrap();
    vol.clonefile_cow("/big.bin", "/big_clone.bin").unwrap();
    vol.pwrite_file_cow("/sparse.bin", 0, b"START", 0o644).unwrap();
    vol.pwrite_file_cow("/sparse.bin", 65536, b"END", 0o644).unwrap();
    vol.symlink_cow("/sym_hello", "hello.txt").unwrap();
    vol.link_cow("/hello.txt", "/hard_hello.txt").unwrap();
    vol.set_xattr_cow("/hello.txt", "user.rxnu_inline", b"ok-42")
        .unwrap();
    vol.set_xattr_cow("/hello.txt", "user.rxnu_stream", &vec![b'Z'; 8192])
        .unwrap();
    drop(vol);

    // Dump raw partition bytes and wrap in a GPT image inside std::env::temp_dir()
    let mut raw_apfs = vec![0u8; (total_blocks as usize) * APFS_BLOCK_SIZE];
    dev.read_sectors(0, &mut raw_apfs).unwrap();
    let gpt_img = wrap_apfs_in_gpt(&raw_apfs);
    let tmp_path = std::env::temp_dir().join("rxnu_native_apfs_fsck_test.dmg");
    std::fs::write(&tmp_path, &gpt_img).expect("write temp GPT+APFS image");

    // Attach disk image (nomount) so Apple `/sbin/fsck_apfs -n` can inspect the APFS container slice
    let attach = Command::new("hdiutil")
        .args(["attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount"])
        .arg(&tmp_path)
        .output()
        .expect("run hdiutil attach -nomount");
    let stdout = String::from_utf8_lossy(&attach.stdout).into_owned();
    assert!(
        attach.status.success(),
        "hdiutil attach failed: {} / {}",
        stdout,
        String::from_utf8_lossy(&attach.stderr)
    );

    eprintln!("hdiutil attach stdout:\n{}", stdout);
    let whole_dev = stdout
        .lines()
        .find(|l| l.contains("GUID_partition_scheme"))
        .or_else(|| stdout.lines().next())
        .and_then(|l| l.split_whitespace().next())
        .expect("parse attached disk dev")
        .to_string();
    let part_dev = stdout
        .lines()
        .find(|l| l.contains("Apple_APFS") || l.contains("7C3457EF"))
        .and_then(|l| l.split_whitespace().next())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}s1", whole_dev));

    // Run Apple's strictest native `/sbin/fsck_apfs -n -s -W` (treats even warnings as errors)!
    let fsck = Command::new("/sbin/fsck_apfs")
        .args(["-n", "-s", "-W", &part_dev])
        .output()
        .expect("run /sbin/fsck_apfs");
    let fsck_out = format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&fsck.stdout),
        String::from_utf8_lossy(&fsck.stderr)
    );
    let _ = Command::new("hdiutil")
        .args(["detach", "-force", &whole_dev])
        .output();

    assert!(
        fsck.status.success(),
        "Apple /sbin/fsck_apfs -n -s -W failed on RXNU-created APFS image!\n{}",
        fsck_out
    );

    // Mount our RXNU-created APFS image directly with macOS's OWN `apfs.kext` kernel driver!
    let mnt_dir = std::env::temp_dir().join("rxnu_native_apfs_mnt");
    let _ = std::fs::create_dir_all(&mnt_dir);
    let mnt = Command::new("hdiutil")
        .args([
            "attach",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-readonly",
            "-nobrowse",
            "-mountpoint",
        ])
        .arg(&mnt_dir)
        .arg(&tmp_path)
        .output()
        .expect("hdiutil attach mount");
    let mnt_stdout = String::from_utf8_lossy(&mnt.stdout).into_owned();
    let mnt_whole = mnt_stdout
        .lines()
        .find(|l| l.contains("GUID_partition_scheme"))
        .or_else(|| mnt_stdout.lines().next())
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or("")
        .to_string();

    let verify_result = (|| -> Result<(), String> {
        if !mnt.status.success() {
            return Err(format!(
                "hdiutil mount failed: {} / {}",
                mnt_stdout,
                String::from_utf8_lossy(&mnt.stderr)
            ));
        }
        let h = std::fs::read(mnt_dir.join("hello.txt")).map_err(|e| format!("hello.txt: {e}"))?;
        if h != b"Created by RXNU Native APFS!\n" {
            return Err(format!("hello.txt mismatch: {:?}", h));
        }
        let cn = std::fs::read(mnt_dir.join("Users/test/sub/中文.txt"))
            .map_err(|e| format!("中文.txt: {e}"))?;
        if cn != "RXNU原生APFS测试\n".as_bytes() {
            return Err("中文.txt mismatch".into());
        }
        let b1 = std::fs::read(mnt_dir.join("big.bin")).map_err(|e| format!("big.bin: {e}"))?;
        let b2 = std::fs::read(mnt_dir.join("big_clone.bin"))
            .map_err(|e| format!("big_clone.bin: {e}"))?;
        if b1 != big_payload || b2 != big_payload {
            return Err("big.bin / big_clone.bin mismatch".into());
        }
        let sp = std::fs::read(mnt_dir.join("sparse.bin"))
            .map_err(|e| format!("sparse.bin: {e}"))?;
        if sp.len() != 65539 || &sp[0..5] != b"START" || &sp[65536..65539] != b"END" {
            return Err(format!("sparse.bin mismatch len={}", sp.len()));
        }
        let sym_target = std::fs::read_link(mnt_dir.join("sym_hello"))
            .map_err(|e| format!("read_link: {e}"))?;
        if sym_target.to_string_lossy() != "hello.txt" {
            return Err(format!("symlink mismatch: {:?}", sym_target));
        }
        let hard = std::fs::read(mnt_dir.join("hard_hello.txt"))
            .map_err(|e| format!("hard_hello.txt: {e}"))?;
        if hard != h {
            return Err("hard_hello.txt mismatch".into());
        }
        let xa_inline = Command::new("/usr/bin/xattr")
            .args(["-p", "user.rxnu_inline"])
            .arg(mnt_dir.join("hello.txt"))
            .output()
            .map_err(|e| format!("xattr inline: {e}"))?;
        if !xa_inline.status.success() || xa_inline.stdout.trim_ascii() != b"ok-42" {
            return Err(format!("xattr inline mismatch: {:?}", xa_inline));
        }
        let xa_stream = Command::new("/usr/bin/xattr")
            .args(["-px", "user.rxnu_stream"])
            .arg(mnt_dir.join("hello.txt"))
            .output()
            .map_err(|e| format!("xattr stream: {e}"))?;
        let hex_clean: String = String::from_utf8_lossy(&xa_stream.stdout)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !xa_stream.status.success() || hex_clean.len() != 8192 * 2 {
            return Err(format!("xattr stream len mismatch: {}", hex_clean.len()));
        }
        Ok(())
    })();

    if !mnt_whole.is_empty() {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force", &mnt_whole])
            .output();
    }
    let _ = std::fs::remove_dir(&mnt_dir);
    let _ = std::fs::remove_file(&tmp_path);

    if let Err(msg) = verify_result {
        panic!("macOS apfs.kext mount verification failed: {}", msg);
    }
}
