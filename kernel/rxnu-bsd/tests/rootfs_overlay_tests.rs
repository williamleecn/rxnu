use alloc::sync::Arc;
use rxnu_bsd::rootfs_overlay::{
    apply_rxnu_overlay_partition, fnv1a64, mount_gpt_rootfs_overlay, ENTRY_KIND_DIR,
    ENTRY_KIND_EXIT0_STUB, ENTRY_KIND_FILE, ENTRY_KIND_SYMLINK, ENTRY_KIND_WHITEOUT, FLAG_EAGER,
    PROFILE_CLI, PROFILE_COMMON, PROFILE_GUI, RXNU_OVERLAY_MAGIC, RXNU_OVERLAY_VERSION_V1,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_storage::{
    build_multi_partition_gpt_disk, GptPartitionBuildSpec, RamBlockDevice,
    RXNU_OVERLAY_PART_TYPE_GUID, SECTOR_SIZE,
};

extern crate alloc;

struct PackSpec<'a> {
    kind: u8,
    profile: u8,
    mode: u16,
    flags: u16,
    path: &'a str,
    data: &'a [u8],
}

fn build_overlay_partition_bytes(specs: &[PackSpec<'_>]) -> Vec<u8> {
    let mut table = Vec::new();
    let mut payloads: Vec<(usize, &[u8])> = Vec::new();

    for s in specs {
        let off = table.len();
        table.push(s.kind);
        table.push(s.profile);
        table.extend_from_slice(&s.mode.to_le_bytes());
        table.extend_from_slice(&s.flags.to_le_bytes());
        table.extend_from_slice(&(s.path.len() as u16).to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes()); // placeholder data_lba
        table.extend_from_slice(&(s.data.len() as u64).to_le_bytes());
        table.extend_from_slice(&fnv1a64(s.data).to_le_bytes());
        table.extend_from_slice(s.path.as_bytes());
        while (table.len() & 3) != 0 {
            table.push(0);
        }
        payloads.push((off, s.data));
    }

    let table_sectors = table.len().div_ceil(SECTOR_SIZE).max(1);
    let mut cur_lba = 1 + table_sectors as u64;
    let mut data_sec_buf = Vec::new();

    for (rec_off, data) in payloads {
        if !data.is_empty() {
            table[rec_off + 8..rec_off + 16].copy_from_slice(&cur_lba.to_le_bytes());
            data_sec_buf.extend_from_slice(data);
            let rem = data.len() % SECTOR_SIZE;
            if rem != 0 {
                data_sec_buf.resize(data_sec_buf.len() + (SECTOR_SIZE - rem), 0);
            }
            cur_lba += data.len().div_ceil(SECTOR_SIZE) as u64;
        }
    }

    let total_sectors = cur_lba.max(4);
    let mut out = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];
    out[0..8].copy_from_slice(RXNU_OVERLAY_MAGIC);
    out[8..12].copy_from_slice(&RXNU_OVERLAY_VERSION_V1.to_le_bytes());
    out[12..16].copy_from_slice(&(specs.len() as u32).to_le_bytes());
    out[16..20].copy_from_slice(&1u32.to_le_bytes());
    out[20..24].copy_from_slice(&(table.len() as u32).to_le_bytes());
    out[24..32].copy_from_slice(&fnv1a64(&table).to_le_bytes());
    out[32..40].copy_from_slice(&total_sectors.to_le_bytes());

    out[SECTOR_SIZE..SECTOR_SIZE + table.len()].copy_from_slice(&table);
    let data_start = (1 + table_sectors) * SECTOR_SIZE;
    out[data_start..data_start + data_sec_buf.len()].copy_from_slice(&data_sec_buf);
    out
}

#[test]
fn test_rxnu_overlay_profiles_lazy_paging_whiteouts_and_gpt_mount() {
    let vim_runtime: Vec<u8> = (0..2500u32).map(|i| b'a' + (i % 26) as u8).collect();
    let ovl_bytes = build_overlay_partition_bytes(&[
        PackSpec {
            kind: ENTRY_KIND_WHITEOUT,
            profile: PROFILE_COMMON,
            mode: 0,
            flags: 0,
            path: "/private/etc/stale.conf",
            data: b"",
        },
        PackSpec {
            kind: ENTRY_KIND_DIR,
            profile: PROFILE_COMMON,
            mode: 0o0555,
            flags: 0,
            path: "/private/var/empty",
            data: b"",
        },
        PackSpec {
            kind: ENTRY_KIND_EXIT0_STUB,
            profile: PROFILE_COMMON,
            mode: 0o0755,
            flags: 0,
            path: "/private/etc/rc.cdrom",
            data: b"",
        },
        PackSpec {
            kind: ENTRY_KIND_FILE,
            profile: PROFILE_COMMON,
            mode: 0o0600,
            flags: FLAG_EAGER,
            path: "/private/etc/master.passwd",
            data: b"root::0:0::0:0:Admin:/var/root:/bin/sh\n",
        },
        PackSpec {
            kind: ENTRY_KIND_FILE,
            profile: PROFILE_COMMON,
            mode: 0o0644,
            flags: FLAG_EAGER,
            path: "/private/etc/hosts",
            data: b"127.0.0.1\tlocalhost\n",
        },
        PackSpec {
            kind: ENTRY_KIND_FILE,
            profile: PROFILE_COMMON,
            mode: 0o0644,
            flags: 0, // demand-paged lazy file
            path: "/usr/share/vim/vim91/syntax.vim",
            data: &vim_runtime,
        },
        PackSpec {
            kind: ENTRY_KIND_FILE,
            profile: PROFILE_CLI,
            mode: 0o0644,
            flags: FLAG_EAGER,
            path: "/Library/RXNU/mode.txt",
            data: b"cli",
        },
        PackSpec {
            kind: ENTRY_KIND_FILE,
            profile: PROFILE_GUI,
            mode: 0o0644,
            flags: FLAG_EAGER,
            path: "/Library/RXNU/mode.txt",
            data: b"gui",
        },
        PackSpec {
            kind: ENTRY_KIND_SYMLINK,
            profile: PROFILE_COMMON,
            mode: 0o0777,
            flags: 0,
            path: "/usr/share/vim/current",
            data: b"vim91",
        },
    ]);

    let gpt_disk_bytes = build_multi_partition_gpt_disk(&[GptPartitionBuildSpec {
        type_guid: RXNU_OVERLAY_PART_TYPE_GUID,
        name: "RXNU_OVERLAY",
        payload: &ovl_bytes,
        extra_blocks_4k: 0,
    }]);
    let root_disk: Arc<dyn rxnu_storage::BlockDevice> = RamBlockDevice::from_bytes(gpt_disk_bytes);

    // 1. CLI profile boot
    let vfs_cli = RamFs::new(false);
    let _ = vfs_cli.insert_file_with_mode("/private/etc/stale.conf", 0o100644, b"old".to_vec());
    let stats_cli = mount_gpt_rootfs_overlay(&vfs_cli, &root_disk, false).expect("mount CLI overlay");
    assert_eq!(stats_cli.eager_files, 3);
    assert_eq!(stats_cli.lazy_files, 1);
    assert_eq!(stats_cli.dirs, 1);
    assert_eq!(stats_cli.symlinks, 1);
    assert_eq!(stats_cli.whiteouts, 1);
    assert_eq!(stats_cli.exit0_stubs, 1);
    assert!(vfs_cli.stat_path_ex("/private/etc/stale.conf", true).is_err());
    assert_eq!(vfs_cli.stat_path_ex("/private/var/empty", true).unwrap().mode, 0o040755);
    assert_eq!(vfs_cli.stat_path_ex("/private/etc/master.passwd", true).unwrap().mode, 0o100600);
    assert_eq!(vfs_cli.read_file_bytes("/Library/RXNU/mode.txt").unwrap().as_slice(), b"cli");
    assert_eq!(
        vfs_cli.read_file_bytes("/private/etc/hosts").unwrap().as_slice(),
        b"127.0.0.1\tlocalhost\n"
    );
    // Read demand-paged lazy file across sector boundaries
    let lazy_src = vfs_cli
        .open_file_page_source("/usr/share/vim/vim91/syntax.vim")
        .expect("open lazy file");
    assert_eq!(lazy_src.file_len(), vim_runtime.len() as u64);
    let mut read_back = vec![0u8; vim_runtime.len()];
    let n = lazy_src.read_at(0, &mut read_back).expect("read_at 0");
    assert_eq!(n, vim_runtime.len());
    assert_eq!(read_back, vim_runtime);
    let mut mid = [0u8; 37];
    assert_eq!(lazy_src.read_at(500, &mut mid).expect("unaligned cross-sector"), 37);
    assert_eq!(&mid[..], &vim_runtime[500..537]);
    assert_eq!(vfs_cli.readlink("/usr/share/vim/current").unwrap(), "vim91");
    assert!(vfs_cli.stat_path_ex("/private/etc/rc.cdrom", true).is_ok());

    // 2. GUI profile boot
    let vfs_gui = RamFs::new(false);
    let _ = mount_gpt_rootfs_overlay(&vfs_gui, &root_disk, true).expect("mount GUI overlay");
    assert_eq!(vfs_gui.read_file_bytes("/Library/RXNU/mode.txt").unwrap().as_slice(), b"gui");

    // 3. Corrupted checksum must be rejected
    let mut bad = ovl_bytes.clone();
    bad[SECTOR_SIZE] ^= 0xFF;
    let bad_dev: Arc<dyn rxnu_storage::BlockDevice> = RamBlockDevice::from_bytes(bad);
    assert!(apply_rxnu_overlay_partition(&RamFs::new(false), bad_dev, PROFILE_CLI).is_err());
}
