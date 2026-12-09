#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec;
use rxnu_fat32::{format_fat32_volume, Fat32Error, Fat32Volume};
use rxnu_storage::RamBlockDevice;

#[test]
fn test_m28_fat32_vfat_lfn_rw_persistence_mkdir_truncate_rename_unlink() {
    // 4 MiB RAM disk (8192 * 512-byte sectors)
    let raw_disk = vec![0u8; 8192 * 512];
    let dev = RamBlockDevice::from_bytes(raw_disk);

    format_fat32_volume(dev.as_ref(), "RXNUDATA").expect("format FAT32");

    {
        let vol = Fat32Volume::mount(Arc::clone(&dev) as Arc<_>).expect("mount FAT32");
        assert_eq!(vol.volume_label(), "RXNUDATA");

        vol.mkdir("/toolchain").expect("mkdir /toolchain");
        vol.mkdir("/toolchain/bin").expect("mkdir /toolchain/bin");

        let fat_payload = b"UNIVERSAL_FAT_MACHO_X86_64_SLICE_PAYLOAD_".repeat(250); // > 10 KiB multi-cluster!
        vol.write_file("/toolchain/bin/rxnu-fat-tool.macho", &fat_payload)
            .expect("write VFAT LFN multi-cluster file");

        vol.write_file("/toolchain/README_Phase6_Toolchain.md", b"# RXNU Phase VI Toolchain\n")
            .expect("write LFN markdown");

        let entries = vol.list_dir("/toolchain").expect("list /toolchain");
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.name == "bin" && e.is_dir));
        assert!(entries
            .iter()
            .any(|e| e.name == "README_Phase6_Toolchain.md" && !e.is_dir));

        vol.rename(
            "/toolchain/README_Phase6_Toolchain.md",
            "/toolchain/Toolchain_Manifest_v5.md",
        )
        .expect("rename LFN file");
        assert_eq!(
            vol.stat_path("/toolchain/README_Phase6_Toolchain.md"),
            Err(Fat32Error::NotFound)
        );

        vol.truncate_file("/toolchain/Toolchain_Manifest_v5.md", 15)
            .expect("truncate file");
        vol.flush().expect("flush FAT32");
    }

    // Remount fresh `Fat32Volume` instance from the exact same `BlockDevice` to prove persistence!
    let remounted = Fat32Volume::mount(Arc::clone(&dev) as Arc<_>).expect("remount FAT32");
    let read_back = remounted
        .read_file("/toolchain/bin/rxnu-fat-tool.macho")
        .expect("read multi-cluster file after remount");
    assert_eq!(
        read_back,
        b"UNIVERSAL_FAT_MACHO_X86_64_SLICE_PAYLOAD_".repeat(250)
    );
    let manifest = remounted
        .read_file("/toolchain/Toolchain_Manifest_v5.md")
        .expect("read truncated renamed file");
    assert_eq!(&manifest, b"# RXNU Phase VI");

    remounted
        .unlink("/toolchain/Toolchain_Manifest_v5.md")
        .expect("unlink file");
    assert_eq!(
        remounted.rmdir("/toolchain"),
        Err(Fat32Error::DirectoryNotEmpty)
    );
    remounted
        .unlink("/toolchain/bin/rxnu-fat-tool.macho")
        .expect("unlink nested");
    remounted.rmdir("/toolchain/bin").expect("rmdir /toolchain/bin");
    remounted.rmdir("/toolchain").expect("rmdir /toolchain");
}
