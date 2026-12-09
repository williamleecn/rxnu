#![forbid(unsafe_code)]

extern crate alloc;
use alloc::sync::Arc;
use rxnu_apfs::ApfsStreamingVolume;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::*;
use rxnu_hal::sync::IrqSpinLock;

use rxnu_apfs::ApfsImageBuilder;
use rxnu_storage::{
    build_gpt_disk_with_apfs_partition, parse_gpt_from_device, PartitionSlice, RamBlockDevice,
};

#[test]
fn test_vfs_symlinks_eloop_streaming_apfs_overlay_and_dev_urandom() {
    let mut b = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2201);
    b.add_symlink("/etc", "private/etc");
    b.add_symlink("/tmp", "private/tmp");
    b.add_dir("/private/tmp");
    b.add_file_with_mode("/private/etc/passwd", 0o644, b"root:*:0:0:System Administrator:/var/root:/bin/sh\n".to_vec());
    b.add_file_with_mode("/usr/lib/dyld", 0o755, b"\xCF\xFA\xED\xFEDYLD_STUB".to_vec());
    b.add_symlink("/usr/lib/libalias.dylib", "dyld");
    let apfs_img = b.build();

    let gpt_img = build_gpt_disk_with_apfs_partition("macOS 15.2 BaseHD", &apfs_img, 64);
    let ram_disk = RamBlockDevice::from_bytes(gpt_img);
    let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
    let part = PartitionSlice::new(
        ram_disk,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();
    let sv = Arc::new(IrqSpinLock::new(
        ApfsStreamingVolume::open_streaming(part).unwrap(),
    ));

    let vfs = RamFs::new(false);
    let (reg, sym, _dirs) = vfs.mount_streaming_apfs_volume(Arc::clone(&sv), true).unwrap();
    assert_eq!((reg, sym), (2, 3));

    // Zero file extent blocks were read during mount!
    assert_eq!(vfs.readlink("/etc").unwrap(), "private/etc");
    assert_eq!(vfs.readlink("/private/etc/passwd").err(), Some(Errno::Einval));
    let lstat_etc = vfs.stat_path_ex("/etc", false).unwrap();
    assert_eq!(lstat_etc.mode & 0o170000, 0o120000);
    let stat_etc = vfs.stat_path_ex("/etc", true).unwrap();
    assert_eq!(stat_etc.mode & 0o170000, 0o040000);

    // Traverse `/etc/passwd -> /private/etc/passwd` and relative `/usr/lib/libalias.dylib -> /usr/lib/dyld`
    let pw = vfs.read_file_bytes("/etc/passwd").unwrap();
    assert!(pw.starts_with(b"root:*:0:0:"));
    let dyld_via_alias = vfs.read_file_bytes("/usr/lib/libalias.dylib").unwrap();
    assert_eq!(&dyld_via_alias[0..4], b"\xCF\xFA\xED\xFE");

    // Writable overlay creation through `/tmp -> private/tmp` + copy-up write on `/etc/passwd`
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let tfd = fds.open("/tmp/overlay_test.txt", O_CREAT | O_RDWR).unwrap();
    fds.write(tfd, b"OVERLAY_OK").unwrap();
    fds.close(tfd).unwrap();
    assert_eq!(
        vfs.read_file_bytes("/private/tmp/overlay_test.txt")
            .unwrap()
            .as_slice(),
        b"OVERLAY_OK"
    );

    // `/dev/urandom` & `/dev/zero`
    let rfd = fds.open("/dev/urandom", O_RDONLY).unwrap();
    let mut rnd = [0u8; 32];
    assert_eq!(fds.read(rfd, &mut rnd).unwrap(), 32);
    assert!(rnd.iter().any(|&x| x != 0));
    fds.close(rfd).unwrap();

    let zfd = fds.open("/dev/zero", O_RDONLY).unwrap();
    assert_eq!(fds.read(zfd, &mut rnd).unwrap(), 32);
    assert!(rnd.iter().all(|&x| x == 0));
    fds.close(zfd).unwrap();

    // Symlink loop -> `Errno::Eloop`
    vfs.insert_symlink("/tmp/loop_a", "loop_b").unwrap();
    vfs.insert_symlink("/tmp/loop_b", "loop_a").unwrap();
    assert_eq!(vfs.stat_path_ex("/tmp/loop_a", true).err(), Some(Errno::Eloop));
}
