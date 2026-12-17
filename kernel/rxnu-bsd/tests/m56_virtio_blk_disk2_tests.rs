#![forbid(unsafe_code)]

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::{
    disk_dev::register_virtio_blk_iostorage_hierarchy, FdTable, RamFs, O_RDONLY, O_RDWR,
};
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, RamBlockDevice, StorageError};

extern crate alloc;

struct FlushCountingBlockDev {
    inner: Arc<RamBlockDevice>,
    flushes: AtomicU64,
}

impl BlockDevice for FlushCountingBlockDev {
    fn total_sectors(&self) -> u64 {
        self.inner.total_sectors()
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        self.inner.read_sectors(lba, dst)
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        self.inner.write_sectors(lba, src)
    }

    fn flush(&self) -> Result<(), StorageError> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

struct WholeDiskAdapter {
    disk: Arc<rxnu_bsd::vfs::disk_dev::VirtualDiskDevice>,
}

impl BlockDevice for WholeDiskAdapter {
    fn total_sectors(&self) -> u64 {
        self.disk.block_count
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let got = self
            .disk
            .read_bytes_at(lba * 512, dst)
            .map_err(|_| StorageError::IoError)?;
        if got == dst.len() {
            Ok(())
        } else {
            Err(StorageError::OutOfBounds)
        }
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        let put = self
            .disk
            .write_bytes_at(lba * 512, src)
            .map_err(|_| StorageError::IoError)?;
        if put == src.len() {
            Ok(())
        } else {
            Err(StorageError::OutOfBounds)
        }
    }
}

#[test]
fn stage_m56_virtio_blk_disk2_multi_sector_rw_unaligned_rmw_flush_and_ioregistry() {
    let vfs = RamFs::new(false);
    let ram = RamBlockDevice::new_zeroed(256);
    let tracked = Arc::new(FlushCountingBlockDev {
        inner: Arc::clone(&ram),
        flushes: AtomicU64::new(0),
    });
    let blk_dyn: Arc<dyn BlockDevice> = tracked.clone();

    vfs.provision_disk_devices(None, 4096);
    vfs.provision_virtio_blk_disk2_devices(blk_dyn, 256);

    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));

    // Read-only disk0 rejects O_RDWR open with EROFS (XNU spec_open) and rejects write on O_RDONLY fd
    assert_eq!(fds.open("/dev/rdisk0s2", O_RDWR), Err(Errno::Erofs));
    let ro_fd = fds.open("/dev/rdisk0s2", O_RDONLY).expect("open rdisk0s2 O_RDONLY");
    assert_eq!(fds.write(ro_fd, b"deny"), Err(Errno::Ebadf));
    let _ = fds.close(ro_fd);

    // Whole /dev/disk2 exposes a valid IEEE CRC-32 GPT with "VirtIO Block Data" at LBA 64
    let whole_fd = fds.open("/dev/disk2", O_RDONLY).expect("open /dev/disk2");
    let whole_disk = fds.get_disk_device(whole_fd).expect("VirtualDiskDevice");
    let gpt = parse_gpt_from_device(&WholeDiskAdapter { disk: whole_disk }).expect("valid GPT");
    assert_eq!(gpt.partitions.len(), 1);
    assert_eq!(gpt.partitions[0].name, "VirtIO Block Data");
    assert_eq!(gpt.partitions[0].first_lba, 64);
    let _ = fds.close(whole_fd);

    // Multi-sector 16 KiB pwrite + unaligned partial-sector RMW + fsync_fd flush on /dev/rdisk2s1
    let rfd = fds
        .open("/dev/rdisk2s1", O_RDWR)
        .expect("open /dev/rdisk2s1");
    let mut big = alloc::vec![0u8; 16_384];
    for (i, b) in big.iter_mut().enumerate() {
        *b = ((i * 37 + 11) & 0xFF) as u8;
    }
    assert_eq!(fds.pwrite(rfd, &big, 0), Ok(16_384));
    assert_eq!(
        fds.pwrite(rfd, b"UNALIGNED_M56_OK", 16_384 + 73),
        Ok(16)
    );
    assert_eq!(fds.fsync_fd(rfd), Ok(()));
    assert_eq!(tracked.flushes.load(Ordering::Acquire), 1);

    let mut readback = alloc::vec![0u8; 16_384];
    assert_eq!(fds.pread(rfd, &mut readback, 0), Ok(16_384));
    assert_eq!(readback, big);

    let mut rmw_out = [0u8; 16];
    assert_eq!(fds.pread(rfd, &mut rmw_out, 16_384 + 73), Ok(16));
    assert_eq!(&rmw_out, b"UNALIGNED_M56_OK");

    // Verify underlying RamBlockDevice received exact sector payload!
    let snap = ram.snapshot_bytes();
    assert_eq!(&snap[..16_384], &big[..]);
    assert_eq!(&snap[16_384 + 73..16_384 + 89], b"UNALIGNED_M56_OK");
    let _ = fds.close(rfd);

    // Verify IORegistry hierarchy attachment under AppleVirtIOBlockStorage
    let reg = IoRegistry::new();
    let vblk_parent = RegistryEntry::new("virtio-blk@6", "AppleVirtIOBlockStorage", PropMap::new());
    RegistryEntry::attach_child(reg.root(), vblk_parent);
    register_virtio_blk_iostorage_hierarchy(&reg, 256 * 512, "RXNU-VBLK-1010");

    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("IOMedia"));
    let iter = reg.find_matching_services(&mm.into_os_value());
    let mut names = alloc::vec::Vec::new();
    while let Some(e) = iter.next() {
        if let Some(OsValue::Str(s)) = e.snapshot_properties().get("BSD Name").cloned() {
            names.push(s);
        }
    }
    assert!(names.iter().any(|n| n == "disk2"));
    assert!(names.iter().any(|n| n == "disk2s1"));
}
