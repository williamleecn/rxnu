#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct RwMemBlockDevice {
    data: Mutex<Vec<u8>>,
}

impl RwMemBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(vec![0u8; (sectors as usize) * SECTOR_SIZE]),
        })
    }
}

impl BlockDevice for RwMemBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let g = self.data.lock().unwrap();
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + buf.len();
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let mut g = self.data.lock().unwrap();
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + buf.len();
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        g[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn total_sectors(&self) -> u64 {
        (self.data.lock().unwrap().len() / SECTOR_SIZE) as u64
    }
}

#[test]
fn test_lazy_native_apfs_root_vfs_overlay_whiteouts_and_statfs() {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&dev),
        0,
        512,
        "RXNU System APFS",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS root");
    vol.mkdir_all_cow("/sbin", 0o755).unwrap();
    vol.mkdir_all_cow("/private/tmp", 0o755).unwrap();
    vol.write_file_cow("/sbin/hello", b"hello-apfs-root", 0o755)
        .unwrap();
    vol.symlink_cow("/tmp", "private/tmp").unwrap();
    vol.set_xattr_cow("/sbin/hello", "user.rxnu", b"ok").unwrap();

    let vfs = RamFs::new(false);
    let (files, dirs) = vfs
        .mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount lazy APFS root");
    assert!(files >= 1 && dirs >= 2);
    assert!(vfs.has_mounted_disk_root());
    assert!(vfs.mounted_apfs_root().is_some());

    // 1. Lazy lookup, read, stat, symlink, xattr, fsgetpath
    assert_eq!(
        vfs.read_file_bytes("/sbin/hello").unwrap().as_slice(),
        b"hello-apfs-root"
    );
    let st = vfs.stat_path_ex("/sbin/hello", true).unwrap();
    assert_eq!(st.size, 15);
    assert_eq!(
        vfs.resolve_fsgetpath(st.ino).unwrap(),
        "/sbin/hello"
    );
    assert_eq!(vfs.readlink("/tmp").unwrap(), "private/tmp");
    assert_eq!(
        vfs.get_xattr("/sbin/hello", "user.rxnu", 0).unwrap(),
        b"ok"
    );

    // 2. Writable RamFs overlay over `/tmp` -> `/private/tmp` and copy-up + whiteouts
    vfs.insert_file("/tmp/scratch.txt", b"mutable".to_vec())
        .unwrap();
    assert_eq!(
        vfs.read_file_bytes("/private/tmp/scratch.txt")
            .unwrap()
            .as_slice(),
        b"mutable"
    );
    vfs.unlink("/sbin/hello").unwrap();
    assert!(vfs.stat_path_ex("/sbin/hello", true).is_err());

    // 3. statfs reports real APFS root
    let mnt = vfs.statfs_for_path("/");
    assert_eq!(mnt.fstype_name, b"apfs");
    assert_eq!(mnt.mntfrom, "/dev/disk4s1");
    assert_eq!(mnt.blocks, 512);
}
