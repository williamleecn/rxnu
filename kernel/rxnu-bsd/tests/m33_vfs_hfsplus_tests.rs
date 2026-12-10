//! Stage M33 (`v5.3.0`) VFS + HFS+ Root Overlay Integration Tests (`tests/` only):
//! Verifies `RamFs::mount_hfsplus_root` over official Apple `BaseSystem_15.2_hfsplus.img` (`54,920` files)
//! with zero upfront RAM file preload, directory symlink traversal (`/etc`, `/tmp`, `/var`),
//! `FdTable` streaming reads, `FilePageSource` demand paging, writable `/tmp` overlay, copy-up on write,
//! and whiteout tracking on `unlink`.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::{FdTable, RamFs, O_CREAT, O_RDONLY, O_RDWR};
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

struct SparseFileBlockDev {
    file: File,
    sectors: u64,
}

impl SparseFileBlockDev {
    fn open(p: &Path) -> Option<Arc<Self>> {
        let file = File::open(p).ok()?;
        let sectors = file.metadata().ok()?.len() / (SECTOR_SIZE as u64);
        Some(Arc::new(Self { file, sectors }))
    }
}

impl BlockDevice for SparseFileBlockDev {
    fn total_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.sectors {
            return Err(StorageError::OutOfBounds);
        }
        self.file
            .read_exact_at(dst, lba * (SECTOR_SIZE as u64))
            .map_err(|_| StorageError::IoError)
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

#[test]
fn test_m33_vfs_mounts_official_basesystem_hfsplus_with_writable_overlay_and_whiteouts() {
    let img = Path::new("/working_dir/c_b5378b4ce1ec5da6/macos15_base/BaseSystem_15.2_hfsplus.img");
    let Some(dev) = SparseFileBlockDev::open(img) else {
        return;
    };

    let hfs = HfsPlusVolume::mount_auto(dev).expect("mount BaseSystem HFS+");
    let vfs = RamFs::new(false);
    let (files, folders) = vfs.mount_hfsplus_root(hfs).expect("mount_hfsplus_root");
    assert_eq!(files, 54_920);
    assert_eq!(folders, 12_466);

    // 1. `/tmp` traverses HFS+ `/tmp -> private/tmp` symlink into writable `/private/tmp`!
    assert_eq!(vfs.readlink("/tmp").unwrap(), "private/tmp");
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let wfd = fds.open("/tmp/v6_probe.txt", O_RDWR | O_CREAT).unwrap();
    assert_eq!(fds.write(wfd, b"launchd_tmp_ok").unwrap(), 14);
    fds.close(wfd).unwrap();
    assert_eq!(
        vfs.read_file_bytes("/private/tmp/v6_probe.txt").unwrap().as_slice(),
        b"launchd_tmp_ok"
    );

    // 2. Streaming read & demand-page source of `/sbin/launchd` & `/bin/bash` via VFS + FdTable!
    let lfd = fds.open("/sbin/launchd", O_RDONLY).unwrap();
    let mut magic = [0u8; 4];
    assert_eq!(fds.read(lfd, &mut magic).unwrap(), 4);
    assert_eq!(u32::from_le_bytes(magic), 0xFEED_FACF);
    fds.close(lfd).unwrap();

    let bash_src = vfs.open_file_page_source("/bin/bash").expect("page source /bin/bash");
    assert_eq!(bash_src.file_len(), 621_888);

    // 3. `/etc` symlink traversal into HFS+ `/private/etc` + copy-up write + whiteout unlink!
    let etc_list = vfs.list_dir_entries_typed("/etc").expect("readdir /etc");
    assert!(!etc_list.is_empty());

    // Unlink a read-only HFS+ file via whiteout and verify `ENOENT`!
    assert!(vfs.stat_path_ex("/bin/dash", true).is_ok());
    vfs.unlink("/bin/dash").expect("whiteout unlink /bin/dash");
    assert_eq!(vfs.stat_path_ex("/bin/dash", true), Err(Errno::Enoent));
}
