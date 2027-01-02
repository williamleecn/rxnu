#![forbid(unsafe_code)]

//! Phase LVII (`M282a` Part 2, `v56.0.0` GA — macOS 26.7.3 Tahoe) — Dynamic `/dev/[r]diskN`
//! (`unit >= 5`: `disk5`, `disk6`, ...) `IOHDIXController` / `hdik` RAMDisk Provisioner,
//! `DKIOCEJECT` Lifecycle (`EBUSY` Guard while Mounted), & `IOStorageFamily` `IOMedia` Bridge.

use super::disk_consts::DISK_MAJOR_DARWIN;
use super::disk_dev::{DiskBackingKind, VirtualDiskDevice};
use super::{RamFs, VfsEntry};
use crate::errno::Errno;
use alloc::{format, string::String, sync::Arc};
use core::sync::atomic::Ordering;
use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, RamBlockDevice};

/// First dynamically allocated BSD disk unit (`disk5`, after `disk0..=disk4`).
pub const DYNAMIC_RAMDISK_FIRST_UNIT: u32 = 5;

/// Maximum 512-byte sector capacity per dynamic RAMDisk (`524_288` sectors = `256 MiB`).
pub const MAX_DYNAMIC_RAMDISK_SECTORS_512: u64 = 524_288;

/// Provisions a dynamic writable `/dev/disk{unit}` (block) + `/dev/rdisk{unit}` (character)
/// RAMDisk in `vfs` backed by a zeroed `RamBlockDevice` at LBA `0` (`DiskBackingKind::PartitionView`).
///
/// - `sectors_512` is validated (`>= 1`) and capped to `1..=524_288` (`<= 256 MiB`).
/// - `block_size` must be a power-of-two multiple of `512` (e.g. `512` or `4096`).
/// - Returns `(unit, bsd_name, blk_disk_device)` where `bsd_name` is e.g. `"disk5"`.
pub fn provision_dynamic_ramdisk_in_vfs(
    vfs: &Arc<RamFs>,
    sectors_512: u64,
    block_size: u32,
) -> Result<(u32, String, Arc<VirtualDiskDevice>), Errno> {
    if sectors_512 == 0
        || block_size < 512
        || (block_size % 512) != 0
        || !block_size.is_power_of_two()
    {
        return Err(Errno::Einval);
    }

    let min_sectors = (block_size as u64) / 512;
    let capped_sectors = sectors_512.clamp(min_sectors, MAX_DYNAMIC_RAMDISK_SECTORS_512);
    let block_count = (capped_sectors * 512) / (block_size as u64);
    let ram_dev: Arc<dyn BlockDevice> = RamBlockDevice::new_zeroed(capped_sectors);

    let unit = vfs
        .next_dynamic_disk_unit
        .fetch_add(1, Ordering::AcqRel);
    let minor = unit.saturating_mul(16);
    let bsd_name = format!("disk{}", unit);

    let backing = Arc::new(DiskBackingKind::PartitionView {
        block_count,
        payload_dev: Some(ram_dev),
        synthetic_magic: None,
    });

    let blk_path = format!("/dev/{}", bsd_name);
    let raw_path = format!("/dev/r{}", bsd_name);

    let blk_dev = VirtualDiskDevice::new_node(
        bsd_name.clone(),
        blk_path.clone(),
        unit,
        minor,
        false,
        true,
        true,
        block_size,
        block_count,
        0,
        Arc::clone(&backing),
    );
    let raw_dev = VirtualDiskDevice::new_node(
        bsd_name.clone(),
        raw_path.clone(),
        unit,
        minor,
        true,
        true,
        true,
        block_size,
        block_count,
        0,
        backing,
    );

    {
        let mut g = vfs.files.write();
        RamFs::ensure_parent_dirs_pub(&mut g, &blk_path);
        g.insert(blk_path, VfsEntry::DiskDevice(Arc::clone(&blk_dev)));
        g.insert(raw_path, VfsEntry::DiskDevice(raw_dev));
    }
    vfs.dynamic_ramdisk_units.write().insert(unit);

    Ok((unit, bsd_name, blk_dev))
}

/// Ejects a dynamically provisioned RAMDisk (`DKIOCEJECT`), returning `Err(Errno::Ebusy)` if
/// currently mounted in `vfs`, or removing `/dev/disk{unit}` and `/dev/rdisk{unit}` cleanly.
pub fn eject_dynamic_ramdisk_in_vfs(vfs: &RamFs, unit: u32) -> Result<(), Errno> {
    if vfs.is_bsd_disk_unit_mounted(unit) {
        return Err(Errno::Ebusy);
    }
    if !vfs.dynamic_ramdisk_units.write().remove(&unit) {
        return Err(Errno::Enxio);
    }
    let blk_path = format!("/dev/disk{}", unit);
    let raw_path = format!("/dev/rdisk{}", unit);
    let mut g = vfs.files.write();
    g.remove(&blk_path);
    g.remove(&raw_path);
    Ok(())
}

/// Attaches an `IOStorageFamily` `IOBlockStorageDevice -> IOBlockStorageDriver -> IOMedia`
/// subtree for dynamic RAMDisk `disk{unit}` under `parent_opt` (or `IOHDIXController` / `/IOResources`
/// in `registry`), enabling `hdik`, `diskutil`, and `DADiskCreateFromBSDName` lookup in Batch 3.
pub fn attach_dynamic_ramdisk_iomedia_in_registry(
    registry: &Arc<IoRegistry>,
    parent_opt: Option<&Arc<RegistryEntry>>,
    unit: u32,
    total_bytes: u64,
    block_size: u32,
) -> Arc<RegistryEntry> {
    let parent = match parent_opt {
        Some(p) => Arc::clone(p),
        None => {
            let mut mm = PropMap::new();
            mm.insert("IOProviderClass", OsValue::sym("IOHDIXController"));
            registry
                .find_matching_services(&mm.into_os_value())
                .next()
                .unwrap_or_else(|| Arc::clone(registry.io_resources_entry()))
        }
    };

    let bsd_name = format!("disk{}", unit);
    let minor = (unit as u64).saturating_mul(16);

    let mut dev_chars = PropMap::new();
    dev_chars.insert("Vendor Name", OsValue::string("Apple"));
    dev_chars.insert("Product Name", OsValue::string("Disk Image"));
    dev_chars.insert("Physical Block Size", OsValue::u64(block_size as u64));
    dev_chars.insert("Logical Block Size", OsValue::u64(block_size as u64));
    dev_chars.insert("Medium Type", OsValue::string("Solid State"));

    let mut proto_chars = PropMap::new();
    proto_chars.insert("Physical Interconnect", OsValue::string("Virtual Interface"));
    proto_chars.insert("Physical Interconnect Location", OsValue::string("Internal"));

    let mut blk_dev_props = PropMap::new();
    blk_dev_props.insert("Device Characteristics", dev_chars.into_os_value());
    blk_dev_props.insert("Protocol Characteristics", proto_chars.into_os_value());
    blk_dev_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    let blk_dev = RegistryEntry::new(
        &format!("IOHDIXHDDriveOutKernel@{}", unit),
        "IOBlockStorageDevice",
        blk_dev_props,
    );
    RegistryEntry::attach_child(&parent, Arc::clone(&blk_dev));

    let mut drv_props = PropMap::new();
    drv_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    let blk_drv = RegistryEntry::new("IOBlockStorageDriver", "IOBlockStorageDriver", drv_props);
    RegistryEntry::attach_child(&blk_dev, Arc::clone(&blk_drv));

    let mut media_props = PropMap::new();
    media_props.insert("BSD Name", OsValue::string(&bsd_name));
    media_props.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
    media_props.insert("BSD Minor", OsValue::u64(minor));
    media_props.insert("BSD Unit", OsValue::u64(unit as u64));
    media_props.insert("Base", OsValue::u64(0));
    media_props.insert("Size", OsValue::u64(total_bytes));
    media_props.insert("Preferred Block Size", OsValue::u64(block_size as u64));
    media_props.insert("Content", OsValue::string(""));
    media_props.insert("Content Hint", OsValue::string(""));
    media_props.insert("Whole", OsValue::Bool(true));
    media_props.insert("Leaf", OsValue::Bool(true));
    media_props.insert("Writable", OsValue::Bool(true));
    media_props.insert("Ejectable", OsValue::Bool(true));
    media_props.insert("Removable", OsValue::Bool(true));
    media_props.insert("Open", OsValue::Bool(true));
    media_props.insert(
        "UUID",
        OsValue::string(&format!(
            "52584E55-4844-4958-8000-{:012X}",
            unit as u64
        )),
    );
    media_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    let iomedia = RegistryEntry::new("Disk Image Media", "IOMedia", media_props);
    RegistryEntry::attach_child(&blk_drv, Arc::clone(&iomedia));
    iomedia
}

/// One-call helper for `rxnu-kernel` (`IoHdixControllerService` callback): provisions
/// `/dev/[r]disk{unit}` in `vfs` AND attaches the matching `IOMedia` node in `registry`.
pub fn provision_dynamic_ramdisk_with_ioregistry(
    vfs: &Arc<RamFs>,
    registry: &Arc<IoRegistry>,
    sectors_512: u64,
    block_size: u32,
) -> Result<(u32, String, Arc<VirtualDiskDevice>, Arc<RegistryEntry>), Errno> {
    let (unit, bsd_name, disk_dev) =
        provision_dynamic_ramdisk_in_vfs(vfs, sectors_512, block_size)?;
    let iomedia = attach_dynamic_ramdisk_iomedia_in_registry(
        registry,
        None,
        unit,
        disk_dev.total_bytes(),
        disk_dev.block_size,
    );
    Ok((unit, bsd_name, disk_dev, iomedia))
}
