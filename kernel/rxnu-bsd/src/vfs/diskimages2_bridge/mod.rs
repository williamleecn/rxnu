#![forbid(unsafe_code)]

//! Apple `DiskImages2` (`AppleDiskImagesController` / `DIDeviceIOUserClient`) VFS Block Device,
//! GPT/APM/Raw Partition Prober, `IOMedia` Subtree Publisher, and `DKIOCEJECT` Lifecycle Bridge.

use super::disk_consts::DISK_MAJOR_DARWIN;
use super::disk_dev::{DiskBackingKind, VirtualDiskDevice};
use super::{RamFs, VfsEntry};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rio_kit::{
    DiskImages2AttachResult, DiskImages2ConnectRequest, DiskImages2Session, IoRegistry,
    RegistryEntry,
};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{
    BlockDevice, StorageError, APPLE_APFS_PART_TYPE_GUID,
    APPLE_HFS_PLUS_PART_TYPE_GUID, EFI_SYSTEM_PART_TYPE_GUID, MSFT_BASIC_DATA_PART_TYPE_GUID,
    SECTOR_SIZE,
};

const APPLE_BOOT_PART_TYPE_GUID: [u8; 16] = [
    0x74, 0x6F, 0x6F, 0x42, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// `rxnu_storage::BlockDevice` backed by userland `/usr/libexec/diskimagesiod` via `DiskImages2Session`.
pub struct DiskImages2BlockDevice {
    session: Arc<DiskImages2Session>,
}

impl DiskImages2BlockDevice {
    pub fn new(session: Arc<DiskImages2Session>) -> Arc<Self> {
        Arc::new(Self { session })
    }
}

impl BlockDevice for DiskImages2BlockDevice {
    #[inline]
    fn total_sectors(&self) -> u64 {
        self.session.total_bytes() / (SECTOR_SIZE as u64)
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.total_sectors() {
            return Err(StorageError::OutOfBounds);
        }
        self.session
            .read_bytes(lba.saturating_mul(SECTOR_SIZE as u64), dst)
            .map_err(|_| StorageError::IoError)
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if self.session.read_only {
            return Err(StorageError::ReadOnly);
        }
        if (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (src.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.total_sectors() {
            return Err(StorageError::OutOfBounds);
        }
        self.session
            .write_bytes(lba.saturating_mul(SECTOR_SIZE as u64), src)
            .map_err(|_| StorageError::IoError)
    }

    fn flush(&self) -> Result<(), StorageError> {
        self.session.flush().map_err(|_| StorageError::IoError)
    }
}

pub(super) struct ActiveDi2Unit {
    pub(super) registry: Weak<IoRegistry>,
    pub(super) device_entry: Arc<RegistryEntry>,
    pub(super) whole_iomedia: Arc<RegistryEntry>,
    pub(super) slice_iomedia: Vec<Arc<RegistryEntry>>,
    pub(super) synth_units: Vec<u32>,
    pub(super) synth_iomedia: Vec<Arc<RegistryEntry>>,
    pub(super) blk_dev: Arc<dyn BlockDevice>,
    pub(super) session: Arc<DiskImages2Session>,
    pub(super) block_size: u32,
    pub(super) read_only: bool,
    pub(super) slice_count: u32,
}

pub const DI2_UNIT_SHARDS: usize = 16;

#[inline]
const fn di2_unit_splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

#[inline]
pub const fn di2_unit_shard_index(unit: u32) -> usize {
    (di2_unit_splitmix64(unit as u64) as usize) & (DI2_UNIT_SHARDS - 1)
}

#[repr(align(64))]
pub(super) struct Di2UnitShard(IrqRwLock<BTreeMap<u32, ActiveDi2Unit>>);

impl Di2UnitShard {
    pub(super) const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }

    #[inline]
    pub(super) fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, ActiveDi2Unit>> {
        self.0.read()
    }

    #[inline]
    pub(super) fn write(&self) -> IrqRwWriteGuard<'_, BTreeMap<u32, ActiveDi2Unit>> {
        self.0.write()
    }
}

/// Alignment (in bytes) of a single `ACTIVE_DI2_UNITS` shard (guaranteed `>= 64`).
pub const fn di2_unit_shard_align() -> usize {
    core::mem::align_of::<Di2UnitShard>()
}

pub(super) static ACTIVE_DI2_UNIT_COUNT: AtomicUsize = AtomicUsize::new(0);

pub(super) static ACTIVE_DI2_UNITS: [Di2UnitShard; DI2_UNIT_SHARDS] = [
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
    Di2UnitShard::new(),
];

#[inline]
pub fn active_di2_unit_count() -> usize {
    ACTIVE_DI2_UNIT_COUNT.load(Ordering::Acquire)
}

#[inline]
pub fn is_di2_unit(unit: u32) -> bool {
    if ACTIVE_DI2_UNIT_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    ACTIVE_DI2_UNITS[di2_unit_shard_index(unit)]
        .read()
        .contains_key(&unit)
}

pub(super) fn format_guid_mixed_endian(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

pub(super) fn format_uuid_be(u: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13],
        u[14], u[15]
    )
}

pub(super) fn gpt_type_guid_to_darwin_content(guid: &[u8; 16]) -> &'static str {
    if *guid == APPLE_HFS_PLUS_PART_TYPE_GUID {
        "Apple_HFS"
    } else if *guid == APPLE_APFS_PART_TYPE_GUID {
        "Apple_APFS"
    } else if *guid == EFI_SYSTEM_PART_TYPE_GUID {
        "EFI"
    } else if *guid == MSFT_BASIC_DATA_PART_TYPE_GUID {
        "Microsoft Basic Data"
    } else if *guid == APPLE_BOOT_PART_TYPE_GUID {
        "Apple_Boot"
    } else {
        ""
    }
}

pub(super) fn build_iomedia_icon_dict() -> OsValue {
    OsValue::Dict(vec![
        (
            String::from("CFBundleIdentifier"),
            OsValue::string("com.apple.iokit.IOStorageFamily"),
        ),
        (
            String::from("IOBundleResourceFile"),
            OsValue::string("Removable.icns"),
        ),
    ])
}

pub(super) fn insert_disk_dev_pair(
    vfs: &RamFs,
    bsd_name: String,
    unit: u32,
    minor: u32,
    writable: bool,
    block_size: u32,
    block_count: u64,
    base_bytes: u64,
    payload_dev: Arc<dyn BlockDevice>,
) {
    let backing = Arc::new(DiskBackingKind::PartitionView {
        block_count,
        payload_dev: Some(payload_dev),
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
        writable,
        true,
        block_size,
        block_count,
        base_bytes,
        Arc::clone(&backing),
    );
    let raw_dev = VirtualDiskDevice::new_node(
        bsd_name,
        raw_path.clone(),
        unit,
        minor,
        true,
        writable,
        true,
        block_size,
        block_count,
        base_bytes,
        backing,
    );
    let mut g = vfs.files.write();
    RamFs::ensure_parent_dirs_pub(&mut g, &blk_path);
    g.insert(blk_path, VfsEntry::DiskDevice(blk_dev));
    g.insert(raw_path, VfsEntry::DiskDevice(raw_dev));
}

/// Read-only in-memory `rxnu_storage::BlockDevice` for raw local VFS disk images.
pub struct InMemoryReadOnlyBlockDevice {
    data: Arc<[u8]>,
}

impl InMemoryReadOnlyBlockDevice {
    pub fn new(data: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            data: Arc::from(data),
        })
    }
}

impl BlockDevice for InMemoryReadOnlyBlockDevice {
    #[inline]
    fn total_sectors(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.total_sectors() {
            return Err(StorageError::OutOfBounds);
        }
        let start = usize::try_from(lba.saturating_mul(SECTOR_SIZE as u64))
            .map_err(|_| StorageError::OutOfBounds)?;
        let end = start.checked_add(dst.len()).ok_or(StorageError::OutOfBounds)?;
        dst.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }

    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_percent_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| String::from(input))
}

fn resolve_local_vfs_path(image_url: &str) -> Option<String> {
    let raw = if let Some(rest) = image_url.strip_prefix("file://localhost/") {
        let trimmed = rest.split(['?', '#']).next().unwrap_or(rest);
        format!("/{}", trimmed)
    } else if let Some(rest) = image_url.strip_prefix("file:///") {
        let trimmed = rest.split(['?', '#']).next().unwrap_or(rest);
        format!("/{}", trimmed)
    } else if image_url.starts_with('/') {
        String::from(image_url)
    } else {
        return None;
    };
    Some(decode_percent_utf8(&raw))
}

fn try_read_local_vfs_image_bytes(vfs: &Arc<RamFs>, image_url: &str) -> Option<Vec<u8>> {
    let vfs_path = resolve_local_vfs_path(image_url)?;
    let entry = vfs.lookup_ex(&vfs_path, true).ok()?;
    match entry {
        VfsEntry::RegularFile { buf, .. } => {
            let g = buf.read();
            if g.is_empty() || g.len() > udif_dmg::UDIF_MAX_FLAT_IMAGE_BYTES {
                return None;
            }
            Some(g.clone())
        }
        VfsEntry::StreamingApfsFile { source, .. } => {
            let flen = source.file_len();
            if flen == 0 || flen > udif_dmg::UDIF_MAX_FLAT_IMAGE_BYTES as u64 {
                return None;
            }
            let total = usize::try_from(flen).ok()?;
            let mut out = vec![0u8; total];
            let mut off = 0usize;
            while off < total {
                let n = source.read_at(off as u64, &mut out[off..]).ok()?;
                if n == 0 {
                    break;
                }
                off += n;
            }
            if off == 0 {
                return None;
            }
            out.truncate(off);
            Some(out)
        }
        _ => None,
    }
}

/// Called from `DIDeviceIOUserClient` selector `0` (`driverConnect`).
/// Provisions whole-disk `/dev/[r]diskN` + `IOBlockStorageDriver -> IOMedia (Whole)` WITHOUT
/// issuing any block reads against `diskimagesiod` yet. For read-only local VFS `.dmg`/raw
/// images within `UDIF_MAX_FLAT_IMAGE_BYTES`, directly binds a native in-memory
/// `UdifDmgBlockDevice` or `InMemoryReadOnlyBlockDevice` fast-path.
pub fn connect_diskimages2_device(
    vfs: &Arc<RamFs>,
    req: DiskImages2ConnectRequest,
) -> Result<DiskImages2AttachResult, KernReturn> {
    let unit = vfs.next_dynamic_disk_unit.fetch_add(1, Ordering::AcqRel);
    let minor = unit.saturating_mul(16);
    let bsd_name = format!("disk{}", unit);
    let req_total_bytes = req.block_count.saturating_mul(req.block_size as u64);

    let (blk_dev, eff_block_size, eff_block_count, total_bytes): (
        Arc<dyn BlockDevice>,
        u32,
        u64,
        u64,
    ) = if req.read_only {
        if let Some(raw_bytes) = try_read_local_vfs_image_bytes(vfs, &req.image_url) {
            if let Ok(udif) = udif_dmg::UdifDmgImage::from_bytes(raw_bytes.clone()) {
                let virt_sectors = udif.total_sectors();
                let virt_bytes = virt_sectors.saturating_mul(SECTOR_SIZE as u64);
                (
                    UdifDmgBlockDevice::new(udif) as Arc<dyn BlockDevice>,
                    SECTOR_SIZE as u32,
                    virt_sectors,
                    virt_bytes,
                )
            } else if raw_bytes.len() >= SECTOR_SIZE
                && (raw_bytes.len() % SECTOR_SIZE) == 0
                && (raw_bytes.len() as u64) >= req_total_bytes
            {
                (
                    InMemoryReadOnlyBlockDevice::new(raw_bytes) as Arc<dyn BlockDevice>,
                    req.block_size,
                    req.block_count,
                    req_total_bytes,
                )
            } else {
                (
                    DiskImages2BlockDevice::new(Arc::clone(&req.session)),
                    req.block_size,
                    req.block_count,
                    req_total_bytes,
                )
            }
        } else {
            (
                DiskImages2BlockDevice::new(Arc::clone(&req.session)),
                req.block_size,
                req.block_count,
                req_total_bytes,
            )
        }
    } else {
        (
            DiskImages2BlockDevice::new(Arc::clone(&req.session)),
            req.block_size,
            req.block_count,
            req_total_bytes,
        )
    };

    insert_disk_dev_pair(
        vfs,
        bsd_name.clone(),
        unit,
        minor,
        !req.read_only,
        eff_block_size,
        eff_block_count,
        0,
        Arc::clone(&blk_dev),
    );

    let mut drv_props = PropMap::new();
    drv_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    drv_props.insert("IOName", OsValue::string("IOBlockStorageDriver"));
    let blk_drv = RegistryEntry::new("IOBlockStorageDriver", "IOBlockStorageDriver", drv_props);
    RegistryEntry::attach_child(&req.device_entry, Arc::clone(&blk_drv));

    let uuid_str = if req.instance_uuid.iter().any(|&b| b != 0) {
        format_uuid_be(&req.instance_uuid)
    } else {
        format!("52584E55-4449-3200-8000-{:012X}", unit as u64)
    };
    let mut media_props = PropMap::new();
    media_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    media_props.insert("IOName", OsValue::string("IOMedia"));
    media_props.insert("BSD Name", OsValue::string(&bsd_name));
    media_props.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
    media_props.insert("BSD Minor", OsValue::u64(minor as u64));
    media_props.insert("BSD Unit", OsValue::u64(unit as u64));
    media_props.insert("Base", OsValue::u64(0));
    media_props.insert("Size", OsValue::u64(total_bytes));
    media_props.insert("Preferred Block Size", OsValue::u64(eff_block_size as u64));
    media_props.insert("Content", OsValue::string(""));
    media_props.insert("Content Hint", OsValue::string(""));
    media_props.insert("Whole", OsValue::Bool(true));
    media_props.insert("Leaf", OsValue::Bool(true));
    media_props.insert("Writable", OsValue::Bool(!req.read_only));
    media_props.insert("Removable", OsValue::Bool(true));
    media_props.insert("Ejectable", OsValue::Bool(true));
    media_props.insert("Open", OsValue::Bool(false));
    media_props.insert("UUID", OsValue::string(&uuid_str));
    media_props.insert("IOMediaIcon", build_iomedia_icon_dict());
    if !req.image_url.is_empty() {
        media_props.insert("image-path", OsValue::string(&req.image_url));
    }
    let whole_iomedia = RegistryEntry::new("Apple Disk Image Media", "IOMedia", media_props);
    RegistryEntry::attach_child(&blk_drv, Arc::clone(&whole_iomedia));

    {
        let mut shard = ACTIVE_DI2_UNITS[di2_unit_shard_index(unit)].write();
        if shard
            .insert(
                unit,
                ActiveDi2Unit {
                    registry: Arc::downgrade(&req.registry),
                    device_entry: req.device_entry,
                    whole_iomedia: Arc::clone(&whole_iomedia),
                    slice_iomedia: Vec::new(),
                    synth_units: Vec::new(),
                    synth_iomedia: Vec::new(),
                    blk_dev,
                    session: req.session,
                    block_size: eff_block_size,
                    read_only: req.read_only,
                    slice_count: 0,
                },
            )
            .is_none()
        {
            ACTIVE_DI2_UNIT_COUNT.fetch_add(1, Ordering::Release);
        }
    }

    Ok(DiskImages2AttachResult {
        bsd_unit: unit,
        whole_iomedia,
    })
}

mod probe_eject;
pub mod udif_dmg;
pub use udif_dmg::{maybe_unwrap_udif_block_device, UdifDmgBlockDevice, UdifDmgImage};
pub use probe_eject::{
    close_diskimages2_device, probe_diskimages2_partitions, try_eject_diskimages2_unit,
};
