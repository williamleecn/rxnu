#![forbid(unsafe_code)]

//! Phase LIII (`M261`, `v52.0.0`) & Phase LIV (`M266`, `v53.0.0`) — Dual-OS Apple
//! `IOStorageFamily` + `AppleAPFS` `IORegistry` Hierarchy Builder (`IOGUIDPartitionScheme`,
//! Data APFS `disk1s1 -> disk3 -> disk3s1`, Boot System APFS `disk0s2 -> disk4 -> disk4s1`
//! on macOS 26.7.3 Tahoe, HFS+ `disk0s2` on macOS 15.2 Sequoia, `AppleAPFSUserClient` on
//! `AppleAPFSContainer`, and PCIe `virtio-blk` `disk2 -> disk2s1`).

#[path = "apfs_user_client.rs"]
pub mod apfs_user_client;
pub use apfs_user_client::{AppleApfsContainerService, AppleApfsUserClient};

use super::disk_consts::*;
use alloc::{sync::Arc, vec, vec::Vec};
use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance};
use rxnu_osserialize::{OsValue, PropMap};

struct IoStorageClassService {
    cls: &'static str,
    supers: &'static [&'static str],
}

impl ServiceInstance for IoStorageClassService {
    fn class_name(&self) -> &'static str {
        self.cls
    }
    fn superclasses(&self) -> &'static [&'static str] {
        self.supers
    }
}

fn new_storage_class_entry(
    node_name: &str,
    class_name: &'static str,
    supers: &'static [&'static str],
    bundle_id: &str,
    props: PropMap,
) -> Arc<RegistryEntry> {
    let svc = Arc::new(IoStorageClassService {
        cls: class_name,
        supers,
    });
    let entry = RegistryEntry::with_service(node_name, bundle_id, svc);
    for (k, v) in props.into_entries() {
        entry.set_property(&k, v);
    }
    entry
}

fn new_apfs_container_entry(
    svc: Arc<AppleApfsContainerService>,
    props: PropMap,
) -> Arc<RegistryEntry> {
    let entry = RegistryEntry::with_service(
        "AppleAPFSContainer",
        "com.apple.filesystems.apfs",
        svc,
    );
    for (k, v) in props.into_entries() {
        entry.set_property(&k, v);
    }
    entry
}

#[allow(clippy::too_many_arguments)]
fn build_iomedia_props(
    bsd_name: &str,
    unit: u64,
    minor: u64,
    part_id: Option<u64>,
    base_bytes: u64,
    size_bytes: u64,
    pref_block_size: u64,
    content: &str,
    whole: bool,
    leaf: bool,
    writable: bool,
    uuid: &str,
    apfs_data_role: bool,
) -> PropMap {
    let mut p = PropMap::new();
    p.insert("BSD Name", OsValue::string(bsd_name));
    p.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
    p.insert("BSD Minor", OsValue::u64(minor));
    p.insert("BSD Unit", OsValue::u64(unit));
    if let Some(pid) = part_id {
        p.insert("Partition ID", OsValue::u64(pid));
    }
    p.insert("Base", OsValue::u64(base_bytes));
    p.insert("Size", OsValue::u64(size_bytes));
    p.insert("Preferred Block Size", OsValue::u64(pref_block_size));
    p.insert("Content", OsValue::string(content));
    p.insert("Content Hint", OsValue::string(if whole { "" } else { content }));
    p.insert("Whole", OsValue::Bool(whole));
    p.insert("Leaf", OsValue::Bool(leaf));
    p.insert("Writable", OsValue::Bool(writable));
    p.insert("Ejectable", OsValue::Bool(false));
    p.insert("Removable", OsValue::Bool(false));
    p.insert("Open", OsValue::Bool(true));
    p.insert("UUID", OsValue::string(uuid));
    if apfs_data_role {
        p.insert("FullName", OsValue::string("Macintosh HD - Data"));
        p.insert("Volume Name", OsValue::string("Macintosh HD - Data"));
        p.insert("Role", OsValue::Array(vec![OsValue::string("Data")]));
        p.insert("VolGroupUUID", OsValue::string(UUID_STR_RXNU_APFS_VOLGROUP));
    }
    let mut icon = PropMap::new();
    icon.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
    icon.insert("IOBundleResourceFile", OsValue::string("Internal.icns"));
    p.insert("IOMediaIcon", icon.into_os_value());
    p
}

#[allow(clippy::too_many_arguments)]
fn make_iomedia_entry(
    node_name: &str,
    bsd_name: &str,
    unit: u64,
    minor: u64,
    part_id: Option<u64>,
    base_bytes: u64,
    size_bytes: u64,
    content: &str,
    whole: bool,
    leaf: bool,
    writable: bool,
    uuid: &str,
    apfs_data_role: bool,
) -> Arc<RegistryEntry> {
    let mut p = build_iomedia_props(
        bsd_name,
        unit,
        minor,
        part_id,
        base_bytes,
        size_bytes,
        GPT_SECTOR_SIZE as u64,
        content,
        whole,
        leaf,
        writable,
        uuid,
        apfs_data_role,
    );
    p.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
    RegistryEntry::new(node_name, "IOMedia", p)
}

fn attach_synthesized_apfs_container(store_media: &Arc<RegistryEntry>, p1_bytes: u64) {
    store_media.set_property("Leaf", OsValue::Bool(false));

    let mut scheme_props = PropMap::new();
    scheme_props.insert("Content Mask", OsValue::string(UUID_STR_APFS));
    let apfs_scheme = new_storage_class_entry(
        "AppleAPFSContainerScheme",
        "AppleAPFSContainerScheme",
        SUPERS_IOSTORAGE,
        "com.apple.filesystems.apfs",
        scheme_props,
    );
    RegistryEntry::attach_child(store_media, Arc::clone(&apfs_scheme));

    let mut media_props = build_iomedia_props(
        "disk3",
        3,
        48,
        None,
        0,
        p1_bytes,
        APFS_CONTAINER_BLOCK_SIZE as u64,
        UUID_STR_APFS_CONTAINER_MEDIA,
        true,
        false,
        true,
        UUID_STR_RXNU_APFS_CONTAINER,
        false,
    );
    media_props.insert("Virtual", OsValue::Bool(true));
    media_props.insert("EncryptionBlockSize", OsValue::u64(4096));
    let apfs_media = new_storage_class_entry(
        "AppleAPFSMedia",
        "AppleAPFSMedia",
        SUPERS_IOMEDIA,
        "com.apple.filesystems.apfs",
        media_props,
    );
    RegistryEntry::attach_child(&apfs_scheme, Arc::clone(&apfs_media));

    let mut container_props = PropMap::new();
    container_props.insert("UUID", OsValue::string(UUID_STR_RXNU_APFS_CONTAINER));
    container_props.insert("AppleAPFSContainerBlockSize", OsValue::u64(4096));
    container_props.insert("CapacityCeiling", OsValue::u64(p1_bytes));
    container_props.insert(
        "DesignatedPhysicalStore",
        OsValue::string("52584E55-D150-4000-8000-000000000102"),
    );
    let apfs_container = new_apfs_container_entry(
        AppleApfsContainerService::new_data_volume(
            p1_bytes,
            "disk3",
            "disk3s1",
            UUID_STR_RXNU_APFS_VOLGROUP,
        ),
        container_props,
    );
    RegistryEntry::attach_child(&apfs_media, Arc::clone(&apfs_container));

    let mut vol_props = build_iomedia_props(
        "disk3s1",
        3,
        49,
        Some(1),
        0,
        p1_bytes,
        APFS_CONTAINER_BLOCK_SIZE as u64,
        UUID_STR_APFS_VOLUME,
        false,
        true,
        true,
        UUID_STR_RXNU_APFS_VOLGROUP,
        true,
    );
    vol_props.insert("Virtual", OsValue::Bool(true));
    vol_props.insert("RoleValue", OsValue::u64(0x40));
    vol_props.insert("VolBootable", OsValue::Bool(false));
    vol_props.insert("CaseSensitive", OsValue::Bool(false));
    vol_props.insert("Encrypted", OsValue::Bool(false));
    vol_props.insert("EncryptionType", OsValue::string("None"));
    vol_props.insert("Sealed", OsValue::string("No"));
    vol_props.insert("Status", OsValue::string("Online"));
    vol_props.insert("FormattedBy", OsValue::string("newfs_apfs (2313.60.2)"));
    vol_props.insert("IOLocation", OsValue::string("1"));
    let apfs_vol = new_storage_class_entry(
        "Macintosh HD - Data@1",
        "AppleAPFSVolume",
        SUPERS_IOMEDIA,
        "com.apple.filesystems.apfs",
        vol_props,
    );
    RegistryEntry::attach_child(&apfs_container, apfs_vol);
}

fn attach_synthesized_boot_apfs_container(store_media: &Arc<RegistryEntry>, p0_bytes: u64) {
    store_media.set_property("Leaf", OsValue::Bool(false));

    let mut scheme_props = PropMap::new();
    scheme_props.insert("Content Mask", OsValue::string(UUID_STR_APFS));
    let apfs_scheme = new_storage_class_entry(
        "AppleAPFSContainerScheme",
        "AppleAPFSContainerScheme",
        SUPERS_IOSTORAGE,
        "com.apple.filesystems.apfs",
        scheme_props,
    );
    RegistryEntry::attach_child(store_media, Arc::clone(&apfs_scheme));

    let mut media_props = build_iomedia_props(
        "disk4",
        4,
        64,
        None,
        0,
        p0_bytes,
        APFS_CONTAINER_BLOCK_SIZE as u64,
        UUID_STR_APFS_CONTAINER_MEDIA,
        true,
        false,
        false,
        UUID_STR_RXNU_BOOT_APFS_CONTAINER,
        false,
    );
    media_props.insert("Virtual", OsValue::Bool(true));
    media_props.insert("EncryptionBlockSize", OsValue::u64(4096));
    let apfs_media = new_storage_class_entry(
        "AppleAPFSMedia",
        "AppleAPFSMedia",
        SUPERS_IOMEDIA,
        "com.apple.filesystems.apfs",
        media_props,
    );
    RegistryEntry::attach_child(&apfs_scheme, Arc::clone(&apfs_media));

    let mut container_props = PropMap::new();
    container_props.insert("UUID", OsValue::string(UUID_STR_RXNU_BOOT_APFS_CONTAINER));
    container_props.insert("AppleAPFSContainerBlockSize", OsValue::u64(4096));
    container_props.insert("CapacityCeiling", OsValue::u64(p0_bytes));
    container_props.insert(
        "DesignatedPhysicalStore",
        OsValue::string(UUID_STR_RXNU_DISK0S2_STORE),
    );
    let apfs_container = new_apfs_container_entry(
        AppleApfsContainerService::new_boot_system(
            p0_bytes,
            "disk4",
            "disk4s1",
            UUID_STR_RXNU_BOOT_APFS_VOL,
        ),
        container_props,
    );
    RegistryEntry::attach_child(&apfs_media, Arc::clone(&apfs_container));

    let mut vol_props = build_iomedia_props(
        "disk4s1",
        4,
        65,
        Some(1),
        0,
        p0_bytes,
        APFS_CONTAINER_BLOCK_SIZE as u64,
        UUID_STR_APFS_VOLUME,
        false,
        true,
        false,
        UUID_STR_RXNU_BOOT_APFS_VOL,
        false,
    );
    vol_props.insert("FullName", OsValue::string("macOS Base System"));
    vol_props.insert("Volume Name", OsValue::string("macOS Base System"));
    vol_props.insert("Role", OsValue::Array(vec![OsValue::string("System")]));
    vol_props.insert("VolGroupUUID", OsValue::string(UUID_STR_RXNU_BOOT_APFS_VOL));
    vol_props.insert("Virtual", OsValue::Bool(true));
    vol_props.insert("RoleValue", OsValue::u64(0x01));
    vol_props.insert("VolBootable", OsValue::Bool(true));
    vol_props.insert("CaseSensitive", OsValue::Bool(false));
    vol_props.insert("Encrypted", OsValue::Bool(false));
    vol_props.insert("EncryptionType", OsValue::string("None"));
    vol_props.insert("Sealed", OsValue::string("No"));
    vol_props.insert("Status", OsValue::string("Online"));
    vol_props.insert("FormattedBy", OsValue::string("newfs_apfs (2811.160.7)"));
    vol_props.insert("IOLocation", OsValue::string("1"));
    let apfs_vol = new_storage_class_entry(
        "macOS Base System@1",
        "AppleAPFSVolume",
        SUPERS_IOMEDIA,
        "com.apple.filesystems.apfs",
        vol_props,
    );
    RegistryEntry::attach_child(&apfs_container, apfs_vol);
}

#[allow(clippy::too_many_arguments)]
fn attach_single_disk_chain_with_bus(
    parent: &Arc<RegistryEntry>,
    dev_node_name: &str,
    product_name: &str,
    interconnect: &str,
    serial_opt: Option<&str>,
    whole_media_name: &str,
    bsd_disk: &str,
    unit: u64,
    minor_base: u64,
    writable: bool,
    part_bytes: u64,
    whole_uuid: &str,
    partitions: &[(&str, &str, u64, u64, u64, u64, &str, &str, bool)],
) -> Vec<Arc<RegistryEntry>> {
    let mut dev_chars = PropMap::new();
    dev_chars.insert("Vendor Name", OsValue::string("QEMU"));
    dev_chars.insert("Product Name", OsValue::string(product_name));
    dev_chars.insert("Product Revision Level", OsValue::string("2.5+"));
    if let Some(sn) = serial_opt {
        dev_chars.insert("Serial Number", OsValue::string(sn));
    }
    dev_chars.insert("Physical Block Size", OsValue::u64(512));
    dev_chars.insert("Logical Block Size", OsValue::u64(512));
    dev_chars.insert("Medium Type", OsValue::string("Solid State"));

    let mut proto_chars = PropMap::new();
    proto_chars.insert("Physical Interconnect", OsValue::string(interconnect));
    proto_chars.insert("Physical Interconnect Location", OsValue::string("Internal"));

    let mut blk_dev_props = PropMap::new();
    blk_dev_props.insert("Device Characteristics", dev_chars.into_os_value());
    blk_dev_props.insert("Protocol Characteristics", proto_chars.into_os_value());
    blk_dev_props.insert("autodiskmount", OsValue::Bool(false));
    blk_dev_props.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
    let blk_dev = RegistryEntry::new(dev_node_name, "IOBlockStorageDevice", blk_dev_props);
    RegistryEntry::attach_child(parent, Arc::clone(&blk_dev));

    let mut stats = PropMap::new();
    stats.insert("Bytes (Read)", OsValue::u64(part_bytes / 16));
    stats.insert("Bytes (Write)", OsValue::u64(0));
    stats.insert("Operations (Read)", OsValue::u64(1024));
    stats.insert("Operations (Write)", OsValue::u64(0));
    stats.insert("Latency Time (Read)", OsValue::u64(0));
    stats.insert("Latency Time (Write)", OsValue::u64(0));
    let mut drv_props = PropMap::new();
    drv_props.insert("Statistics", stats.into_os_value());
    drv_props.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
    let blk_drv = RegistryEntry::new("IOBlockStorageDriver", "IOBlockStorageDriver", drv_props);
    RegistryEntry::attach_child(&blk_dev, Arc::clone(&blk_drv));

    let whole_bytes = part_bytes + ((GPT_PAYLOAD_START_LBA + GPT_FOOTER_LBAS) * 512);
    let whole_media = make_iomedia_entry(
        whole_media_name,
        bsd_disk,
        unit,
        minor_base,
        None,
        0,
        whole_bytes,
        "GUID_partition_scheme",
        true,
        false,
        writable,
        whole_uuid,
        false,
    );
    RegistryEntry::attach_child(&blk_drv, Arc::clone(&whole_media));

    let mut gpt_props = PropMap::new();
    gpt_props.insert("Content Mask", OsValue::string("GUID_partition_scheme"));
    let gpt_scheme = new_storage_class_entry(
        "IOGUIDPartitionScheme",
        "IOGUIDPartitionScheme",
        SUPERS_PARTITION_SCHEME,
        "com.apple.iokit.IOStorageFamily",
        gpt_props,
    );
    RegistryEntry::attach_child(&whole_media, Arc::clone(&gpt_scheme));

    let mut created = Vec::with_capacity(partitions.len());
    for &(p_node, p_bsd, p_minor, p_id, p_base, p_sz, p_content, p_uuid, apfs_data_role) in partitions {
        let pm = make_iomedia_entry(
            p_node,
            p_bsd,
            unit,
            p_minor,
            Some(p_id),
            p_base,
            p_sz,
            p_content,
            false,
            true,
            writable,
            p_uuid,
            apfs_data_role,
        );
        RegistryEntry::attach_child(&gpt_scheme, Arc::clone(&pm));
        created.push(pm);
    }
    created
}

pub fn register_iostorage_hierarchy(registry: &Arc<IoRegistry>, disk0s2_bytes: u64) {
    register_iostorage_hierarchy_with_data(registry, disk0s2_bytes, 2_147_483_648);
}

pub fn register_iostorage_hierarchy_with_data(
    registry: &Arc<IoRegistry>,
    disk0s2_bytes: u64,
    disk1s1_bytes: u64,
) {
    register_iostorage_hierarchy_for_root(registry, disk0s2_bytes, disk1s1_bytes, false);
}

pub fn register_iostorage_hierarchy_for_root(
    registry: &Arc<IoRegistry>,
    disk0s2_bytes: u64,
    disk1s1_bytes: u64,
    is_apfs_root: bool,
) {
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let parent = registry
        .find_matching_services(&mm.into_os_value())
        .next()
        .unwrap_or_else(|| Arc::clone(registry.root()));

    let p0_bytes = if is_apfs_root && disk0s2_bytes > 0 {
        disk0s2_bytes
    } else {
        disk0s2_bytes.max(2_147_483_648)
    };
    let p1_bytes = disk1s1_bytes.max(524_288);
    let p0_content = if is_apfs_root { UUID_STR_APFS } else { UUID_STR_HFS_PLUS };

    let disk0_parts = attach_single_disk_chain_with_bus(
        &parent,
        "IOAHCIBlockStorageDevice@3",
        "QEMU HARDDISK",
        "SATA",
        None,
        "QEMU HARDDISK Media",
        "disk0",
        0,
        0,
        false,
        p0_bytes,
        "52584E55-D150-4000-8000-000000000000",
        &[
            (
                "EFI System Partition@1",
                "disk0s1",
                1,
                1,
                34 * 512,
                30 * 512,
                UUID_STR_EFI,
                "52584E55-D150-4000-8000-000000000001",
                false,
            ),
            (
                "macOS Base System@2",
                "disk0s2",
                2,
                2,
                GPT_PAYLOAD_START_LBA * 512,
                p0_bytes,
                p0_content,
                UUID_STR_RXNU_DISK0S2_STORE,
                false,
            ),
        ],
    );
    if is_apfs_root {
        if let Some(disk0s2_media) = disk0_parts.get(1) {
            attach_synthesized_boot_apfs_container(disk0s2_media, p0_bytes);
        }
    }

    let disk1_parts = attach_single_disk_chain_with_bus(
        &parent,
        "IOAHCIBlockStorageDevice@1",
        "QEMU DATA SSD",
        "SATA",
        None,
        "QEMU DATA SSD Media",
        "disk1",
        1,
        16,
        true,
        p1_bytes,
        "52584E55-D150-4000-8000-000000000100",
        &[(
            "Macintosh HD - Data@1",
            "disk1s1",
            17,
            1,
            GPT_PAYLOAD_START_LBA * 512,
            p1_bytes,
            UUID_STR_APFS,
            "52584E55-D150-4000-8000-000000000102",
            true,
        )],
    );
    if let Some(disk1s1_media) = disk1_parts.first() {
        attach_synthesized_apfs_container(disk1s1_media, p1_bytes);
    }
}

/// Stage M56 (`v10.1.0`): Attaches the `IOStorageFamily` `disk2` (`disk2s1`) `IORegistry` hierarchy
/// under `AppleVirtIOBlockStorage` (`PCI-Express` interconnect, hardware `Serial Number`).
pub fn register_virtio_blk_iostorage_hierarchy(
    registry: &Arc<IoRegistry>,
    disk2s1_bytes: u64,
    serial_id: &str,
) {
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("AppleVirtIOBlockStorage"));
    let parent = registry
        .find_matching_services(&mm.into_os_value())
        .next()
        .unwrap_or_else(|| Arc::clone(registry.root()));

    let p2_bytes = disk2s1_bytes.max(32_768);
    let _ = attach_single_disk_chain_with_bus(
        &parent,
        "VirtIOBlockStorageDevice@0",
        "QEMU VIRTIO-BLK SSD",
        "PCI-Express",
        Some(serial_id),
        "QEMU VIRTIO-BLK SSD Media",
        "disk2",
        2,
        32,
        true,
        p2_bytes,
        "52584E55-D150-4000-8000-000000000200",
        &[(
            "VirtIO Block Data@1",
            "disk2s1",
            33,
            1,
            GPT_PAYLOAD_START_LBA * 512,
            p2_bytes,
            UUID_STR_MSFT_BASIC_DATA,
            "52584E55-D150-4000-8000-000000000202",
            false,
        )],
    );
}
