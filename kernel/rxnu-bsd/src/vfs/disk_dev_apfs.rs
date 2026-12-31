#![forbid(unsafe_code)]

//! Phase LIII (`M261`, `v52.0.0`) & Phase LIV (`M266`, `v53.0.0`) — Dual-OS Apple
//! `IOStorageFamily` + `AppleAPFS` `IORegistry` Hierarchy Builder (`IOGUIDPartitionScheme`,
//! Data APFS `disk1s1 -> disk3 -> disk3s1`, Boot System APFS `disk0s2 -> disk4 -> disk4s1`
//! on macOS 26.7.3 Tahoe, HFS+ `disk0s2` on macOS 15.2 Sequoia, `AppleAPFSUserClient` on
//! `AppleAPFSContainer`, and PCIe `virtio-blk` `disk2 -> disk2s1`).

#[path = "apfs_user_client.rs"]
pub mod apfs_user_client;
pub use apfs_user_client::{AppleApfsContainerService, AppleApfsUserClient};

#[path = "disk_dev_apfs_p62.rs"]
mod disk_dev_apfs_p62;
pub use self::disk_dev_apfs_p62::*;

use super::disk_consts::*;
use alloc::{format, string::String, sync::Arc, vec};
use rio_kit::{RegistryEntry, ServiceInstance};
use rxnu_osserialize::{OsValue, PropMap};

/// Optional same-container sibling Data volume configuration (`disk4s2`) paired with
/// the boot APFS System volume (`disk4s1`) in a macOS Desktop APFS Volume Group.
#[derive(Clone, Debug)]
pub struct BootApfsDualDataSpec {
    pub sys_vol_name: String,
    pub data_vol_name: String,
    pub container_used_bytes: u64,
}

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

pub(in crate::vfs) fn new_storage_class_entry(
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

pub(in crate::vfs) fn new_apfs_container_entry(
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

fn attach_synthesized_boot_apfs_container(
    store_media: &Arc<RegistryEntry>,
    p0_bytes: u64,
    dual_data: Option<&BootApfsDualDataSpec>,
) {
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

    let writable = dual_data.is_some();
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
        writable,
        UUID_STR_RXNU_BOOT_APFS_CONTAINER,
        false,
    );
    media_props.insert("Virtual", OsValue::Bool(true));
    media_props.insert("Logical Block Size", OsValue::u64(4096));
    media_props.insert("Physical Block Size", OsValue::u64(4096));
    media_props.insert("Content Hint", OsValue::string(UUID_STR_APFS_CONTAINER_MEDIA));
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
    container_props.insert("ContainerBlockSize", OsValue::u64(4096));
    container_props.insert("Logical Block Size", OsValue::u64(4096));
    container_props.insert("Status", OsValue::string("Online"));
    container_props.insert("IOUserClientClass", OsValue::string("AppleAPFSUserClient"));
    container_props.insert("CapacityCeiling", OsValue::u64(p0_bytes));
    container_props.insert(
        "DesignatedPhysicalStore",
        OsValue::string(UUID_STR_RXNU_DISK0S2_STORE),
    );
    let container_svc = match dual_data {
        Some(spec) => AppleApfsContainerService::new_boot_system_dual_group(
            p0_bytes,
            spec.container_used_bytes,
            "disk4",
            "disk4s1",
            UUID_STR_RXNU_BOOT_APFS_VOL,
            "disk4s2",
            UUID_STR_RXNU_BOOT_APFS_DATA_VOL,
        ),
        None => AppleApfsContainerService::new_boot_system(
            p0_bytes,
            "disk4",
            "disk4s1",
            UUID_STR_RXNU_BOOT_APFS_VOL,
        ),
    };
    let apfs_container = new_apfs_container_entry(container_svc, container_props);
    RegistryEntry::attach_child(&apfs_media, Arc::clone(&apfs_container));

    let sys_name = dual_data
        .map(|s| s.sys_vol_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("macOS Base System");
    let vol_group_uuid = if dual_data.is_some() {
        UUID_STR_RXNU_BOOT_APFS_DATA_VOL
    } else {
        UUID_STR_RXNU_BOOT_APFS_VOL
    };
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
    vol_props.insert("FullName", OsValue::string(sys_name));
    vol_props.insert("Volume Name", OsValue::string(sys_name));
    vol_props.insert("Role", OsValue::Array(vec![OsValue::string("System")]));
    vol_props.insert("VolGroupUUID", OsValue::string(vol_group_uuid));
    if dual_data.is_some() {
        vol_props.insert("VolGroupMntFromName", OsValue::string("/dev/disk4s1"));
    }
    vol_props.insert("Logical Block Size", OsValue::u64(4096));
    vol_props.insert("Physical Block Size", OsValue::u64(4096));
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
    let sys_node_name = format!("{sys_name}@1");
    let apfs_vol = new_storage_class_entry(
        &sys_node_name,
        "AppleAPFSVolume",
        SUPERS_IOMEDIA,
        "com.apple.filesystems.apfs",
        vol_props,
    );
    RegistryEntry::attach_child(&apfs_container, apfs_vol);

    if let Some(spec) = dual_data {
        let data_name = if spec.data_vol_name.is_empty() {
            "Macintosh HD - Data"
        } else {
            spec.data_vol_name.as_str()
        };
        let mut data_props = build_iomedia_props(
            "disk4s2",
            4,
            66,
            Some(2),
            0,
            p0_bytes,
            APFS_CONTAINER_BLOCK_SIZE as u64,
            UUID_STR_APFS_VOLUME,
            false,
            true,
            true,
            UUID_STR_RXNU_BOOT_APFS_DATA_VOL,
            false,
        );
        data_props.insert("FullName", OsValue::string(data_name));
        data_props.insert("Volume Name", OsValue::string(data_name));
        data_props.insert("Role", OsValue::Array(vec![OsValue::string("Data")]));
        data_props.insert("VolGroupUUID", OsValue::string(UUID_STR_RXNU_BOOT_APFS_DATA_VOL));
        data_props.insert("Logical Block Size", OsValue::u64(4096));
        data_props.insert("Physical Block Size", OsValue::u64(4096));
        data_props.insert("Virtual", OsValue::Bool(true));
        data_props.insert("RoleValue", OsValue::u64(0x40));
        data_props.insert("VolBootable", OsValue::Bool(false));
        data_props.insert("CaseSensitive", OsValue::Bool(false));
        data_props.insert("Encrypted", OsValue::Bool(false));
        data_props.insert("EncryptionType", OsValue::string("None"));
        data_props.insert("Sealed", OsValue::string("No"));
        data_props.insert("Status", OsValue::string("Online"));
        data_props.insert("FormattedBy", OsValue::string("newfs_apfs (2811.160.7)"));
        data_props.insert("IOLocation", OsValue::string("2"));
        let data_node_name = format!("{data_name}@2");
        let data_vol = new_storage_class_entry(
            &data_node_name,
            "AppleAPFSVolume",
            SUPERS_IOMEDIA,
            "com.apple.filesystems.apfs",
            data_props,
        );
        RegistryEntry::attach_child(&apfs_container, data_vol);
    }
}
