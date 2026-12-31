#![forbid(unsafe_code)]

//! `IOStorageFamily` + `IOGUIDPartitionScheme` Bus-Chain Builder and SATA / VirtIO-Blk `IORegistry` Registration Entry Points.

use super::{
    attach_synthesized_apfs_container, attach_synthesized_boot_apfs_container, make_iomedia_entry,
    new_storage_class_entry, BootApfsDualDataSpec,
};
use crate::vfs::disk_consts::*;
use alloc::{sync::Arc, vec::Vec};
use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_osserialize::{OsValue, PropMap};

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
    register_iostorage_hierarchy_for_root_ex(
        registry,
        disk0s2_bytes,
        disk1s1_bytes,
        is_apfs_root,
        None,
    );
}

pub fn register_iostorage_hierarchy_for_root_ex(
    registry: &Arc<IoRegistry>,
    disk0s2_bytes: u64,
    disk1s1_bytes: u64,
    is_apfs_root: bool,
    dual_data: Option<&BootApfsDualDataSpec>,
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
    let disk0_writable = is_apfs_root && dual_data.is_some();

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
        disk0_writable,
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
            attach_synthesized_boot_apfs_container(disk0s2_media, p0_bytes, dual_data);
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
