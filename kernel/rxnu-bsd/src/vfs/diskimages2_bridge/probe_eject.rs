#![forbid(unsafe_code)]

//! DiskImages2 GPT/APM/Raw Partition Prober, APFS Container Synthesizer & `DKIOCEJECT` Lifecycle.

use super::{
    build_iomedia_icon_dict, di2_unit_shard_index, format_guid_mixed_endian, format_uuid_be,
    gpt_type_guid_to_darwin_content, insert_disk_dev_pair, ActiveDi2Unit, ACTIVE_DI2_UNITS,
    ACTIVE_DI2_UNIT_COUNT,
};
use crate::errno::{BsdResult, Errno};
use crate::vfs::disk_consts::{
    APFS_CONTAINER_BLOCK_SIZE, DISK_MAJOR_DARWIN, SUPERS_IOMEDIA, SUPERS_IOSTORAGE, UUID_STR_APFS,
    UUID_STR_APFS_CONTAINER_MEDIA, UUID_STR_APFS_VOLUME,
};
use crate::vfs::disk_dev_apfs::{
    new_apfs_container_entry, new_storage_class_entry, AppleApfsContainerService,
};
use crate::vfs::RamFs;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rio_kit::{DiskImages2Session, IoRegistry, RegistryEntry};
use rxnu_apfs::NativeApfsContainer;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, SECTOR_SIZE};

struct ProbedPart {
    slice_idx: u32,
    first_lba: u64,
    last_lba: u64,
    name: String,
    content: String,
    uuid: String,
}

fn probe_apm_partitions(dev: &dyn BlockDevice) -> Option<Vec<ProbedPart>> {
    let mut hdr = [0u8; 1024];
    dev.read_sectors(0, &mut hdr).ok()?;
    if &hdr[0..2] != b"ER" || &hdr[512..514] != b"PM" {
        return None;
    }
    let map_entries = u32::from_be_bytes([hdr[516], hdr[517], hdr[518], hdr[519]]).min(32);
    let total_secs = dev.total_sectors();
    let mut out = Vec::new();
    let mut sec = [0u8; 512];
    for i in 1..=map_entries {
        if (i as u64) >= total_secs || dev.read_sectors(i as u64, &mut sec).is_err() {
            break;
        }
        if &sec[0..2] != b"PM" {
            break;
        }
        let p_start = u32::from_be_bytes([sec[8], sec[9], sec[10], sec[11]]) as u64;
        let p_cnt = u32::from_be_bytes([sec[12], sec[13], sec[14], sec[15]]) as u64;
        let name_end = sec[16..48].iter().position(|&b| b == 0).unwrap_or(32);
        let p_name = String::from_utf8_lossy(&sec[16..16 + name_end]).into_owned();
        let type_end = sec[48..80].iter().position(|&b| b == 0).unwrap_or(32);
        let p_type = String::from_utf8_lossy(&sec[48..48 + type_end]).into_owned();
        if p_cnt == 0 || p_start + p_cnt > total_secs {
            continue;
        }
        if p_type == "Apple_partition_map" || p_type == "Apple_Free" {
            continue;
        }
        let slice_idx = (out.len() + 1) as u32;
        out.push(ProbedPart {
            slice_idx,
            first_lba: p_start,
            last_lba: p_start + p_cnt - 1,
            name: if p_name.is_empty() { p_type.clone() } else { p_name },
            content: p_type,
            uuid: format!("52584E55-4150-4D00-8000-{:012X}", slice_idx as u64),
        });
    }
    (!out.is_empty()).then_some(out)
}

fn synthesize_di2_apfs_container(
    vfs: &Arc<RamFs>,
    store_media: &Arc<RegistryEntry>,
    store_uuid: &str,
    store_dev: Arc<dyn BlockDevice>,
    store_bytes: u64,
    read_only: bool,
    out_synth_units: &mut Vec<u32>,
    out_synth_media: &mut Vec<Arc<RegistryEntry>>,
) {
    let Ok(container) = NativeApfsContainer::open(Arc::clone(&store_dev), 0) else {
        return;
    };
    let cont_uuid = format_uuid_be(&container.nxsb().uuid);
    let cont_bs = (container.nxsb().block_size as u64).max(APFS_CONTAINER_BLOCK_SIZE as u64);
    let Ok(vol) = container.open_volume(0) else {
        return;
    };
    let vol_name = if vol.volume_name().is_empty() { String::from("Untitled") } else { String::from(vol.volume_name()) };
    let vol_uuid = format_uuid_be(&vol.apsb().vol_uuid);
    let vol_role = vol.apsb().role as u64;
    let vol_used_bytes = vol.apsb().fs_alloc_count.saturating_mul(cont_bs).min(store_bytes);
    let (_, case_insensitive) = rxnu_apfs::hash::drec_mode_from_incompat(vol.apsb().incompat_features);
    drop(vol);

    let synth_unit = vfs.next_dynamic_disk_unit.fetch_add(1, Ordering::AcqRel);
    let synth_minor = synth_unit.saturating_mul(16);
    let synth_bsd = format!("disk{}", synth_unit);
    let vol_bsd = format!("disk{}s1", synth_unit);
    let synth_blocks = (store_bytes / cont_bs).max(1);

    insert_disk_dev_pair(vfs, synth_bsd.clone(), synth_unit, synth_minor, !read_only, cont_bs as u32, synth_blocks, 0, Arc::clone(&store_dev));
    insert_disk_dev_pair(vfs, vol_bsd.clone(), synth_unit, synth_minor.saturating_add(1), !read_only, cont_bs as u32, synth_blocks, 0, store_dev);

    store_media.set_property("Leaf", OsValue::Bool(false));

    let mut scheme_props = PropMap::new();
    scheme_props.insert("Content Mask", OsValue::string(UUID_STR_APFS));
    let apfs_scheme = new_storage_class_entry("AppleAPFSContainerScheme", "AppleAPFSContainerScheme", SUPERS_IOSTORAGE, "com.apple.filesystems.apfs", scheme_props);
    RegistryEntry::attach_child(store_media, Arc::clone(&apfs_scheme));

    let mut media_props = PropMap::new();
    media_props.insert("IOName", OsValue::string("AppleAPFSMedia"));
    media_props.insert("BSD Name", OsValue::string(&synth_bsd));
    media_props.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
    media_props.insert("BSD Minor", OsValue::u64(synth_minor as u64));
    media_props.insert("BSD Unit", OsValue::u64(synth_unit as u64));
    media_props.insert("Base", OsValue::u64(0));
    media_props.insert("Size", OsValue::u64(store_bytes));
    media_props.insert("Preferred Block Size", OsValue::u64(cont_bs));
    media_props.insert("Content", OsValue::string(UUID_STR_APFS_CONTAINER_MEDIA));
    media_props.insert("Content Hint", OsValue::string(UUID_STR_APFS_CONTAINER_MEDIA));
    media_props.insert("Whole", OsValue::Bool(true));
    media_props.insert("Leaf", OsValue::Bool(false));
    media_props.insert("Writable", OsValue::Bool(!read_only));
    media_props.insert("Removable", OsValue::Bool(true));
    media_props.insert("Ejectable", OsValue::Bool(true));
    media_props.insert("Open", OsValue::Bool(false));
    media_props.insert("Virtual", OsValue::Bool(true));
    media_props.insert("UUID", OsValue::string(&cont_uuid));
    media_props.insert("EncryptionBlockSize", OsValue::u64(cont_bs));
    media_props.insert("IOMediaIcon", build_iomedia_icon_dict());
    let apfs_media = new_storage_class_entry("AppleAPFSMedia", "AppleAPFSMedia", SUPERS_IOMEDIA, "com.apple.filesystems.apfs", media_props);
    RegistryEntry::attach_child(&apfs_scheme, Arc::clone(&apfs_media));

    let mut container_props = PropMap::new();
    container_props.insert("UUID", OsValue::string(&cont_uuid));
    container_props.insert("AppleAPFSContainerBlockSize", OsValue::u64(cont_bs));
    container_props.insert("CapacityCeiling", OsValue::u64(store_bytes));
    container_props.insert("DesignatedPhysicalStore", OsValue::string(store_uuid));
    let apfs_container = new_apfs_container_entry(AppleApfsContainerService::new_dynamic_volume(store_bytes, vol_used_bytes, synth_bsd.clone(), vol_bsd.clone(), vol_uuid.clone(), vol_role as u16), container_props);
    RegistryEntry::attach_child(&apfs_media, Arc::clone(&apfs_container));

    let mut vol_props = PropMap::new();
    vol_props.insert("IOName", OsValue::string("AppleAPFSVolume"));
    vol_props.insert("FullName", OsValue::string(&vol_name));
    vol_props.insert("BSD Name", OsValue::string(&vol_bsd));
    vol_props.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
    vol_props.insert("BSD Minor", OsValue::u64(synth_minor.saturating_add(1) as u64));
    vol_props.insert("BSD Unit", OsValue::u64(synth_unit as u64));
    vol_props.insert("Partition ID", OsValue::u64(1));
    vol_props.insert("Base", OsValue::u64(0));
    vol_props.insert("Size", OsValue::u64(store_bytes));
    vol_props.insert("Preferred Block Size", OsValue::u64(cont_bs));
    vol_props.insert("Content", OsValue::string(UUID_STR_APFS_VOLUME));
    vol_props.insert("Content Hint", OsValue::string(UUID_STR_APFS_VOLUME));
    vol_props.insert("Whole", OsValue::Bool(false));
    vol_props.insert("Leaf", OsValue::Bool(true));
    vol_props.insert("Writable", OsValue::Bool(!read_only));
    vol_props.insert("Removable", OsValue::Bool(true));
    vol_props.insert("Ejectable", OsValue::Bool(true));
    vol_props.insert("Open", OsValue::Bool(false));
    vol_props.insert("Virtual", OsValue::Bool(true));
    vol_props.insert("UUID", OsValue::string(&vol_uuid));
    vol_props.insert("RoleValue", OsValue::u64(vol_role));
    vol_props.insert("VolBootable", OsValue::Bool(false));
    vol_props.insert("CaseSensitive", OsValue::Bool(!case_insensitive));
    vol_props.insert("Encrypted", OsValue::Bool(false));
    vol_props.insert("EncryptionType", OsValue::string("None"));
    vol_props.insert("Sealed", OsValue::string("No"));
    vol_props.insert("Status", OsValue::string("Online"));
    vol_props.insert("IOLocation", OsValue::string("1"));
    vol_props.insert("IOMediaIcon", build_iomedia_icon_dict());
    let vol_node_name = format!("{}@1", vol_name);
    let apfs_vol = new_storage_class_entry(&vol_node_name, "AppleAPFSVolume", SUPERS_IOMEDIA, "com.apple.filesystems.apfs", vol_props);
    RegistryEntry::attach_child(&apfs_container, Arc::clone(&apfs_vol));

    out_synth_units.push(synth_unit);
    out_synth_media.push(apfs_media);
    out_synth_media.push(apfs_vol);
}

/// Probes GPT / Apple Partition Map / raw HFS+ / raw APFS partitions on an online
/// `DiskImages2` device, provisions `/dev/[r]diskNs1..M` + `IOMedia` nodes, and fires
/// live `IoRegistry::notify_service_matched` notifications for `diskarbitrationd` & `DiskImages2`.
pub fn probe_diskimages2_partitions(
    vfs: &Arc<RamFs>,
    registry: &Arc<IoRegistry>,
    _dev_entry: &Arc<RegistryEntry>,
    unit: u32,
    _session: &Arc<DiskImages2Session>,
) -> Result<(), KernReturn> {
    if ACTIVE_DI2_UNIT_COUNT.load(Ordering::Acquire) == 0 {
        return Err(KernReturn::IoNotFound);
    }
    let shard_idx = di2_unit_shard_index(unit);
    let (whole_iomedia, blk_dev, block_size, read_only) = {
        let g = ACTIVE_DI2_UNITS[shard_idx].read();
        let Some(u) = g.get(&unit) else {
            return Err(KernReturn::IoNotFound);
        };
        (Arc::clone(&u.whole_iomedia), Arc::clone(&u.blk_dev), u.block_size, u.read_only)
    };
    let (blk_dev, unwrapped_udif) = super::udif_dmg::maybe_unwrap_udif_block_device(blk_dev);
    let read_only = if unwrapped_udif {
        let virt_bytes = blk_dev.total_sectors().saturating_mul(SECTOR_SIZE as u64);
        whole_iomedia.set_property("Size", OsValue::u64(virt_bytes));
        whole_iomedia.set_property("Writable", OsValue::Bool(false));
        if let Some(u) = ACTIVE_DI2_UNITS[shard_idx].write().get_mut(&unit) {
            u.blk_dev = Arc::clone(&blk_dev);
            u.read_only = true;
        }
        true
    } else {
        read_only
    };

    let mut scheme_info: Option<(&'static str, &'static str, Vec<ProbedPart>)> = None;

    if let Ok(gpt) = parse_gpt_from_device(blk_dev.as_ref()) {
        let mut parts = Vec::new();
        for (idx, p) in gpt.partitions.iter().enumerate() {
            if p.last_lba < p.first_lba || p.last_lba >= blk_dev.total_sectors() {
                continue;
            }
            let content = gpt_type_guid_to_darwin_content(&p.type_guid);
            let slice_idx = (idx + 1) as u32;
            parts.push(ProbedPart {
                slice_idx,
                first_lba: p.first_lba,
                last_lba: p.last_lba,
                name: if p.name.is_empty() { format!("disk{}s{}", unit, slice_idx) } else { p.name.clone() },
                content: String::from(content),
                uuid: format_guid_mixed_endian(&p.unique_guid),
            });
        }
        if !parts.is_empty() {
            scheme_info = Some(("GUID_partition_scheme", "IOGUIDPartitionScheme", parts));
        }
    } else if let Some(apm_parts) = probe_apm_partitions(blk_dev.as_ref()) {
        scheme_info = Some(("Apple_partition_scheme", "IOApplePartitionScheme", apm_parts));
    }

    let mut created_slices: Vec<Arc<RegistryEntry>> = Vec::new();
    let mut synth_units: Vec<u32> = Vec::new();
    let mut synth_media: Vec<Arc<RegistryEntry>> = Vec::new();
    let mut max_slice = 0u32;

    if let Some((scheme_content, scheme_cls, parts)) = scheme_info {
        whole_iomedia.set_property("Content", OsValue::string(scheme_content));
        whole_iomedia.set_property("Content Hint", OsValue::string(scheme_content));
        whole_iomedia.set_property("Leaf", OsValue::Bool(false));

        let mut scheme_props = PropMap::new();
        scheme_props.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
        scheme_props.insert("IOName", OsValue::string(scheme_cls));
        scheme_props.insert("Content Mask", OsValue::string(scheme_content));
        let scheme_node = RegistryEntry::new(scheme_cls, scheme_cls, scheme_props);
        RegistryEntry::attach_child(&whole_iomedia, Arc::clone(&scheme_node));

        for p in parts {
            let Ok(slice_raw) = PartitionSlice::new(Arc::clone(&blk_dev), p.first_lba, p.last_lba) else { continue; };
            let slice_dev: Arc<dyn BlockDevice> = slice_raw;
            let slice_sectors = slice_dev.total_sectors();
            let slice_bytes = slice_sectors.saturating_mul(SECTOR_SIZE as u64);
            let slice_blocks = slice_bytes / (block_size.max(512) as u64);
            let base_bytes = p.first_lba.saturating_mul(SECTOR_SIZE as u64);
            let minor = unit.saturating_mul(16).saturating_add(p.slice_idx);
            let bsd_name = format!("disk{}s{}", unit, p.slice_idx);

            insert_disk_dev_pair(vfs, bsd_name.clone(), unit, minor, !read_only, block_size, slice_blocks.max(1), base_bytes, Arc::clone(&slice_dev));

            let mut sp = PropMap::new();
            sp.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
            sp.insert("IOName", OsValue::string("IOMedia"));
            sp.insert("BSD Name", OsValue::string(&bsd_name));
            sp.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
            sp.insert("BSD Minor", OsValue::u64(minor as u64));
            sp.insert("BSD Unit", OsValue::u64(unit as u64));
            sp.insert("Partition ID", OsValue::u64(p.slice_idx as u64));
            sp.insert("Base", OsValue::u64(base_bytes));
            sp.insert("Size", OsValue::u64(slice_bytes));
            sp.insert("Preferred Block Size", OsValue::u64(block_size as u64));
            sp.insert("Content", OsValue::string(&p.content));
            sp.insert("Content Hint", OsValue::string(&p.content));
            sp.insert("Whole", OsValue::Bool(false));
            sp.insert("Leaf", OsValue::Bool(true));
            sp.insert("Writable", OsValue::Bool(!read_only));
            sp.insert("Removable", OsValue::Bool(true));
            sp.insert("Ejectable", OsValue::Bool(true));
            sp.insert("Open", OsValue::Bool(false));
            sp.insert("UUID", OsValue::string(&p.uuid));
            sp.insert("IOMediaIcon", build_iomedia_icon_dict());
            let slice_media = RegistryEntry::new(&p.name, "IOMedia", sp);
            RegistryEntry::attach_child(&scheme_node, Arc::clone(&slice_media));
            if p.content == "Apple_APFS" {
                synthesize_di2_apfs_container(vfs, &slice_media, &p.uuid, slice_dev, slice_bytes, read_only, &mut synth_units, &mut synth_media);
            }
            created_slices.push(slice_media);
            max_slice = max_slice.max(p.slice_idx);
        }
    } else {
        // Unpartitioned raw volume probe (HFS+ header at byte 1024 or APFS NXSB at byte 32).
        let mut head = [0u8; 2048];
        if blk_dev.total_sectors() >= 4 && blk_dev.read_sectors(0, &mut head).is_ok() {
            if &head[1024..1026] == b"H+" || &head[1024..1026] == b"HX" {
                whole_iomedia.set_property("Content", OsValue::string("Apple_HFS"));
                whole_iomedia.set_property("Content Hint", OsValue::string("Apple_HFS"));
            } else if &head[32..36] == b"NXSB" {
                whole_iomedia.set_property("Content", OsValue::string("Apple_APFS"));
                whole_iomedia.set_property("Content Hint", OsValue::string("Apple_APFS"));
                let raw_uuid = whole_iomedia
                    .get_property("UUID")
                    .and_then(|v| v.as_str().map(String::from))
                    .unwrap_or_else(|| format!("52584E55-4449-3200-8000-{:012X}", unit as u64));
                let raw_bytes = blk_dev.total_sectors().saturating_mul(SECTOR_SIZE as u64);
                synthesize_di2_apfs_container(vfs, &whole_iomedia, &raw_uuid, Arc::clone(&blk_dev), raw_bytes, read_only, &mut synth_units, &mut synth_media);
            }
        }
    }

    if let Some(u) = ACTIVE_DI2_UNITS[shard_idx].write().get_mut(&unit) {
        u.slice_count = max_slice;
        u.slice_iomedia = created_slices.clone();
        u.synth_units = synth_units;
        u.synth_iomedia = synth_media.clone();
    }

    // Notify live `IOMedia` subscribers (`diskarbitrationd` + `diskimagescontroller`).
    registry.notify_service_matched(&whole_iomedia);
    for s in &created_slices {
        registry.notify_service_matched(s);
    }
    for sm in &synth_media {
        registry.notify_service_matched(sm);
    }

    Ok(())
}

fn teardown_active_di2_unit(
    vfs: &RamFs,
    registry_opt: Option<&Arc<IoRegistry>>,
    unit: u32,
    active: ActiveDi2Unit,
) {
    active.session.mark_closed();
    {
        let mut g = vfs.files.write();
        g.remove(&format!("/dev/disk{}", unit));
        g.remove(&format!("/dev/rdisk{}", unit));
        for s in 1..=active.slice_count.max(16) {
            g.remove(&format!("/dev/disk{}s{}", unit, s));
            g.remove(&format!("/dev/rdisk{}s{}", unit, s));
        }
        for &su in &active.synth_units {
            g.remove(&format!("/dev/disk{}", su));
            g.remove(&format!("/dev/rdisk{}", su));
            for s in 1..=8 {
                g.remove(&format!("/dev/disk{}s{}", su, s));
                g.remove(&format!("/dev/rdisk{}s{}", su, s));
            }
        }
    }
    let reg_arc = registry_opt.cloned().or_else(|| active.registry.upgrade());
    if let Some(reg) = reg_arc {
        for sm in active.synth_iomedia.iter().rev() {
            reg.notify_service_terminated(sm);
        }
        for sm in active.slice_iomedia.iter().rev() {
            reg.notify_service_terminated(sm);
        }
        reg.notify_service_terminated(&active.whole_iomedia);
        if let Some(parent) = active.device_entry.parent() {
            parent.detach_child(&active.device_entry);
        }
        reg.notify_service_terminated(&active.device_entry);
    } else if let Some(parent) = active.device_entry.parent() {
        parent.detach_child(&active.device_entry);
    }
}

/// Removes `/dev/[r]disk{unit}*` and notifies `IOServiceTerminate` on close or eject.
pub fn close_diskimages2_device(
    vfs: &RamFs,
    registry: &Arc<IoRegistry>,
    _dev_entry: &Arc<RegistryEntry>,
    unit: u32,
) {
    if ACTIVE_DI2_UNIT_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let removed = ACTIVE_DI2_UNITS[di2_unit_shard_index(unit)]
        .write()
        .remove(&unit);
    if let Some(active) = removed {
        ACTIVE_DI2_UNIT_COUNT.fetch_sub(1, Ordering::Release);
        teardown_active_di2_unit(vfs, Some(registry), unit, active);
    }
}

/// Handles `DKIOCEJECT` on a DiskImages2 virtual disk unit (or its synthesized APFS container unit),
/// returning `Err(Errno::Ebusy)` if any slice or synthesized volume is still mounted, or detaching cleanly.
pub fn try_eject_diskimages2_unit(
    vfs: &RamFs,
    registry_opt: Option<&Arc<IoRegistry>>,
    unit: u32,
) -> BsdResult<bool> {
    if ACTIVE_DI2_UNIT_COUNT.load(Ordering::Acquire) == 0 {
        return Ok(false);
    }
    let direct_shard = di2_unit_shard_index(unit);
    let found = {
        let g = ACTIVE_DI2_UNITS[direct_shard].read();
        g.get(&unit).map(|u| {
            let mut all = vec![unit];
            all.extend_from_slice(&u.synth_units);
            (unit, all)
        })
    };
    let (target_unit, check_units) = match found {
        Some(pair) => pair,
        None => {
            let mut synth_match = None;
            for shard in &ACTIVE_DI2_UNITS {
                let g = shard.read();
                if let Some((&parent_u, u)) = g.iter().find(|(_, u)| u.synth_units.contains(&unit)) {
                    let mut all = vec![parent_u];
                    all.extend_from_slice(&u.synth_units);
                    synth_match = Some((parent_u, all));
                    break;
                }
            }
            let Some(pair) = synth_match else {
                return Ok(false);
            };
            pair
        }
    };
    if check_units.iter().any(|&u| vfs.is_bsd_disk_unit_mounted(u)) {
        return Err(Errno::Ebusy);
    }
    let Some(active) = ACTIVE_DI2_UNITS[di2_unit_shard_index(target_unit)]
        .write()
        .remove(&target_unit)
    else {
        return Ok(false);
    };
    ACTIVE_DI2_UNIT_COUNT.fetch_sub(1, Ordering::Release);
    teardown_active_di2_unit(vfs, registry_opt, target_unit, active);
    Ok(true)
}
