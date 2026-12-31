#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — RamFs disk device provisioning.

use super::*;

impl RamFs {
    /// Provisions `/dev/disk0*`, `/dev/disk1*` & synthesized APFS `/dev/disk3*` nodes.
    pub fn provision_disk_devices(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
    ) {
        self.provision_disk_devices_with_data(disk0s2_dev, disk0s2_lbas, None, 4_194_304);
    }

    /// Provisions `/dev/[r]disk0`, `/dev/[r]disk0s1`, `/dev/[r]disk0s2`, `/dev/[r]disk1`,
    /// `/dev/[r]disk1s1`, plus synthesized APFS Container `/dev/[r]disk3` & Volume `/dev/[r]disk3s1`.
    pub fn provision_disk_devices_with_data(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
        disk1s1_dev: Option<Arc<dyn BlockDevice>>,
        disk1s1_lbas: u64,
    ) {
        self.provision_disk_devices_for_root(
            disk0s2_dev,
            disk0s2_lbas,
            disk1s1_dev,
            disk1s1_lbas,
            false,
        );
    }

    /// Dual-OS root storage device provisioner: preserves HFS+ `/dev/[r]disk0s2` when
    /// `is_apfs_root == false`, and adds read-only boot APFS `/dev/[r]disk4` (`minor = 64`)
    /// + `/dev/[r]disk4s1` (`minor = 65`) backed by `disk0s2` when `is_apfs_root == true`.
    pub fn provision_disk_devices_for_root(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
        disk1s1_dev: Option<Arc<dyn BlockDevice>>,
        disk1s1_lbas: u64,
        is_apfs_root: bool,
    ) {
        self.provision_disk_devices_for_root_ex(
            disk0s2_dev,
            disk0s2_lbas,
            disk1s1_dev,
            disk1s1_lbas,
            is_apfs_root,
            false,
        );
    }

    /// Extended root storage provisioner supporting dual-volume macOS Desktop APFS containers
    /// (`/dev/[r]disk4`, System `/dev/[r]disk4s1`, and writable sibling Data `/dev/[r]disk4s2`).
    pub fn provision_disk_devices_for_root_ex(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
        disk1s1_dev: Option<Arc<dyn BlockDevice>>,
        disk1s1_lbas: u64,
        is_apfs_root: bool,
        has_dual_apfs_data: bool,
    ) {
        let part0_lbas = if is_apfs_root && disk0s2_lbas > 0 {
            disk0s2_lbas
        } else {
            disk0s2_lbas.max(4_194_304)
        };
        let part0_type_guid = if is_apfs_root {
            GUID_APPLE_APFS
        } else {
            GUID_APPLE_HFS_PLUS
        };
        let (disk0_lbas, disk0_whole) = build_whole_gpt_backing(
            0,
            part0_lbas,
            part0_type_guid,
            if has_dual_apfs_data {
                "Macintosh HD"
            } else {
                "macOS Base System"
            },
            disk0s2_dev.clone(),
            true,
        );
        let disk0s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: 30,
            payload_dev: None,
            synthetic_magic: None,
        });
        let disk0s2_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part0_lbas,
            payload_dev: disk0s2_dev,
            synthetic_magic: if is_apfs_root { Some(*b"NXSB") } else { None },
        });

        let part1_lbas = if disk1s1_dev.is_some() {
            disk1s1_lbas.max(1024)
        } else {
            disk1s1_lbas.max(4_194_304)
        };
        let (disk1_lbas, disk1_whole) = build_whole_gpt_backing(
            1,
            part1_lbas,
            GUID_APPLE_APFS,
            "Macintosh HD - Data",
            disk1s1_dev.clone(),
            false,
        );
        let disk1s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part1_lbas,
            payload_dev: disk1s1_dev,
            synthetic_magic: Some(*b"NXSB"),
        });
        let apfs_4k_blocks = (part1_lbas / 8).max(1);
        let gpt_base = GPT_PAYLOAD_START_LBA * 512;
        let boot_container_writable = is_apfs_root && has_dual_apfs_data;

        let mut specs = Vec::with_capacity(10);
        specs.push(DiskNodeSpec { bsd: "disk0", unit: 0, minor: 0, writable: boot_container_writable, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: disk0_lbas, base_bytes: 0, backing: disk0_whole });
        specs.push(DiskNodeSpec { bsd: "disk0s1", unit: 0, minor: 1, writable: false, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: 30, base_bytes: 34 * 512, backing: disk0s1_back });
        specs.push(DiskNodeSpec { bsd: "disk0s2", unit: 0, minor: 2, writable: boot_container_writable, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: part0_lbas, base_bytes: gpt_base, backing: Arc::clone(&disk0s2_back) });
        specs.push(DiskNodeSpec { bsd: "disk1", unit: 1, minor: 16, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: disk1_lbas, base_bytes: 0, backing: disk1_whole });
        specs.push(DiskNodeSpec { bsd: "disk1s1", unit: 1, minor: 17, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: part1_lbas, base_bytes: gpt_base, backing: Arc::clone(&disk1s1_back) });
        specs.push(DiskNodeSpec { bsd: "disk3", unit: 3, minor: 48, writable: true, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: apfs_4k_blocks, base_bytes: 0, backing: Arc::clone(&disk1s1_back) });
        specs.push(DiskNodeSpec { bsd: "disk3s1", unit: 3, minor: 49, writable: true, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: apfs_4k_blocks, base_bytes: 0, backing: disk1s1_back });
        if is_apfs_root {
            let boot_apfs_4k_blocks = (part0_lbas / 8).max(1);
            specs.push(DiskNodeSpec { bsd: "disk4", unit: 4, minor: 64, writable: boot_container_writable, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: boot_apfs_4k_blocks, base_bytes: 0, backing: Arc::clone(&disk0s2_back) });
            specs.push(DiskNodeSpec { bsd: "disk4s1", unit: 4, minor: 65, writable: false, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: boot_apfs_4k_blocks, base_bytes: 0, backing: Arc::clone(&disk0s2_back) });
            if has_dual_apfs_data {
                specs.push(DiskNodeSpec { bsd: "disk4s2", unit: 4, minor: 66, writable: true, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: boot_apfs_4k_blocks, base_bytes: 0, backing: disk0s2_back });
            }
        }
        self.insert_disk_node_specs(&specs);
    }

    /// Stage M56 (`v10.1.0`): Provisions `/dev/[r]disk2` & `/dev/[r]disk2s1` backed by PCIe `virtio-blk-pci`.
    pub fn provision_virtio_blk_disk2_devices(
        &self,
        disk2s1_dev: Arc<dyn BlockDevice>,
        disk2s1_lbas: u64,
    ) {
        let part2_lbas = disk2s1_lbas.max(64);
        let (disk2_lbas, disk2_whole) = build_whole_gpt_backing(
            2,
            part2_lbas,
            GUID_MSFT_BASIC_DATA,
            "VirtIO Block Data",
            Some(Arc::clone(&disk2s1_dev)),
            false,
        );
        let disk2s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part2_lbas,
            payload_dev: Some(disk2s1_dev),
            synthetic_magic: None,
        });
        let specs = [
            DiskNodeSpec { bsd: "disk2", unit: 2, minor: 32, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: disk2_lbas, base_bytes: 0, backing: disk2_whole },
            DiskNodeSpec { bsd: "disk2s1", unit: 2, minor: 33, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: part2_lbas, base_bytes: GPT_PAYLOAD_START_LBA * 512, backing: disk2s1_back },
        ];
        self.insert_disk_node_specs(&specs);
    }

    fn insert_disk_node_specs(&self, specs: &[DiskNodeSpec<'_>]) {
        let mut g = self.files.write();
        for sp in specs {
            for is_raw in [false, true] {
                let path = if is_raw {
                    format!("/dev/r{}", sp.bsd)
                } else {
                    format!("/dev/{}", sp.bsd)
                };
                let dev = VirtualDiskDevice::new_node(
                    String::from(sp.bsd),
                    path.clone(),
                    sp.unit,
                    sp.minor,
                    is_raw,
                    sp.writable,
                    sp.is_virtual,
                    sp.block_size,
                    sp.block_count,
                    sp.base_bytes,
                    Arc::clone(&sp.backing),
                );
                g.insert(path, VfsEntry::DiskDevice(dev));
            }
        }
    }
}
