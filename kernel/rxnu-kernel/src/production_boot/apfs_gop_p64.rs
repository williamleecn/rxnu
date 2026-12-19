#![forbid(unsafe_code)]

//! Production GOP Framebuffer VT100 Console Sink & Read-Write SATA APFS Data Volume Probe.

use super::*;

pub(super) static PROD_GOP_VT0: IrqSpinLock<Option<drv_gop_fb::Vt100FramebufferConsole>> =
    IrqSpinLock::new(None);

fn prod_vt0_write_sink(bytes: &[u8]) {
    if let Some(ref mut vt) = *PROD_GOP_VT0.lock() {
        vt.write_bytes(bytes);
    }
}

pub(super) fn init_gop_vt0_console_sink(fb_info: rxnu_hal::boot_proto::FramebufferInfo) {
    if let Ok(mut vt) = drv_gop_fb::Vt100FramebufferConsole::open_on_framebuffer(fb_info) {
        vt.write_bytes(b"\x1b[1;36m[RXNU /dev/ttyv0]\x1b[0m Physical GOP 1280x800 VT100 Console Ready.\r\n");
        *PROD_GOP_VT0.lock() = Some(vt);
        rxnu_bsd::vfs::tty_sshd::register_vt_console_output_hook(Some(prod_vt0_write_sink));
    }
}

pub(super) fn clear_gop_framebuffer_black(fb_info: rxnu_hal::boot_proto::FramebufferInfo) {
    if !fb_info.is_present() {
        return;
    }
    let map_sz = (fb_info.size_bytes as usize).max(rxnu_hal::mm::PAGE_SIZE);
    let io_res = rxnu_hal::io::IoMem::map_framebuffer_wb(fb_info.phys_addr, map_sz)
        .or_else(|_| rxnu_hal::io::IoMem::map_mmio(fb_info.phys_addr, map_sz));
    if let Ok(io) = io_res {
        let limit8 = io.len() & !7usize;
        let mut off = 0usize;
        while off < limit8 {
            let _ = io.write_u64(off, 0);
            off += 8;
        }
        let limit4 = io.len() & !3usize;
        while off < limit4 {
            let _ = io.write_u32(off, 0);
            off += 4;
        }
    }
}

pub(super) enum ProbedRwApfsData {
    Native(NativeApfsVolume, Arc<dyn BlockDevice>, u64),
    Legacy(ApfsVolume, Arc<dyn BlockDevice>, u64),
}

impl ProbedRwApfsData {
    pub(super) fn dev_and_lbas(&self) -> (Arc<dyn BlockDevice>, u64) {
        match self {
            Self::Native(_, d, l) | Self::Legacy(_, d, l) => (Arc::clone(d), *l),
        }
    }
}

pub(super) fn probe_sata_rw_apfs_data_volume(
    uc: &Arc<dyn rio_kit::UserClient>,
    hfs_port_idx: Option<u64>,
) -> Option<ProbedRwApfsData> {
    for port_idx in [1u64, 2, 0] {
        if Some(port_idx) == hfs_port_idx {
            continue;
        }
        let raw_disk: Arc<dyn BlockDevice> = Arc::new(ProdSataBlockDevice {
            uc: Arc::clone(uc),
            port_idx,
            total_sectors: 8_388_608,
            dma_reads: AtomicU64::new(0),
        });
        let mut sec0 = [0u8; SECTOR_SIZE];
        if raw_disk.read_sectors(0, &mut sec0).is_err() {
            continue;
        }
        let Ok(gpt) = parse_gpt_from_device(raw_disk.as_ref()) else {
            continue;
        };
        let Some(p) = gpt
            .partitions
            .iter()
            .find(|pt| pt.is_apple_apfs())
            .or_else(|| gpt.partitions.first())
        else {
            continue;
        };
        let Ok(part) = PartitionSlice::new(Arc::clone(&raw_disk), p.first_lba, p.last_lba) else {
            continue;
        };
        let part_lbas = part.total_sectors();
        let part_blocks = part_lbas / SECTORS_PER_APFS_BLOCK;
        let part_dev: Arc<dyn BlockDevice> = part;

        if NativeApfsContainer::probe(&part_dev, 0) {
            if let Ok(vol) = NativeApfsVolume::open(Arc::clone(&part_dev), 0, 0) {
                kprintln!(
                    "[pid 0: kernel_task] Mounted Persistent Read-Write Native Apple APFS Data '/System/Volumes/Data' on SATA port {} (disk1s1, xid={}, role=0x{:x}, free={}/{})",
                    port_idx,
                    vol.xid(),
                    vol.volume_role(),
                    vol.free_blocks(),
                    vol.total_blocks()
                );
                return Some(ProbedRwApfsData::Native(vol, part_dev, part_lbas));
            }
        }
        if let Ok(vol) = ApfsVolume::mount_from_block_device(part_dev.as_ref()) {
            kprintln!(
                "[pid 0: kernel_task] Mounted Persistent Read-Write APFS Data '/System/Volumes/Data' on SATA port {} (disk1s1, xid={}, role=0x{:x})",
                port_idx,
                vol.transaction_xid(),
                vol.volume_role()
            );
            return Some(ProbedRwApfsData::Legacy(vol, part_dev, part_lbas));
        }
        if part_blocks >= MIN_NATIVE_APFS_BLOCKS {
            if let Ok(vol) = NativeApfsVolume::format_on_device(
                Arc::clone(&part_dev),
                0,
                part_blocks,
                "Macintosh HD - Data",
                APFS_VOL_ROLE_DATA,
                false,
            ) {
                kprintln!(
                    "[pid 0: kernel_task] Formatted & Mounted Fresh Native Apple APFS Data '/System/Volumes/Data' on SATA port {} (disk1s1, {} blocks, xid={}, role=0x{:x})",
                    port_idx,
                    vol.total_blocks(),
                    vol.xid(),
                    vol.volume_role()
                );
                return Some(ProbedRwApfsData::Native(vol, part_dev, part_lbas));
            }
        } else if let Ok(vol) = ApfsVolume::format_on_block_device(
            part_dev.as_ref(),
            "Macintosh HD - Data",
            APFS_VOL_ROLE_DATA,
        ) {
            kprintln!(
                "[pid 0: kernel_task] Formatted & Mounted Fresh Read-Write APFS Data '/System/Volumes/Data' on SATA port {} (disk1s1, {} blocks, xid={}, role=0x{:x})",
                port_idx,
                vol.total_blocks(),
                vol.transaction_xid(),
                vol.volume_role()
            );
            return Some(ProbedRwApfsData::Legacy(vol, part_dev, part_lbas));
        }
    }
    None
}
