#![forbid(unsafe_code)]

//! Production GOP Framebuffer VT100 Console Sink & Read-Write SATA APFS Data Volume Probe.

use super::*;

pub(super) static HAS_PROD_GOP_VT0: AtomicBool = AtomicBool::new(false);
pub(super) static PROD_GOP_VT0: IrqRwLock<Option<drv_gop_fb::Vt100FramebufferConsole>> =
    IrqRwLock::new(None);

fn prod_vt0_write_sink(bytes: &[u8]) {
    if !HAS_PROD_GOP_VT0.load(Ordering::Acquire) {
        return;
    }
    if let Some(ref mut vt) = *PROD_GOP_VT0.write() {
        vt.write_bytes(bytes);
    }
}

pub(super) fn init_gop_vt0_console_sink(fb_info: rxnu_hal::boot_proto::FramebufferInfo) {
    if let Ok(mut vt) = drv_gop_fb::Vt100FramebufferConsole::open_on_framebuffer(fb_info) {
        vt.write_bytes(b"\x1b[1;36m[RXNU /dev/ttyv0]\x1b[0m Physical GOP 1280x800 VT100 Console Ready.\r\n");
        {
            let mut g = PROD_GOP_VT0.write();
            *g = Some(vt);
            HAS_PROD_GOP_VT0.store(true, Ordering::Release);
        }
        rxnu_bsd::vfs::tty_sshd::register_vt_console_output_hook(Some(prod_vt0_write_sink));
    }
}

fn draw_boot_splash_on_io(
    io: &rxnu_hal::io::IoMem,
    fb_info: rxnu_hal::boot_proto::FramebufferInfo,
    progress_pct: u8,
    clear_screen: bool,
) {
    if clear_screen {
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
    let stride_px = fb_info.pixels_per_scanline.max(fb_info.width) as usize;
    let mut put = |x: usize, y: usize, px: u32| {
        let byte_off = (y * stride_px + x) * 4;
        let _ = io.write_u32(byte_off, px);
    };
    rxnu_hal::boot_proto::draw_boot_logo(&fb_info, &mut put);
    rxnu_hal::boot_proto::draw_boot_progress_bar(&fb_info, progress_pct, &mut put);
}

/// Clears UEFI GOP VRAM (when `clear_screen == true`) and draws/updates the centered anti-aliased
/// boot logo and rounded progress bar (`progress_pct` in `0..=100`), reusing the already-mapped
/// Write-Back `GopFramebufferBackend` aperture when available to avoid redundant MMIO remaps.
pub(super) fn render_gop_boot_splash(
    gop_backend: Option<&drv_gop_fb::GopFramebufferBackend>,
    fb_info: rxnu_hal::boot_proto::FramebufferInfo,
    progress_pct: u8,
    clear_screen: bool,
) {
    if gop_backend.is_none() && crate::gpu_hid_boot::update_primary_virtio_boot_splash(progress_pct)
    {
        return;
    }
    if !fb_info.is_present() {
        return;
    }
    if let Some(backend) = gop_backend {
        if backend
            .with_live_vram(|io, live_fb, _| {
                draw_boot_splash_on_io(io, live_fb, progress_pct, clear_screen);
            })
            .is_some()
        {
            return;
        }
    }
    let map_sz = (fb_info.size_bytes as usize).max(rxnu_hal::mm::PAGE_SIZE);
    let io_res = rxnu_hal::io::IoMem::map_framebuffer_wb(fb_info.phys_addr, map_sz)
        .or_else(|_| rxnu_hal::io::IoMem::map_mmio(fb_info.phys_addr, map_sz));
    if let Ok(io) = io_res {
        draw_boot_splash_on_io(&io, fb_info, progress_pct, clear_screen);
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
            total_sectors: PROD_SATA_DEFAULT_MAX_SECTORS,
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
