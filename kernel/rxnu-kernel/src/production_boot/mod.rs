#![forbid(unsafe_code)]

//! Production `PID 0 kernel_task -> PID 1 /sbin/launchd` Bootstrap Pipeline (`v9.2.0` M52).
//!
//! Completely isolated from `--features ktest`:
//! 1. Initializes PCIe ECAM, Intel VT-d IOMMU, dynamic `.rkext` SATA AHCI, Intel `e1000e` NIC (DHCPv4
//!    + hardware BSD socket pump), PCIe `VirtIO-GPU 2D` (`1af4:1050`, `cursorq` + double-buffered
//!    `IOSurface` swapchain), `VirtIO-Input` (`keyboard` + `tablet`), PCIe `VirtIO-RNG` (`1af4:1044`
//!    Hardware TRNG), GOP Framebuffer, `AMFI`, `AppleSystemPolicy` (`HOST_SYSPOLICYD_PORT = 29`),
//!    Seatbelt `Sandbox` MAC, `/dev/fsevents` + `EVFILT_VNODE`, 64-bit Commpage v14, and 4-Core SMP.
//! 2. Mounts official Apple `BaseSystem_15.2_24C101.dmg` HFS+ v4 root volume (`54,920` files, `12,466`
//!    folders) via `rxnu-hfsplus`, pre-warms core Darwin 24 `.dylib`s & `/usr/lib/dyld` via
//!    `SharedDylibAccelerator` + eager zero-`#PF` `mmap` PTE installation, and mounts Persistent
//!    Read-Write APFS `/System/Volumes/Data` (`/dev/disk1s1`) over SATA Port 1 via `rxnu-apfs` CoW!
//! 3. Spawns unmodified Apple `/sbin/launchd` as **`PID 1`** (`ppid = 0`, `uid = 0`) to manage system
//!    startup and interactive/scripted POSIX shells (`/bin/bash`, `/bin/sh`, `/bin/dash`, `/bin/launchctl`).


mod launchd_init;
pub(crate) use self::launchd_init::boot_production_system;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use bus_pcie::{PciBus, PciRkextKernelApi};
use drv_intel_e1000e::{E1000eController, E1000eDriver};
use rio_kit::{dispatch_sync_checked, BusManager, IoRegistry, MethodArgs};
use rxnu_apfs::{
    ApfsVolume, NativeApfsContainer, NativeApfsVolume, APFS_VOL_ROLE_DATA,
    MIN_NATIVE_APFS_BLOCKS, SECTORS_PER_APFS_BLOCK,
};
use rxnu_bsd::vfs::{register_hw_net_pump_hook, RamFs};
use rxnu_hal::iommu::{probe_acpi_dmar, IntelVtdEngine};
use rxnu_hal::kmod::default_kernel_symbol_allowlist;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::{kprintln, HalContext};
use rxnu_net::{
    build_dhcp_discover_frame, build_dhcp_request_frame, build_ethernet_arp_request,
    parse_dhcp_packet, parse_ethernet_frame, DhcpLease, NetStack, ParsedEthEvent, DHCP_MSG_ACK,
    DHCP_MSG_OFFER, IPPROTO_UDP,
};
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_rkext_loader::{load_rkext_elf, LoadedRkextModule};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE};

static PROD_E1000E_PUMP: IrqSpinLock<Option<(Arc<E1000eController>, Arc<NetStack>, u64)>> =
    IrqSpinLock::new(None);
static LAST_VBL_PUMP_NS: AtomicU64 = AtomicU64::new(0);
static LAST_NET_PUMP_NS: AtomicU64 = AtomicU64::new(0);

fn prod_hw_e1000e_socket_pump() {
    let now_ns = monotonic_ns();
    let prev_vbl = LAST_VBL_PUMP_NS.load(Ordering::Relaxed);
    if now_ns >= prev_vbl.saturating_add(16_666_667)
        && LAST_VBL_PUMP_NS
            .compare_exchange(prev_vbl, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let _ = drv_iographics::tick_all_framebuffers_vblank(now_ns);
    }
    let prev_net = LAST_NET_PUMP_NS.load(Ordering::Relaxed);
    if now_ns < prev_net.saturating_add(250_000)
        || LAST_NET_PUMP_NS
            .compare_exchange(prev_net, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let Some((nic, stack, last_rto_us)) = PROD_E1000E_PUMP.lock().clone() else {
        return;
    };
    let now_us = now_ns / 1_000;
    stack.sync_clock_us(now_us);
    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
    for _ in 0..32 {
        let Some(rx) = nic.poll_receive_frame() else {
            break;
        };
        let _ = stack.ingest_ethernet_frame(&rx);
    }
    if now_us >= last_rto_us.saturating_add(25_000) {
        let _ = stack.poll_retransmit_timers(now_us);
        if let Some(ref mut slot) = *PROD_E1000E_PUMP.lock() {
            slot.2 = now_us;
        }
    }
    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
}

pub(crate) struct ProdSataBlockDevice {
    pub(crate) uc: Arc<dyn rio_kit::UserClient>,
    pub(crate) port_idx: u64,
    pub(crate) total_sectors: u64,
    pub(crate) dma_reads: AtomicU64,
}

impl BlockDevice for ProdSataBlockDevice {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if dst.is_empty() || (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let mut offset = 0usize;
        while offset < dst.len() {
            let chunk = (dst.len() - offset).min(65_536);
            let cur_lba = lba + ((offset / SECTOR_SIZE) as u64);
            let mut sc_out = Vec::new();
            let mut st_out = Vec::new();
            let in_sc = [self.port_idx, cur_lba, chunk as u64];
            let mut args = MethodArgs {
                scalars_in: &in_sc,
                struct_in: &[],
                scalars_out: &mut sc_out,
                struct_out: &mut st_out,
            };
            dispatch_sync_checked(self.uc.as_ref(), 4, &mut args)
                .map_err(|_| StorageError::IoError)?;
            if st_out.len() != chunk {
                return Err(StorageError::IoError);
            }
            dst[offset..offset + chunk].copy_from_slice(&st_out);
            self.dma_reads.fetch_add(1, Ordering::Relaxed);
            offset += chunk;
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if src.is_empty() || (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let mut offset = 0usize;
        while offset < src.len() {
            let chunk = (src.len() - offset).min(65_536);
            let cur_lba = lba + ((offset / SECTOR_SIZE) as u64);
            let mut sc_out = Vec::new();
            let mut st_out = Vec::new();
            let in_sc = [self.port_idx, cur_lba];
            let mut args = MethodArgs {
                scalars_in: &in_sc,
                struct_in: &src[offset..offset + chunk],
                scalars_out: &mut sc_out,
                struct_out: &mut st_out,
            };
            dispatch_sync_checked(self.uc.as_ref(), 5, &mut args)
                .map_err(|_| StorageError::IoError)?;
            offset += chunk;
        }
        Ok(())
    }
}

fn load_boot_ahci_rkext(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    pci_mgr: &Arc<BusManager<PciBus>>,
) -> Option<LoadedRkextModule> {
    let rkext_bytes = ctx.boot_archive_bytes()?;
    let allowlist = default_kernel_symbol_allowlist();
    let loaded = load_rkext_elf(rkext_bytes, &allowlist).ok()?;
    let kapi = PciRkextKernelApi {
        registry: Arc::clone(registry),
        pci_manager: Arc::clone(pci_mgr),
        register_pci_driver: crate::kernel_register_pci_driver,
    };
    loaded.run_init(&kapi).ok()?;
    Some(loaded)
}

fn init_vtd_and_e1000e(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    pci_mgr: &Arc<BusManager<PciBus>>,
    vfs: &Arc<RamFs>,
) -> Option<Arc<IntelVtdEngine>> {
    let rsdp = ctx.boot_info().platform.acpi_rsdp_phys;
    let vtd = if let Some(drhd) = probe_acpi_dmar(rsdp).and_then(|d| d.drhd_units.into_iter().next()) {
        match IntelVtdEngine::init_from_drhd(drhd.register_base_phys) {
            Ok(hw) => Arc::new(hw),
            Err(_) => Arc::new(IntelVtdEngine::init_passthrough().ok()?),
        }
    } else {
        Arc::new(IntelVtdEngine::init_passthrough().ok()?)
    };

    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    if let Some(ahci_ent) = registry.find_matching_services(&mm.into_os_value()).next() {
        let props = ahci_ent.snapshot_properties();
        if let Ok(dom) = vtd.create_domain(6) {
            for key in ["CommandListIOVA", "SharedTelemetryPhys"] {
                if let Some(OsValue::Number { value, .. }) = props.get(key) {
                    let pa = *value & !0xFFFu64;
                    let _ = dom.map_iova_4k(pa, pa, true, true);
                }
            }
            if let Some(OsValue::Array(arr)) = props.get("DataPagesIOVA") {
                for item in arr {
                    if let OsValue::Number { value, .. } = item {
                        let pa = *value & !0xFFFu64;
                        let _ = dom.map_iova_4k(pa, pa, true, true);
                    }
                }
            }
            let _ = vtd.attach_pci_device(0, 0x1f, 2, &dom);
        }
    }
    let _ = vtd.enable_translation();

    let e1000_drv = E1000eDriver::new(Arc::clone(&vtd));
    if pci_mgr.register_driver(e1000_drv.clone()) == 0 {
        return Some(vtd);
    }
    let Some(e1000) = e1000_drv.controller() else {
        return Some(vtd);
    };
    let mac = e1000.mac_address();
    let xid: u32 = 0x5258_5636;
    let _ = e1000.transmit_ethernet_frame(&build_dhcp_discover_frame(mac, xid));
    let mut offer_opt = None;
    for _ in 0..400_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::Ipv4Packet {
                proto: IPPROTO_UDP,
                l4_payload,
                ..
            }) = parse_ethernet_frame(&rx)
            {
                if let Ok((DHCP_MSG_OFFER, lease)) = parse_dhcp_packet(&l4_payload, xid) {
                    offer_opt = Some(lease);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let Some(offer) = offer_opt else {
        return Some(vtd);
    };
    let _ = e1000.transmit_ethernet_frame(&build_dhcp_request_frame(
        mac,
        xid,
        offer.yiaddr,
        offer.server_ip,
    ));
    let mut ack_opt = None;
    for _ in 0..400_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::Ipv4Packet {
                proto: IPPROTO_UDP,
                l4_payload,
                ..
            }) = parse_ethernet_frame(&rx)
            {
                if let Ok((DHCP_MSG_ACK, lease)) = parse_dhcp_packet(&l4_payload, xid) {
                    ack_opt = Some(lease);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let Some(lease) = ack_opt else {
        return Some(vtd);
    };
    let _ = e1000.transmit_ethernet_frame(&build_ethernet_arp_request(
        mac,
        lease.yiaddr,
        lease.router_ip,
    ));
    let mut gw_mac = [0xFFu8; 6];
    for _ in 0..300_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::ArpReply {
                sender_mac,
                sender_ip,
            }) = parse_ethernet_frame(&rx)
            {
                if sender_ip == lease.router_ip {
                    gw_mac = sender_mac;
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let now_us = monotonic_ns() / 1_000;
    vfs.net_stack.set_local_mac(mac);
    vfs.net_stack.configure_dhcp_lease(&DhcpLease {
        yiaddr: lease.yiaddr,
        server_ip: lease.router_ip,
        subnet_mask: [255, 255, 255, 0],
        router_ip: lease.router_ip,
        dns_ip: [lease.router_ip[0], lease.router_ip[1], lease.router_ip[2], 3],
        lease_secs: 86_400,
    });
    vfs.net_stack.insert_arp_entry(lease.router_ip, gw_mac);
    vfs.net_stack.insert_arp_entry(
        [lease.router_ip[0], lease.router_ip[1], lease.router_ip[2], 3],
        gw_mac,
    );
    vfs.net_stack.sync_clock_us(now_us);
    *PROD_E1000E_PUMP.lock() = Some((e1000, Arc::clone(&vfs.net_stack), now_us));
    register_hw_net_pump_hook(Some(prod_hw_e1000e_socket_pump));
    kprintln!(
        "[pid 0: kernel_task] Intel e1000e en0 DHCPv4 online: {}.{}.{}.{} (gw {}.{}.{}.{})",
        lease.yiaddr[0],
        lease.yiaddr[1],
        lease.yiaddr[2],
        lease.yiaddr[3],
        lease.router_ip[0],
        lease.router_ip[1],
        lease.router_ip[2],
        lease.router_ip[3]
    );
    Some(vtd)
}

static PROD_GOP_VT0: IrqSpinLock<Option<drv_gop_fb::Vt100FramebufferConsole>> =
    IrqSpinLock::new(None);

fn prod_vt0_write_sink(bytes: &[u8]) {
    if let Some(ref mut vt) = *PROD_GOP_VT0.lock() {
        vt.write_bytes(bytes);
    }
}

fn init_gop_vt0_console_sink(fb_info: rxnu_hal::boot_proto::FramebufferInfo) {
    if let Ok(mut vt) = drv_gop_fb::Vt100FramebufferConsole::open_on_framebuffer(fb_info) {
        vt.write_bytes(b"\x1b[1;36m[RXNU /dev/ttyv0]\x1b[0m Physical GOP 1280x800 VT100 Console Ready.\r\n");
        *PROD_GOP_VT0.lock() = Some(vt);
        rxnu_bsd::vfs::tty_sshd::register_vt_console_output_hook(Some(prod_vt0_write_sink));
    }
}

fn clear_gop_framebuffer_black(fb_info: rxnu_hal::boot_proto::FramebufferInfo) {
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

enum ProbedRwApfsData {
    Native(NativeApfsVolume, Arc<dyn BlockDevice>, u64),
    Legacy(ApfsVolume, Arc<dyn BlockDevice>, u64),
}

impl ProbedRwApfsData {
    fn dev_and_lbas(&self) -> (Arc<dyn BlockDevice>, u64) {
        match self {
            Self::Native(_, d, l) | Self::Legacy(_, d, l) => (Arc::clone(d), *l),
        }
    }
}

fn probe_sata_rw_apfs_data_volume(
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
