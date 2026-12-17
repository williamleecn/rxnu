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

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use bus_pcie::{enumerate_pcie_ecam, PciBus, PciRkextKernelApi};
use drv_intel_e1000e::{E1000eController, E1000eDriver};
use rio_kit::{
    dispatch_sync_checked, BusManager, IoRegistry, MethodArgs, TaskCredentials, UserClientKObject,
};
use rxnu_apfs::{
    ApfsVolume, NativeApfsContainer, NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM,
    MIN_NATIVE_APFS_BLOCKS, SECTORS_PER_APFS_BLOCK,
};
use rxnu_bsd::commpage::{update_global_commpage_cpus, MappedCommpage};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::run_interactive_preemptive_process;
use rxnu_bsd::syscall::XnuSyscallRouter;
use rxnu_bsd::user_images::populate_standard_system_ramfs;
use rxnu_bsd::vfs::{register_hw_net_pump_hook, RamFs};
use rxnu_hal::apic::{init_bsp_lapic_and_smp, online_cpu_count};
use rxnu_hal::console::{halt_or_qemu_exit, QemuExitCode};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::iommu::{probe_acpi_dmar, IntelVtdEngine};
use rxnu_hal::kmod::default_kernel_symbol_allowlist;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_hal::{kprintln, HalContext};
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_mach::KernelObject;
use rxnu_mig_iokit::IokitMigServer;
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

pub(crate) fn boot_production_system(ctx: &HalContext) -> ! {
    kprintln!("[pid 0: kernel_task] RXNU v40.0.0 (M205 205-Milestone Quadragesimal 40th-Major-Release GA, 41 VT-d Domains, 455/455 XNU BSD Syscalls) -- Initializing hardware & Mach/BSD Framekernel...");
    rxnu_bsd::sched::qos_clutch::ensure_mig_thread_policy_hooks_installed();

    let registry = IoRegistry::new();
    let pci_mgr = BusManager::new(PciBus, &registry);
    let plat = ctx.boot_info().platform;
    let pcie_funcs = enumerate_pcie_ecam(
        plat.pcie_ecam_phys,
        plat.pcie_ecam_start_bus,
        plat.pcie_ecam_end_bus,
        &pci_mgr,
    )
    .unwrap_or(0);
    let _ahci_rkext = load_boot_ahci_rkext(ctx, &registry, &pci_mgr);
    let _amfi_node = rxnu_bsd::amfi::register_amfi_service(&registry);
    let _syspolicy_node = rxnu_bsd::sandbox::register_syspolicy_service(&registry);
    let _nvram_node = rxnu_bsd::nvram::register_iodtnvram_service(&registry, ctx.apple_device_tree_bytes());
    let boot_args = rxnu_bsd::nvram::get_kernel_nvram_string("boot-args").unwrap_or_default();
    if boot_args.contains("cs_enforcement_disable=1")
        || boot_args.contains("rxnu_no_cs_verify=1")
        || boot_args.contains("amfi_get_out_of_my_way=1")
    {
        rxnu_bsd::codesign::set_cs_crypto_verify_disabled(true);
    }
    if rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
        kprintln!(
            "[pid 0: kernel_task] Fast-dev switch active: cryptographic code-signature SHA-256 verification disabled (entitlements preserved)"
        );
    }
    let prefer_virtio_gpu_primary = cfg!(feature = "virtio-gpu-primary")
        || boot_args.contains("rxnu_gpu=virtio");
    let effective_gop_fb = if prefer_virtio_gpu_primary {
        rxnu_hal::boot_proto::FramebufferInfo::NONE
    } else {
        ctx.boot_info().framebuffer
    };
    let gfx_core = crate::intel_gpu_boot::init_iographics_core_and_gop(
        &registry,
        effective_gop_fb,
    );
    crate::intel_gpu_boot::init_experimental_intel_gpu_subsystem(
        &registry,
        &pci_mgr,
        &gfx_core.wrangler,
    );
    let (_shared_iosurf_reg, _iosurf_root, _iocore_surf_root) =
        drv_iographics::iosurface_shared_backing::register_shared_iosurface_roots(&registry);
    let iosurface_svc = drv_virtio_gpu::IoSurfaceRootService::new();

    let _commpage = MappedCommpage::install_global(
        ctx.boot_info().total_usable_ram_bytes(),
        1,
        0x0000_0009,
    )
    .expect("install global 64-bit Commpage v14");

    if init_bsp_lapic_and_smp(plat.acpi_rsdp_phys).is_ok() {
        let cpus = online_cpu_count();
        update_global_commpage_cpus(cpus as u8);
        kprintln!(
            "[pid 0: kernel_task] PCIe functions={}, SMP online={} CPU core(s)",
            pcie_funcs,
            cpus
        );
    }

    let mig_server = IokitMigServer::new(
        Arc::clone(&registry),
        Arc::new(KernelExecutor::new()),
    );
    let root_vfs = RamFs::new(true);
    root_vfs
        .default_hid
        .attach_hid_system(Arc::clone(&gfx_core.hid_system));
    let vtd_guard = init_vtd_and_e1000e(ctx, &registry, &pci_mgr, &root_vfs);
    if let Some(ref vtd) = vtd_guard {
        crate::gpu_hid_boot::init_virtio_gpu_and_hid_subsystem(
            vtd,
            &registry,
            &pci_mgr,
            &root_vfs,
            &iosurface_svc,
            &gfx_core,
        );
        if drv_iographics::active_framebuffer_count() == 0
            && ctx.boot_info().framebuffer.is_present()
        {
            let fb_info = ctx.boot_info().framebuffer;
            if drv_gop_fb::register_gop_iographics_framebuffer(
                &registry,
                fb_info,
                Some(&gfx_core.wrangler),
            )
            .is_ok()
            {
                root_vfs
                    .default_hid
                    .configure_screen_bounds(fb_info.width, fb_info.height);
                gfx_core.hid_system.set_cursor_bounds(drv_iographics::IoGBounds {
                    minx: 0,
                    maxx: fb_info.width.min(i16::MAX as u32) as i16,
                    miny: 0,
                    maxy: fb_info.height.min(i16::MAX as u32) as i16,
                });
                kprintln!(
                    "[pid 0: kernel_task] VirtIO-GPU absent; fell back to UEFI GOP AppleGOPFramebuffer@0 {}x{}",
                    fb_info.width,
                    fb_info.height
                );
            }
        }
        crate::audio_boot::init_intel_hda_audio_subsystem(vtd, &registry, &pci_mgr);
        crate::vblk_boot::init_virtio_blk_storage_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::vnet_boot::init_virtio_net_subsystem(vtd, &registry, &pci_mgr);
        crate::vsock_boot::init_virtio_vsock_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::vcon_boot::init_virtio_console_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::vballoon_boot::init_virtio_balloon_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::vscsi_boot::init_virtio_scsi_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::vcrypto_boot::init_virtio_crypto_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::wdog_boot::init_hw_watchdog_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::pvpanic_boot::init_pvpanic_pci_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::ivshmem_boot::init_ivshmem_pci_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::sdhci_boot::init_sdhci_pci_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::edu_boot::init_pci_edu_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::ohci_boot::init_pci_ohci_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::ehci_boot::init_pci_ehci_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::vmxnet3_boot::init_pci_vmxnet3_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::rtl8139_boot::init_pci_rtl8139_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::tulip_boot::init_pci_tulip_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::ehci2_boot::init_pci_ehci2_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::megasas_boot::init_pci_megasas_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::lsi53c895a_boot::init_pci_lsi53c895a_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::rocker_boot::init_pci_rocker_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::pvscsi_boot::init_pci_pvscsi_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::cxl_type3_boot::init_pci_cxl_type3_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::virtio_mem_boot::init_pci_virtio_mem_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::virtio_pmem_boot::init_pci_virtio_pmem_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::i82559c_boot::init_pci_i82559c_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::mptsas_boot::init_pci_mptsas_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::e1000_82545em_boot::init_pci_e1000_82545em_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        crate::virtio_9p_boot::init_pci_virtio_9p_subsystem(vtd, &registry, &pci_mgr, &root_vfs);
        let _ = root_vfs.phase25.darwin24_parity.calibrate_continuous_time_raw(0, rxnu_hal::time::monotonic_ns());
    }

    let mut mounted_root = false;
    let mut root_port_idx: Option<u64> = None;
    let mut mounted_root_outer_disk: Option<Arc<dyn BlockDevice>> = None;
    let mut mounted_root_part: Option<(Arc<dyn BlockDevice>, u64)> = None;
    let mut rw_apfs_data_probe: Option<ProbedRwApfsData> = None;
    let mut ahci_test_tools_uc: Option<Arc<dyn rio_kit::UserClient>> = None;
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    if let Some(ahci_entry) = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
    {
        if let Ok(conn_port) = ahci_entry.open_user_client(&TaskCredentials::KERNEL_SELF, 0, None) {
            if let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() {
                let uc = Arc::clone(
                    k_uc.as_any()
                        .downcast_ref::<UserClientKObject>()
                        .unwrap()
                        .client(),
                );
                for port_idx in [3u64, 1, 2] {
                    let disk: Arc<dyn BlockDevice> = Arc::new(ProdSataBlockDevice {
                        uc: Arc::clone(&uc),
                        port_idx,
                        total_sectors: 8_388_608,
                        dma_reads: AtomicU64::new(0),
                    });
                    if let Ok(hfs_vol) = HfsPlusVolume::mount_auto(Arc::clone(&disk)) {
                        if let Ok((files, folders)) = root_vfs.mount_hfsplus_root(hfs_vol) {
                            kprintln!(
                                "[pid 0: kernel_task] Mounted Apple HFS+ v4 root '/' on SATA port {} ({} files, {} folders)",
                                port_idx,
                                files,
                                folders
                            );
                            let part_slice_and_lbas = parse_gpt_from_device(disk.as_ref())
                                .ok()
                                .and_then(|gpt| {
                                    let p = gpt.partitions.iter().find(|pt| pt.is_apple_hfsplus())?;
                                    let slice = PartitionSlice::new(Arc::clone(&disk), p.first_lba, p.last_lba).ok()?;
                                    let lbas = slice.total_sectors();
                                    Some((slice as Arc<dyn BlockDevice>, lbas))
                                })
                                .unwrap_or_else(|| (Arc::clone(&disk), 4_194_304));
                            mounted_root = true;
                            root_port_idx = Some(port_idx);
                            mounted_root_outer_disk = Some(Arc::clone(&disk));
                            mounted_root_part = Some(part_slice_and_lbas);
                            break;
                        }
                    }
                    if let Ok(gpt) = parse_gpt_from_device(disk.as_ref()) {
                        let apfs_p = gpt
                            .partitions
                            .iter()
                            .find(|pt| pt.is_apple_apfs())
                            .or_else(|| gpt.partitions.first());
                        if let Some(p0) = apfs_p {
                            if let Ok(part) =
                                PartitionSlice::new(Arc::clone(&disk), p0.first_lba, p0.last_lba)
                            {
                                let part_lbas = part.total_sectors();
                                let part_dev: Arc<dyn BlockDevice> = part;
                                if NativeApfsContainer::probe(&part_dev, 0) {
                                    if let Ok(mut nvol) =
                                        NativeApfsContainer::open(Arc::clone(&part_dev), 0)
                                            .and_then(|c| {
                                                c.open_volume_by_role_or_first(APFS_VOL_ROLE_SYSTEM)
                                            })
                                    {
                                        let is_boot_root = nvol.volume_role()
                                            == APFS_VOL_ROLE_SYSTEM
                                            || nvol.lookup_path("/sbin/launchd", true).is_ok();
                                        if is_boot_root {
                                            let xid = nvol.xid();
                                            let role = nvol.volume_role();
                                            let vname =
                                                alloc::string::String::from(nvol.volume_name());
                                            if let Ok((files, folders)) = root_vfs
                                                .mount_native_apfs_root(Arc::new(
                                                    IrqSpinLock::new(nvol),
                                                ))
                                            {
                                                kprintln!(
                                                    "[pid 0: kernel_task] Mounted Native Apple APFS root '/' ('{}', role=0x{:x}, xid={}) on SATA port {} ({} files, {} folders, lazy zero-preload)",
                                                    vname,
                                                    role,
                                                    xid,
                                                    port_idx,
                                                    files,
                                                    folders
                                                );
                                                mounted_root = true;
                                                root_port_idx = Some(port_idx);
                                                mounted_root_outer_disk = Some(Arc::clone(&disk));
                                                mounted_root_part = Some((part_dev, part_lbas));
                                                break;
                                            }
                                        } else {
                                            let _ = root_vfs.mount_native_apfs_streaming_volume(
                                                Arc::new(IrqSpinLock::new(nvol)),
                                                true,
                                            );
                                        }
                                    }
                                } else if let Ok(vol) =
                                    ApfsVolume::mount_from_block_device(part_dev.as_ref())
                                {
                                    let _ = root_vfs.mount_apfs_volume(&vol, true);
                                }
                            }
                        }
                    }
                }
                ahci_test_tools_uc = Some(Arc::clone(&uc));
                if mounted_root {
                    rw_apfs_data_probe = probe_sata_rw_apfs_data_volume(&uc, root_port_idx);
                }
            }
        }
    }

    if mounted_root {
        rxnu_mach::vm::set_global_eager_mmap_cached_prefault(true);
        root_vfs.enable_data_volume_firmlinks();
        let (data_dev_for_nodes, data_lbas) = match rw_apfs_data_probe.as_ref() {
            Some(p) => {
                let (d, l) = p.dev_and_lbas();
                (Some(d), l)
            }
            None => (None, 4_194_304),
        };
        let is_apfs_root = root_vfs.mounted_apfs_root().is_some();
        let (root_part_dev_opt, root_part_lbas) = match mounted_root_part.take() {
            Some((d, l)) => (Some(d), l),
            None => (None, 4_194_304),
        };
        rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy_for_root(
            &registry,
            root_part_lbas * 512,
            data_lbas * 512,
            is_apfs_root,
        );
        let root_disk_for_overlay = mounted_root_outer_disk.take();
        root_vfs.provision_disk_devices_for_root(
            root_part_dev_opt,
            root_part_lbas,
            data_dev_for_nodes,
            data_lbas,
            is_apfs_root,
        );

        if crate::devtools_gui_boot::bootstrap_external_disks_and_launchd(
            &root_vfs,
            root_disk_for_overlay,
            ahci_test_tools_uc.take(),
        ) {
            *PROD_GOP_VT0.lock() = None;
            clear_gop_framebuffer_black(ctx.boot_info().framebuffer);
        } else {
            init_gop_vt0_console_sink(ctx.boot_info().framebuffer);
        }
        let prewarmed = rxnu_bsd::dylib_cache::prewarm_core_system_dylibs(&root_vfs, true);
        let (pc_pages, _, _) = rxnu_mach::vm::global_page_cache_stats();
        kprintln!(
            "[pid 0: kernel_task] SharedDylibAccelerator pre-warmed {} core Darwin dylibs ({} shared 4KiB pages resident)",
            prewarmed,
            pc_pages
        );
        if !rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
            crate::staged_tools_boot::prewarm_amfi_core_and_staged_binaries(&root_vfs);
            let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_copy(
                &root_vfs,
                "/bin/ls",
                "/usr/local/bin/ls_amfi_signed",
                "com.apple.ls",
            );
        }
        let mut ssh_seed = [0u8; 32];
        rxnu_hal::csprng::fill_csprng_bytes(&mut ssh_seed);
        root_vfs.provision_ephemeral_ssh_keys_if_missing(ssh_seed);

        match rw_apfs_data_probe.take() {
            Some(ProbedRwApfsData::Native(nvol, _, _)) => {
                let _ = root_vfs.mount_rw_native_apfs_data_volume(nvol, "disk3s1");
            }
            Some(ProbedRwApfsData::Legacy(apfs_vol, apfs_dev, _)) => {
                let _ = root_vfs.mount_rw_apfs_data_volume(apfs_vol, Some(apfs_dev), "disk3s1");
            }
            None => {}
        }
        root_vfs.set_interactive_serial_input(true);
    } else {
        init_gop_vt0_console_sink(ctx.boot_info().framebuffer);
        let _ = populate_standard_system_ramfs(&root_vfs);
    }

    let pid1_path = if root_vfs.open_file_page_source("/sbin/launchd").is_ok() {
        "/sbin/launchd"
    } else {
        "/bin/rxsh"
    };
    kprintln!(
        "[pid 0: kernel_task] Spawning PID 1 system supervisor ('{}')...",
        pid1_path
    );

    let pid1 = BsdProcess::spawn_isolated_cr3_with_ppid(1, 0, 0, Arc::clone(&root_vfs))
        .expect("spawn PID 1 isolated CR3 task");
    if pid1_path == "/sbin/launchd" {
        pid1.fds.lock().close_all();
    }
    let launch = pid1
        .execve_replace_image(
            pid1_path,
            &[pid1_path],
            &[
                "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME=/private/var/root",
                "TERM=vt100",
            ],
        )
        .expect("activate PID 1 /sbin/launchd Mach-O image");
    let router = XnuSyscallRouter::new(Arc::clone(&mig_server));
    // 625_000 ticks @ 62.5 MHz (QEMU HVF 1 GHz / div-16) ~= 10 ms preemption slice (100 Hz)
    let report = run_interactive_preemptive_process(router, pid1, launch, 625_000);
    kprintln!(
        "[pid 0: kernel_task] PID 1 supervisor exited (ok={}).",
        report.is_ok()
    );
    halt_or_qemu_exit(QemuExitCode::Success)
}
