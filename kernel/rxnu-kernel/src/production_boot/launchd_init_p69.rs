#![forbid(unsafe_code)]

//! Extracted VT-d PCIe subsystem bring-up and post-mount root volume finalization helpers
//! from `production_boot/launchd_init.rs`.

use super::super::*;
use rio_kit::UserClient;

pub(crate) fn init_vtd_pci_subsystems(
    ctx: &HalContext,
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
    iosurface_svc: &drv_virtio_gpu::IoSurfaceRootService,
    gfx_core: &crate::intel_gpu_boot::GraphicsCoreHandles,
) {
    crate::gpu_hid_boot::init_virtio_gpu_and_hid_subsystem(
        vtd,
        registry,
        pci_mgr,
        root_vfs,
        iosurface_svc,
        gfx_core,
    );
    if drv_iographics::active_framebuffer_count() == 0
        && ctx.boot_info().framebuffer.is_present()
    {
        let fb_info = ctx.boot_info().framebuffer;
        if drv_gop_fb::register_gop_iographics_framebuffer(
            registry,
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
    crate::audio_boot::init_intel_hda_audio_subsystem(vtd, registry, pci_mgr);
    crate::vblk_boot::init_virtio_blk_storage_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::vnet_boot::init_virtio_net_subsystem(vtd, registry, pci_mgr);
    crate::vsock_boot::init_virtio_vsock_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::vcon_boot::init_virtio_console_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::vballoon_boot::init_virtio_balloon_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::vscsi_boot::init_virtio_scsi_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::vcrypto_boot::init_virtio_crypto_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::wdog_boot::init_hw_watchdog_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::pvpanic_boot::init_pvpanic_pci_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::ivshmem_boot::init_ivshmem_pci_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::sdhci_boot::init_sdhci_pci_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::edu_boot::init_pci_edu_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::ohci_boot::init_pci_ohci_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::ehci_boot::init_pci_ehci_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::vmxnet3_boot::init_pci_vmxnet3_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::rtl8139_boot::init_pci_rtl8139_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::tulip_boot::init_pci_tulip_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::ehci2_boot::init_pci_ehci2_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::megasas_boot::init_pci_megasas_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::lsi53c895a_boot::init_pci_lsi53c895a_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::rocker_boot::init_pci_rocker_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::pvscsi_boot::init_pci_pvscsi_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::cxl_type3_boot::init_pci_cxl_type3_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::virtio_mem_boot::init_pci_virtio_mem_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::virtio_pmem_boot::init_pci_virtio_pmem_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::i82559c_boot::init_pci_i82559c_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::mptsas_boot::init_pci_mptsas_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::e1000_82545em_boot::init_pci_e1000_82545em_subsystem(vtd, registry, pci_mgr, root_vfs);
    crate::virtio_9p_boot::init_pci_virtio_9p_subsystem(vtd, registry, pci_mgr, root_vfs);
    let _ = root_vfs.phase25.darwin24_parity.calibrate_continuous_time_raw(0, rxnu_hal::time::monotonic_ns());
}

pub(crate) fn finalize_mounted_root(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    root_vfs: &Arc<RamFs>,
    gop_backend: Option<&drv_gop_fb::GopFramebufferBackend>,
    mounted_root_part: Option<(Arc<dyn BlockDevice>, u64)>,
    mounted_root_outer_disk: Option<Arc<dyn BlockDevice>>,
    rw_apfs_data_probe: Option<ProbedRwApfsData>,
    ahci_test_tools_uc: Option<Arc<dyn UserClient>>,
) {
    rxnu_mach::vm::set_global_eager_mmap_cached_prefault(true);
    root_vfs.enable_data_volume_firmlinks();
    let (data_dev_for_nodes, data_lbas) = match rw_apfs_data_probe.as_ref() {
        Some(p) => {
            let (d, l) = p.dev_and_lbas();
            (Some(d), l)
        }
        None => (None, 4_194_304),
    };
    let mounted_sys = root_vfs.mounted_apfs_root();
    let mounted_data = root_vfs.mounted_apfs_data_lazy();
    let is_apfs_root = mounted_sys.is_some();
    let (root_part_dev_opt, root_part_lbas) = match mounted_root_part {
        Some((d, l)) => (Some(d), l),
        None => (None, 4_194_304),
    };
    let dual_data_spec = mounted_data.as_ref().map(|d| {
        let bsz = d.block_size.max(4096) as u64;
        let used_blocks = d.total_blocks.saturating_sub(d.free_blocks);
        rxnu_bsd::vfs::disk_dev::BootApfsDualDataSpec {
            sys_vol_name: mounted_sys
                .as_ref()
                .map(|s| s.vol_name.clone())
                .unwrap_or_else(|| alloc::string::String::from("Macintosh HD")),
            data_vol_name: d.vol_name.clone(),
            container_used_bytes: used_blocks.saturating_mul(bsz),
        }
    });
    let root_container_bytes = mounted_data
        .as_ref()
        .or(mounted_sys.as_ref())
        .map(|v| v.total_blocks.saturating_mul(v.block_size.max(4096) as u64))
        .filter(|&b| b > 0)
        .unwrap_or(root_part_lbas * 512);
    rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy_for_root_ex(
        registry,
        root_container_bytes,
        data_lbas * 512,
        is_apfs_root,
        dual_data_spec.as_ref(),
    );
    root_vfs.provision_disk_devices_for_root_ex(
        root_part_dev_opt,
        root_part_lbas,
        data_dev_for_nodes,
        data_lbas,
        is_apfs_root,
        dual_data_spec.is_some(),
    );

    if crate::devtools_gui_boot::bootstrap_external_disks_and_launchd(
        root_vfs,
        mounted_root_outer_disk,
        ahci_test_tools_uc,
    ) {
        {
            let mut g = PROD_GOP_VT0.write();
            *g = None;
            HAS_PROD_GOP_VT0.store(false, Ordering::Release);
        }
        render_gop_boot_splash(gop_backend, ctx.boot_info().framebuffer, 75, false);
    } else {
        init_gop_vt0_console_sink(ctx.boot_info().framebuffer);
    }
    let prewarmed = rxnu_bsd::dylib_cache::prewarm_core_system_dylibs(root_vfs, true);
    let (pc_pages, _, _) = rxnu_mach::vm::global_page_cache_stats();
    kprintln!(
        "[pid 0: kernel_task] SharedDylibAccelerator pre-warmed {} core Darwin dylibs ({} shared 4KiB pages resident)",
        prewarmed,
        pc_pages
    );
    if !rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
        crate::staged_tools_boot::prewarm_amfi_core_and_staged_binaries(root_vfs);
        let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_copy(
            root_vfs,
            "/bin/ls",
            "/usr/local/bin/ls_amfi_signed",
            "com.apple.ls",
        );
    }
    let mut ssh_seed = [0u8; 32];
    rxnu_hal::csprng::fill_csprng_bytes(&mut ssh_seed);
    root_vfs.provision_ephemeral_ssh_keys_if_missing(ssh_seed);

    match rw_apfs_data_probe {
        Some(ProbedRwApfsData::Native(nvol, _, _)) => {
            let _ = root_vfs.mount_rw_native_apfs_data_volume(nvol, "disk3s1");
        }
        Some(ProbedRwApfsData::Legacy(apfs_vol, apfs_dev, _)) => {
            let _ = root_vfs.mount_rw_apfs_data_volume(apfs_vol, Some(apfs_dev), "disk3s1");
        }
        None => {}
    }
    root_vfs.set_interactive_serial_input(true);
}
