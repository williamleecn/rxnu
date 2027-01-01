#![forbid(unsafe_code)]

//! Production `PID 0 kernel_task -> PID 1 /sbin/launchd` Hardware, Root Volume, and
//! Preemptive Ring 3 `launchd` Launch Sequence.

#[path = "launchd_init_p69.rs"]
mod launchd_init_p69;

use super::*;
use bus_pcie::enumerate_pcie_ecam;
use drv_nvme::NvmeDriver;
use rio_kit::{TaskCredentials, UserClientKObject};
use rxnu_apfs::APFS_VOL_ROLE_SYSTEM;
use rxnu_bsd::commpage::{update_global_commpage_cpus, MappedCommpage};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sched::run_interactive_preemptive_process;
use rxnu_bsd::syscall::XnuSyscallRouter;
use rxnu_bsd::user_images::populate_standard_system_ramfs;
use rxnu_hal::apic::{init_bsp_lapic_and_smp, online_cpu_count};
use rxnu_hal::console::{halt_or_qemu_exit, QemuExitCode};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_mach::KernelObject;
use rxnu_mig_iokit::IokitMigServer;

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
    if boot_args.contains("rxnu_boot_audit=1") {
        rxnu_bsd::sched::boot_audit::set_enabled(true);
        kprintln!(
            "[pid 0: kernel_task] Boot audit tracer ARMED from PID 1 (programs, files & dyld_shared_cache 4 KiB page bitmap)"
        );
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
    render_gop_boot_splash(
        gfx_core.gop_backend.as_deref(),
        ctx.boot_info().framebuffer,
        45,
        false,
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
    crate::devtools_gui_boot::register_tahoe_hdix_and_dirhelper_hooks(&registry, &root_vfs);
    let vtd_guard = init_vtd_and_e1000e(ctx, &registry, &pci_mgr, &root_vfs);
    if let Some(ref vtd) = vtd_guard {
        launchd_init_p69::init_vtd_pci_subsystems(
            ctx,
            vtd,
            &registry,
            &pci_mgr,
            &root_vfs,
            &iosurface_svc,
            &gfx_core,
        );
    }
    render_gop_boot_splash(
        gfx_core.gop_backend.as_deref(),
        ctx.boot_info().framebuffer,
        60,
        false,
    );

    let mut mounted_root = false;
    let mut root_port_idx: Option<u64> = None;
    let mut mounted_root_outer_disk: Option<Arc<dyn BlockDevice>> = None;
    let mut mounted_root_part: Option<(Arc<dyn BlockDevice>, u64)> = None;
    let mut rw_apfs_data_probe: Option<ProbedRwApfsData> = None;
    let mut ahci_test_tools_uc: Option<Arc<dyn rio_kit::UserClient>> = None;

    // Prefer true multi-queue PCIe NVMe (`drv-nvme`, 1 hardware I/O SQ/CQ pair per vCPU)
    // over single-queue SATA AHCI when an NVMe root drive is attached.
    if let Some(ref vtd) = vtd_guard {
        let nvme_drv = NvmeDriver::new(Arc::clone(vtd));
        if pci_mgr.register_driver(nvme_drv.clone()) > 0 {
            if let Some(nvme_ctrl) = nvme_drv.controller() {
                let mib = (nvme_ctrl.total_sectors().saturating_mul(SECTOR_SIZE as u64))
                    / (1024 * 1024);
                kprintln!(
                    "[pid 0: kernel_task] PCIe NVMe '{}' (sn='{}', bdf={:02x}:{:02x}.{}) online: {} I/O queue pair(s), {} MiB (vtd_passthrough={})",
                    nvme_ctrl.model(),
                    nvme_ctrl.serial(),
                    nvme_ctrl.bdf().bus,
                    nvme_ctrl.bdf().device,
                    nvme_ctrl.bdf().function,
                    nvme_ctrl.io_queue_count(),
                    mib,
                    vtd.is_passthrough()
                );
                let disk: Arc<dyn BlockDevice> = nvme_ctrl;
                if let Some((outer_disk, part_info)) =
                    try_mount_root_from_disk(&root_vfs, &disk, "PCIe NVMe")
                {
                    mounted_root = true;
                    mounted_root_outer_disk = Some(outer_disk);
                    mounted_root_part = Some(part_info);
                }
            }
        }
    }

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
                if !mounted_root {
                    for port_idx in [3u64, 1, 2] {
                        let disk: Arc<dyn BlockDevice> = Arc::new(ProdSataBlockDevice {
                            uc: Arc::clone(&uc),
                            port_idx,
                            total_sectors: PROD_SATA_DEFAULT_MAX_SECTORS,
                            dma_reads: AtomicU64::new(0),
                        });
                        let label = alloc::format!("SATA port {}", port_idx);
                        if let Some((outer_disk, part_info)) =
                            try_mount_root_from_disk(&root_vfs, &disk, &label)
                        {
                            mounted_root = true;
                            root_port_idx = Some(port_idx);
                            mounted_root_outer_disk = Some(outer_disk);
                            mounted_root_part = Some(part_info);
                            break;
                        }
                    }
                }
                ahci_test_tools_uc = Some(Arc::clone(&uc));
                if mounted_root && root_vfs.mounted_apfs_data_lazy().is_none() {
                    rw_apfs_data_probe = probe_sata_rw_apfs_data_volume(&uc, root_port_idx);
                }
            }
        }
    }

    if mounted_root {
        launchd_init_p69::finalize_mounted_root(
            ctx,
            &registry,
            &root_vfs,
            gfx_core.gop_backend.as_deref(),
            mounted_root_part.take(),
            mounted_root_outer_disk.take(),
            rw_apfs_data_probe.take(),
            ahci_test_tools_uc.take(),
        );
    } else {
        init_gop_vt0_console_sink(ctx.boot_info().framebuffer);
        let _ = populate_standard_system_ramfs(&root_vfs);
    }

    if mounted_root && !HAS_PROD_GOP_VT0.load(Ordering::Acquire) {
        render_gop_boot_splash(
            gfx_core.gop_backend.as_deref(),
            ctx.boot_info().framebuffer,
            90,
            false,
        );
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

fn try_mount_root_from_disk(
    root_vfs: &Arc<RamFs>,
    disk: &Arc<dyn BlockDevice>,
    source_label: &str,
) -> Option<(Arc<dyn BlockDevice>, (Arc<dyn BlockDevice>, u64))> {
    if let Ok(hfs_vol) = HfsPlusVolume::mount_auto(Arc::clone(disk)) {
        if let Ok((files, folders)) = root_vfs.mount_hfsplus_root(hfs_vol) {
            kprintln!(
                "[pid 0: kernel_task] Mounted Apple HFS+ v4 root '/' on {} ({} files, {} folders)",
                source_label,
                files,
                folders
            );
            let part_slice_and_lbas = parse_gpt_from_device(disk.as_ref())
                .ok()
                .and_then(|gpt| {
                    let p = gpt.partitions.iter().find(|pt| pt.is_apple_hfsplus())?;
                    let slice = PartitionSlice::new(Arc::clone(disk), p.first_lba, p.last_lba).ok()?;
                    let lbas = slice.total_sectors();
                    Some((slice as Arc<dyn BlockDevice>, lbas))
                })
                .unwrap_or_else(|| (Arc::clone(disk), 4_194_304));
            return Some((Arc::clone(disk), part_slice_and_lbas));
        }
    }

    if let Ok(gpt) = parse_gpt_from_device(disk.as_ref()) {
        let apfs_p = gpt
            .partitions
            .iter()
            .find(|pt| pt.is_apple_apfs())
            .or_else(|| gpt.partitions.first());
        if let Some(p0) = apfs_p {
            if let Ok(part) = PartitionSlice::new(Arc::clone(disk), p0.first_lba, p0.last_lba) {
                let part_lbas = part.total_sectors();
                let part_dev: Arc<dyn BlockDevice> = part;
                if NativeApfsContainer::probe(&part_dev, 0) {
                    if let Ok(mut nvol) = NativeApfsContainer::open(Arc::clone(&part_dev), 0)
                        .and_then(|c| c.open_volume_by_role_or_first(APFS_VOL_ROLE_SYSTEM))
                    {
                        let is_boot_root = nvol.volume_role() == APFS_VOL_ROLE_SYSTEM
                            || nvol.lookup_path("/sbin/launchd", true).is_ok();
                        if is_boot_root {
                            let sys_oid = nvol.apsb().oid;
                            let xid = nvol.xid();
                            let role = nvol.volume_role();
                            let vname = alloc::string::String::from(nvol.volume_name());
                            if let Ok((files, folders)) =
                                root_vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(nvol)))
                            {
                                kprintln!(
                                    "[pid 0: kernel_task] Mounted Native Apple APFS root '/' ('{}', role=0x{:x}, xid={}) on {} ({} files, {} folders, lazy zero-preload, 64KiB meta-RA)",
                                    vname,
                                    role,
                                    xid,
                                    source_label,
                                    files,
                                    folders
                                );
                                if let Ok(dvol) =
                                    NativeApfsContainer::open(Arc::clone(&part_dev), 0)
                                        .and_then(|c| c.open_volume_by_role(APFS_VOL_ROLE_DATA))
                                {
                                    if dvol.apsb().oid != sys_oid {
                                        let (dxid, drole) = (dvol.xid(), dvol.volume_role());
                                        let dvname =
                                            alloc::string::String::from(dvol.volume_name());
                                        if let Ok((df, dd)) = root_vfs.mount_native_apfs_data_lazy(
                                            Arc::new(IrqSpinLock::new(dvol)),
                                        ) {
                                            kprintln!(
                                                "[pid 0: kernel_task] Mounted Sibling Native Apple APFS Data '/System/Volumes/Data' ('{}', role=0x{:x}, xid={}) from same container on {} ({} files, {} folders, lazy zero-preload, 64KiB meta-RA)",
                                                dvname, drole, dxid, source_label, df, dd
                                            );
                                        }
                                    }
                                }
                                return Some((Arc::clone(disk), (part_dev, part_lbas)));
                            }
                        } else {
                            let _ = root_vfs.mount_native_apfs_streaming_volume(
                                Arc::new(IrqSpinLock::new(nvol)),
                                true,
                            );
                        }
                    }
                } else if let Ok(vol) = ApfsVolume::mount_from_block_device(part_dev.as_ref()) {
                    let _ = root_vfs.mount_apfs_volume(&vol, true);
                }
            }
        }
    }
    None
}
