//! Stages M5–M8 APFS, GOP Framebuffer, MSI/Executor, AHCI `.rkext` & Preemptive Ring 3 Suites.

use crate::*;

pub(crate) fn run_m5_verification_suite(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    mig_server: &Arc<IokitMigServer>,
) {
    // --- [M5 TEST 1/5] Register UEFI GOP `AppleGOPFramebuffer` (`IOFramebuffer`) Service ---
    let (gop_node, gop_phys_base) =
        register_gop_framebuffer(registry, ctx.boot_info().framebuffer)
            .expect("register UEFI GOP AppleGOPFramebuffer");
    let mut gop_match = PropMap::new();
    gop_match.insert("IOProviderClass", OsValue::sym("AppleGOPFramebuffer"));
    let gop_iter = registry.find_matching_services(&gop_match.into_os_value());
    assert_eq!(gop_iter.len(), 1);
    let gop_found = gop_iter.next().unwrap();
    assert_eq!(gop_found.entry_id(), gop_node.entry_id());

    let gop_props = decode_binary(&gop_found.serialize_properties_binary().unwrap()).unwrap();
    let gop_w = gop_props
        .dict_get("Width")
        .and_then(|v| v.as_u64())
        .unwrap();
    let gop_h = gop_props
        .dict_get("Height")
        .and_then(|v| v.as_u64())
        .unwrap();
    let gop_pa = gop_props
        .dict_get("FramebufferPhysAddr")
        .and_then(|v| v.as_u64())
        .unwrap();
    assert_eq!(gop_pa, gop_phys_base);
    assert!(gop_pa != 0 && gop_w >= 320 && gop_h >= 2);
    kprintln!(
        "[M5 PASS 1/5] UEFI GOP AppleGOPFramebuffer registered (entry=0x{:x}, {}x{}x32bpp, VRAM phys=0x{:x})",
        gop_node.entry_id(),
        gop_w,
        gop_h,
        gop_phys_base
    );

    // --- [M5 TEST 2/5] Fletcher-64 Verified APFS `"Macintosh HD"` Container & VFS Root Mount ---
    let apfs_container_bytes = build_macintosh_hd_apfs_container();
    let apfs_total_kb = apfs_container_bytes.len() / 1024;
    {
        let mut corrupted = apfs_container_bytes.clone();
        corrupted[3 * 4096 + 40] ^= 0x01; // Flip 1 bit in APSB (block 3)
        assert_eq!(
            ApfsVolume::mount_container_volume0(corrupted).err(),
            Some(ApfsError::ChecksumMismatch { block: 3 }),
            "Fletcher-64 must reject single-bit corruption in APSB superblock"
        );
    }

    let apfs_vol = ApfsVolume::mount_container_volume0(apfs_container_bytes)
        .expect("mount Fletcher-64 verified Macintosh HD APFS volume");
    assert_eq!(apfs_vol.volume_name(), "Macintosh HD");
    assert_eq!(apfs_vol.transaction_xid(), 105);

    let apfs_vfs = RamFs::new(true);
    let mounted_files = apfs_vfs
        .mount_apfs_volume(&apfs_vol, true)
        .expect("mount APFS volume into VFS");
    assert_eq!(mounted_files, 5);

    let plist_bytes = apfs_vfs
        .read_file_bytes(PATH_LAUNCHD_GFX_PLIST)
        .expect("read LaunchDaemon plist from mounted APFS");
    let plist_str = core::str::from_utf8(&plist_bytes).unwrap();
    assert!(plist_str.contains("/sbin/gfx_compositor"));
    kprintln!(
        "[M5 PASS 2/5] rxnu-apfs mounted '{}' (xid={}, {} KiB, {} files, Fletcher-64 verified)",
        apfs_vol.volume_name(),
        apfs_vol.transaction_xid(),
        apfs_total_kb,
        mounted_files
    );

    // --- [M5 TEST 3/5] `execve` PID 1 `/sbin/launchd` Directly from Mounted APFS Volume ---
    let launchd_proc = BsdProcess::spawn_new(1, 0, Arc::clone(&apfs_vfs), true);
    assert_eq!(launchd_proc.pid, 1);
    assert_eq!(launchd_proc.slot, 0);
    let launchd_exec = launchd_proc
        .execve_from_vfs(
            PATH_LAUNCHD,
            &[PATH_LAUNCHD],
            &["PATH=/sbin:/usr/bin", "DYLD_SHARED_REGION=use"],
        )
        .expect("execve PID 1 /sbin/launchd from APFS");
    let launchd_exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;
    assert_eq!(launchd_exec.mh_execute_header_vaddr, launchd_exe_base);
    assert_eq!(launchd_exec.dyld_header_vaddr, Some(DYLD_LINK_BASE));
    kprintln!(
        "[M5 PASS 3/5] Activated PID 1 '{}' from APFS @ 0x{:x} + dyld @ 0x{:x} (rsp=0x{:x})",
        PATH_LAUNCHD,
        launchd_exec.mh_execute_header_vaddr,
        DYLD_LINK_BASE,
        launchd_exec.initial_user_rsp
    );

    // --- [M5 TEST 4/5] Live Multi-Process CPL=3 Ring 3 Execution (`PID 1 launchd` -> `posix_spawn` -> `PID 2 gfx_compositor`) ---
    let m5_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    m5_router.push_active_process(Arc::clone(&launchd_proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m5_router),
        stats: SyscallStats::default(),
    });

    let launchd_exit = run_mapped_ring3_process(
        launchd_exec.entry_rip,
        launchd_exec.initial_user_rsp,
        launchd_exec.mh_execute_header_vaddr,
    )
    .expect("run CPL=3 PID 1 /sbin/launchd -> posix_spawn PID 2 /sbin/gfx_compositor");

    let _ = m5_router.pop_active_process();
    let m5_stats = ACTIVE_BSD_SESSION
        .lock()
        .take()
        .expect("M5 BSD session")
        .stats;

    assert_eq!(
        launchd_exit, 0,
        "CPL=3 PID 1 /sbin/launchd must exit cleanly with status 0"
    );
    assert_eq!(
        m5_stats.spawned_children, 1,
        "PID 1 /sbin/launchd must posix_spawn exactly 1 child process (PID 2)"
    );
    kprintln!(
        "[M5 PASS 4/5] Multi-process CPL=3 closed loop exited 0 (Spawned={}, MachTraps={}, BsdSyscalls={}, MdepTraps={})",
        m5_stats.spawned_children,
        m5_stats.mach_traps,
        m5_stats.bsd_syscalls,
        m5_stats.mdep_traps
    );

    // --- [M5 TEST 5/5] Post-Execution Audit: PID 1 `kqueue`/Voucher/IPC, PID 2 `#294` Cache Reuse, & Live GOP VRAM Pixels ---
    let launchd_obs = launchd_proc
        .task
        .vm
        .lock()
        .read_user_bytes(launchd_exe_base + 0x2000 + 0x400, 72)
        .unwrap();
    let p1_pid = u64::from_le_bytes(launchd_obs[0..8].try_into().unwrap());
    let p1_voucher = u64::from_le_bytes(launchd_obs[8..16].try_into().unwrap());
    let p1_kq_fd = u64::from_le_bytes(launchd_obs[16..24].try_into().unwrap());
    let p1_child_pid = u64::from_le_bytes(launchd_obs[24..32].try_into().unwrap());
    let p1_wait_status = u64::from_le_bytes(launchd_obs[32..40].try_into().unwrap());
    let p1_kev_ready = u64::from_le_bytes(launchd_obs[40..48].try_into().unwrap());
    let p1_kev_udata = u64::from_le_bytes(launchd_obs[48..56].try_into().unwrap());
    let p1_ipc_msgh_id = u64::from_le_bytes(launchd_obs[56..64].try_into().unwrap());
    let p1_ipc_vram_va = u64::from_le_bytes(launchd_obs[64..72].try_into().unwrap());

    assert_eq!(p1_pid, 1);
    assert_ne!(p1_voucher, 0);
    assert!(p1_kq_fd >= 3);
    assert_eq!(p1_child_pid, 2);
    assert_eq!(p1_wait_status, 0);
    assert_eq!(p1_kev_ready, 1);
    assert_eq!(p1_kev_udata, 0xCAFE_BEEF_0001);
    assert_eq!(p1_ipc_msgh_id, 0x4746_5801);
    assert!(p1_ipc_vram_va >= 0x0000_0002_0100_0000);

    let child_proc = m5_router
        .take_last_spawned_child()
        .expect("spawned child PID 2 /sbin/gfx_compositor");
    assert_eq!(child_proc.pid, 2);
    assert_eq!(child_proc.slot, 1);

    let child_dyld_base = DYLD_LINK_BASE + 0x0010_0000;
    let child_sr_errno_raw = child_proc
        .task
        .vm
        .lock()
        .read_user_bytes(child_dyld_base + 0x1190, 8)
        .unwrap();
    let child_sr_errno = u64::from_le_bytes(child_sr_errno_raw.try_into().unwrap());
    assert_eq!(
        child_sr_errno, 0,
        "PID 2 dyld must hit #294 shared_region_check_np fast-path without re-mapping #536"
    );

    let child_exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE + 0x0010_0000;
    let child_obs = child_proc
        .task
        .vm
        .lock()
        .read_user_bytes(child_exe_base + 0x2000 + 0x400, 32)
        .unwrap();
    let p2_pid = u64::from_le_bytes(child_obs[0..8].try_into().unwrap());
    let p2_boot_port = u64::from_le_bytes(child_obs[8..16].try_into().unwrap());
    let p2_vram_va = u64::from_le_bytes(child_obs[16..24].try_into().unwrap());
    let p2_pixel_qword = u64::from_le_bytes(child_obs[24..32].try_into().unwrap());

    let expected_pixel_qword =
        ((GOP_BLIT_PIXEL_COLOR as u64) << 32) | (GOP_BLIT_PIXEL_COLOR as u64);
    assert_eq!(p2_pid, 2);
    assert_ne!(p2_boot_port, 0);
    assert_eq!(p2_vram_va, p1_ipc_vram_va);
    assert_eq!(p2_pixel_qword, expected_pixel_qword);

    // Verify physical UEFI GOP VRAM actually carries the pixels blitted by CPL=3 PID 2!
    let vram_probe = IoMem::map_mmio(gop_phys_base, 4096).expect("map physical GOP VRAM");
    assert_eq!(vram_probe.read_u32(0).unwrap(), GOP_BLIT_PIXEL_COLOR);
    assert_eq!(vram_probe.read_u32(63 * 4).unwrap(), GOP_BLIT_PIXEL_COLOR);

    let mut expected_console = Vec::new();
    expected_console.extend_from_slice(GFX_COMPOSITOR_STDOUT_BANNER);
    expected_console.extend_from_slice(LAUNCHD_STDOUT_BANNER);
    assert_eq!(apfs_vfs.captured_console_output(), expected_console);

    kprintln!(
        "[M5 PASS 5/5] Verified PID 1 Voucher=0x{:x} + kevent_qos(udata=0x{:x}) + IPC(0x{:x}), PID 2 #294 fast-path & live GOP VRAM @ 0x{:x} pixel=0x{:08x}",
        p1_voucher,
        p1_kev_udata,
        p1_ipc_msgh_id,
        gop_phys_base,
        vram_probe.read_u32(0).unwrap()
    );
}

pub(crate) static M6_MSI_CALLBACK_HITS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn m6_msi_vec30_callback(vec: u8) {
    if vec == IRQ_VECTOR_PCIE_MSI_BASE {
        M6_MSI_CALLBACK_HITS.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) fn run_m6_verification_suite(ctx: &HalContext, mig_server: &Arc<IokitMigServer>) {
    // --- [M6 TEST 1/5] ACPI `MADT` Dual-Core Discovery, AP Core #1 Long-Mode Wakeup & Cross-Core IPI (`0x41`) ---
    let madt = init_bsp_lapic_and_smp(ctx.boot_info().platform.acpi_rsdp_phys)
        .expect("init BSP LAPIC & wake SMP Application Processors");
    let cpus_online = online_cpu_count();
    assert!(
        madt.cpus.len() >= 2 && cpus_online >= 2,
        "QEMU -smp 2 must advertise & bring online >= 2 x86_64 cores"
    );
    update_global_commpage_cpus(cpus_online as u8);

    let ipi_seed: u64 = 0x1234_5678_9ABC_DEF0;
    let ap_apic_id = madt.cpus[1].apic_id;
    let ipi_result = send_ipi_and_run_on_ap(ap_apic_id, ipi_seed)
        .expect("dispatch cross-core IPI Vector 0x41 to AP Core #1");
    let expected_ipi = ipi_seed.wrapping_mul(0x5851_F42D_4C95_7F2D)
        ^ ((ap_apic_id as u64) << 48)
        ^ 0xA9C0_DE06;
    assert_eq!(ipi_result, expected_ipi);
    kprintln!(
        "[M6 PASS 1/5] ACPI MADT={} CPUs, SMP Online={} cores (AP#{} woke via 0x8000 SIPI -> 64-bit Long Mode, IPI 0x41 res=0x{:016x})",
        madt.cpus.len(),
        cpus_online,
        ap_apic_id,
        ipi_result
    );

    // --- [M6 TEST 2/5] PCIe MSI (`Capability 0x05`) Hardware Programming on Q35 AHCI `8086:2922` ---
    register_msi_handler(IRQ_VECTOR_PCIE_MSI_BASE, m6_msi_vec30_callback)
        .expect("register MSI vector 0x30 handler");
    let (msi_bdf, msi_cap_off, msi_addr) = enable_pcie_msi_for_device(
        ctx.boot_info().platform.pcie_ecam_phys,
        0x8086,
        0x2922,
        0,
        IRQ_VECTOR_PCIE_MSI_BASE,
    )
    .expect("enable PCIe MSI on ICH9 AHCI 8086:2922");
    assert_eq!(msi_addr, 0xFEE0_0000);
    trigger_msi_vector_30_live();
    assert_eq!(M6_MSI_CALLBACK_HITS.load(Ordering::SeqCst), 1);
    assert!(msi_dispatch_count() >= 1);
    kprintln!(
        "[M6 PASS 2/5] PCIe MSI enabled on {:02x}:{:02x}.{} (cap=0x{:x}, addr=0x{:08x}, vec=0x{:x}) & live IRQ callback verified",
        msi_bdf.bus,
        msi_bdf.device,
        msi_bdf.function,
        msi_cap_off,
        msi_addr,
        IRQ_VECTOR_PCIE_MSI_BASE
    );

    // --- [M6 TEST 3/5] 6 Concurrent Processes (`PID 201..206`) with Independent `CR3` (`UserPmap`) at Identical VAs ---
    let frames_baseline = allocated_frame_count();
    {
        let m6_vfs = RamFs::new(false);
        populate_standard_system_ramfs(&m6_vfs).expect("populate M6 RamFs");

        let mut ready_batch = Vec::with_capacity(6);
        let mut cr3_set = Vec::with_capacity(6);
        let canonical_exe_va = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;

        for i in 0..6u32 {
            let pid = 201 + i;
            let proc = BsdProcess::spawn_isolated_cr3(pid, 501, Arc::clone(&m6_vfs))
                .expect("spawn isolated CR3 process");
            let cr3 = proc.cr3_phys();
            assert!(cr3 != 0 && cr3 != ctx.pmap().pml4_phys());
            assert!(!cr3_set.contains(&cr3), "every process must own a distinct CR3 PML4");
            cr3_set.push(cr3);

            // `__PAGEZERO` (`0..4GiB`) must be strictly unmapped in `UserPmap`!
            assert!(proc.task.vm.lock().translate_vaddr(0x0000_8000).is_none());

            let launch = proc
                .execve_from_vfs(
                    PATH_PREEMPT_WORKER,
                    &[PATH_PREEMPT_WORKER],
                    &["DYLD_SHARED_REGION=use"],
                )
                .expect("execve /sbin/preempt_worker in isolated CR3");
            assert_eq!(launch.mh_execute_header_vaddr, canonical_exe_va);
            assert_eq!(launch.dyld_header_vaddr, Some(DYLD_LINK_BASE));
            ready_batch.push((proc, launch));
        }

        kprintln!(
            "[M6 PASS 3/5] Spawned 6 isolated-CR3 processes (PID 201..206) all sharing canonical VA 0x{:x} (__PAGEZERO unmapped)",
            canonical_exe_va
        );

        // --- [M6 TEST 4/5] Hardware `LAPIC` Timer (`0x20`) Preemptive Round-Robin Execution ---
        let m6_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        let (report, finished_tasks) =
            run_concurrent_preemptive_processes(m6_router, ready_batch, 18_000)
                .expect("run 6 concurrent CPU-bound processes under LAPIC timer preemption");

        assert_eq!(report.total_processes, 6);
        assert!(
            report.timer_ticks >= 6 && report.context_switches >= 10,
            "LAPIC timer must preempt CPU-bound Ring 3 loops (ticks={}, switches={})",
            report.timer_ticks,
            report.context_switches
        );
        kprintln!(
            "[M6 PASS 4/5] LAPIC Timer (vec 0x20) preemptively scheduled 6 processes: TimerTicks={}, ContextSwitches={}, Syscalls={}",
            report.timer_ticks,
            report.context_switches,
            report.total_syscalls
        );

        // --- [M6 TEST 5/5] Audit Per-CR3 Memory Isolation & Preemption Counts Across All 6 Processes ---
        let mut total_user_observed_preemptions = 0u64;
        for (idx, item) in finished_tasks.iter().enumerate() {
            let expected_pid = 201 + (idx as u32);
            assert_eq!(item.state, SchedProcState::Exited(0));
            let bss_obs = item
                .proc
                .task
                .vm
                .lock()
                .read_user_bytes(canonical_exe_va + 0x2000 + 0x400, 40)
                .unwrap();
            let obs_pid = u64::from_le_bytes(bss_obs[0..8].try_into().unwrap());
            let obs_token = u64::from_le_bytes(bss_obs[8..16].try_into().unwrap());
            let obs_iters = u64::from_le_bytes(bss_obs[24..32].try_into().unwrap());
            let obs_preempts = u64::from_le_bytes(bss_obs[32..40].try_into().unwrap());

            let expected_token = (expected_pid as u64).wrapping_mul(PREEMPT_TOKEN_MULTIPLIER);
            assert_eq!(obs_pid, expected_pid as u64);
            assert_eq!(obs_token, expected_token);
            assert_eq!(obs_iters, 400_000);
            total_user_observed_preemptions += obs_preempts;
        }
        assert!(total_user_observed_preemptions > 0);
    }

    // Verify 100% of all 6 `UserPmap` PML4/PDPT/PD/PT & user data frames were reclaimed on Drop
    // (only the 2 shared_region_vm pages in `KERNEL_PMAP` may have been cleaned up too)!
    let frames_after = allocated_frame_count();
    assert!(
        frames_after <= frames_baseline + 4,
        "UserPmap Drop must reclaim all per-process page tables (before={}, after={})",
        frames_baseline,
        frames_after
    );
    kprintln!(
        "[M6 PASS 5/5] Verified 6x400k isolated-CR3 iterations at identical VA 0x100012408 & clean UserPmap reclamation (frames {} -> {})",
        frames_baseline,
        frames_after
    );
}

pub(crate) struct RkextSataPortBlockDevice {
    pub(crate) uc: Arc<dyn rio_kit::UserClient>,
    pub(crate) port_idx: u64,
    pub(crate) total_sectors: u64,
    pub(crate) dma_reads: AtomicU64,
    pub(crate) dma_writes: AtomicU64,
}

impl BlockDevice for RkextSataPortBlockDevice {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if dst.is_empty() || (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let mut offset = 0usize;
        while offset < dst.len() {
            let chunk = (dst.len() - offset).min(4096);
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
            let chunk = (src.len() - offset).min(4096);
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
            self.dma_writes.fetch_add(1, Ordering::Relaxed);
            offset += chunk;
        }
        Ok(())
    }
}

pub(crate) fn run_m7_verification_suite(registry: &Arc<IoRegistry>) {
    // Locate dynamically loaded `Q35AhciController` (.rkext) and bind SATA Port 1 (`ide.1` GPT disk)!
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let ahci_entry = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
        .expect("Q35AhciController must be registered");
    let conn_port = ahci_entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open kernel UserClient on Q35AhciController");
    let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );

    let sata_disk = Arc::new(RkextSataPortBlockDevice {
        uc,
        port_idx: 1, // AHCI Port 1 (`ide.1` attached in QEMU)
        total_sectors: 4096, // 2 MiB raw GPT disk
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });

    // --- [M7 TEST 1/5] Live `.rkext` SATA Port 1 DMA Read + CRC32 UEFI GPT Partition Discovery ---
    let gpt = parse_gpt_from_device(sata_disk.as_ref())
        .expect("parse UEFI GPT over live q35_ahci.rkext SATA Port 1 DMA");
    assert_eq!(gpt.partitions.len(), 1);
    let p0 = &gpt.partitions[0];
    assert!(p0.is_apple_apfs(), "GPT partition 0 must carry Apple APFS Type GUID");
    assert_eq!(p0.name, "RXNU DataHD");
    assert_eq!(p0.first_lba, 64);

    let apfs_part = PartitionSlice::new(
        sata_disk.clone() as Arc<dyn BlockDevice>,
        p0.first_lba,
        p0.last_lba,
    )
    .expect("create bounds-checked APFS PartitionSlice");
    kprintln!(
        "[M7 PASS 1/5] q35_ahci.rkext SATA Port 1 DMA parsed CRC32 GPT: part0='{}' (Apple APFS GUID, LBA {}..={})",
        p0.name,
        p0.first_lba,
        p0.last_lba
    );

    // --- [M7 TEST 2/5] Mount Multi-Level (Height=2) APFS `"DataHD"` Volume Directly Off SATA Disk ---
    let mut disk_vol = ApfsVolume::mount_from_block_device(apfs_part.as_ref())
        .expect("mount 2-level B-Tree APFS DataHD from SATA Port 1");
    assert_eq!(disk_vol.volume_name(), "DataHD");
    assert_eq!(disk_vol.transaction_xid(), 200);
    assert_eq!(disk_vol.btree_height(), 2);
    let conf_bytes = disk_vol
        .read_file("/etc/storage.conf")
        .expect("read /etc/storage.conf from 2-level APFS B-Tree");
    assert_eq!(conf_bytes, b"STORAGE_BACKEND=AHCI_DMA_GPT_APFS_M7\n");
    kprintln!(
        "[M7 PASS 2/5] Mounted multi-level APFS '{}' (xid={}, B-Tree height={}, Fletcher-64 OK) via {} SATA DMA reads",
        disk_vol.volume_name(),
        disk_vol.transaction_xid(),
        disk_vol.btree_height(),
        sata_disk.dma_reads.load(Ordering::Relaxed)
    );

    // --- [M7 TEST 3/5] Commit Crash-Consistent Copy-on-Write (`CoW`, `xid 200 -> 201`) Transaction to SATA Disk ---
    let cow_payload = b"COW_PERSISTED_ON_SATA_PORT1_M7_XID_201\n".to_vec();
    let committed_xid = disk_vol
        .commit_write_file_cow(
            "/var/db/cow_journal.log",
            cow_payload.clone(),
            Some(apfs_part.as_ref()),
        )
        .expect("commit APFS CoW write transaction to SATA Port 1");
    assert_eq!(committed_xid, 201);
    let writes_done = sata_disk.dma_writes.load(Ordering::Relaxed);
    assert!(writes_done >= 9, "CoW commit must flush new extent + B-Tree + omap + APSB + NXSB via SATA DMA");
    drop(disk_vol);
    kprintln!(
        "[M7 PASS 3/5] Committed APFS Copy-on-Write tx (xid=200 -> 201) to physical SATA Port 1 ({} 4KiB DMA writes + FLUSH)",
        writes_done
    );

    // --- [M7 TEST 4/5] Cold Re-Mount from Physical SATA Disk & Verify Persisted CoW State ---
    let remounted_vol = ApfsVolume::mount_from_block_device(apfs_part.as_ref())
        .expect("cold re-mount APFS DataHD after CoW flush");
    assert_eq!(remounted_vol.transaction_xid(), 201);
    assert_eq!(remounted_vol.btree_height(), 2);
    assert_eq!(
        remounted_vol.read_file("/var/db/cow_journal.log").unwrap(),
        cow_payload
    );
    assert_eq!(
        remounted_vol.read_file("/etc/storage.conf").unwrap(),
        b"STORAGE_BACKEND=AHCI_DMA_GPT_APFS_M7\n"
    );
    kprintln!(
        "[M7 PASS 4/5] Cold SATA DMA re-mount verified xid=201, '/var/db/cow_journal.log' ({}B) & untouched '/etc/storage.conf'",
        cow_payload.len()
    );

    // --- [M7 TEST 5/5] VFS `/Volumes/DataHD` Overlay & PartitionSlice Out-of-Bounds DMA Protection ---
    let mut oob_buf = [0u8; 512];
    assert_eq!(
        apfs_part.read_sectors(apfs_part.total_sectors(), &mut oob_buf),
        Err(StorageError::OutOfBounds)
    );
    let data_vfs = RamFs::new(false);
    let exported_cnt = data_vfs
        .mount_apfs_volume(&remounted_vol, false)
        .expect("mount DataHD under /Volumes/DataHD");
    assert_eq!(exported_cnt, 2);
    let mut fds = FdTable::new_with_stdio(data_vfs);
    let jfd = fds
        .open("/Volumes/DataHD/var/db/cow_journal.log", O_RDONLY)
        .unwrap();
    let mut jbuf = [0u8; 64];
    let n = fds.read(jfd, &mut jbuf).unwrap();
    assert_eq!(&jbuf[..n], cow_payload.as_slice());
    fds.close(jfd).unwrap();
    kprintln!(
        "[M7 PASS 5/5] Mounted '/Volumes/DataHD' into VFS & verified PartitionSlice LBA out-of-bounds DMA guard"
    );
}

pub(crate) fn run_m8_verification_suite(ctx: &HalContext, mig_server: &Arc<IokitMigServer>) {
    let m8_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m8_vfs).expect("populate M8 RamFs");

    let proc = BsdProcess::spawn_isolated_cr3(301, 501, Arc::clone(&m8_vfs))
        .expect("spawn isolated-CR3 PID 301");
    let launch = proc
        .execve_from_vfs(
            PATH_M8_POSIX_SUITE,
            &[PATH_M8_POSIX_SUITE],
            &["TERM=xterm-256color", "DYLD_SHARED_REGION=use"],
        )
        .expect("execve /sbin/m8_posix_suite");

    // --- [M8 TEST 1/5] Pre-stage Lazy Demand-Zero (`0x3_0000_0000`, 16KiB) & Hardware Read-Only CoW (`0x3_0001_0000`) ---
    let cow_template = SharedCowFrame::alloc_with_data(b"COW_ORIG").expect("alloc SharedCowFrame");
    let cow_template_pa = cow_template.phys_addr();
    let frames_before_lazy = allocated_frame_count();
    {
        let mut vm = proc.task.vm.lock();
        vm.map_lazy_demand_zero(0x0000_0003_0000_0000, 16384, VmProt::RW)
            .expect("map 16KiB lazy demand-paged region");
        assert_eq!(
            allocated_frame_count(),
            frames_before_lazy,
            "lazy demand region must allocate 0 physical frames up front!"
        );
        vm.map_hardware_cow(0x0000_0003_0001_0000, vec![Arc::clone(&cow_template)])
            .expect("map hardware CoW region");
        assert_eq!(
            vm.translate_vaddr(0x0000_0003_0001_0000),
            Some(cow_template_pa),
            "CoW region initially points to shared read-only physical frame"
        );
        assert!(vm.translate_vaddr(0x0000_0003_0000_2000).is_none());
    }
    kprintln!(
        "[M8 PASS 1/5] Configured 16KiB lazy DemandZero @ 0x300000000 (0 upfront frames) & USER_RO CoW @ 0x300010000 (tmpl_pa=0x{:x})",
        cow_template_pa
    );

    // --- [M8 TEST 2/5] Run CPL=3 `/sbin/m8_posix_suite` Exercising Live `#PF`, Signals, Pipe/PTY & `bsdthread`/`ulock` ---
    let m8_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (report, finished_threads) = run_concurrent_preemptive_processes(
        m8_router,
        vec![(Arc::clone(&proc), launch)],
        40_000,
    )
    .expect("run /sbin/m8_posix_suite with #PF + bsdthread + ulock");

    assert_eq!(report.total_processes, 1);
    assert_eq!(
        finished_threads.len(),
        2,
        "must execute main thread + dynamically spawned bsdthread sharing same CR3!"
    );
    assert_eq!(finished_threads[0].state, SchedProcState::Exited(0));
    assert_eq!(finished_threads[1].state, SchedProcState::Exited(0));
    assert_eq!(finished_threads[0].ctx.cr3_phys, finished_threads[1].ctx.cr3_phys);
    kprintln!(
        "[M8 PASS 2/5] CPL=3 PID=301 main + worker bsdthread (shared CR3=0x{:x}) exited cleanly (switches={}, syscalls={})",
        proc.cr3_phys(),
        report.context_switches,
        report.total_syscalls
    );

    // --- [M8 TEST 3/5] Verify Hardware `#PF` Demand Paging & Copy-on-Write Frame Split ---
    {
        let vm = proc.task.vm.lock();
        assert_eq!(vm.demand_faults_resolved, 1, "only touched page +0x2000 must fault in!");
        assert_eq!(vm.cow_faults_resolved, 1, "write to 0x300010000 must trigger 1 CoW split!");
        assert!(
            vm.translate_vaddr(0x0000_0003_0000_0000).is_none()
                && vm.translate_vaddr(0x0000_0003_0000_2000).is_some(),
            "untouched pages in lazy region remain unallocated while +0x2000 is mapped"
        );
        let new_cow_pa = vm.translate_vaddr(0x0000_0003_0001_0000).unwrap();
        assert_ne!(new_cow_pa, cow_template_pa, "CoW write must allocate private physical frame");
    }
    let mut tmpl_check = [0u8; 8];
    ctx.pmap()
        .copy_from_mapped_vaddr(
            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + cow_template_pa,
            &mut tmpl_check,
        )
        .unwrap();
    assert_eq!(
        &tmpl_check, b"COW_ORIG",
        "original shared CoW template frame must remain unmodified ('COW_ORIG')!"
    );
    kprintln!(
        "[M8 PASS 3/5] Live #PF handler resolved DemandFaults=1 & CowFaults=1 (template 0x{:x} 'COW_ORIG' untouched!)",
        cow_template_pa
    );

    // --- [M8 TEST 4/5] Verify `SIGUSR1` Delivery + `sigreturn`, `pipe` + `dup2`, and PTY Echo ---
    let exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;
    let obs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(exe_base + 0x2000 + 0x400, 56)
        .unwrap();
    assert_eq!(&obs[0..8], b"COW_ORIG");
    assert_eq!(&obs[8..16], b"COW_PRIV");
    assert_eq!(&obs[16..24], b"DEMAND88");
    let sig_flag = u64::from_le_bytes(obs[24..32].try_into().unwrap());
    assert_eq!(sig_flag, 0x5160_0030);
    assert_eq!(&obs[32..40], b"PIPE_OK!");
    let pty_slave_n = u64::from_le_bytes(obs[40..48].try_into().unwrap());
    let worker_tid = u64::from_le_bytes(obs[48..56].try_into().unwrap());
    assert_eq!(pty_slave_n, 7);
    assert_ne!(worker_tid, 0);

    let mut pty_echo = [0u8; 8];
    let echo_n = m8_vfs.default_pty.read_master(&mut pty_echo).unwrap();
    assert_eq!(&pty_echo[..echo_n], b"pty_in\r\n");
    kprintln!(
        "[M8 PASS 4/5] Verified SIGUSR1->sigreturn (0x{:x}), dual-reg pipe+dup2 ('PIPE_OK!'), & PTY ONLCR echo ('pty_in\\r\\n')",
        sig_flag
    );

    // --- [M8 TEST 5/5] Verify `bsdthread` TID + `__ulock_wait`/`__ulock_wake` Completion & Console Output ---
    assert_eq!(m8_vfs.captured_console_output(), M8_STDOUT_BANNER);
    kprintln!(
        "[M8 PASS 5/5] Verified bsdthread_create (worker TID=0x{:x}) + __ulock_wait/__ulock_wake futex wakeup!",
        worker_tid
    );
}
