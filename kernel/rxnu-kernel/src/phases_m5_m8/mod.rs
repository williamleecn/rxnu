//! Stages M5–M8 APFS, GOP Framebuffer, MSI/Executor, AHCI `.rkext` & Preemptive Ring 3 Suites.

use crate::*;

mod m7_m8;
pub(crate) use self::m7_m8::{
    run_m7_verification_suite, run_m8_verification_suite, RkextSataPortBlockDevice,
};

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
    {
        let mut g = ACTIVE_BSD_SESSION.write();
        *g = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m5_router),
        stats: SyscallStats::default(),
    });
        crate::HAS_ACTIVE_BSD_SESSION.store(true, core::sync::atomic::Ordering::Release);
    }

    let launchd_exit = run_mapped_ring3_process(
        launchd_exec.entry_rip,
        launchd_exec.initial_user_rsp,
        launchd_exec.mh_execute_header_vaddr,
    )
    .expect("run CPL=3 PID 1 /sbin/launchd -> posix_spawn PID 2 /sbin/gfx_compositor");

    let _ = m5_router.pop_active_process();
    let m5_stats = {
        let mut g = ACTIVE_BSD_SESSION.write();
        let taken = g.take();
        crate::HAS_ACTIVE_BSD_SESSION.store(false, core::sync::atomic::Ordering::Release);
        taken
        }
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
            assert!(
                !cr3_set.contains(&cr3),
                "every process must own a distinct CR3 PML4"
            );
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
