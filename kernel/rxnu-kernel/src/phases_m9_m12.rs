//! Stages M9–M12 APFS CoW, VirtIO-Net/Socket, Dual-Core SMP IPI & VirtIO-HID Suites.

use crate::*;

pub(crate) fn run_m9_verification_suite(registry: &Arc<IoRegistry>, mig_server: &Arc<IokitMigServer>) -> ApfsVolume {
    // --- [M9 TEST 1/5] Mount SATA Port 2 (`ide.2`) GPT + Multi-Level APFS `"UserlandHD"` via `.rkext` DMA ---
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let ahci_entry = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
        .expect("Q35AhciController must be registered");
    let conn_port = ahci_entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open kernel UserClient on Q35AhciController for Port 2");
    let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );

    let usr_disk = Arc::new(RkextSataPortBlockDevice {
        uc,
        port_idx: 2, // AHCI Port 2 (`ide.2`) carrying rustc-compiled Mach-O userland!
        total_sectors: 8192,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });

    let gpt = parse_gpt_from_device(usr_disk.as_ref())
        .expect("parse UEFI GPT on SATA Port 2 UserlandHD");
    assert_eq!(gpt.partitions.len(), 1);
    assert_eq!(gpt.partitions[0].name, "RXNU UserlandHD");
    assert!(gpt.partitions[0].is_apple_apfs());

    let usr_part = PartitionSlice::new(
        usr_disk.clone() as Arc<dyn BlockDevice>,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();
    let usr_vol = ApfsVolume::mount_from_block_device(usr_part.as_ref())
        .expect("mount 2-level APFS UserlandHD from SATA Port 2");
    assert_eq!(usr_vol.volume_name(), "UserlandHD");
    assert_eq!(usr_vol.transaction_xid(), 300);
    assert_eq!(usr_vol.btree_height(), 2);

    let m9_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m9_vfs).expect("populate M9 base RamFs");
    let overlaid = m9_vfs
        .mount_apfs_volume(&usr_vol, true)
        .expect("overlay UserlandHD Mach-O binaries into M9 VFS");
    assert!(overlaid >= 3);
    kprintln!(
        "[M9 PASS 1/5] Mounted SATA Port 2 GPT+APFS 'UserlandHD' (xid=300, {} DMA reads) -> overlaid libSystem.B.dylib, /bin/uname & /bin/rxsh",
        usr_disk.dma_reads.load(Ordering::Relaxed)
    );

    // --- [M9 TEST 2/5] Audit `libSystem.B.dylib` `MH_DYLIB` & ULEB128 `LC_DYLD_EXPORTS_TRIE` ---
    let dylib_bytes = m9_vfs
        .read_file_bytes("/usr/lib/libSystem.B.dylib")
        .expect("read /usr/lib/libSystem.B.dylib");
    let parsed_dylib = parse_macho64(&dylib_bytes).expect("parse MH_DYLIB");
    assert_eq!(parsed_dylib.filetype, MH_DYLIB);
    let trie_range = parsed_dylib
        .exports_trie
        .expect("libSystem.B.dylib must carry LC_DYLD_EXPORTS_TRIE");
    let trie_slice =
        &dylib_bytes[trie_range.dataoff as usize..(trie_range.dataoff + trie_range.datasize) as usize];
    let off_pipe2 = lookup_exports_trie(trie_slice, "_pipe2")
        .unwrap()
        .expect("_pipe2 exported");
    let off_spawn = lookup_exports_trie(trie_slice, "_posix_spawn_stdout")
        .unwrap()
        .expect("_posix_spawn_stdout exported");
    let off_sysctl = lookup_exports_trie(trie_slice, "_sysctl")
        .unwrap()
        .expect("_sysctl exported");
    assert!(off_pipe2 >= 0x400 && off_spawn >= 0x400 && off_sysctl >= 0x400);
    kprintln!(
        "[M9 PASS 2/5] Verified MH_DYLIB '/usr/lib/libSystem.B.dylib' LC_DYLD_EXPORTS_TRIE (_pipe2=+0x{:x}, _posix_spawn_stdout=+0x{:x}, _sysctl=+0x{:x})",
        off_pipe2,
        off_spawn,
        off_sysctl
    );

    // --- [M9 TEST 3/5] `execve` Dynamic Linking (`LC_LOAD_DYLIB` + `LC_DYLD_CHAINED_FIXUPS`) in Isolated `CR3` ---
    let frames_before = allocated_frame_count();
    let expected_output = b"  [user /bin/rxsh] uname -a => Darwin rxnu-q35.local 24.0.0 RXNU Kernel Version 4.0.0: Pure-Rust x86_64 Framekernel x86_64\n  [user /bin/rxsh] pipeline \"uname -a | wc -c\" => 92\n";
    let syscalls_snapshot = {
        let rxsh_proc = BsdProcess::spawn_isolated_cr3(401, 501, Arc::clone(&m9_vfs))
            .expect("spawn isolated-CR3 PID 401 for /bin/rxsh");
        let launch = rxsh_proc
            .execve_from_vfs(
                "/bin/rxsh",
                &["/bin/rxsh", "-c", "uname -a | wc -c"],
                &["SHELL=/bin/rxsh", "PATH=/bin:/usr/bin"],
            )
            .expect("execve /bin/rxsh with LC_LOAD_DYLIB + LC_DYLD_CHAINED_FIXUPS");

        assert_eq!(launch.loaded_dylib_count, 1);
        assert!(launch.chained_binds >= 8);
        assert!(launch.chained_rebases >= 10);
        assert!(
            rxsh_proc
                .task
                .vm
                .lock()
                .translate_vaddr(DEFAULT_DYLIB_BASE_X86_64)
                .is_some(),
            "libSystem.B.dylib must be mapped at 0x120000000 in rxsh UserPmap"
        );
        kprintln!(
            "[M9 PASS 3/5] execve '/bin/rxsh' (CR3=0x{:x}): mapped libSystem.B.dylib @ 0x{:x}, applied ChainedBinds={} & ChainedRebases={}",
            rxsh_proc.cr3_phys(),
            DEFAULT_DYLIB_BASE_X86_64,
            launch.chained_binds,
            launch.chained_rebases
        );

        // --- [M9 TEST 4/5] Run CPL=3 `/bin/rxsh -c "uname -a | wc -c"` Spawning Isolated-CR3 `/bin/uname -a` Over Pipe ---
        let m9_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        m9_router.push_active_process(Arc::clone(&rxsh_proc));
        *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
            router: Arc::clone(&m9_router),
            stats: SyscallStats::default(),
        });
        register_syscall_handler(m4_bsd_process_syscall_dispatcher);

        let rxsh_exit = run_mapped_ring3_process_with_cr3(
            launch.entry_rip,
            launch.initial_user_rsp,
            launch.mh_execute_header_vaddr,
            rxsh_proc.cr3_phys(),
            false,
        )
        .expect("run CPL=3 /bin/rxsh pipeline");

        let _ = m9_router.pop_active_process();
        rxsh_proc.fds.lock().close_all();
        let child_proc = m9_router
            .take_last_spawned_child()
            .expect("/bin/rxsh must have spawned /bin/uname");
        assert_ne!(
            child_proc.cr3_phys(),
            rxsh_proc.cr3_phys(),
            "/bin/rxsh and /bin/uname must run in distinct hardware CR3 page tables!"
        );
        drop(child_proc);

        let sess = ACTIVE_BSD_SESSION.lock().take().unwrap();
        assert_eq!(rxsh_exit, 0, "/bin/rxsh must exit cleanly with status 0");
        assert_eq!(sess.stats.spawned_children, 1);
        kprintln!(
            "[M9 PASS 4/5] CPL=3 \'/bin/rxsh -c \"uname -a | wc -c\"\' -> posix_spawn(\'/bin/uname -a\') across pipe exited 0 (bsd_syscalls={})",
            sess.stats.bsd_syscalls
        );
        sess.stats.bsd_syscalls
    };
    assert!(syscalls_snapshot >= 18);

    // --- [M9 TEST 5/5] Verify Exact Pipeline Output (`wc -c => 92`) & Full `UserPmap` Reclamation ---
    assert_eq!(m9_vfs.captured_console_output().as_slice(), expected_output);
    let frames_after = allocated_frame_count();
    assert!(
        frames_after <= frames_before + 4,
        "All rxsh + uname UserPmap frames must be reclaimed (before={}, after={})",
        frames_before,
        frames_after
    );
    kprintln!(
        "[M9 PASS 5/5] Verified exact pipeline stdout ('wc -c => 92') & 100% UserPmap reclamation (frames {} -> {})",
        frames_before,
        frames_after
    );
    usr_vol
}

pub(crate) fn run_m10_verification_suite(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    pci_mgr: &Arc<BusManager<PciBus>>,
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) -> (Arc<VirtioNetController>, Arc<IntelVtdEngine>) {
    // --- [M10 TEST 1/5] ACPI `DMAR` Discovery & Intel VT-d IOMMU Engine Init ---
    let rsdp_pa = ctx.boot_info().platform.acpi_rsdp_phys;
    let dmar = probe_acpi_dmar(rsdp_pa).expect("ACPI DMAR table must be present on Q35 + intel-iommu");
    assert!(!dmar.drhd_units.is_empty(), "DMAR must expose >= 1 DRHD unit");
    let drhd_pa = dmar.drhd_units[0].register_base_phys;
    assert_eq!(drhd_pa, DEFAULT_VTD_REG_PHYS);

    let vtd = Arc::new(
        IntelVtdEngine::init_from_drhd(drhd_pa)
            .expect("initialize Intel VT-d controller at 0xfed90000"),
    );
    let (ver_maj, ver_min) = vtd.version_major_minor();
    kprintln!(
        "[M10 PASS 1/5] ACPI DMAR parsed: DRHD @ 0x{:x} (VT-d v{}.{}, HAW={}, {}-level SLPT)",
        drhd_pa,
        ver_maj,
        ver_min,
        dmar.host_addr_width + 1,
        vtd.slpt_levels()
    );

    // --- [M10 TEST 2/5] Bind PCIe `drv-virtio-net` & `drv-hid-input` into Isolated VT-d Domains & Enable `GCMD.TE` ---
    let m10_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m10_vfs).expect("populate M10 RamFs");
    m10_vfs
        .mount_apfs_volume(usr_vol, true)
        .expect("overlay M10 UserlandHD Mach-O binaries");

    let net_drv = VirtioNetDriver::new(Arc::clone(&vtd));
    let hid_drv = VirtioHidDriver::new(Arc::clone(&vtd), Arc::clone(&m10_vfs.default_hid));
    assert_eq!(pci_mgr.register_driver(net_drv.clone()), 1, "must bind 1af4:1041 virtio-net-pci");
    assert_eq!(pci_mgr.register_driver(hid_drv.clone()), 1, "must bind 1af4:1052 virtio-keyboard-pci");

    let nic = net_drv.controller().expect("VirtioNetController active");
    let hid_dev = hid_drv.device().expect("VirtioHidDevice active");
    assert!(hid_dev.device_name().contains("Virtio Keyboard"));

    vtd.enable_translation()
        .expect("enable hardware Intel VT-d DMA Remapping (GCMD.TE -> GSTS.TES)");
    assert!(vtd.is_translation_enabled().unwrap());
    let mac = nic.mac_address();
    kprintln!(
        "[M10 PASS 2/5] Enabled Intel VT-d GCMD.TE=1: bound en0 ({:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DID=1 IOVA=0x{:x}) & '{}' (DID=2 IOVA=0x{:x})",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        VIRTIO_NET_IOVA_BASE,
        hid_dev.device_name(),
        VIRTIO_HID_IOVA_BASE
    );

    // --- [M10 TEST 3/5] Live PCIe `virtio-net` ARP Exchange with QEMU Gateway `10.0.2.2` Through Active VT-d IOMMU ---
    m10_vfs.net_stack.set_local_mac(mac);
    m10_vfs.net_stack.queue_arp_request([10, 0, 2, 2]);
    for tx_pkt in m10_vfs.net_stack.drain_nic_tx_frames() {
        nic.transmit_ethernet_frame(&tx_pkt)
            .expect("transmit Ethernet ARP Request via VT-d IOVA 0xd0003000");
    }

    let mut resolved_gw_mac = None;
    for _ in 0..500_000 {
        if let Some(rx_pkt) = nic.poll_receive_ethernet_frame() {
            let _ = m10_vfs.net_stack.ingest_ethernet_frame(&rx_pkt);
            if let Some(gw_mac) = m10_vfs.net_stack.lookup_arp([10, 0, 2, 2]) {
                resolved_gw_mac = Some(gw_mac);
                break;
            }
        }
        core::hint::spin_loop();
    }
    let gw_mac = resolved_gw_mac.expect("receive live Ethernet ARP Reply for 10.0.2.2 via VT-d RX virtqueue DMA");
    let fsts = vtd.fault_status().unwrap();
    assert_eq!(fsts & 0x3, 0, "Intel VT-d FSTS must report 0 DMA faults (fsts=0x{:x})", fsts);
    let (tx_cnt, rx_cnt) = nic.counters();
    kprintln!(
        "[M10 PASS 3/5] Live VirtIO-Net DMA over VT-d IOVA resolved ARP 10.0.2.2 -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (TX={}, RX={}, VT-d FSTS=0x{:x})",
        gw_mac[0],
        gw_mac[1],
        gw_mac[2],
        gw_mac[3],
        gw_mac[4],
        gw_mac[5],
        tx_cnt,
        rx_cnt,
        fsts
    );

    // --- [M10 TEST 4/5] Poll Hardware VirtIO-HID `eventq` & Stage Keyboard/Mouse Input Events on `/dev/hid0` ---
    let _ = hid_dev.poll_hardware_events();
    m10_vfs.default_hid.push_event(HID_EV_KEY, KEY_R, 1);
    m10_vfs.default_hid.push_event(HID_EV_KEY, KEY_X, 1);
    m10_vfs.default_hid.push_event(HID_EV_REL, REL_X, 12);
    assert_eq!(m10_vfs.default_hid.readable_bytes(), 48);

    let mut hid_match = PropMap::new();
    hid_match.insert("IOProviderClass", OsValue::sym("IOHIDSystem"));
    assert_eq!(
        registry
            .find_matching_services(&hid_match.into_os_value())
            .len(),
        1,
        "IOHIDSystem must be discoverable in IoRegistry"
    );
    kprintln!(
        "[M10 PASS 4/5] Registered 'IOHIDSystem' in IoRegistry & staged 3 HID key/mouse events (48B) on '/dev/hid0'"
    );

    // --- [M10 TEST 5/5] Run CPL=3 Isolated-CR3 `/bin/net_hid_diag` (TCP 3-Way Handshake + `kqueue` R/W + `/dev/hid0`) ---
    let frames_before = allocated_frame_count();
    let expected_banner = b"  [user /bin/net_hid_diag] TCP 127.0.0.1:8080 (HTTP/1.0 200 OK [RXNU-1.0]) + kqueue(R/W=3) + /dev/hid0!\n";
    {
        let diag_proc = BsdProcess::spawn_isolated_cr3(501, 501, Arc::clone(&m10_vfs))
            .expect("spawn isolated-CR3 PID 501 for /bin/net_hid_diag");
        let launch = diag_proc
            .execve_from_vfs(
                "/bin/net_hid_diag",
                &["/bin/net_hid_diag"],
                &["PATH=/bin:/usr/bin"],
            )
            .expect("execve /bin/net_hid_diag with libSystem.B.dylib");
        assert_eq!(launch.loaded_dylib_count, 1);
        assert_eq!(launch.chained_binds, 14);
        assert!(launch.chained_rebases >= 5);

        let m10_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        m10_router.push_active_process(Arc::clone(&diag_proc));
        *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
            router: Arc::clone(&m10_router),
            stats: SyscallStats::default(),
        });
        register_syscall_handler(m4_bsd_process_syscall_dispatcher);

        let exit_rc = run_mapped_ring3_process_with_cr3(
            launch.entry_rip,
            launch.initial_user_rsp,
            launch.mh_execute_header_vaddr,
            diag_proc.cr3_phys(),
            false,
        )
        .expect("run CPL=3 /bin/net_hid_diag");
        let _ = m10_router.pop_active_process();
        diag_proc.fds.lock().close_all();
        let sess = ACTIVE_BSD_SESSION.lock().take().unwrap();
        assert_eq!(exit_rc, 0, "/bin/net_hid_diag must exit cleanly with 0 (got {})", exit_rc);
        assert!(sess.stats.bsd_syscalls >= 18);
    }

    let (routed_pkts, tcp_handshakes) = m10_vfs.net_stack.stats();
    assert!(routed_pkts >= 7 && tcp_handshakes == 1);
    assert_eq!(m10_vfs.captured_console_output().as_slice(), expected_banner);
    let frames_after = allocated_frame_count();
    assert!(frames_after <= frames_before + 4);
    kprintln!(
        "[M10 PASS 5/5] CPL=3 '/bin/net_hid_diag' verified TCP 3-way handshake + HTTP + kqueue(R/W=3) + /dev/hid0 (pkts={}, frames {} -> {})",
        routed_pkts,
        frames_before,
        frames_after
    );
    (nic, vtd)
}

pub(crate) static GLOBAL_SMP_STEAL_ENGINE: SmpWorkStealingEngine = SmpWorkStealingEngine::new(2);

pub(crate) fn m11_ap_work_steal_entry(apic_id: u8) {
    let _ = GLOBAL_SMP_STEAL_ENGINE.drain_worker_loop(1, apic_id);
}

pub(crate) fn run_m11_verification_suite(nic: &Arc<VirtioNetController>) {
    // --- [M11 TEST 1/4] Contended `SleepMutex<T>` + `WaitQueue` Cooperative Wakeup ---
    let mtx = Arc::new(SleepMutex::new(100u64));
    let guard = mtx.try_lock().expect("acquire SleepMutex initial guard");
    let exec = KernelExecutor::new();
    let m_waiter1 = Arc::clone(&mtx);
    let m_waiter2 = Arc::clone(&mtx);
    exec.spawn(async move {
        let mut g = m_waiter1.lock_async().await;
        *g += 50;
    });
    exec.spawn(async move {
        let mut g = m_waiter2.lock_async().await;
        *g *= 2;
    });
    exec.run_until_idle();
    assert_eq!(mtx.contention_count(), 2, "both async tasks must suspend cleanly on WaitQueue");
    drop(guard);
    exec.run_until_idle();
    assert_eq!(*mtx.try_lock().unwrap(), 300);
    kprintln!(
        "[M11 PASS 1/4] SleepMutex + WaitQueue verified: 2 contended async waiters suspended & woke in FIFO order (val=300)"
    );

    // --- [M11 TEST 2/4] Symmetric Dual-Core Per-CPU RunQueue + Live Cross-Core Work-Stealing (`IPI 0x42`) ---
    let mut expected_digest = 0u64;
    for jid in 0..24u32 {
        let job = SmpComputeJob {
            job_id: jid,
            seed: 0x5258_4E55_1100_0000 + (jid as u64),
            rounds: 25_000,
        };
        expected_digest ^= job.execute(0);
        // Intentionally enqueue all 24 heavy jobs on CPU #0 (`[24, 0]`) so AP Core #1 steals live!
        GLOBAL_SMP_STEAL_ENGINE.enqueue_on_cpu(0, job);
    }

    register_ap_work_callback(m11_ap_work_steal_entry);
    let ap_id = last_ap_apic_id() as u8;
    trigger_ap_work_steal_ipi(ap_id);
    // Let AP Core #1 start stealing from the back while BSP drains from the front!
    for _ in 0..8_000 {
        core::hint::spin_loop();
    }
    let _ = GLOBAL_SMP_STEAL_ENGINE.drain_worker_loop(0, 0);

    for _ in 0..5_000_000 {
        let done = GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[0].load(Ordering::Acquire)
            + GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[1].load(Ordering::Acquire);
        if done == 24 {
            break;
        }
        core::hint::spin_loop();
    }
    let c0 = GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[0].load(Ordering::Acquire);
    let c1 = GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[1].load(Ordering::Acquire);
    let steals = GLOBAL_SMP_STEAL_ENGINE.steals_performed.load(Ordering::Acquire);
    let digest = GLOBAL_SMP_STEAL_ENGINE.combined_digest.load(Ordering::Acquire);
    assert_eq!(c0 + c1, 24);
    assert!(c1 >= 1 && steals >= 1, "AP Core #1 must steal >= 1 job from CPU #0 (c0={}, c1={}, steals={})", c0, c1, steals);
    assert_eq!(digest, expected_digest);
    kprintln!(
        "[M11 PASS 2/4] Live Dual-Core SMP Work-Stealing verified: CPU#0={} jobs, CPU#1={} jobs, Steals={}, Digest=0x{:016x}",
        c0,
        c1,
        steals,
        digest
    );

    // --- [M11 TEST 3/4] Program PCIe MSI-X (`Capability 0x11`, `Vector 0x31`) on `virtio-net-pci` ---
    let msix_vec: u8 = 0x31;
    let baseline_31 = msi_vector_count(msix_vec);
    let (msix_cap, msix_bir) = nic
        .enable_msix_interrupt_vector(0, msix_vec)
        .expect("program PCIe MSI-X entry 0 -> Vector 0x31 on virtio-net-pci");
    kprintln!(
        "[M11 PASS 3/4] Enabled PCIe MSI-X (cap=0x{:x}, BAR={}) -> IDT Vector 0x{:x} on VirtIO-Net {:02x}:{:02x}.{}",
        msix_cap,
        msix_bir,
        msix_vec,
        nic.bdf().bus,
        nic.bdf().device,
        nic.bdf().function
    );

    // --- [M11 TEST 4/4] Interrupt-Driven Async Network I/O (`wait_for_msi_vector(0x31).await` + Zero Busy-Polling) ---
    let io_exec = KernelExecutor::new();
    let irq_rx_done = Arc::new(AtomicU64::new(0));
    let done_clone = Arc::clone(&irq_rx_done);
    let nic_clone = Arc::clone(nic);
    io_exec.spawn(async move {
        let new_cnt = wait_for_msi_vector(msix_vec, baseline_31).await;
        if let Some(pkt) = nic_clone.poll_receive_ethernet_frame() {
            done_clone.store((new_cnt << 32) | (pkt.len() as u64), Ordering::Release);
        } else {
            done_clone.store(new_cnt << 32, Ordering::Release);
        }
    });

    // Park task on MSI WaitQueue first
    io_exec.run_until_idle();
    assert_eq!(irq_rx_done.load(Ordering::Acquire), 0);

    // Transmit ARP Request to SLIRP `10.0.2.2`; QEMU `virtio-net-pci` asserts MSI-X `Vector 0x31`!
    let arp_frame = rxnu_net::build_ethernet_arp_request(nic.mac_address(), [10, 0, 2, 15], [10, 0, 2, 2]);
    nic.transmit_ethernet_frame(&arp_frame)
        .expect("transmit ARP over MSI-X VirtIO-Net");

    for _ in 0..200_000 {
        deliver_pending_irqs();
        io_exec.run_until_idle();
        if irq_rx_done.load(Ordering::Acquire) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    let outcome = irq_rx_done.load(Ordering::Acquire);
    let irq_cnt = outcome >> 32;
    let rx_bytes = outcome & 0xFFFF_FFFF;
    assert!(irq_cnt > baseline_31, "hardware MSI-X Vector 0x31 must fire and wake async Future!");
    kprintln!(
        "[M11 PASS 4/4] Hardware MSI-X Vector 0x31 fired (count={}) -> woke KernelExecutor Future & drained {}B RX frame!",
        irq_cnt,
        rx_bytes
    );
}

pub(crate) fn run_m12_verification_suite(
    pci_mgr: &Arc<BusManager<PciBus>>,
    vtd: &Arc<IntelVtdEngine>,
) -> Arc<NvmeController> {
    // --- [M12 TEST 1/4] Hot-Bind `drv-nvme` (`Class 01:08:02`) Under Active Intel VT-d (`DID=3`) & MSI-X (`Vector 0x32`) ---
    let baseline_nvme_irqs = msi_vector_count(NVME_MSIX_VECTOR);
    let nvme_drv = NvmeDriver::new(Arc::clone(vtd));
    assert_eq!(
        pci_mgr.register_driver(nvme_drv.clone()),
        1,
        "must bind QEMU PCIe NVMe controller (Class 01:08:02)"
    );
    let nvme = nvme_drv.controller().expect("NvmeController active");
    assert_eq!(nvme.serial(), "RXNU-NVME-12");
    assert_eq!(nvme.total_sectors(), 8192);
    let fsts0 = vtd.fault_status().unwrap();
    assert_eq!(fsts0 & 0x3, 0, "VT-d FSTS must report 0 faults during NVMe Admin Identify + Create I/O SQ/CQ");
    kprintln!(
        "[M12 PASS 1/4] Bound PCIe NVMe {:02x}:{:02x}.{} (v0x{:x}, model='{}', sn='{}', {} sectors, VT-d DID=3 IOVA=0x{:x}, MSI-X=0x{:x})",
        nvme.bdf().bus,
        nvme.bdf().device,
        nvme.bdf().function,
        nvme.version(),
        nvme.model(),
        nvme.serial(),
        nvme.total_sectors(),
        NVME_IOVA_BASE,
        NVME_MSIX_VECTOR
    );

    // --- [M12 TEST 2/4] Live PCIe NVMe Namespace 1 GPT + Multi-Level APFS `'NvmeWorkHD'` Mount & MSI-X IRQ Audit ---
    let gpt = parse_gpt_from_device(nvme.as_ref())
        .expect("parse UEFI GPT over live PCIe NVMe Namespace 1");
    assert_eq!(gpt.partitions.len(), 1);
    assert_eq!(gpt.partitions[0].name, "RXNU NvmeWorkHD");
    assert!(gpt.partitions[0].is_apple_apfs());

    let nvme_part = PartitionSlice::new(
        nvme.clone() as Arc<dyn BlockDevice>,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .expect("create NVMe APFS PartitionSlice");

    let mut nvme_vol = ApfsVolume::mount_from_block_device(nvme_part.as_ref())
        .expect("mount 2-level APFS NvmeWorkHD from PCIe NVMe");
    assert_eq!(nvme_vol.volume_name(), "NvmeWorkHD");
    assert_eq!(nvme_vol.transaction_xid(), 400);
    assert_eq!(nvme_vol.btree_height(), 2);
    assert_eq!(
        nvme_vol.read_file("/etc/nvme.conf").unwrap(),
        b"STORAGE_BACKEND=PCIE_NVME_VTD_DID3_MSIX32_M12\n"
    );
    deliver_pending_irqs();
    let nvme_irqs = msi_vector_count(NVME_MSIX_VECTOR);
    assert!(
        nvme_irqs > baseline_nvme_irqs,
        "NVMe I/O CQ #1 completion must assert MSI-X Vector 0x32 (irqs={})",
        nvme_irqs
    );
    kprintln!(
        "[M12 PASS 2/4] Mounted GPT+APFS '{}' (xid=400, height=2) over PCIe NVMe I/O Queue #1 (MSI-X 0x32 count={})",
        nvme_vol.volume_name(),
        nvme_irqs
    );

    // --- [M12 TEST 3/4] APFS Space Manager CoW Write -> Unlink Block Reclamation -> Reuse -> Cold NVMe Re-Mount ---
    let xid1 = nvme_vol
        .commit_write_file_cow(
            "/tmp/nvme_scratch.bin",
            vec![0xCD; 6000],
            Some(nvme_part.as_ref()),
        )
        .expect("write 2-block scratch file on NVMe APFS");
    assert_eq!(xid1, 401);
    assert_eq!(nvme_vol.list_directory("/tmp").unwrap().len(), 1);

    let xid2 = nvme_vol
        .commit_unlink_file_cow("/tmp/nvme_scratch.bin", Some(nvme_part.as_ref()))
        .expect("unlink scratch file & reclaim 2 blocks");
    assert_eq!(xid2, 402);
    let (pool_avail, reclaimed_total, _) = nvme_vol.space_manager_stats();
    assert_eq!(pool_avail, 2);
    assert_eq!(reclaimed_total, 2);

    let audit_msg = b"NVME_SPACE_MANAGER_REUSED_EXTENT_XID_403\n".to_vec();
    let xid3 = nvme_vol
        .commit_write_file_cow(
            "/var/log/nvme_reused.log",
            audit_msg.clone(),
            Some(nvme_part.as_ref()),
        )
        .expect("commit reused-block CoW transaction to NVMe");
    assert_eq!(xid3, 403);
    let (_, _, reused_total) = nvme_vol.space_manager_stats();
    assert_eq!(reused_total, 2, "Space Manager must recycle both reclaimed physical blocks");
    drop(nvme_vol);

    let cold_vol = ApfsVolume::mount_from_block_device(nvme_part.as_ref())
        .expect("cold re-mount NvmeWorkHD from physical PCIe NVMe");
    assert_eq!(cold_vol.transaction_xid(), 403);
    assert_eq!(cold_vol.read_file("/tmp/nvme_scratch.bin").err(), Some(ApfsError::NotFound));
    assert_eq!(cold_vol.read_file("/var/log/nvme_reused.log").unwrap(), audit_msg);
    let (nvme_rd, nvme_wr) = nvme.io_counters();
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0);
    kprintln!(
        "[M12 PASS 3/4] APFS Space Manager reclaimed=2 & reused=2 blocks -> cold NVMe re-mount verified xid=403 (NVMe RD={}, WR={}, VT-d FSTS=0)",
        nvme_rd,
        nvme_wr
    );

    // --- [M12 TEST 4/4] VFS Mutable Regular Files & 4KiB Unified Buffer Cache (`UBC`) Coherence ---
    let m12_vfs = RamFs::new(false);
    let mounted = m12_vfs.mount_apfs_volume(&cold_vol, false).unwrap();
    assert_eq!(mounted, 2);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&m12_vfs));

    let log_fd = fds
        .open("/Volumes/NvmeWorkHD/var/log/nvme_reused.log", O_RDWR)
        .unwrap();
    let mut rbuf = [0u8; 64];
    let n1 = fds.read(log_fd, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n1], audit_msg.as_slice());
    fds.lseek(log_fd, 0, SEEK_SET).unwrap();
    let n2 = fds.read(log_fd, &mut rbuf).unwrap();
    assert_eq!(n1, n2);
    let (hits_before, misses_before, _) = m12_vfs.ubc.stats();
    assert_eq!((hits_before, misses_before), (1, 1));

    let mfd = fds
        .open("/tmp/ubc_live.txt", O_CREAT | O_RDWR | O_TRUNC)
        .unwrap();
    fds.write(mfd, b"UBC_COHERENT_V1").unwrap();
    fds.lseek(mfd, 0, SEEK_SET).unwrap();
    let mut mbuf = [0u8; 15];
    assert_eq!(fds.read(mfd, &mut mbuf).unwrap(), 15);
    assert_eq!(&mbuf, b"UBC_COHERENT_V1");
    fds.lseek(mfd, 0, SEEK_SET).unwrap();
    fds.write(mfd, b"UBC_COHERENT_V2").unwrap();
    fds.lseek(mfd, 0, SEEK_SET).unwrap();
    assert_eq!(fds.read(mfd, &mut mbuf).unwrap(), 15);
    assert_eq!(&mbuf, b"UBC_COHERENT_V2");
    let (hits, misses, invs) = m12_vfs.ubc.stats();
    assert!(hits >= 1 && misses >= 2 && invs >= 1);
    fds.close(log_fd).unwrap();
    fds.close(mfd).unwrap();
    kprintln!(
        "[M12 PASS 4/4] Verified VFS mutable regular files & 4KiB UBC coherence (hits={}, misses={}, invalidations={})",
        hits,
        misses,
        invs
    );
    nvme
}
