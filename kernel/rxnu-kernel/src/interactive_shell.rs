//! Interactive Serial / VT100 GOP Shell Launcher (`rxsh` & Native macOS 15.2 `/bin/bash`).

use crate::*;

pub(crate) fn boot_interactive_shell(ctx: &HalContext) -> ! {
    use rxnu_net::{
        build_dhcp_discover_frame, build_dhcp_request_frame, build_ethernet_arp_request,
        parse_dhcp_packet, parse_ethernet_frame, ParsedEthEvent, DHCP_MSG_ACK, DHCP_MSG_OFFER,
        IPPROTO_UDP,
    };

    kprintln!("[rxnu-shell] Initializing hardware for interactive COM1 serial shell...");

    // 1. PCIe ECAM + Dynamic `.rkext` SATA AHCI Driver
    let (registry, pci_mgr) = m2_test_3_pcie_ecam_enumeration(ctx);
    let _loaded_ahci_rkext = m2_test_4_dynamic_rkext_load_and_bind(ctx, &registry, &pci_mgr);
    let mig_server = Arc::new(IokitMigServer::new(
        Arc::clone(&registry),
        Arc::new(KernelExecutor::new()),
    ));

    // 2. UEFI GOP Framebuffer + Global Commpage v14 + Dual-Core SMP
    let _ = register_gop_framebuffer(&registry, ctx.boot_info().framebuffer);
    let _commpage = MappedCommpage::install_global(
        ctx.boot_info().total_usable_ram_bytes(),
        1,
        0x0000_0001,
    )
    .expect("install global 64-bit Commpage");

    if let Ok(_madt) = init_bsp_lapic_and_smp(ctx.boot_info().platform.acpi_rsdp_phys) {
        let cpus = online_cpu_count();
        update_global_commpage_cpus(cpus as u8);
        kprintln!("[rxnu-shell] SMP online: {} CPU core(s)", cpus);
    }

    // 3. Mount SATA Port 2 UserlandHD (and optional Port 1 DataHD) APFS volumes into RamFs
    let shell_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&shell_vfs).expect("populate base RamFs");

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

    let usr_disk = Arc::new(RkextSataPortBlockDevice {
        uc: Arc::clone(&uc),
        port_idx: 2,
        total_sectors: 8192,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    let usr_gpt = parse_gpt_from_device(usr_disk.as_ref()).expect("parse UserlandHD GPT");
    let usr_part = PartitionSlice::new(
        usr_disk as Arc<dyn BlockDevice>,
        usr_gpt.partitions[0].first_lba,
        usr_gpt.partitions[0].last_lba,
    )
    .expect("UserlandHD partition slice");
    let usr_vol = ApfsVolume::mount_from_block_device(usr_part.as_ref())
        .expect("mount APFS UserlandHD");
    let overlaid = shell_vfs
        .mount_apfs_volume(&usr_vol, true)
        .expect("overlay UserlandHD into root VFS");
    kprintln!("[rxnu-shell] Mounted APFS 'UserlandHD' ({} Mach-O userland files)", overlaid);

    // Optional DataHD on SATA Port 1
    let data_disk = Arc::new(RkextSataPortBlockDevice {
        uc: Arc::clone(&uc),
        port_idx: 1,
        total_sectors: 4096,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    if let Ok(data_gpt) = parse_gpt_from_device(data_disk.as_ref()) {
        if let Some(p0) = data_gpt.partitions.first() {
            if let Ok(data_part) = PartitionSlice::new(
                data_disk as Arc<dyn BlockDevice>,
                p0.first_lba,
                p0.last_lba,
            ) {
                if let Ok(data_vol) = ApfsVolume::mount_from_block_device(data_part.as_ref()) {
                    let _ = shell_vfs.mount_apfs_volume(&data_vol, false);
                    kprintln!("[rxnu-shell] Mounted APFS '/Volumes/{}'", data_vol.volume_name());
                }
            }
        }
    }

    // Provide default `/bin/sh` and `/bin/bash` aliases backed by `/bin/rxsh` (overridden if macOSBaseHD is present)
    if let Ok(rxsh_bytes) = shell_vfs.read_file_bytes("/bin/rxsh") {
        let _ = shell_vfs.insert_file("/bin/sh", (*rxsh_bytes).clone());
        let _ = shell_vfs.insert_file("/bin/bash", (*rxsh_bytes).clone());
    }

    // Optional macOS 15.2 Base System (`macOSBaseHD`) on SATA Port 3 (`./scripts/run_qemu_shell.sh --macos-bash`)
    let mut use_native_macos_bash = false;
    let macos_disk = Arc::new(RkextSataPortBlockDevice {
        uc: Arc::clone(&uc),
        port_idx: 3,
        total_sectors: 1_048_576,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    if let Ok(macos_gpt) = parse_gpt_from_device(macos_disk.as_ref()) {
        if let Some(p0) = macos_gpt.partitions.first() {
            if p0.is_apple_apfs() {
                if let Ok(macos_part) = PartitionSlice::new(
                    macos_disk as Arc<dyn BlockDevice>,
                    p0.first_lba,
                    p0.last_lba,
                ) {
                    if let Ok(svol) = ApfsStreamingVolume::open_streaming(macos_part) {
                        let svol_arc = Arc::new(rxnu_hal::sync::IrqRwLock::new(svol));
                        if let Ok((fc, sc, dc)) =
                            shell_vfs.mount_streaming_apfs_volume(svol_arc, true)
                        {
                            let _ = shell_vfs.mkdir("/private");
                            let _ = shell_vfs.mkdir("/private/tmp");
                            let _ = shell_vfs.mkdir("/private/var");
                            let _ = shell_vfs.mkdir("/private/var/root");
                            let _ = shell_vfs.mkdir("/private/etc");
                            let _ = shell_vfs.insert_file(
                                "/private/etc/hosts",
                                b"127.0.0.1	localhost
10.0.3.2	rxnu-host.test
".to_vec(),
                            );
                            let _ = shell_vfs.insert_file(
                                "/private/etc/resolv.conf",
                                b"nameserver 10.0.3.3
".to_vec(),
                            );
                            use_native_macos_bash = true;
                            kprintln!(
                                "[rxnu-shell] Mounted streaming macOS 15.2 APFS 'macOSBaseHD' ({} files, {} symlinks, {} dirs)!",
                                fc, sc, dc
                            );
                        }
                    }
                }
            }
        }
    }

    // 4. Optional Intel VT-d IOMMU (including SATA AHCI DID=6 for streaming demand-paging) + Intel e1000e DHCPv4
    let ahci_dma_pa_opt = match ahci_entry.snapshot_properties().get("CommandListIOVA") {
        Some(OsValue::Number { value, .. }) => Some(*value),
        _ => None,
    };
    if let Some(dmar) = probe_acpi_dmar(ctx.boot_info().platform.acpi_rsdp_phys) {
        if let Some(drhd) = dmar.drhd_units.first() {
            if let Ok(vtd_raw) = IntelVtdEngine::init_from_drhd(drhd.register_base_phys) {
                let vtd = Arc::new(vtd_raw);
                if let Some(ahci_dma_pa) = ahci_dma_pa_opt {
                    if let Ok(ahci_dom) = vtd.create_domain(6) {
                        let map_base = (ahci_dma_pa & !0xFFFu64).saturating_sub(0x4000);
                        for p in 0..12u64 {
                            let pa = map_base + p * 0x1000;
                            let _ = ahci_dom.map_iova_4k(pa, pa, true, true);
                        }
                        let _ = vtd.attach_pci_device(0, 0x1f, 2, &ahci_dom);
                    }
                }
                let _ = vtd.enable_translation();
                let e1000_drv = E1000eDriver::new(Arc::clone(&vtd));
                if pci_mgr.register_driver(e1000_drv.clone()) >= 1 {
                    if let Some(e1000) = e1000_drv.controller() {
                        let mac = e1000.mac_address();
                        let dhcp_xid: u32 = 0x5258_5348;
                        let disc = build_dhcp_discover_frame(mac, dhcp_xid);
                        let _ = e1000.transmit_ethernet_frame(&disc);
                        let mut offer_opt = None;
                        for _ in 0..400_000 {
                            if let Some(rx) = e1000.poll_receive_frame() {
                                if let Ok(ParsedEthEvent::Ipv4Packet {
                                    proto: IPPROTO_UDP,
                                    l4_payload,
                                    ..
                                }) = parse_ethernet_frame(&rx)
                                {
                                    if let Ok((DHCP_MSG_OFFER, lease)) =
                                        parse_dhcp_packet(&l4_payload, dhcp_xid)
                                    {
                                        offer_opt = Some(lease);
                                        break;
                                    }
                                }
                            }
                            core::hint::spin_loop();
                        }
                        if let Some(offer) = offer_opt {
                            let req = build_dhcp_request_frame(
                                mac,
                                dhcp_xid,
                                offer.yiaddr,
                                offer.server_ip,
                            );
                            let _ = e1000.transmit_ethernet_frame(&req);
                            let mut ack_opt = None;
                            for _ in 0..400_000 {
                                if let Some(rx) = e1000.poll_receive_frame() {
                                    if let Ok(ParsedEthEvent::Ipv4Packet {
                                        proto: IPPROTO_UDP,
                                        l4_payload,
                                        ..
                                    }) = parse_ethernet_frame(&rx)
                                    {
                                        if let Ok((DHCP_MSG_ACK, lease)) =
                                            parse_dhcp_packet(&l4_payload, dhcp_xid)
                                        {
                                            ack_opt = Some(lease);
                                            break;
                                        }
                                    }
                                }
                                core::hint::spin_loop();
                            }
                            if let Some(lease) = ack_opt {
                                let arp_q =
                                    build_ethernet_arp_request(mac, lease.yiaddr, lease.router_ip);
                                let _ = e1000.transmit_ethernet_frame(&arp_q);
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
                                {
                                    let mut g = LIVE_E1000E_STATE.write();
                                    *g = Some((
                                        Arc::clone(&e1000),
                                        mac,
                                        lease.yiaddr,
                                        gw_mac,
                                        lease.router_ip,
                                    ));
                                    crate::phases_m19_m21::HAS_LIVE_E1000E_STATE
                                        .store(true, core::sync::atomic::Ordering::Release);
                                }
                                register_hw_network_hooks(
                                    Some(kernel_hw_ifconfig_report),
                                    Some(kernel_hw_e1000e_ping),
                                );
                                let _ = bind_vfs_net_stack_to_live_e1000e(&shell_vfs);
                                kprintln!(
                                    "[rxnu-shell] e1000e en1 online via DHCPv4 & bridged to BSD sockets: {}.{}.{}.{} (gw {}.{}.{}.{})",
                                    lease.yiaddr[0],
                                    lease.yiaddr[1],
                                    lease.yiaddr[2],
                                    lease.yiaddr[3],
                                    lease.router_ip[0],
                                    lease.router_ip[1],
                                    lease.router_ip[2],
                                    lease.router_ip[3]
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. Enable interactive COM1 serial input & launch official Apple `/bin/bash -i` (if macOSBaseHD attached) or `/bin/rxsh -i`!
    shell_vfs.set_interactive_serial_input(true);

    let init_pid = if use_native_macos_bash { 100 } else { 1 };
    let sh_proc = BsdProcess::spawn_isolated_cr3(init_pid, 0, Arc::clone(&shell_vfs))
        .expect("spawn isolated-CR3 PID 1 for interactive shell");
    let sh_launch = if use_native_macos_bash {
        kprintln!("[rxnu-shell] Launching official Apple macOS 15.2 /bin/bash (/bin/ps & /usr/bin/curl ready)...");
        sh_proc
            .execve_from_vfs(
                "/bin/bash",
                &["/bin/bash", "--noprofile", "--norc", "-i"],
                &[
                    "PATH=/bin:/sbin:/usr/bin",
                    "HOME=/var/root",
                    "USER=root",
                    "LOGNAME=root",
                    "SHELL=/bin/bash",
                    "TERM=vt100",
                    "PS1=rxnu-macos15# ",
                    "XPC_NULL_BOOTSTRAP=1",
                    "CURL_SSL_BACKEND=openssl",
                ],
            )
            .expect("execve official Apple /bin/bash -i")
    } else {
        sh_proc
            .execve_from_vfs(
                "/bin/rxsh",
                &["/bin/rxsh", "-i"],
                &[
                    "PATH=/bin:/sbin:/usr/bin",
                    "SHELL=/bin/rxsh",
                    "TERM=xterm-256color",
                ],
            )
            .expect("execve /bin/rxsh -i")
    };

    let sh_router = XnuSyscallRouter::new(Arc::clone(&mig_server));
    let _ = run_interactive_preemptive_process(sh_router, sh_proc, sh_launch, 18_000);

    kprintln!("\n[rxnu-shell] Shell exited cleanly. Powering off QEMU...");
    halt_or_qemu_exit(QemuExitCode::Success)
}
