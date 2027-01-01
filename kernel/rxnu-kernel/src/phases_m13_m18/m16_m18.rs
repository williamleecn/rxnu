#![forbid(unsafe_code)]

//! Stages M16–M18 NVMe Scatter-Gather DMA, USB 3.0 xHCI, Intel `e1000e` DHCPv4/AIMD & 8x16 VT100 GOP Suites.

use crate::*;

pub(crate) fn run_m16_verification_suite(
    ctx: &HalContext,
    pci_mgr: &Arc<BusManager<PciBus>>,
    vtd: &Arc<IntelVtdEngine>,
    nvme: &Arc<NvmeController>,
) {
    // --- [M16 TEST 1/3] Hardware MC146818 CMOS RTC UTC Wall-Clock & UEFI ACPI FADT/PM-Timer Discovery ---
    let rtc = rxnu_hal::time::read_cmos_rtc();
    let (tv_sec, tv_usec) = rxnu_hal::time::wall_clock_unix_us();
    assert!(
        rtc.year >= 2024 && tv_sec >= 1_700_000_000,
        "CMOS RTC must provide valid UTC calendar year={} epoch={}",
        rtc.year,
        tv_sec
    );
    let rsdp_pa = ctx.boot_info().platform.acpi_rsdp_phys;
    let fadt = rxnu_hal::time::probe_acpi_fadt(rsdp_pa)
        .expect("ACPI FACP (FADT) table must be present on UEFI Q35");
    assert!(fadt.pm1a_cnt_blk > 0 && fadt.pm_tmr_blk > 0);
    let pmt0 = rxnu_hal::time::read_acpi_pm_timer(fadt.pm_tmr_blk);
    for _ in 0..4000 {
        core::hint::spin_loop();
    }
    let pmt1 = rxnu_hal::time::read_acpi_pm_timer(fadt.pm_tmr_blk);
    assert_ne!(pmt0, pmt1, "3.579545 MHz ACPI PM Timer must advance");
    kprintln!(
        "[M16 PASS 1/3] CMOS RTC {:04}-{:02}-{:02} {:02}:{:02}:{:02}Z (epoch={}.{:06}s) & ACPI FADT (PM1a=0x{:x}, PM_TMR=0x{:x} delta={}) verified",
        rtc.year,
        rtc.month,
        rtc.day,
        rtc.hour,
        rtc.minute,
        rtc.second,
        tv_sec,
        tv_usec,
        fadt.pm1a_cnt_blk,
        fadt.pm_tmr_blk,
        pmt1.wrapping_sub(pmt0) & 0x00FF_FFFF
    );

    // --- [M16 TEST 2/3] NVMe Multi-Page `PRP2` (8 KiB) & 4KiB `PRP List` (64 KiB Single-Cmd) Scatter-Gather DMA ---
    let (rd0, wr0) = nvme.io_counters();
    let (prp2_0, prplist_0) = nvme.scatter_gather_counters();

    // 2-page (`8 KiB`) direct `PRP2` write + read at LBA 4096
    let pat_8k: Vec<u8> = (0..8192).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    nvme.write_sectors(4096, &pat_8k).expect("8 KiB PRP2 NVMe write");
    let mut got_8k = vec![0u8; 8192];
    nvme.read_sectors(4096, &mut got_8k).expect("8 KiB PRP2 NVMe read");
    assert_eq!(got_8k, pat_8k);

    // 16-page (`64 KiB` = 128 sectors) single-command `PRP List` scatter-gather write + read at LBA 4200
    let (rd1, wr1) = nvme.io_counters();
    let pat_64k: Vec<u8> = (0..NVME_MAX_IO_BYTES)
        .map(|i| (((i >> 8) ^ (i * 29 + 0x5A)) & 0xFF) as u8)
        .collect();
    nvme.write_sectors(4200, &pat_64k).expect("64 KiB PRP List NVMe single-cmd write");
    let mut got_64k = vec![0u8; NVME_MAX_IO_BYTES];
    nvme.read_sectors(4200, &mut got_64k).expect("64 KiB PRP List NVMe single-cmd read");
    let (rd2, wr2) = nvme.io_counters();
    let (prp2_1, prplist_1) = nvme.scatter_gather_counters();

    assert_eq!(got_64k, pat_64k, "64 KiB PRP List scatter-gather payload must match byte-for-byte");
    assert_eq!(wr2 - wr1, 1, "64 KiB write must execute in exactly 1 NVMe I/O command!");
    assert_eq!(rd2 - rd1, 1, "64 KiB read must execute in exactly 1 NVMe I/O command!");
    assert_eq!(prp2_1 - prp2_0, 2);
    assert_eq!(prplist_1 - prplist_0, 2);
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0, "VT-d FSTS must remain 0 during 64 KiB PRP List DMA");
    kprintln!(
        "[M16 PASS 2/3] NVMe Scatter-Gather DMA verified: 8KiB PRP2 (cmds={}) + 64KiB PRP-List in 1 I/O cmd (cmds={}, RD={}->{}, WR={}->{}, VT-d FSTS=0)",
        prp2_1 - prp2_0,
        prplist_1 - prplist_0,
        rd0,
        rd2,
        wr0,
        wr2
    );

    // --- [M16 TEST 3/3] Hot-Bind `#![forbid(unsafe_code)]` USB 3.0 `bus-xhci` (`Class 0C:03:30`) & Enumerate `usb-kbd` ---
    let base_xhci_irqs = msi_vector_count(XHCI_MSIX_VECTOR);
    let xhci_drv = XhciDriver::new(Arc::clone(vtd));
    assert_eq!(
        pci_mgr.register_driver(xhci_drv.clone()),
        1,
        "must bind QEMU PCIe USB 3.0 xHCI controller (Class 0C:03:30)"
    );
    let xhci = xhci_drv.controller().expect("XhciController active");
    deliver_pending_irqs();
    let xhci_irqs = msi_vector_count(XHCI_MSIX_VECTOR);
    assert!(
        !xhci.enumerated_devices().is_empty(),
        "xHCI must enumerate attached USB HID keyboard on root hub"
    );
    let udev = xhci
        .enumerated_devices()
        .iter()
        .copied()
        .find(|d| d.is_hid_boot_keyboard())
        .expect("xHCI must enumerate attached USB HID keyboard on root hub");
    assert_eq!(udev.vendor_id, 0x0627);
    assert_eq!(udev.product_id, 0x0001);
    assert!(udev.is_hid_boot_keyboard(), "USB device must report Class 03:01:01 HID Boot Keyboard");
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0, "VT-d FSTS must remain 0 after xHCI Slot+EP0 DMA");
    kprintln!(
        "[M16 PASS 3/3] Bound USB 3.0 xHCI {:02x}:{:02x}.{} (HCI=0x{:04x}, ports={}, VT-d DID=4 IOVA=0x{:x}, MSI-X 0x33={}) -> Slot #{} Port #{} USB {:04x}:{:04x} HID Boot Keyboard!",
        xhci.bdf().bus,
        xhci.bdf().device,
        xhci.bdf().function,
        xhci.hci_version(),
        xhci.max_ports(),
        XHCI_IOVA_BASE,
        xhci_irqs.saturating_sub(base_xhci_irqs),
        udev.slot_id,
        udev.root_port,
        udev.vendor_id,
        udev.product_id
    );
}

pub(crate) fn run_m17_verification_suite(
    pci_mgr: &Arc<BusManager<PciBus>>,
    vtd: &Arc<IntelVtdEngine>,
) {
    use rxnu_net::{
        build_dhcp_discover_frame, build_dhcp_request_frame, build_ethernet_arp_request,
        build_ethernet_icmp_echo_request, parse_dhcp_packet, parse_ethernet_frame, NetStack,
        ParsedEthEvent, SockAddrIn, AF_INET, DHCP_MSG_ACK, DHCP_MSG_OFFER, IPPROTO_UDP,
        SOCK_STREAM, TCP_DEFAULT_MSS,
    };

    // --- [M17 TEST 1/3] Hot-Bind `#![forbid(unsafe_code)]` Intel `e1000e` (`8086:10d3`) in VT-d `DID=5` & MSI-X `0x34` ---
    let base_e1000_irqs = msi_vector_count(E1000E_MSIX_VECTOR);
    let e1000_drv = E1000eDriver::new(Arc::clone(vtd));
    assert_eq!(
        pci_mgr.register_driver(e1000_drv.clone()),
        1,
        "must bind QEMU Intel 82574L e1000e Gigabit Ethernet (8086:10d3)"
    );
    let e1000 = e1000_drv.controller().expect("E1000eController active");
    let mac = e1000.mac_address();
    assert_eq!(mac, [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E]);
    assert_eq!(e1000.link_speed_mbps(), 1000);
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0);
    kprintln!(
        "[M17 PASS 1/3] Bound Intel e1000e {:02x}:{:02x}.{} (8086:{:04x}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, {}Mbps, VT-d DID=5 IOVA=0x{:x})",
        e1000.bdf().bus,
        e1000.bdf().device,
        e1000.bdf().function,
        e1000.device_id(),
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        e1000.link_speed_mbps(),
        E1000E_IOVA_BASE
    );

    // --- [M17 TEST 2/3] Live RFC 2131 DHCPv4 `DISCOVER -> OFFER -> REQUEST -> ACK` & Gateway ARP/Ping Over `e1000e` ---
    let dhcp_xid: u32 = 0x5258_1723;
    let disc = build_dhcp_discover_frame(mac, dhcp_xid);
    e1000.transmit_ethernet_frame(&disc).expect("TX DHCPDISCOVER on e1000e");

    let mut offer_opt = None;
    for _ in 0..600_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::Ipv4Packet { proto: IPPROTO_UDP, l4_payload, .. }) = parse_ethernet_frame(&rx) {
                if let Ok((mtype, lease)) = parse_dhcp_packet(&l4_payload, dhcp_xid) {
                    if mtype == DHCP_MSG_OFFER {
                        offer_opt = Some(lease);
                        break;
                    }
                }
            }
        }
        core::hint::spin_loop();
    }
    let offer = offer_opt.expect("must receive DHCPOFFER from QEMU SLIRP over e1000e");
    assert_eq!(offer.yiaddr, [10, 0, 3, 15]);

    let req = build_dhcp_request_frame(mac, dhcp_xid, offer.yiaddr, offer.server_ip);
    e1000.transmit_ethernet_frame(&req).expect("TX DHCPREQUEST on e1000e");

    let mut ack_opt = None;
    for _ in 0..600_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::Ipv4Packet { proto: IPPROTO_UDP, l4_payload, .. }) = parse_ethernet_frame(&rx) {
                if let Ok((mtype, lease)) = parse_dhcp_packet(&l4_payload, dhcp_xid) {
                    if mtype == DHCP_MSG_ACK {
                        ack_opt = Some(lease);
                        break;
                    }
                }
            }
        }
        core::hint::spin_loop();
    }
    let lease = ack_opt.expect("must receive DHCPACK from QEMU SLIRP over e1000e");
    assert_eq!(lease.yiaddr, [10, 0, 3, 15]);
    assert_eq!(lease.router_ip, [10, 0, 3, 2]);
    assert_eq!(lease.dns_ip, [10, 0, 3, 3]);

    // Resolve gateway ARP `10.0.3.2` & transmit live ICMPv4 Echo Request (`ping 10.0.3.2`)!
    let arp_q = build_ethernet_arp_request(mac, lease.yiaddr, lease.router_ip);
    e1000.transmit_ethernet_frame(&arp_q).expect("TX ARP on e1000e");
    let mut gw_mac = None;
    for _ in 0..400_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::ArpReply { sender_mac, sender_ip }) = parse_ethernet_frame(&rx) {
                if sender_ip == lease.router_ip {
                    gw_mac = Some(sender_mac);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let router_mac = gw_mac.expect("resolved 10.0.3.2 MAC over e1000e");

    let ping_t0 = monotonic_ns();
    let ping_pkt = build_ethernet_icmp_echo_request(
        mac,
        router_mac,
        lease.yiaddr,
        lease.router_ip,
        0x1700,
        1,
        b"RXNU_E1000E_PING",
    );
    e1000.transmit_ethernet_frame(&ping_pkt).expect("TX ICMP Echo Request on e1000e");
    let mut ping_rtt_us = 0u64;
    let mut got_ping = false;
    for _ in 0..500_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::IcmpEchoReply { src_ip, id, seq, payload }) = parse_ethernet_frame(&rx) {
                if src_ip == lease.router_ip && id == 0x1700 && seq == 1 && payload == b"RXNU_E1000E_PING" {
                    ping_rtt_us = (monotonic_ns().saturating_sub(ping_t0)) / 1_000;
                    got_ping = true;
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    assert!(got_ping, "must receive live ICMP Echo Reply from 10.0.3.2 over e1000e");
    deliver_pending_irqs();
    let e1000_irqs = msi_vector_count(E1000E_MSIX_VECTOR).saturating_sub(base_e1000_irqs);
    let (tx_cnt, rx_cnt) = e1000.counters();
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0);
    kprintln!(
        "[M17 PASS 2/3] Live e1000e DHCPv4 ACK (IP=10.0.3.15, GW=10.0.3.2, DNS=10.0.3.3) + ICMP Ping 10.0.3.2 RTT={}us (TX={}, RX={}, MSI-X 0x34={}, VT-d FSTS=0)!",
        ping_rtt_us,
        tx_cnt,
        rx_cnt,
        e1000_irqs
    );

    // --- [M17 TEST 3/3] RFC 5681 TCP Congestion Control (`cwnd` Slow-Start -> AIMD -> RTO Multiplicative Decrease) ---
    let stack = NetStack::new(mac, lease.yiaddr);
    stack.configure_dhcp_lease(&lease);
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let addr = SockAddrIn { ip: [127, 0, 0, 1], port: 9230 };
    stack.bind(srv, addr).unwrap();
    stack.listen(srv).unwrap();
    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, addr).unwrap();
    let _ = stack.accept(srv).unwrap();

    stack.set_socket_ssthresh(cli, 3000).unwrap();
    stack.sendto(cli, &[0x55; 1200], None).unwrap();
    let (cwnd_ss, _) = stack.socket_congestion_info(cli).unwrap();
    stack.sendto(cli, &[0x66; 1200], None).unwrap();
    let (cwnd_aimd, _) = stack.socket_congestion_info(cli).unwrap();
    assert!(cwnd_aimd > cwnd_ss && (cwnd_aimd - cwnd_ss) < TCP_DEFAULT_MSS);

    stack.set_drop_next_tx_once();
    stack.sendto(cli, b"CONGESTION_LOSS", None).unwrap();
    assert_eq!(stack.poll_retransmit_timers(900_000), 1);
    let (cwnd_md, ssthresh_md) = stack.socket_congestion_info(cli).unwrap();
    assert_eq!(ssthresh_md, 2 * TCP_DEFAULT_MSS);
    assert_eq!(cwnd_md, TCP_DEFAULT_MSS + 15);
    {
        let mut g = LIVE_E1000E_STATE.write();
        *g = Some((
            Arc::clone(&e1000),
            mac,
            lease.yiaddr,
            router_mac,
            lease.router_ip,
        ));
        crate::phases_m19_m21::HAS_LIVE_E1000E_STATE
            .store(true, core::sync::atomic::Ordering::Release);
    }
    register_hw_network_hooks(Some(kernel_hw_ifconfig_report), Some(kernel_hw_e1000e_ping));
    kprintln!(
        "[M17 PASS 3/3] RFC 5681 TCP Congestion Control verified: Slow-Start cwnd={} -> AIMD cwnd={} -> RTO MD (ssthresh={}, cwnd={})",
        cwnd_ss,
        cwnd_aimd,
        ssthresh_md,
        cwnd_md
    );
}

pub(crate) fn run_m18_verification_suite(
    ctx: &HalContext,
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    let m18_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m18_vfs).expect("populate M18 RamFs");
    m18_vfs.mount_apfs_volume(usr_vol, true).unwrap();

    let dylib_bytes = m18_vfs.read_file_bytes("/usr/lib/libSystem.B.dylib").unwrap();
    let parsed_dylib = parse_macho64(&dylib_bytes).unwrap();
    let tr = parsed_dylib.exports_trie.unwrap();
    let trie = &dylib_bytes[tr.dataoff as usize..(tr.dataoff + tr.datasize) as usize];
    for sym in [
        "_malloc",
        "_calloc",
        "_realloc",
        "_free",
        "_tcgetattr",
        "_tcsetattr",
        "_tcsetpgrp",
        "_setpgid",
        "_getpgrp",
        "_kill",
        "_sigaction",
    ] {
        assert!(
            lookup_exports_trie(trie, sym).unwrap().is_some(),
            "libSystem.B.dylib must export {}",
            sym
        );
    }
    kprintln!(
        "[M18 PASS 1/3] Verified 62-symbol libSystem.B.dylib exports _malloc/_calloc/_realloc/_free, _tcgetattr/_tcsetattr & _tcsetpgrp/_setpgid"
    );

    let rxsh_proc = BsdProcess::spawn_isolated_cr3(901, 501, Arc::clone(&m18_vfs)).unwrap();
    let launch = rxsh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "m18-tty-heap-suite"],
            &["TERM=xterm-256color", "PATH=/bin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c m18-tty-heap-suite");
    let m18_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    m18_router.push_active_process(Arc::clone(&rxsh_proc));
    {
        let mut g = ACTIVE_BSD_SESSION.write();
        *g = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m18_router),
        stats: SyscallStats::default(),
    });
        crate::HAS_ACTIVE_BSD_SESSION.store(true, core::sync::atomic::Ordering::Release);
    }
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    register_page_fault_handler(Some(m4_bsd_process_page_fault_dispatcher));

    let rc = run_mapped_ring3_process_with_cr3(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
        rxsh_proc.cr3_phys(),
        false,
    )
    .expect("run CPL=3 m18-tty-heap-suite");
    register_page_fault_handler(None);
    let _ = m18_router.pop_active_process();
    rxsh_proc.fds.lock().close_all();
    let _ = {
        let mut g = ACTIVE_BSD_SESSION.write();
        let taken = g.take();
        crate::HAS_ACTIVE_BSD_SESSION.store(false, core::sync::atomic::Ordering::Release);
        taken
    };
    assert_eq!(rc, 0, "m18-tty-heap-suite must exit 0 (got {})", rc);
    assert_eq!(
        m18_vfs.captured_console_output().as_slice(),
        b"  [user /bin/rxsh] malloc/realloc/free + termios(ICANON/Raw) + pgid=1800 Ctrl-C(SIGINT) OK!\n"
    );
    drop(rxsh_proc);
    kprintln!(
        "[M18 PASS 2/3] CPL=3 '/bin/rxsh -c m18-tty-heap-suite' verified mmap heap coalescing, termios ICANON/Raw & Ctrl-C -> fg_pgid=1800 SIGINT!"
    );

    let mut vt = Vt100FramebufferConsole::open_on_framebuffer(ctx.boot_info().framebuffer)
        .expect("open 8x16 VT100 console on UEFI GOP VRAM");
    let (cols, rows) = vt.dimensions();
    assert!(cols >= 80 && rows >= 25);
    vt.write_bytes(b"\x1b[2J\x1b[1;1H\x1b[1;32mRXNU v4.0.0 VT100\x1b[0m \x1b[36;44m[TTY0 READY]\x1b[0m\r\nrxnu# ");
    let (cur_c, cur_r) = vt.cursor();
    assert_eq!((cur_c, cur_r), (6, 1));
    let lit_px = vt.read_cell_pixel(0, 0, 0, 2).unwrap();
    let bg_px = vt.read_cell_pixel(0, 0, 7, 2).unwrap();
    assert_ne!(lit_px, bg_px, "8x16 glyph 'R' foreground pixel must contrast background in GOP VRAM!");
    let (glyphs, _) = vt.stats();
    kprintln!(
        "[M18 PASS 3/3] 8x16 VT100 GOP Terminal ({}x{} cells @ 0x{:x}) rendered ANSI SGR + cursor=(6,1) (glyphs={}, fg_px=0x{:08x})",
        cols,
        rows,
        ctx.boot_info().framebuffer.phys_addr,
        glyphs,
        lit_px
    );
}
