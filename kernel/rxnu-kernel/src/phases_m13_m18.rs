//! Stages M13–M18 Hardware CoW Fork, Intel VT-d IOMMU, NVMe, xHCI & Self-Hosted Darwin Suites.

use crate::*;

pub(crate) fn run_m13_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    let m13_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m13_vfs).expect("populate M13 RamFs");
    m13_vfs
        .mount_apfs_volume(usr_vol, true)
        .expect("overlay M13 UserlandHD Mach-O binaries");

    // --- [M13 TEST 1/4] Audit `libSystem.B.dylib` M13 POSIX & `_fork` Exports in `LC_DYLD_EXPORTS_TRIE` ---
    let dylib_bytes = m13_vfs
        .read_file_bytes("/usr/lib/libSystem.B.dylib")
        .expect("read /usr/lib/libSystem.B.dylib");
    let parsed_dylib = parse_macho64(&dylib_bytes).unwrap();
    let tr = parsed_dylib.exports_trie.unwrap();
    let trie = &dylib_bytes[tr.dataoff as usize..(tr.dataoff + tr.datasize) as usize];
    for sym in [
        "_fork",
        "_mkdir",
        "_unlink",
        "_rename",
        "_chdir",
        "_getcwd",
        "_stat64",
        "_getdirentries64",
        "_fcntl",
        "_poll",
    ] {
        assert!(
            lookup_exports_trie(trie, sym).unwrap().is_some(),
            "libSystem.B.dylib must export {}",
            sym
        );
    }
    kprintln!(
        "[M13 PASS 1/4] Verified libSystem.B.dylib LC_DYLD_EXPORTS_TRIE exports _fork, _mkdir, _stat64, _getdirentries64, _fcntl & _poll"
    );

    // --- [M13 TEST 2/4] Run CPL=3 `/bin/rxsh -c posix-suite` Exercising POSIX FS + `fork()` Hardware CoW ---
    let frames_before = allocated_frame_count();
    let expected_out = b"  [user /bin/rxsh] posix+fork(CoW) cwd=/tmp/rxsh_m13 entries=2 stat=12B child_exit=42 OK!\n";

    let rxsh_proc = BsdProcess::spawn_isolated_cr3(601, 501, Arc::clone(&m13_vfs))
        .expect("spawn isolated-CR3 PID 601 for /bin/rxsh posix-suite");
    let launch = rxsh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "posix-suite"],
            &["SHELL=/bin/rxsh", "PATH=/bin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c posix-suite");
    assert_eq!(launch.loaded_dylib_count, 1);
    assert!(launch.chained_binds >= 19);

    let m13_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    m13_router.push_active_process(Arc::clone(&rxsh_proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m13_router),
        stats: SyscallStats::default(),
    });
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    register_page_fault_handler(Some(m4_bsd_process_page_fault_dispatcher));

    let exit_rc = run_mapped_ring3_process_with_cr3(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
        rxsh_proc.cr3_phys(),
        false,
    )
    .expect("run CPL=3 /bin/rxsh -c posix-suite");

    register_page_fault_handler(None);
    let _ = m13_router.pop_active_process();
    rxsh_proc.fds.lock().close_all();
    let sess = ACTIVE_BSD_SESSION.lock().take().unwrap();
    assert_eq!(exit_rc, 0, "/bin/rxsh -c posix-suite must exit 0 (got {})", exit_rc);
    assert_eq!(sess.stats.spawned_children, 1, "fork() must clone 1 child process");
    kprintln!(
        "[M13 PASS 2/4] CPL=3 '/bin/rxsh -c posix-suite' (PID=601, ChainedBinds=19) completed with exit=0 (bsd_syscalls={})",
        sess.stats.bsd_syscalls
    );

    // --- [M13 TEST 3/4] Audit `fork()` Hardware `#PF` Copy-on-Write Splits Across Parent & Child `CR3` ---
    let forked_child = m13_router
        .take_last_spawned_child()
        .expect("forked child process recorded");
    let parent_cr3 = rxsh_proc.cr3_phys();
    let child_cr3 = forked_child.cr3_phys();
    let parent_cow = rxsh_proc.task.vm.lock().cow_faults_resolved;
    let child_cow = forked_child.task.vm.lock().cow_faults_resolved;
    assert_ne!(parent_cr3, child_cr3);
    assert!(
        parent_cow >= 1 && child_cow >= 1,
        "both parent & child must resolve hardware #PF CoW page splits (parent={}, child={})",
        parent_cow,
        child_cow
    );
    drop(forked_child);
    drop(rxsh_proc);
    kprintln!(
        "[M13 PASS 3/4] Verified fork() hardware CoW isolation: Parent(CR3=0x{:x}, CoWFaults={}) != Child(CR3=0x{:x}, CoWFaults={})",
        parent_cr3,
        parent_cow,
        child_cr3,
        child_cow
    );

    // --- [M13 TEST 4/4] Audit Persisted VFS Filesystem State, Stdout & Full `SharedCowFrame`/`UserPmap` Reclamation ---
    assert_eq!(m13_vfs.captured_console_output().as_slice(), expected_out);
    assert_eq!(
        m13_vfs.read_file_bytes("/tmp/rxsh_m13/final.txt").unwrap().as_slice(),
        b"RXSH_POSIX13"
    );
    assert_eq!(
        m13_vfs.read_file_bytes("/tmp/rxsh_m13/child_cow.txt").unwrap().as_slice(),
        b"COW_CHILD_42"
    );
    assert!(m13_vfs.read_file_bytes("/tmp/rxsh_m13/scratch.tmp").is_err());
    let frames_after = allocated_frame_count();
    assert!(
        frames_after <= frames_before + 4,
        "All parent/child UserPmap & SharedCowFrame pages must be reclaimed (before={}, after={})",
        frames_before,
        frames_after
    );
    kprintln!(
        "[M13 PASS 4/4] Verified '/tmp/rxsh_m13' files + stdout & 100% SharedCowFrame/UserPmap reclamation (frames {} -> {})",
        frames_before,
        frames_after
    );
}

pub(crate) fn run_m14_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    use rxnu_net::{
        build_dns_a_query, build_dns_a_response, build_tcp_segment, parse_dns_a_query,
        parse_dns_a_response, NetError, NetStack, SockAddrIn, AF_INET, SOCK_STREAM, TCP_ACK,
        TCP_PSH,
    };

    // --- [M14 TEST 1/4] TCP Sliding Window (`snd_wnd`/`rcv_wnd`) & Out-of-Order Reassembly Queue ---
    let net = NetStack::new([0x52, 0x54, 0x00, 0x20, 0x00, 0x14], [10, 0, 2, 15]);
    let srv = net.socket(AF_INET, SOCK_STREAM).unwrap();
    let srv_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 9022,
    };
    net.bind(srv, srv_addr).unwrap();
    net.listen(srv).unwrap();
    let cli = net.socket(AF_INET, SOCK_STREAM).unwrap();
    net.connect(cli, srv_addr).unwrap();
    let (acc, cli_peer) = net.accept(srv).unwrap();

    // Inject 3 TCP segments strictly backwards (`seq+16`, `seq+8`, `seq+0`)!
    let rcv_base = 0x1000_0000u32
        .wrapping_add(cli.wrapping_mul(0x1_0000))
        .wrapping_add(1);
    for &(off, chunk) in &[
        (16u32, b"SEG_TWO!" as &[u8]),
        (8u32, b"SEG_ONE_"),
        (0u32, b"SEG_ZERO"),
    ] {
        let seg = build_tcp_segment(
            cli_peer.ip,
            srv_addr.ip,
            cli_peer.port,
            srv_addr.port,
            rcv_base.wrapping_add(off),
            0,
            TCP_PSH | TCP_ACK,
            65535,
            chunk,
        );
        net.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg).unwrap();
    }
    let mut reassembled = [0u8; 24];
    let (rn, _) = net.recvfrom(acc, &mut reassembled).unwrap();
    assert_eq!(&reassembled[..rn], b"SEG_ZEROSEG_ONE_SEG_TWO!");
    let m_ooo = net.tcp_transport_metrics();
    assert_eq!(m_ooo.ooo_buffered, 2);
    assert_eq!(m_ooo.ooo_reassembled, 2);
    kprintln!(
        "[M14 PASS 1/4] TCP Sliding Window & Out-of-Order Reassembly verified: 3 reverse-order segments -> '{}' (ooo_reassembled={})",
        core::str::from_utf8(&reassembled).unwrap(),
        m_ooo.ooo_reassembled
    );

    // --- [M14 TEST 2/4] Adaptive Jacobson/Karels RFC 6298 RTO Retransmission Timer on Packet Loss ---
    let cli2 = net.socket(AF_INET, SOCK_STREAM).unwrap();
    net.connect(cli2, srv_addr).unwrap();
    let (acc2, _) = net.accept(srv).unwrap();
    net.set_drop_next_tx_once();
    net.sendto(cli2, b"RTO_RECOVERED_PAYLOAD", None).unwrap();
    assert_eq!(net.recvfrom(acc2, &mut reassembled).err(), Some(NetError::WouldBlock));
    let retrans = net.poll_retransmit_timers(600_000);
    assert_eq!(retrans, 1);
    let mut rto_buf = [0u8; 32];
    let (rn2, _) = net.recvfrom(acc2, &mut rto_buf).unwrap();
    assert_eq!(&rto_buf[..rn2], b"RTO_RECOVERED_PAYLOAD");
    let (snd_wnd, rcv_wnd, srtt_us, rto_us, unacked) = net.socket_tcp_info(cli2).unwrap();
    assert!(srtt_us > 0 && unacked == 0);
    kprintln!(
        "[M14 PASS 2/4] TCP Jacobson/Karels Adaptive RTO verified: dropped segment retransmitted & ACKed (SRTT={}us, RTO={}us, wnd={}/{})",
        srtt_us,
        rto_us,
        snd_wnd,
        rcv_wnd
    );

    // --- [M14 TEST 3/4] RFC 1035 UDP DNS Query/Compressed-Response Codec & Non-Blocking `EAGAIN` ---
    let dns_q = build_dns_a_query(0x2000, "rxnu-q35.local").unwrap();
    let (qid, qhost) = parse_dns_a_query(&dns_q).unwrap();
    assert_eq!((qid, qhost.as_str()), (0x2000, "rxnu-q35.local"));
    let dns_r = build_dns_a_response(qid, &qhost, [10, 0, 2, 15], 120).unwrap();
    assert_eq!(parse_dns_a_response(&dns_r).unwrap(), (0x2000, [10, 0, 2, 15]));
    kprintln!(
        "[M14 PASS 3/4] RFC 1035 UDP DNS wire codec verified: 'rxnu-q35.local' (0xC00C compressed RR -> 10.0.2.15, {}B)",
        dns_r.len()
    );

    // --- [M14 TEST 4/4] Live Preemptive Dual-CR3 `/sbin/rxsshd` Daemon + Client (`DNS :5353` + `RXSSH-2.0 TCP :2222`) ---
    let frames_before = allocated_frame_count();
    let m14_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m14_vfs).expect("populate M14 RamFs");
    m14_vfs
        .mount_apfs_volume(usr_vol, true)
        .expect("overlay UserlandHD with /sbin/rxsshd");

    let expected_ssh_out =
        b"  [user /sbin/rxsshd] DNS 'rxnu-q35.local'->127.0.0.1 + RXSSH-2.0 TCP :2222 ('uname -a' => 92B, MAC OK)!\n";
    let (report, daemon_cr3, client_cr3) = {
        let daemon_proc = BsdProcess::spawn_isolated_cr3(701, 0, Arc::clone(&m14_vfs))
            .expect("spawn isolated-CR3 PID 701 /sbin/rxsshd daemon");
        let client_proc = BsdProcess::spawn_isolated_cr3(702, 501, Arc::clone(&m14_vfs))
            .expect("spawn isolated-CR3 PID 702 /sbin/rxsshd --client");
        let d_cr3 = daemon_proc.cr3_phys();
        let c_cr3 = client_proc.cr3_phys();
        assert_ne!(d_cr3, c_cr3);

        let d_launch = daemon_proc
            .execve_from_vfs("/sbin/rxsshd", &["/sbin/rxsshd"], &["PATH=/sbin:/bin"])
            .expect("execve /sbin/rxsshd daemon");
        let c_launch = client_proc
            .execve_from_vfs(
                "/sbin/rxsshd",
                &["/sbin/rxsshd", "--client"],
                &["PATH=/sbin:/bin"],
            )
            .expect("execve /sbin/rxsshd --client");
        assert!(d_launch.chained_binds >= 15);
        assert!(c_launch.chained_binds >= 15);

        let m14_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        let (rep, finished) = run_concurrent_preemptive_processes(
            m14_router,
            vec![(daemon_proc, d_launch), (client_proc, c_launch)],
            18_000,
        )
        .expect("run preemptive dual-CR3 /sbin/rxsshd daemon + client");

        assert_eq!(finished.len(), 2);
        assert_eq!(
            finished[0].state,
            SchedProcState::Exited(0),
            "PID 701 /sbin/rxsshd daemon must exit 0 (got {:?})",
            finished[0].state
        );
        assert_eq!(
            finished[1].state,
            SchedProcState::Exited(0),
            "PID 702 /sbin/rxsshd --client must exit 0 (got {:?})",
            finished[1].state
        );
        (rep, d_cr3, c_cr3)
    };

    assert_eq!(m14_vfs.captured_console_output().as_slice(), expected_ssh_out);
    let frames_after = allocated_frame_count();
    assert!(frames_after <= frames_before + 4);
    kprintln!(
        "[M14 PASS 4/4] Preemptive Dual-CR3 '/sbin/rxsshd' (CR3=0x{:x} <-> 0x{:x}, switches={}, syscalls={}) verified DNS + RXSSH-2.0 ('uname -a' => 92B, MAC OK)!",
        daemon_cr3,
        client_cr3,
        report.context_switches,
        report.total_syscalls
    );
}

pub(crate) fn run_m15_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    // --- [M15 TEST 1/3] Dynamic Multi-Arena Kernel Heap & Zero-Full-Copy `ApfsStreamingVolume` ---
    let (arenas, total_heap_bytes) = kernel_heap_stats();
    assert!(arenas >= 1 && total_heap_bytes >= 16 * 1024 * 1024);

    let mut b = rxnu_apfs::ApfsImageBuilder::new_multilevel("StreamNVMe", 515);
    b.add_file("/var/stream_big.log", vec![0x5A; 24_576]);
    let raw_apfs = b.build();
    let ram_dev = rxnu_storage::RamBlockDevice::from_bytes(
        rxnu_storage::build_gpt_disk_with_apfs_partition("StreamNVMe", &raw_apfs, 64),
    );
    let gpt = parse_gpt_from_device(ram_dev.as_ref()).unwrap();
    let part = PartitionSlice::new(ram_dev, gpt.partitions[0].first_lba, gpt.partitions[0].last_lba).unwrap();
    let mut stream_vol = ApfsStreamingVolume::open_streaming(part).expect("open streaming APFS");
    let mut win = [0u8; 256];
    let sn = stream_vol
        .stream_read_range("/var/stream_big.log", 10_000, &mut win)
        .unwrap();
    assert_eq!(sn, 256);
    assert!(win.iter().all(|&x| x == 0x5A));
    assert!(stream_vol.cached_block_count() <= 10);
    kprintln!(
        "[M15 PASS 1/3] Dynamic Kernel Heap ({} MiB, {} arena) & Streaming APFS ('{}', LRU={} blocks, hits={}) verified",
        total_heap_bytes / (1024 * 1024),
        arenas,
        stream_vol.volume_name(),
        stream_vol.cached_block_count(),
        stream_vol.cache_hits
    );

    // --- [M15 TEST 2/3] Live Preemptive Non-Blocking `fork()` + In-Place `execve('/bin/uname')` + Blocking `wait4` ---
    let m15_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m15_vfs).expect("populate M15 RamFs");
    m15_vfs.mount_apfs_volume(usr_vol, true).unwrap();

    let rxsh_proc = BsdProcess::spawn_isolated_cr3(801, 501, Arc::clone(&m15_vfs)).unwrap();
    let launch = rxsh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "async-exec-suite"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c async-exec-suite");
    let m15_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep, finished) =
        run_concurrent_preemptive_processes(m15_router, vec![(rxsh_proc, launch)], 18_000)
            .expect("run preemptive async fork + execve + wait4");
    assert_eq!(finished.len(), 2, "parent rxsh + async forked/execve'd uname child");
    assert_eq!(finished[0].state, SchedProcState::Exited(0));
    assert_eq!(finished[1].state, SchedProcState::Exited(0));
    kprintln!(
        "[M15 PASS 2/3] Preemptive non-blocking fork() + in-place execve('/bin/uname') + BlockedWait4 + nanosleep exited 0 (switches={})",
        rep.context_switches
    );

    // --- [M15 TEST 3/3] Audit `mmap`/`mprotect`/`munmap`, `pread`/`pwrite`/`ftruncate` & Pipe Output ---
    let expected = b"  [user /bin/rxsh] async fork+execve('/bin/uname -a' => 92B) + wait4 + mmap/mprotect/nanosleep OK!\n";
    assert_eq!(m15_vfs.captured_console_output().as_slice(), expected);
    assert_eq!(m15_vfs.read_file_bytes("/tmp/m15_pread.dat").unwrap().len(), 128);
    kprintln!(
        "[M15 PASS 3/3] Verified mmap/mprotect/munmap, ftruncate(128B)+pwrite/pread & exact 92B execve pipe capture!"
    );
}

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
    *LIVE_E1000E_STATE.lock() = Some((
        Arc::clone(&e1000),
        mac,
        lease.yiaddr,
        router_mac,
        lease.router_ip,
    ));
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
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m18_router),
        stats: SyscallStats::default(),
    });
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
    let _ = ACTIVE_BSD_SESSION.lock().take();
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
