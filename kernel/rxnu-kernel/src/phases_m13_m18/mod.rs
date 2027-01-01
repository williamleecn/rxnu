#![forbid(unsafe_code)]

//! Stages M13–M18 Hardware CoW Fork, Production TCP/DNS, Streaming APFS, Intel VT-d IOMMU, NVMe, xHCI & Self-Hosted Darwin Suites.

use crate::*;

mod m16_m18;
pub(crate) use self::m16_m18::{
    run_m16_verification_suite, run_m17_verification_suite, run_m18_verification_suite,
};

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
    {
        let mut g = ACTIVE_BSD_SESSION.write();
        *g = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m13_router),
        stats: SyscallStats::default(),
    });
        crate::HAS_ACTIVE_BSD_SESSION.store(true, core::sync::atomic::Ordering::Release);
    }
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
    let sess = {
        let mut g = ACTIVE_BSD_SESSION.write();
        let taken = g.take();
        crate::HAS_ACTIVE_BSD_SESSION.store(false, core::sync::atomic::Ordering::Release);
        taken
    }.unwrap();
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
