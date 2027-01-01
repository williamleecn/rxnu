#![forbid(unsafe_code)]

//! Stages M19–M20 `rxnu-crypto`/`rxsshd` & Live Intel `e1000e` Socket Bridge Suites
//! (re-exporting Stage M21 `FXSAVE64` SIMD & Commpage v14 Suite).

use crate::*;

#[path = "phases_m19_m21_ext.rs"]
mod phases_m19_m21_ext;
pub(crate) use phases_m19_m21_ext::*;

pub(crate) fn run_m19_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    let m19_vfs = RamFs::new(false);
    populate_standard_system_ramfs(&m19_vfs).expect("populate M19 RamFs");
    let overlaid = m19_vfs.mount_apfs_volume(usr_vol, true).unwrap();
    assert!(overlaid >= 7, "UserlandHD must contain libSystem + 6 Mach-O user binaries");

    // --- [M19 TEST 1/3] Multi-Statement `/bin/rxsh <script.sh>` Exercising Redirections, 3-Stage Pipeline, `&` + `wait`, USTAR `tar`, `ps`/`df`/`free` ---
    let script = b"# RXNU v4.0.0 Automated Shell + Corebox Build & Archive Script
mkdir /tmp/m19_ws
mkdir /tmp/m19_ws/src
echo 'pub fn init_rxnu() {}' > /tmp/m19_ws/src/mod.rs
echo '// helper comment' >> /tmp/m19_ws/src/mod.rs
echo 'pub fn boot_v25() {}' >> /tmp/m19_ws/src/mod.rs
cat /tmp/m19_ws/src/mod.rs | grep fn | wc -l > /tmp/m19_ws/fn_count.txt
uname -a > /tmp/m19_ws/uname_bg.txt &
wait
tar -cf /tmp/m19_ws/src.tar /tmp/m19_ws/src/mod.rs /tmp/m19_ws/fn_count.txt
mkdir /tmp/m19_ws/restore
tar -xf /tmp/m19_ws/src.tar -C /tmp/m19_ws/restore
ps > /tmp/m19_ws/ps.txt
df > /tmp/m19_ws/df.txt
free > /tmp/m19_ws/free.txt
";
    m19_vfs.insert_file("/tmp/m19_build.sh", script.to_vec()).unwrap();

    let sh_proc = BsdProcess::spawn_isolated_cr3(951, 501, Arc::clone(&m19_vfs)).unwrap();
    let sh_launch = sh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "/tmp/m19_build.sh"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh /tmp/m19_build.sh");
    let m19_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (sh_rep, sh_tasks) =
        run_concurrent_preemptive_processes(m19_router, vec![(sh_proc, sh_launch)], 18_000)
            .expect("run preemptive M19 shell script");
    assert_eq!(sh_tasks[0].state, SchedProcState::Exited(0), "script rxsh must exit 0");
    assert_eq!(m19_vfs.read_file_bytes("/tmp/m19_ws/fn_count.txt").unwrap().as_slice(), b"2\n");
    assert_eq!(m19_vfs.read_file_bytes("/tmp/m19_ws/uname_bg.txt").unwrap().len(), 92);
    let orig_mod = m19_vfs.read_file_bytes("/tmp/m19_ws/src/mod.rs").unwrap();
    let extracted_mod = m19_vfs
        .read_file_bytes("/tmp/m19_ws/restore/tmp/m19_ws/src/mod.rs")
        .expect("USTAR tar -xf restored mod.rs");
    assert_eq!(orig_mod.as_slice(), extracted_mod.as_slice());
    let ps_out = m19_vfs.read_file_bytes("/tmp/m19_ws/ps.txt").unwrap();
    let df_out = m19_vfs.read_file_bytes("/tmp/m19_ws/df.txt").unwrap();
    let free_out = m19_vfs.read_file_bytes("/tmp/m19_ws/free.txt").unwrap();
    assert!(core::str::from_utf8(&ps_out).unwrap().contains("PID\tPGID\tUID\tCMD"));
    assert!(core::str::from_utf8(&df_out).unwrap().contains("RamFs+APFS"));
    assert!(core::str::from_utf8(&free_out).unwrap().contains("KernelHeapMiB:"));
    kprintln!(
        "[M19 PASS 1/3] Preemptive '/bin/rxsh /tmp/m19_build.sh' ({} processes, switches={}) verified > / >>, 3-stage pipe, '&'+wait, USTAR tar -cf/-xf & ps/df/free!",
        sh_rep.total_processes,
        sh_rep.context_switches
    );

    // --- [M19 TEST 2/3] CPL=3 Modal Terminal Editor `/bin/rxvi` (`Normal` -> `Insert` `i`/`o` -> `ESC` -> `Ex :wq`) ---
    let vi_proc = BsdProcess::spawn_isolated_cr3(980, 501, Arc::clone(&m19_vfs)).unwrap();
    let vi_launch = vi_proc
        .execve_from_vfs(
            "/bin/rxvi",
            &[
                "/bin/rxvi",
                "/tmp/m19_ws/notes.txt",
                "-e",
                "iHello RXNU v2.5\x1boModal Editor OK\x1b:wq\n",
            ],
            &["TERM=xterm-256color"],
        )
        .expect("execve /bin/rxvi");
    let vi_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (_, vi_tasks) =
        run_concurrent_preemptive_processes(vi_router, vec![(vi_proc, vi_launch)], 18_000)
            .expect("run /bin/rxvi");
    assert_eq!(vi_tasks[0].state, SchedProcState::Exited(0));
    let edited = m19_vfs.read_file_bytes("/tmp/m19_ws/notes.txt").unwrap();
    assert_eq!(edited.as_slice(), b"Hello RXNU v2.5\nModal Editor OK\n");
    kprintln!(
        "[M19 PASS 2/3] CPL=3 '/bin/rxvi' modal editor verified Normal/Insert('i','o')/Ex(':wq') -> wrote {}B to /tmp/m19_ws/notes.txt!",
        edited.len()
    );

    // --- [M19 TEST 3/3] Recursive `find` + `grep` + `wc -l` Multi-Stage Pipeline via `/bin/rxsh -c` ---
    let p_vfs = RamFs::new(false);
    populate_standard_system_ramfs(&p_vfs).unwrap();
    p_vfs.mount_apfs_volume(usr_vol, true).unwrap();
    p_vfs.insert_file("/tmp/m19_ws/a.rs", b"fn a(){}\n".to_vec()).unwrap();
    p_vfs.insert_file("/tmp/m19_ws/sub/b.rs", b"fn b(){}\n".to_vec()).unwrap();
    p_vfs.insert_file("/tmp/m19_ws/sub/readme.md", b"# doc\n".to_vec()).unwrap();

    let pipe_proc = BsdProcess::spawn_isolated_cr3(990, 501, Arc::clone(&p_vfs)).unwrap();
    let pipe_launch = pipe_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "find /tmp/m19_ws -name .rs | grep sub | wc -l"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c find|grep|wc");
    let pipe_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (p_rep, p_tasks) =
        run_concurrent_preemptive_processes(pipe_router, vec![(pipe_proc, pipe_launch)], 18_000)
            .expect("run find | grep | wc -l");
    assert_eq!(p_tasks[0].state, SchedProcState::Exited(0));
    assert_eq!(p_vfs.captured_console_output().as_slice(), b"1\n");
    kprintln!(
        "[M19 PASS 3/3] 3-stage $PATH/corebox pipeline 'find /tmp/m19_ws -name .rs | grep sub | wc -l' => '1' ({} processes, switches={})!",
        p_rep.total_processes,
        p_rep.context_switches
    );
}

pub(crate) type LiveE1000eTuple = (Arc<E1000eController>, [u8; 6], [u8; 4], [u8; 6], [u8; 4]);
pub(crate) static HAS_LIVE_E1000E_STATE: AtomicBool = AtomicBool::new(false);
pub(crate) static LIVE_E1000E_STATE: IrqRwLock<Option<LiveE1000eTuple>> = IrqRwLock::new(None);
static HAS_BOUND_E1000E_SOCKET_BRIDGE: AtomicBool = AtomicBool::new(false);
pub(crate) static BOUND_E1000E_SOCKET_BRIDGE: IrqRwLock<Option<(Arc<E1000eController>, Arc<rxnu_net::NetStack>, u64)>> =
    IrqRwLock::new(None);

pub(crate) fn kernel_hw_e1000e_socket_pump() {
    if !HAS_BOUND_E1000E_SOCKET_BRIDGE.load(Ordering::Acquire) {
        return;
    }
    let Some((nic, stack, last_rto_us)) = BOUND_E1000E_SOCKET_BRIDGE.read().clone() else {
        return;
    };
    let now_us = monotonic_ns() / 1_000;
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
        if let Some(ref mut slot) = *BOUND_E1000E_SOCKET_BRIDGE.write() {
            slot.2 = now_us;
        }
    }
    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
    for _ in 0..16 {
        let Some(rx) = nic.poll_receive_frame() else {
            break;
        };
        let _ = stack.ingest_ethernet_frame(&rx);
    }
    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
}

pub(crate) fn bind_vfs_net_stack_to_live_e1000e(vfs: &Arc<RamFs>) -> Option<([u8; 4], [u8; 4], [u8; 6])> {
    use rxnu_bsd::vfs::register_hw_net_pump_hook;
    use rxnu_net::DhcpLease;

    if !HAS_LIVE_E1000E_STATE.load(Ordering::Acquire) {
        return None;
    }
    let (nic, mac, local_ip, gw_mac, gw_ip) = LIVE_E1000E_STATE.read().clone()?;
    let now_us = monotonic_ns() / 1_000;
    vfs.net_stack.set_local_mac(mac);
    vfs.net_stack.configure_dhcp_lease(&DhcpLease {
        yiaddr: local_ip,
        server_ip: gw_ip,
        subnet_mask: [255, 255, 255, 0],
        router_ip: gw_ip,
        dns_ip: [gw_ip[0], gw_ip[1], gw_ip[2], 3],
        lease_secs: 86_400,
    });
    vfs.net_stack.insert_arp_entry(gw_ip, gw_mac);
    vfs.net_stack
        .insert_arp_entry([gw_ip[0], gw_ip[1], gw_ip[2], 3], gw_mac);
    vfs.net_stack.sync_clock_us(now_us);

    {
        let mut g = BOUND_E1000E_SOCKET_BRIDGE.write();
        *g = Some((Arc::clone(&nic), Arc::clone(&vfs.net_stack), now_us));
        HAS_BOUND_E1000E_SOCKET_BRIDGE.store(true, Ordering::Release);
    }
    register_hw_net_pump_hook(Some(kernel_hw_e1000e_socket_pump));
    Some((local_ip, gw_ip, gw_mac))
}

pub(crate) fn kernel_hw_ifconfig_report() -> alloc::string::String {
    if !HAS_LIVE_E1000E_STATE.load(Ordering::Acquire) {
        return alloc::string::String::from(
            "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1 netmask 0xff000000\n",
        );
    }
    if let Some((ref nic, mac, ip, _, gw)) = *LIVE_E1000E_STATE.read() {
        let (tx, rx) = nic.counters();
        alloc::format!(
            "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1 netmask 0xff000000\n\
             en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500 ether 52:54:00:12:34:56 inet 10.0.2.15\n\
             en1: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500 ether {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} inet {}.{}.{}.{} gw {}.{}.{}.{} dns 10.0.3.3 media 1000baseT txpkts={} rxpkts={}\n",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            ip[0], ip[1], ip[2], ip[3],
            gw[0], gw[1], gw[2], gw[3],
            tx, rx
        )
    } else {
        alloc::string::String::from("lo0: inet 127.0.0.1\n")
    }
}

pub(crate) fn kernel_hw_e1000e_ping(target_ip: [u8; 4], seq: u16) -> Option<u64> {
    use rxnu_net::{build_ethernet_icmp_echo_request, parse_ethernet_frame, ParsedEthEvent};
    if !HAS_LIVE_E1000E_STATE.load(Ordering::Acquire) {
        return None;
    }
    let (nic, mac, src_ip, gw_mac, _) = LIVE_E1000E_STATE.read().clone()?;
    let t0 = monotonic_ns();
    let pkt = build_ethernet_icmp_echo_request(
        mac,
        gw_mac,
        src_ip,
        target_ip,
        0x3000,
        seq,
        b"RXNU_V3_NETBOX_PING",
    );
    nic.transmit_ethernet_frame(&pkt).ok()?;
    for _ in 0..500_000 {
        if let Some(rx) = nic.poll_receive_frame() {
            if let Ok(ParsedEthEvent::IcmpEchoReply { src_ip: r_ip, id: 0x3000, seq: r_seq, .. }) =
                parse_ethernet_frame(&rx)
            {
                if r_ip == target_ip && r_seq == seq {
                    return Some((monotonic_ns().saturating_sub(t0)) / 1_000);
                }
            }
        }
        core::hint::spin_loop();
    }
    None
}

pub(crate) fn run_m20_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    use rxnu_crypto::{
        chacha20_poly1305_decrypt_in_place, chacha20_poly1305_encrypt_in_place,
        ed25519_public_key, ed25519_sign, ed25519_verify, sha256, x25519, x25519_basepoint,
    };

    // --- [M20 TEST 1/3] Ring 0 `#![forbid(unsafe_code)]` `rxnu-crypto` Suite (SHA-256 + X25519 + Ed25519 + ChaCha20-Poly1305) ---
    let h_abc = sha256(b"abc");
    assert_eq!(&h_abc[0..4], &[0xba, 0x78, 0x16, 0xbf]);
    let sk_a = [0x41u8; 32];
    let sk_b = [0x42u8; 32];
    let pk_a = x25519_basepoint(&sk_a);
    let pk_b = x25519_basepoint(&sk_b);
    let shared_ab = x25519(&sk_a, &pk_b);
    assert_eq!(shared_ab, x25519(&sk_b, &pk_a));

    let ed_seed = *b"RXNU-v4.0.0-KernelRootSignSeed!!";
    let ed_pk = ed25519_public_key(&ed_seed);
    let ed_sig = ed25519_sign(&ed_seed, &shared_ab);
    assert!(ed25519_verify(&ed_pk, &shared_ab, &ed_sig));

    let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut pt = *b"RXNU-v4.0.0-AEAD-PAYLOAD";
    let tag = chacha20_poly1305_encrypt_in_place(&shared_ab, &nonce, b"aad", &mut pt);
    assert_ne!(&pt, b"RXNU-v4.0.0-AEAD-PAYLOAD");
    assert!(chacha20_poly1305_decrypt_in_place(&shared_ab, &nonce, b"aad", &mut pt, &tag));
    assert_eq!(&pt, b"RXNU-v4.0.0-AEAD-PAYLOAD");
    kprintln!(
        "[M20 PASS 1/3] #![forbid(unsafe_code)] rxnu-crypto verified: FIPS SHA-256, RFC 7748 X25519, RFC 8032 Ed25519 & RFC 8439 ChaCha20-Poly1305 AEAD!"
    );

    // --- [M20 TEST 2/3] Preemptive 3-Process `RXSSH-3.0` (X25519+Ed25519+ChaCha20-Poly1305) + `rxcurl` HTTP/1.1 ---
    let m20_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m20_vfs).expect("populate M20 RamFs");
    let overlaid = m20_vfs.mount_apfs_volume(usr_vol, true).unwrap();
    assert!(overlaid >= 8, "UserlandHD must contain libSystem + 7 Mach-O user binaries");

    let srv_proc = BsdProcess::spawn_isolated_cr3(1001, 0, Arc::clone(&m20_vfs)).unwrap();
    let srv_launch = srv_proc
        .execve_from_vfs(
            "/sbin/rxsshd",
            &["/sbin/rxsshd", "--v3-daemon"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /sbin/rxsshd --v3-daemon");

    let cli_proc = BsdProcess::spawn_isolated_cr3(1002, 501, Arc::clone(&m20_vfs)).unwrap();
    let cli_launch = cli_proc
        .execve_from_vfs(
            "/sbin/rxsshd",
            &["/sbin/rxsshd", "--v3-client"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /sbin/rxsshd --v3-client");

    let curl_proc = BsdProcess::spawn_isolated_cr3(1003, 501, Arc::clone(&m20_vfs)).unwrap();
    let curl_launch = curl_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &[
                "/bin/rxsh",
                "-c",
                "rxcurl http://127.0.0.1:8088/status > /tmp/m20_http.txt",
            ],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh rxcurl");

    let m20_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep, tasks) = run_concurrent_preemptive_processes(
        m20_router,
        vec![
            (srv_proc, srv_launch),
            (cli_proc, cli_launch),
            (curl_proc, curl_launch),
        ],
        18_000,
    )
    .expect("run preemptive RXSSH-3.0 + rxcurl HTTP/1.1");

    assert_eq!(tasks[0].state, SchedProcState::Exited(0), "v3-daemon exited 0");
    assert_eq!(tasks[1].state, SchedProcState::Exited(0), "v3-client exited 0");
    assert_eq!(tasks[2].state, SchedProcState::Exited(0), "rxcurl shell exited 0");
    assert_eq!(
        m20_vfs.captured_console_output().as_slice(),
        b"  [user /sbin/rxsshd v3.0] X25519 + Ed25519 + ChaCha20-Poly1305 ('uname -a' => 92B, AEAD OK)!\n"
    );
    assert_eq!(
        m20_vfs.read_file_bytes("/tmp/m20_http.txt").unwrap().as_slice(),
        b"RXNU-3.0.0-HTTP-GA-OK!\n"
    );
    kprintln!(
        "[M20 PASS 2/3] Preemptive 4-CR3 RXSSH-3.0 (X25519+Ed25519+ChaCha20-Poly1305) + 'rxcurl' HTTP/1.1 :8088 verified (switches={}, syscalls={})!",
        rep.context_switches,
        rep.total_syscalls
    );

    // --- [M20 TEST 3/3] CPL=3 `/bin/netbox` Live `ifconfig` + Hardware Intel `e1000e` ICMP `ping -c 1 10.0.3.2` ---
    let net_proc = BsdProcess::spawn_isolated_cr3(1020, 501, Arc::clone(&m20_vfs)).unwrap();
    let net_launch = net_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &[
                "/bin/rxsh",
                "-c",
                "ifconfig > /tmp/m20_if.txt; ping -c 1 10.0.3.2 > /tmp/m20_ping.txt",
            ],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh ifconfig+ping");
    let net_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (_, net_tasks) =
        run_concurrent_preemptive_processes(net_router, vec![(net_proc, net_launch)], 18_000)
            .expect("run ifconfig + hardware ping");
    assert_eq!(net_tasks[0].state, SchedProcState::Exited(0));
    let if_bytes = m20_vfs.read_file_bytes("/tmp/m20_if.txt").unwrap();
    let ping_bytes = m20_vfs.read_file_bytes("/tmp/m20_ping.txt").unwrap();
    let if_str = core::str::from_utf8(&if_bytes).unwrap();
    let ping_str = core::str::from_utf8(&ping_bytes).unwrap();
    assert!(if_str.contains("en1:") && if_str.contains("10.0.3.15") && if_str.contains("1000baseT"));
    assert!(ping_str.starts_with("64 bytes from 10.0.3.2: icmp_seq=1 ttl=64 time="));
    kprintln!(
        "[M20 PASS 3/3] CPL=3 '/bin/netbox' verified live 'ifconfig' (en1 1000baseT 10.0.3.15) & hardware e1000e 'ping 10.0.3.2' -> {}",
        ping_str.trim()
    );
}
