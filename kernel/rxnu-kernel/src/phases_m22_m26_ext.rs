#![forbid(unsafe_code)]

//! Stages M23–M26 Native `dyld-1241.17`, `/bin/ps`, `/bin/bash`, & `/usr/bin/curl` HTTP/HTTPS Suites.

use crate::*;

pub(crate) fn run_m23_m24_m25_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    macos_vfs: &Arc<RamFs>,
) {
    use rxnu_mach::vm::global_page_cache_stats;

    // Remove synthetic M22 test binary and ensure `/var/root` exists in writable overlay
    let _ = macos_vfs.unlink("/sbin/m22_vma_dyld_test");
    let _ = macos_vfs.mkdir("/private/var/root");

    // [M23 + M24 + M25 TEST 1/2] Launch Unmodified Official Apple `/bin/ps` via `/usr/lib/dyld` (`dyld-1241.17`)
    let ps_proc = BsdProcess::spawn_isolated_cr3(2301, 0, Arc::clone(macos_vfs))
        .expect("spawn isolated-CR3 PID 2301 for native Apple /bin/ps");
    let ps_env = [
        "PATH=/bin:/sbin:/usr/bin",
        "HOME=/var/root",
        "USER=root",
        "LOGNAME=root",
        "SHELL=/bin/bash",
        "TERM=vt100",
        "XPC_NULL_BOOTSTRAP=1",
    ];
    let ps_launch = ps_proc
        .execve_from_vfs("/bin/ps", &["/bin/ps", "-ax"], &ps_env)
        .expect("native dyld4 execve of Apple /bin/ps");
    assert_eq!(
        ps_launch.dyld_header_vaddr,
        Some(0x0000_0001_0800_0000),
        "execve must map unmodified Apple /usr/lib/dyld at 0x108000000"
    );
    assert_eq!(
        ps_launch.entry_rip,
        0x0000_0001_0800_5000,
        "entry RIP must target real _dyld_start (dyld_base + 0x5000)"
    );
    assert_eq!(
        ps_launch.loaded_dylib_count, 0,
        "kernel must perform zero dylib pre-linking for native dyld4 activation"
    );
    kprintln!(
        "[M23 PASS 1/1] Native XNU dual-image execve prepared Apple /bin/ps (mh=0x{:x}) + /usr/lib/dyld (0x108000000 -> _dyld_start 0x{:x}, rsp=0x{:x})!",
        ps_launch.mh_execute_header_vaddr,
        ps_launch.entry_rip,
        ps_launch.initial_user_rsp
    );

    let router1 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (ps_rep, ps_tasks) =
        run_concurrent_preemptive_processes(router1, vec![(ps_proc, ps_launch)], 18_000)
            .expect("execute Apple dyld-1241.17 + libSystem + /bin/ps in Ring 3");
    let ps_console_bytes = macos_vfs.captured_console_output();
    let ps_stdout = core::str::from_utf8(&ps_console_bytes).unwrap_or("<non-utf8>");
    kprintln!("  [Apple /bin/ps -ax stdout]\n{}", ps_stdout.trim_end());
    assert_eq!(
        ps_tasks[0].state,
        SchedProcState::Exited(0),
        "Official Apple /bin/ps must exit 0 (got {:?})",
        ps_tasks[0].state
    );
    assert!(
        ps_stdout.contains("PID") && ps_stdout.contains("2301"),
        "Apple /bin/ps output must list header PID and running PID 2301"
    );
    drop(ps_tasks);
    let (cache_pages_ps, cache_hits_ps, _) = global_page_cache_stats();
    kprintln!(
        "[M24 PASS 1/1] Apple dyld-1241.17 + libSystem.B + libobjc.A + CoreFoundation + libxpc (XPC_NULL_BOOTSTRAP) initialized cleanly into main() ({} syscalls, page_cache={} pages / {} hits)!",
        ps_rep.total_syscalls,
        cache_pages_ps,
        cache_hits_ps
    );

    // [M25 TEST 2/2] Launch Unmodified Official Apple `/bin/bash` via `#!/bin/bash` Shebang Script with Pipelines, `$(...)`, and Subprocess `/bin/ps`
    let bash_script = b"#!/bin/bash
set -e
echo \"BASH_VERSION=${BASH_VERSION}\" > /tmp/m25_bash_ver.txt
/bin/ps -ax > /tmp/m25_ps.txt
SUB_OUT=$(echo rxnu_macos15_pipeline | /bin/bash -c 'read line; echo \"GOT:${line}\"')
echo \"${SUB_OUT}:$$\" > /tmp/m25_done.txt
";
    macos_vfs
        .insert_file_with_mode("/tmp/m25_verify.sh", 0o100755, bash_script.to_vec())
        .expect("write executable #!/bin/bash script into /tmp -> /private/tmp");

    let bash_proc = BsdProcess::spawn_isolated_cr3(2501, 0, Arc::clone(macos_vfs))
        .expect("spawn isolated-CR3 PID 2501 for #!/bin/bash script");
    let bash_launch = bash_proc
        .execve_from_vfs("/tmp/m25_verify.sh", &["/tmp/m25_verify.sh"], &ps_env)
        .expect("shebang execve -> Apple /bin/bash");
    let router2 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (bash_rep, bash_tasks) =
        run_concurrent_preemptive_processes(router2, vec![(bash_proc, bash_launch)], 18_000)
            .expect("execute Apple /bin/bash script with fork + pipe + $(...) + /bin/ps");

    let all_console = macos_vfs.captured_console_output();
    if all_console.len() > ps_console_bytes.len() {
        let extra = core::str::from_utf8(&all_console[ps_console_bytes.len()..]).unwrap_or("");
        if !extra.trim().is_empty() {
            kprintln!("  [Apple /bin/bash console] {}", extra.trim());
        }
    }
    assert_eq!(
        bash_tasks[0].state,
        SchedProcState::Exited(0),
        "Official Apple /bin/bash script must exit 0 (got {:?})",
        bash_tasks[0].state
    );
    let ver_txt = macos_vfs
        .read_file_bytes("/tmp/m25_bash_ver.txt")
        .expect("read /tmp/m25_bash_ver.txt");
    let ver_str = core::str::from_utf8(&ver_txt).unwrap_or("").trim();
    let done_txt = macos_vfs
        .read_file_bytes("/tmp/m25_done.txt")
        .expect("read /tmp/m25_done.txt");
    let done_str = core::str::from_utf8(&done_txt).unwrap_or("").trim();
    let ps_txt = macos_vfs
        .read_file_bytes("/tmp/m25_ps.txt")
        .expect("read /tmp/m25_ps.txt");
    let ps_file_str = core::str::from_utf8(&ps_txt).unwrap_or("");
    kprintln!("  [Apple /bin/bash verified] {} | {}", ver_str, done_str);
    assert!(
        ver_str.starts_with("BASH_VERSION=3.2"),
        "Apple /bin/bash must report GNU bash 3.2.57 (got '{}')",
        ver_str
    );
    assert_eq!(
        done_str, "GOT:rxnu_macos15_pipeline:2501",
        "Apple /bin/bash command substitution + pipeline + $$ PID expansion must match"
    );
    assert!(
        ps_file_str.contains("2501") && ps_file_str.contains("bash"),
        "Subprocess /bin/ps inside /bin/bash must list parent /bin/bash PID 2501 (got '{}')",
        ps_file_str
    );
    drop(bash_tasks);
    kprintln!(
        "[M25 PASS 1/1] Official Apple /bin/bash ({}) & /bin/ps verified end-to-end: #!/bin/bash shebang, fork+execve+wait4_nocancel, pipe + $(...) command substitution ({} total processes, {} syscalls)!",
        ver_str,
        bash_rep.total_processes,
        bash_rep.total_syscalls
    );
}

pub(crate) fn run_m26_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    macos_vfs: &Arc<RamFs>,
    vtd: &Arc<IntelVtdEngine>,
) {
    use rxnu_bsd::vfs::pump_hw_network_io;
    use rxnu_net::{build_dns_a_query, parse_dns_a_response, SockAddrIn, AF_INET, SOCK_DGRAM};

    let (local_ip, gw_ip, gw_mac) = bind_vfs_net_stack_to_live_e1000e(macos_vfs)
        .expect("LIVE_E1000E_STATE must be initialized from Stage M17");
    let (nic, _, _, _, _) = LIVE_E1000E_STATE.lock().clone().unwrap();
    let (tx_before, rx_before) = nic.counters();

    // Seed Darwin `/private/etc/hosts` & `/private/etc/resolv.conf` into writable VFS overlay!
    let _ = macos_vfs.mkdir("/private/etc");
    macos_vfs
        .insert_file(
            "/private/etc/hosts",
            b"127.0.0.1	localhost
10.0.3.2	rxnu-host.test
".to_vec(),
        )
        .expect("seed /private/etc/hosts");
    macos_vfs
        .insert_file(
            "/private/etc/resolv.conf",
            b"nameserver 10.0.3.3
".to_vec(),
        )
        .expect("seed /private/etc/resolv.conf");

    // [M26 TEST 1/3] Live RFC 1035 UDP DNS `A` Query/Response over Hardware `e1000e` BSD `SOCK_DGRAM` Socket
    let dns_sid = macos_vfs
        .net_stack
        .socket(AF_INET, SOCK_DGRAM)
        .expect("open UDP DNS socket");
    let dns_q = build_dns_a_query(0x4026, "rxnu-host.test").unwrap();
    let dns_srv = SockAddrIn {
        ip: gw_ip,
        port: 15353,
    };
    macos_vfs
        .net_stack
        .sendto(dns_sid, &dns_q, Some(dns_srv))
        .expect("send UDP DNS query to 10.0.3.2:15353");
    let mut dns_resolved_ip = None;
    let dns_deadline = monotonic_ns().saturating_add(2_500_000_000);
    let mut dns_rx_buf = [0u8; 512];
    while monotonic_ns() < dns_deadline {
        pump_hw_network_io();
        if let Ok((n, _)) = macos_vfs.net_stack.recvfrom(dns_sid, &mut dns_rx_buf) {
            if let Ok((tx_id, ans_ip)) = parse_dns_a_response(&dns_rx_buf[..n]) {
                if tx_id == 0x4026 {
                    dns_resolved_ip = Some(ans_ip);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let _ = macos_vfs.net_stack.shutdown_or_close(dns_sid, true);
    let resolved_ip = dns_resolved_ip.expect(
        "must receive live RFC 1035 UDP DNS A reply from host responder over e1000e (10.0.3.2:15353)",
    );
    assert_eq!(resolved_ip, [10, 0, 3, 2]);
    kprintln!(
        "[M26 PASS 1/3] Bound VFS NetStack ({}.{}.{}.{}) <-> e1000e (gw {}.{}.{}.{} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}) & verified live UDP DNS 'rxnu-host.test' -> 10.0.3.2!",
        local_ip[0], local_ip[1], local_ip[2], local_ip[3],
        gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
        gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5]
    );

    // [M26 TEST 2/3 & 3/3] Unmodified Official Apple `/bin/bash` + `/usr/bin/curl` HTTP/1.1 & LibreSSL HTTPS (X.509 CA Verified!)
    let curl_script = b"#!/bin/bash
set -e
export CURL_SSL_BACKEND=openssl
HTTP_OUT=$(/usr/bin/curl -fsS --connect-timeout 5 http://rxnu-host.test:18080/health)
echo \"${HTTP_OUT}\" > /tmp/m26_http.txt
/usr/bin/curl -fsS --connect-timeout 5 http://rxnu-host.test:18080/ca.pem -o /tmp/m26_ca.pem
HTTPS_OUT=$(/usr/bin/curl -fsS --connect-timeout 5 --cacert /tmp/m26_ca.pem https://rxnu-host.test:18443/secure)
echo \"${HTTPS_OUT}\" > /tmp/m26_https.txt
";
    macos_vfs
        .insert_file_with_mode("/tmp/m26_curl_verify.sh", 0o100755, curl_script.to_vec())
        .expect("stage /tmp/m26_curl_verify.sh");

    let curl_env = [
        "PATH=/bin:/sbin:/usr/bin",
        "HOME=/var/root",
        "USER=root",
        "LOGNAME=root",
        "SHELL=/bin/bash",
        "TERM=vt100",
        "XPC_NULL_BOOTSTRAP=1",
        "CURL_SSL_BACKEND=openssl",
    ];
    let console_before = macos_vfs.captured_console_output().len();
    let sh_proc = BsdProcess::spawn_isolated_cr3(2601, 0, Arc::clone(macos_vfs))
        .expect("spawn isolated-CR3 PID 2601 for Apple /bin/bash -> /usr/bin/curl");
    let sh_launch = sh_proc
        .execve_from_vfs("/tmp/m26_curl_verify.sh", &["/tmp/m26_curl_verify.sh"], &curl_env)
        .expect("shebang execve /tmp/m26_curl_verify.sh");

    let router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (curl_rep, curl_tasks) =
        run_concurrent_preemptive_processes(router, vec![(sh_proc, sh_launch)], 18_000)
            .expect("run unmodified Apple /bin/bash + /usr/bin/curl over live e1000e HTTP & HTTPS");

    let all_con = macos_vfs.captured_console_output();
    if all_con.len() > console_before {
        let extra = core::str::from_utf8(&all_con[console_before..]).unwrap_or("");
        if !extra.trim().is_empty() {
            kprintln!("  [Apple /usr/bin/curl console]
{}", extra.trim_end());
        }
    }
    assert_eq!(
        curl_tasks[0].state,
        SchedProcState::Exited(0),
        "Apple /bin/bash + /usr/bin/curl HTTP/HTTPS script must exit 0 (got {:?})",
        curl_tasks[0].state
    );

    let http_bytes = macos_vfs
        .read_file_bytes("/tmp/m26_http.txt")
        .expect("read /tmp/m26_http.txt");
    let http_str = core::str::from_utf8(&http_bytes).unwrap_or("").trim();
    assert_eq!(
        http_str, "RXNU_V4_MACOS15_CURL_HTTP_OK",
        "Apple /usr/bin/curl HTTP/1.1 response mismatch"
    );
    kprintln!(
        "[M26 PASS 2/3] Unmodified Official Apple '/usr/bin/curl http://rxnu-host.test:18080/health' succeeded over live e1000e TCP ('{}')!",
        http_str
    );

    let https_bytes = macos_vfs
        .read_file_bytes("/tmp/m26_https.txt")
        .expect("read /tmp/m26_https.txt");
    let https_str = core::str::from_utf8(&https_bytes).unwrap_or("").trim();
    assert_eq!(
        https_str, "RXNU_V4_MACOS15_CURL_HTTPS_TLS_OK",
        "Apple /usr/bin/curl LibreSSL HTTPS response mismatch"
    );
    let (tx_after, rx_after) = nic.counters();
    assert_eq!(
        vtd.fault_status().unwrap() & 0x3,
        0,
        "Intel VT-d FSTS must report 0 DMA faults across live e1000e TLS traffic"
    );
    drop(curl_tasks);
    kprintln!(
        "[M26 PASS 3/3] Unmodified Official Apple '/usr/bin/curl --cacert /tmp/m26_ca.pem https://rxnu-host.test:18443/secure' (LibreSSL X.509 CA + SAN verified) succeeded ('{}', e1000e TX {}->{}, RX {}->{}, procs={}, syscalls={}, VT-d FSTS=0)!",
        https_str,
        tx_before,
        tx_after,
        rx_before,
        rx_after,
        curl_rep.total_processes,
        curl_rep.total_syscalls
    );
}
