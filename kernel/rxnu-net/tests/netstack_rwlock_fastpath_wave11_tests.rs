//! Wave 11 Track 1: `NetStack` `IrqRwLock` upgrade + `Drop`-synced shadow-counter
//! zero-lock fast-paths (`active_rtx_sids`, `active_so_nosigpipe`, `pending_tx_frames`,
//! `clock_us_shadow`), shared `.read()` read-only paths, and 8-thread concurrent stress.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_hal::sync::snapshot_lock_stats;
use rxnu_net::{
    NetStack, SockAddrIn, AF_INET, IPPROTO_TCP, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET_DARWIN,
    SO_NOSIGPIPE, SO_REUSEADDR,
};

fn make_stack() -> NetStack {
    NetStack::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], [10, 0, 2, 15])
}

#[test]
fn zero_lock_fastpaths_when_idle() {
    let ns = make_stack();
    let s1 = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();

    let before = snapshot_lock_stats();
    for _ in 0..256 {
        assert!(!ns.socket_nosigpipe(s1));
        assert_eq!(ns.poll_retransmit_timers(500_000), 0);
        assert!(ns.drain_nic_tx_frames().is_empty());
        assert!(!ns.has_pending_tx_frames());
        ns.sync_clock_us(1_000); // equal to initial clock_us
        ns.sync_clock_us(500); // older than initial clock_us
    }
    let after = snapshot_lock_stats();

    assert_eq!(
        after.rw_read_fast + after.rw_read_contended,
        before.rw_read_fast + before.rw_read_contended,
        "idle fast-paths must take 0 read locks"
    );
    assert_eq!(
        after.rw_write_fast + after.rw_write_contended,
        before.rw_write_fast + before.rw_write_contended,
        "idle fast-paths must take 0 write locks"
    );
    assert_eq!(
        after.spin_fast + after.spin_contended,
        before.spin_fast + before.spin_contended,
        "idle fast-paths must take 0 spin locks"
    );
}

#[test]
fn so_nosigpipe_shadow_counter_syncs_via_drop_guard() {
    let ns = make_stack();
    let s1 = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();
    let s2 = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();

    // Initially 0 locks for socket_nosigpipe.
    let b0 = snapshot_lock_stats();
    assert!(!ns.socket_nosigpipe(s1));
    let a0 = snapshot_lock_stats();
    assert_eq!(
        (a0.rw_read_fast + a0.rw_write_fast),
        (b0.rw_read_fast + b0.rw_write_fast)
    );

    // Enable SO_NOSIGPIPE on s1 -> Drop updates active_so_nosigpipe = 1.
    ns.set_socket_option(s1, SOL_SOCKET_DARWIN, SO_NOSIGPIPE, 1)
        .unwrap();
    let b1 = snapshot_lock_stats();
    assert!(ns.socket_nosigpipe(s1));
    assert!(!ns.socket_nosigpipe(s2));
    let a1 = snapshot_lock_stats();
    assert_eq!(
        a1.rw_write_fast + a1.rw_write_contended,
        b1.rw_write_fast + b1.rw_write_contended,
        "socket_nosigpipe must use shared .read(), never write lock"
    );
    assert!(
        (a1.rw_read_fast + a1.rw_read_contended) >= (b1.rw_read_fast + b1.rw_read_contended) + 2
    );

    // Disable SO_NOSIGPIPE -> Drop updates active_so_nosigpipe = 0 -> back to 0-lock fast-path.
    ns.set_socket_option(s1, SOL_SOCKET_DARWIN, SO_NOSIGPIPE, 0)
        .unwrap();
    let b2 = snapshot_lock_stats();
    assert!(!ns.socket_nosigpipe(s1));
    let a2 = snapshot_lock_stats();
    assert_eq!(
        (a2.rw_read_fast + a2.rw_read_contended + a2.rw_write_fast + a2.rw_write_contended),
        (b2.rw_read_fast + b2.rw_read_contended + b2.rw_write_fast + b2.rw_write_contended)
    );
}

#[test]
fn readonly_queries_use_shared_read_locks_only() {
    let ns = make_stack();
    let srv = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();
    let cli = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();
    let port = 42_100;
    ns.bind(
        srv,
        SockAddrIn {
            ip: [127, 0, 0, 1],
            port,
        },
    )
    .unwrap();
    ns.listen(srv).unwrap();
    ns.connect(
        cli,
        SockAddrIn {
            ip: [127, 0, 0, 1],
            port,
        },
    )
    .unwrap();
    let (_acc, _) = ns.accept(srv).unwrap();
    ns.set_socket_option(cli, SOL_SOCKET_DARWIN, SO_REUSEADDR, 1)
        .unwrap();

    let before = snapshot_lock_stats();
    assert_eq!(ns.getsockname(srv).unwrap().port, port);
    assert_eq!(ns.getpeername(cli).unwrap().port, port);
    assert_eq!(ns.socket_type(cli).unwrap(), SOCK_STREAM);
    assert!(ns.socket_rcv_nxt(cli).is_some());
    assert!(ns.lookup_arp([127, 0, 0, 1]).is_some());
    let opt = ns
        .get_socket_option_bytes_checked(cli, SOL_SOCKET_DARWIN, SO_REUSEADDR)
        .unwrap()
        .unwrap();
    assert_eq!(opt, 1i32.to_le_bytes());
    let snap = ns.inspect_socket(cli).unwrap();
    assert_eq!(snap.sock_id, cli);
    let _ = ns.poll_readiness(cli);
    let _ = ns.readable_bytes(cli);
    let pcb = ns.encode_pcblist_n(IPPROTO_TCP);
    assert!(!pcb.is_empty());
    let after = snapshot_lock_stats();

    assert_eq!(
        after.rw_write_fast + after.rw_write_contended,
        before.rw_write_fast + before.rw_write_contended,
        "read-only queries must acquire 0 write locks"
    );
    assert!(
        (after.rw_read_fast + after.rw_read_contended)
            > (before.rw_read_fast + before.rw_read_contended),
        "read-only queries must acquire shared .read() locks"
    );
}

#[test]
fn eight_thread_barrier_concurrent_loopback_and_readers() {
    let ns = Arc::new(make_stack());
    let udp_srv = ns.socket_with_proto(AF_INET, SOCK_DGRAM, 0).unwrap();
    let udp_port = 43_000;
    ns.bind(
        udp_srv,
        SockAddrIn {
            ip: [127, 0, 0, 1],
            port: udp_port,
        },
    )
    .unwrap();

    let tcp_srv = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();
    let tcp_port = 43_001;
    ns.bind(
        tcp_srv,
        SockAddrIn {
            ip: [127, 0, 0, 1],
            port: tcp_port,
        },
    )
    .unwrap();
    ns.listen(tcp_srv).unwrap();
    let tcp_cli = ns.socket_with_proto(AF_INET, SOCK_STREAM, 0).unwrap();
    ns.connect(
        tcp_cli,
        SockAddrIn {
            ip: [127, 0, 0, 1],
            port: tcp_port,
        },
    )
    .unwrap();
    let (tcp_acc, _) = ns.accept(tcp_srv).unwrap();

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8usize {
        let ns = Arc::clone(&ns);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            if tid < 5 {
                // Concurrent shared readers & zero-lock fast-path pollers.
                for i in 0..300usize {
                    assert_eq!(ns.getsockname(udp_srv).unwrap().port, udp_port);
                    assert_eq!(ns.getpeername(tcp_cli).unwrap().port, tcp_port);
                    assert_eq!(ns.socket_type(tcp_cli).unwrap(), SOCK_STREAM);
                    assert!(!ns.socket_nosigpipe(tcp_cli));
                    assert!(ns.inspect_socket(tcp_acc).is_some());
                    let _ = ns.poll_readiness(tcp_acc);
                    let _ = ns.poll_retransmit_timers((i as u64) * 100);
                    if i % 50 == 0 {
                        assert!(!ns.encode_pcblist_n(IPPROTO_TCP).is_empty());
                    }
                }
            } else if tid == 5 {
                // UDP sender.
                let sender = ns.socket_with_proto(AF_INET, SOCK_DGRAM, 0).unwrap();
                let dst = SockAddrIn {
                    ip: [127, 0, 0, 1],
                    port: udp_port,
                };
                for i in 0..64u8 {
                    let _ = ns.sendto(sender, &[i, i.wrapping_add(1)], Some(dst)).unwrap();
                }
            } else if tid == 6 {
                // TCP loopback sender.
                for i in 0..64u8 {
                    let _ = ns.sendto(tcp_cli, &[0xA0 ^ i], None).unwrap();
                }
            } else {
                // Concurrent clock sync & TX drain poller.
                for i in 0..200u64 {
                    ns.sync_clock_us(1_000 + i * 10);
                    let _ = ns.drain_nic_tx_frames();
                }
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Drain and verify all 64 TCP bytes arrived intact.
    let mut tcp_buf = [0u8; 128];
    let mut total_tcp = 0usize;
    loop {
        match ns.recvfrom(tcp_acc, &mut tcp_buf[total_tcp..]) {
            Ok((n, _)) if n > 0 => total_tcp += n,
            _ => break,
        }
    }
    assert_eq!(total_tcp, 64);

    // Drain UDP datagrams.
    let mut udp_count = 0usize;
    let mut dgram = [0u8; 32];
    while let Ok((n, _)) = ns.recvfrom(udp_srv, &mut dgram) {
        assert_eq!(n, 2);
        udp_count += 1;
    }
    assert_eq!(udp_count, 64);
}
