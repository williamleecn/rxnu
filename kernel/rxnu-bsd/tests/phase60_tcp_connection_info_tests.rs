#![forbid(unsafe_code)]

//! Phase LX (`M297` — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`) Integration Tests:
//! Safe-Rust `IPPROTO_TCP` (`6`) `TCP_CONNECTION_INFO` (`0x106`, 112-byte `struct tcp_connection_info`)
//! & Per-Socket `IPPROTO_TCP` / `SOL_SOCKET` Introspection Engine.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_GETSOCKOPT, SYS_LISTEN, SYS_RECVFROM,
    SYS_SENDTO, SYS_SETSOCKOPT, SYS_SHUTDOWN, SYS_SOCKET,
};
use rxnu_bsd::syscall::net_tcp_conn_info::{
    SoNpExtensionsWire, TcpConnectionInfoWire, DARWIN_DEFAULT_CONNECTIONTIMEOUT_SECS,
    DARWIN_DEFAULT_CWND, DARWIN_DEFAULT_KEEPALIVE_SECS, DARWIN_DEFAULT_KEEPCNT,
    DARWIN_DEFAULT_KEEPINTVL_SECS, DARWIN_DEFAULT_RTO_MS, DARWIN_DEFAULT_SOCK_WND,
    DARWIN_DEFAULT_SSTHRESH, DARWIN_DEFAULT_WSCALE, DARWIN_ETHERNET_TCP_MAXSEG,
    DARWIN_LOOPBACK_TCP_MAXSEG, IPPROTO_TCP_LEVEL, SOL_SOCKET_LEVEL, SONPX_SETOPTSHUT,
    SO_NP_EXTENSIONS_OPT, SO_NP_EXTENSIONS_WIRE_SIZE, SO_NREAD_OPT, SO_NUMRCVPKT, SO_NWRITE_OPT,
    TCPCI_DEFAULT_ESTABLISHED_OPTS, TCPS_CLOSED, TCPS_CLOSE_WAIT, TCPS_ESTABLISHED,
    TCPS_FIN_WAIT_1, TCPS_LISTEN, TCP_ADAPTIVE_READ_TIMEOUT, TCP_ADAPTIVE_WRITE_TIMEOUT,
    TCP_CONNECTIONTIMEOUT, TCP_CONNECTION_INFO, TCP_CONNECTION_INFO_WIRE_SIZE, TCP_KEEPALIVE,
    TCP_KEEPCNT, TCP_KEEPINTVL, TCP_MAXSEG_OPT, TCP_NODELAY_OPT, TCP_NOTSENT_LOWAT,
    TCP_RXT_CONNDROPTIME,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{SockAddrIn, SockAddrIn6, AF_INET, AF_INET6, SHUT_WR, SOCK_DGRAM, SOCK_STREAM};

struct TestHarness {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestHarness {
    fn new(pid: u32) -> Self {
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new(pid, 0, RamFs::new(false), false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
            .expect("map scratch user pages");
        Self { router, proc, va, stats: SyscallStats::default() }
    }

    fn bsd(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
        let frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
            user_rip: 0x1000_0100, user_rsp: 0x7FFF_5FBF_F000, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(&self.proc, &frame, &mut self.stats)
    }

    fn call_ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        match self.bsd(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} expected ReturnToUser, got {other:?}"),
        }
    }

    fn call_err(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> u32 {
        match self.bsd(num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnBsdError(e) => e,
            other => panic!("syscall #{num} expected ReturnBsdError, got {other:?}"),
        }
    }

    fn vm_write(&self, addr: u64, bytes: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, bytes).unwrap();
    }

    fn vm_read(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn setsockopt_u32(&mut self, fd: u64, level: i32, opt: i32, val: u32) {
        let val_va = self.va + 0x100;
        self.vm_write(val_va, &val.to_le_bytes());
        assert_eq!(self.call_ok(SYS_SETSOCKOPT, fd, level as u64, opt as u64, val_va, 4, 0), 0);
    }

    fn getsockopt_u32(&mut self, fd: u64, level: i32, opt: i32) -> u32 {
        let (val_va, len_va) = (self.va + 0x110, self.va + 0x120);
        self.vm_write(val_va, &[0xFF; 4]);
        self.vm_write(len_va, &4u32.to_le_bytes());
        assert_eq!(self.call_ok(SYS_GETSOCKOPT, fd, level as u64, opt as u64, val_va, len_va, 0), 0);
        assert_eq!(u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()), 4);
        u32::from_le_bytes(self.vm_read(val_va, 4).try_into().unwrap())
    }

    fn getsockopt_tcp_info(&mut self, fd: u64) -> TcpConnectionInfoWire {
        let (buf_va, len_va) = (self.va + 0x200, self.va + 0x280);
        self.vm_write(buf_va, &[0xAA; 128]);
        self.vm_write(len_va, &(TCP_CONNECTION_INFO_WIRE_SIZE as u32).to_le_bytes());
        assert_eq!(
            self.call_ok(SYS_GETSOCKOPT, fd, IPPROTO_TCP_LEVEL as u64, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0),
            0
        );
        let out_len = u32::from_le_bytes(self.vm_read(len_va, 4).try_into().unwrap()) as usize;
        assert_eq!(out_len, TCP_CONNECTION_INFO_WIRE_SIZE);
        TcpConnectionInfoWire::decode_le(&self.vm_read(buf_va, out_len)).unwrap()
    }

    fn setup_ipv4_loopback_pair(&mut self, port: u16) -> (u64, u64, u64) {
        let srv = self.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
        let cli = self.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
        self.vm_write(self.va, &SockAddrIn { ip: [127, 0, 0, 1], port }.encode_darwin());
        assert_eq!(self.call_ok(SYS_BIND, srv, self.va, 16, 0, 0, 0), 0);
        assert_eq!(self.call_ok(SYS_LISTEN, srv, 8, 0, 0, 0, 0), 0);
        assert_eq!(self.call_ok(SYS_CONNECT, cli, self.va, 16, 0, 0, 0), 0);
        let acc = self.call_ok(SYS_ACCEPT, srv, 0, 0, 0, 0, 0) as u64;
        (srv, cli, acc)
    }

    fn close_all(&mut self, fds: &[u64]) {
        for &fd in fds {
            assert_eq!(self.call_ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
        }
    }
}

#[test]
fn test_p60_01_tcp_connection_info_112b_darwin25_field_offsets_and_wire_codec() {
    let sample = TcpConnectionInfoWire {
        tcpi_state: TCPS_ESTABLISHED, tcpi_snd_wscale: 7, tcpi_rcv_wscale: 7, pad1: 0,
        tcpi_options: TCPCI_DEFAULT_ESTABLISHED_OPTS, tcpi_flags: 0x1122_3344,
        tcpi_rto: 200, tcpi_maxseg: 16_344, tcpi_snd_ssthresh: DARWIN_DEFAULT_SSTHRESH,
        tcpi_snd_cwnd: 65_536, tcpi_snd_wnd: 131_072, tcpi_snd_sbbytes: 512,
        tcpi_rcv_wnd: 130_560, tcpi_rttcur: 1, tcpi_srtt: 1, tcpi_rttvar: 1,
        tcpi_tfo_bits: 0x0000_0028,
        tcpi_txpackets: 0x0102_0304_0506_0708, tcpi_txbytes: 0x1112_1314_1516_1718,
        tcpi_txretransmitbytes: 0x2122_2324_2526_2728, tcpi_rxpackets: 0x3132_3334_3536_3738,
        tcpi_rxbytes: 0x4142_4344_4546_4748, tcpi_rxoutoforderbytes: 0x5152_5354_5556_5758,
        tcpi_txretransmitpackets: 0x6162_6364_6566_6768,
    };
    let raw = sample.encode_le();
    assert_eq!((raw.len(), raw[0], raw[1], raw[2], raw[3]), (112, 4, 7, 7, 0));
    assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 7);
    assert_eq!(u32::from_le_bytes(raw[12..16].try_into().unwrap()), 200);
    assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 16_344);
    assert_eq!(u32::from_le_bytes(raw[20..24].try_into().unwrap()), 0x3FFF_FFFF);
    assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), 65_536);
    assert_eq!(u32::from_le_bytes(raw[28..32].try_into().unwrap()), 131_072);
    assert_eq!(u32::from_le_bytes(raw[32..36].try_into().unwrap()), 512);
    assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), 130_560);
    assert_eq!(u32::from_le_bytes(raw[52..56].try_into().unwrap()), 0x28);
    assert_eq!(u64::from_le_bytes(raw[56..64].try_into().unwrap()), 0x0102_0304_0506_0708);
    assert_eq!(u64::from_le_bytes(raw[64..72].try_into().unwrap()), 0x1112_1314_1516_1718);
    assert_eq!(u64::from_le_bytes(raw[80..88].try_into().unwrap()), 0x3132_3334_3536_3738);
    assert_eq!(u64::from_le_bytes(raw[88..96].try_into().unwrap()), 0x4142_4344_4546_4748);
    assert_eq!(u64::from_le_bytes(raw[104..112].try_into().unwrap()), 0x6162_6364_6566_6768);
    assert_eq!(TcpConnectionInfoWire::decode_le(&raw), Some(sample));
    let dec104 = TcpConnectionInfoWire::decode_le(&raw[..104]).unwrap();
    assert_eq!((dec104.tcpi_rxoutoforderbytes, dec104.tcpi_txretransmitpackets), (0x5152_5354_5556_5758, 0));
    assert!(TcpConnectionInfoWire::decode_le(&raw[..103]).is_none());
}

#[test]
fn test_p60_02_ipv4_tcp_state_transitions_closed_listen_established_finwait_closewait() {
    let mut h = TestHarness::new(6002);
    let srv = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let cli = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!((h.getsockopt_tcp_info(srv).tcpi_state, h.getsockopt_tcp_info(cli).tcpi_state), (TCPS_CLOSED, TCPS_CLOSED));

    h.vm_write(h.va, &SockAddrIn { ip: [127, 0, 0, 1], port: 46_002 }.encode_darwin());
    assert_eq!(h.call_ok(SYS_BIND, srv, h.va, 16, 0, 0, 0), 0);
    assert_eq!(h.getsockopt_tcp_info(srv).tcpi_state, TCPS_CLOSED);
    assert_eq!(h.call_ok(SYS_LISTEN, srv, 8, 0, 0, 0, 0), 0);
    let li = h.getsockopt_tcp_info(srv);
    assert_eq!((li.tcpi_state, li.tcpi_maxseg), (TCPS_LISTEN, DARWIN_LOOPBACK_TCP_MAXSEG));

    assert_eq!(h.call_ok(SYS_CONNECT, cli, h.va, 16, 0, 0, 0), 0);
    let acc = h.call_ok(SYS_ACCEPT, srv, 0, 0, 0, 0, 0) as u64;
    assert_eq!((h.getsockopt_tcp_info(cli).tcpi_state, h.getsockopt_tcp_info(acc).tcpi_state), (TCPS_ESTABLISHED, TCPS_ESTABLISHED));

    assert_eq!(h.call_ok(SYS_SHUTDOWN, cli, SHUT_WR as u64, 0, 0, 0, 0), 0);
    assert_eq!((h.getsockopt_tcp_info(cli).tcpi_state, h.getsockopt_tcp_info(acc).tcpi_state), (TCPS_FIN_WAIT_1, TCPS_CLOSE_WAIT));
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_03_ipv4_loopback_established_metrics_and_bidirectional_byte_accounting() {
    let mut h = TestHarness::new(6003);
    let (srv, cli, acc) = h.setup_ipv4_loopback_pair(46_003);

    let c0 = h.getsockopt_tcp_info(cli);
    assert_eq!((c0.tcpi_state, c0.tcpi_snd_wscale, c0.tcpi_rcv_wscale), (TCPS_ESTABLISHED, DARWIN_DEFAULT_WSCALE, DARWIN_DEFAULT_WSCALE));
    assert_eq!((c0.tcpi_options, c0.tcpi_maxseg, c0.tcpi_rto), (TCPCI_DEFAULT_ESTABLISHED_OPTS, DARWIN_LOOPBACK_TCP_MAXSEG, DARWIN_DEFAULT_RTO_MS));
    assert_eq!((c0.tcpi_snd_ssthresh, c0.tcpi_snd_wnd, c0.tcpi_rcv_wnd), (DARWIN_DEFAULT_SSTHRESH, DARWIN_DEFAULT_SOCK_WND, DARWIN_DEFAULT_SOCK_WND)); assert!(c0.tcpi_snd_cwnd >= DARWIN_DEFAULT_CWND);
    assert_eq!((c0.tcpi_rttcur, c0.tcpi_srtt, c0.tcpi_rttvar, c0.tcpi_txbytes, c0.tcpi_rxbytes), (1, 1, 1, 0, 0));

    let msg_c2s = b"DARWIN25_TAHOE_TCP_CONNECTION_INFO_PING";
    h.vm_write(h.va + 0x400, msg_c2s);
    assert_eq!(h.call_ok(SYS_SENDTO, cli, h.va + 0x400, msg_c2s.len() as u64, 0, 0, 0), msg_c2s.len() as i64);
    let (c1, a1) = (h.getsockopt_tcp_info(cli), h.getsockopt_tcp_info(acc));
    assert_eq!((c1.tcpi_txpackets, c1.tcpi_txbytes, a1.tcpi_rxpackets, a1.tcpi_rxbytes), (1, msg_c2s.len() as u64, 1, msg_c2s.len() as u64));

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x500, 128, 0, 0, 0), msg_c2s.len() as i64);
    assert_eq!(h.vm_read(h.va + 0x500, msg_c2s.len()), msg_c2s);
    let a2 = h.getsockopt_tcp_info(acc);
    assert_eq!((a2.tcpi_rxpackets, a2.tcpi_rxbytes), (1, msg_c2s.len() as u64));

    let msg_s2c = b"PONG_ACK_FROM_SERVER_26_7_3";
    h.vm_write(h.va + 0x600, msg_s2c);
    assert_eq!(h.call_ok(SYS_SENDTO, acc, h.va + 0x600, msg_s2c.len() as u64, 0, 0, 0), msg_s2c.len() as i64);
    assert_eq!(h.call_ok(SYS_RECVFROM, cli, h.va + 0x700, 128, 0, 0, 0), msg_s2c.len() as i64);

    let (c2, a3) = (h.getsockopt_tcp_info(cli), h.getsockopt_tcp_info(acc));
    assert_eq!((c2.tcpi_txbytes, c2.tcpi_rxbytes), (msg_c2s.len() as u64, msg_s2c.len() as u64));
    assert_eq!((a3.tcpi_txbytes, a3.tcpi_rxbytes), (msg_s2c.len() as u64, msg_c2s.len() as u64));
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_04_ipv6_loopback_tcp_connection_info_full_lifecycle() {
    let mut h = TestHarness::new(6004);
    let srv6 = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let cli6 = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    h.vm_write(h.va, &SockAddrIn6::loopback(46_004).encode_darwin());
    assert_eq!(h.call_ok(SYS_BIND, srv6, h.va, 28, 0, 0, 0), 0);
    assert_eq!(h.call_ok(SYS_LISTEN, srv6, 8, 0, 0, 0, 0), 0);
    assert_eq!(h.getsockopt_tcp_info(srv6).tcpi_state, TCPS_LISTEN);

    assert_eq!(h.call_ok(SYS_CONNECT, cli6, h.va, 28, 0, 0, 0), 0);
    let acc6 = h.call_ok(SYS_ACCEPT, srv6, 0, 0, 0, 0, 0) as u64;

    let payload = b"IPV6_LOOPBACK_TCP_CONN_INFO_OK";
    h.vm_write(h.va + 0x300, payload);
    assert_eq!(h.call_ok(SYS_SENDTO, cli6, h.va + 0x300, payload.len() as u64, 0, 0, 0), payload.len() as i64);
    assert_eq!(h.call_ok(SYS_RECVFROM, acc6, h.va + 0x380, 64, 0, 0, 0), payload.len() as i64);
    assert_eq!(h.vm_read(h.va + 0x380, payload.len()), payload);

    let (ci, ai) = (h.getsockopt_tcp_info(cli6), h.getsockopt_tcp_info(acc6));
    assert_eq!((ci.tcpi_state, ai.tcpi_state), (TCPS_ESTABLISHED, TCPS_ESTABLISHED));
    assert_eq!((ci.tcpi_maxseg, ai.tcpi_maxseg, ci.tcpi_snd_wscale, ci.tcpi_options), (16_344, 16_344, 7, 7));
    assert_eq!((ci.tcpi_txbytes, ai.tcpi_rxbytes), (payload.len() as u64, payload.len() as u64));
    assert_eq!(h.getsockopt_u32(cli6, IPPROTO_TCP_LEVEL, TCP_MAXSEG_OPT), 16_344);
    h.close_all(&[acc6, cli6, srv6]);
}

#[test]
fn test_p60_05_tcp_connection_info_optlen_clamping_112b_104b_and_32b_with_canary_guard() {
    let mut h = TestHarness::new(6005);
    let (srv, cli, acc) = h.setup_ipv4_loopback_pair(46_005);
    let (buf_va, len_va) = (h.va + 0x800, h.va + 0x900);

    h.vm_write(buf_va, &[0xEE; 128]);
    h.vm_write(len_va, &128u32.to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, cli, 6, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0), 0);
    assert_eq!(u32::from_le_bytes(h.vm_read(len_va, 4).try_into().unwrap()), 112);
    assert!(h.vm_read(buf_va + 112, 16).iter().all(|&b| b == 0xEE));

    h.vm_write(buf_va, &[0xAA; 128]);
    h.vm_write(len_va, &104u32.to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, cli, 6, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0), 0);
    assert_eq!(u32::from_le_bytes(h.vm_read(len_va, 4).try_into().unwrap()), 104);
    assert!(h.vm_read(buf_va + 104, 24).iter().all(|&b| b == 0xAA));
    let dec104 = TcpConnectionInfoWire::decode_le(&h.vm_read(buf_va, 104)).unwrap();
    assert_eq!((dec104.tcpi_state, dec104.tcpi_maxseg), (TCPS_ESTABLISHED, 16_344));

    h.vm_write(buf_va, &[0xCC; 128]);
    h.vm_write(len_va, &32u32.to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, cli, 6, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0), 0);
    assert_eq!(u32::from_le_bytes(h.vm_read(len_va, 4).try_into().unwrap()), 32);
    let p32 = h.vm_read(buf_va, 32);
    assert_eq!((p32[0], p32[1], p32[2], u32::from_le_bytes(p32[16..20].try_into().unwrap())), (TCPS_ESTABLISHED, 7, 7, 16_344));
    assert!(h.vm_read(buf_va + 32, 96).iter().all(|&b| b == 0xCC));
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_06_enoprotoopt_on_udp_dgram_v4_v6_and_unix_sockets() {
    let mut h = TestHarness::new(6006);
    let udp4 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    let udp6 = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    let unix_st = h.call_ok(SYS_SOCKET, 1, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let (buf_va, len_va) = (h.va + 0x200, h.va + 0x280);
    h.vm_write(buf_va, &120u32.to_le_bytes());

    for fd in [udp4, udp6, unix_st] {
        h.vm_write(len_va, &112u32.to_le_bytes());
        assert_eq!(h.call_err(SYS_GETSOCKOPT, fd, 6, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0), Errno::Enoprotoopt.code());
        h.vm_write(len_va, &4u32.to_le_bytes());
        assert_eq!(h.call_err(SYS_GETSOCKOPT, fd, 6, TCP_KEEPALIVE as u64, buf_va, len_va, 0), Errno::Enoprotoopt.code());
        assert_eq!(h.call_err(SYS_SETSOCKOPT, fd, 6, TCP_KEEPALIVE as u64, buf_va, 4, 0), Errno::Enoprotoopt.code());
    }
    h.close_all(&[udp4, udp6, unix_st]);
}

#[test]
fn test_p60_07_tcp_connection_info_readonly_setsockopt_and_bad_optlen_errors() {
    let mut h = TestHarness::new(6007);
    let tcp_fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let (buf_va, len_va) = (h.va + 0x200, h.va + 0x280);
    h.vm_write(buf_va, &[0u8; 112]);
    assert_eq!(h.call_err(SYS_SETSOCKOPT, tcp_fd, 6, TCP_CONNECTION_INFO as u64, buf_va, 112, 0), Errno::Enoprotoopt.code());
    h.vm_write(len_va, &(-1i32).to_le_bytes());
    assert_eq!(h.call_err(SYS_GETSOCKOPT, tcp_fd, 6, TCP_CONNECTION_INFO as u64, buf_va, len_va, 0), Errno::Einval.code());
    assert_eq!(h.call_err(SYS_GETSOCKOPT, tcp_fd, 6, TCP_CONNECTION_INFO as u64, buf_va, 0, 0), Errno::Efault.code());
    h.close_all(&[tcp_fd]);
}

#[test]
fn test_p60_08_tcp_keepalive_keepintvl_keepcnt_defaults_and_roundtrip() {
    let mut h = TestHarness::new(6008);
    let s1 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let s2 = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!(h.getsockopt_u32(s1, 6, TCP_KEEPALIVE), DARWIN_DEFAULT_KEEPALIVE_SECS);
    assert_eq!(h.getsockopt_u32(s1, 6, TCP_KEEPINTVL), DARWIN_DEFAULT_KEEPINTVL_SECS);
    assert_eq!(h.getsockopt_u32(s1, 6, TCP_KEEPCNT), DARWIN_DEFAULT_KEEPCNT);

    h.setsockopt_u32(s1, 6, TCP_KEEPALIVE, 180);
    h.setsockopt_u32(s1, 6, TCP_KEEPINTVL, 15);
    h.setsockopt_u32(s1, 6, TCP_KEEPCNT, 4);
    assert_eq!((h.getsockopt_u32(s1, 6, TCP_KEEPALIVE), h.getsockopt_u32(s1, 6, TCP_KEEPINTVL), h.getsockopt_u32(s1, 6, TCP_KEEPCNT)), (180, 15, 4));
    assert_eq!((h.getsockopt_u32(s2, 6, TCP_KEEPALIVE), h.getsockopt_u32(s2, 6, TCP_KEEPINTVL), h.getsockopt_u32(s2, 6, TCP_KEEPCNT)), (7_200, 75, 8));
    h.close_all(&[s1, s2]);
}

#[test]
fn test_p60_09_tcp_connectiontimeout_rxt_conndroptime_and_adaptive_timeouts_roundtrip() {
    let mut h = TestHarness::new(6009);
    let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!(h.getsockopt_u32(fd, 6, TCP_CONNECTIONTIMEOUT), DARWIN_DEFAULT_CONNECTIONTIMEOUT_SECS);
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_RXT_CONNDROPTIME), h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_READ_TIMEOUT), h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_WRITE_TIMEOUT)), (0, 0, 0));

    h.setsockopt_u32(fd, 6, TCP_CONNECTIONTIMEOUT, 30);
    h.setsockopt_u32(fd, 6, TCP_RXT_CONNDROPTIME, 45);
    h.setsockopt_u32(fd, 6, TCP_ADAPTIVE_READ_TIMEOUT, 3);
    h.setsockopt_u32(fd, 6, TCP_ADAPTIVE_WRITE_TIMEOUT, 5);
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_CONNECTIONTIMEOUT), h.getsockopt_u32(fd, 6, TCP_RXT_CONNDROPTIME)), (30, 45));
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_READ_TIMEOUT), h.getsockopt_u32(fd, 6, TCP_ADAPTIVE_WRITE_TIMEOUT)), (3, 5));
    h.close_all(&[fd]);
}

#[test]
fn test_p60_10_tcp_notsent_lowat_and_nodelay_roundtrip_plus_short_optlen_validation() {
    let mut h = TestHarness::new(6010);
    let fd = h.call_ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT), h.getsockopt_u32(fd, 6, TCP_NODELAY_OPT)), (0, 0));

    h.setsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT, 16_384);
    h.setsockopt_u32(fd, 6, TCP_NODELAY_OPT, 1);
    assert_eq!((h.getsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT), h.getsockopt_u32(fd, 6, TCP_NODELAY_OPT)), (16_384, 1));

    h.vm_write(h.va + 0x100, &[1u8, 0u8]);
    assert_eq!(h.call_err(SYS_SETSOCKOPT, fd, 6, TCP_NOTSENT_LOWAT as u64, h.va + 0x100, 2, 0), Errno::Einval.code());
    assert_eq!(h.getsockopt_u32(fd, 6, TCP_NOTSENT_LOWAT), 16_384);
    h.close_all(&[fd]);
}

#[test]
fn test_p60_11_sol_socket_so_nread_so_nwrite_and_so_numrcvpkt_live_stream_tracking() {
    let mut h = TestHarness::new(6011);
    let (srv, cli, acc) = h.setup_ipv4_loopback_pair(46_011);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 0);
    assert_eq!(h.getsockopt_u32(cli, SOL_SOCKET_LEVEL, SO_NWRITE_OPT), 0);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT), 0);

    h.vm_write(h.va + 0x400, &[0x5Au8; 48]);
    assert_eq!(h.call_ok(SYS_SENDTO, cli, h.va + 0x400, 48, 0, 0, 0), 48);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 48);
    assert_eq!(h.getsockopt_u32(cli, SOL_SOCKET_LEVEL, SO_NWRITE_OPT), 0);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT), 1);

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x500, 18, 0, 0, 0), 18);
    assert_eq!((h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (30, 1));

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x500, 30, 0, 0, 0), 30);
    assert_eq!((h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (0, 1));

    assert_eq!(h.call_ok(SYS_SHUTDOWN, cli, SHUT_WR as u64, 0, 0, 0, 0), 0);
    assert_eq!(h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 0);
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_12_sol_socket_so_np_extensions_8byte_flags_and_mask_per_socket_isolation() {
    let mut h = TestHarness::new(6012);
    let s1 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let s2 = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let (in_va, out_va, len_va) = (h.va + 0x300, h.va + 0x320, h.va + 0x340);

    let npx = SoNpExtensionsWire { npx_flags: SONPX_SETOPTSHUT, npx_mask: 0x0000_000F };
    h.vm_write(in_va, &npx.encode_le());
    assert_eq!(h.call_ok(SYS_SETSOCKOPT, s1, SOL_SOCKET_LEVEL as u64, SO_NP_EXTENSIONS_OPT as u64, in_va, 8, 0), 0);

    h.vm_write(out_va, &[0xFF; 8]);
    h.vm_write(len_va, &(SO_NP_EXTENSIONS_WIRE_SIZE as u32).to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, s1, SOL_SOCKET_LEVEL as u64, SO_NP_EXTENSIONS_OPT as u64, out_va, len_va, 0), 0);
    assert_eq!(u32::from_le_bytes(h.vm_read(len_va, 4).try_into().unwrap()), 8);
    assert_eq!(SoNpExtensionsWire::decode_le(&h.vm_read(out_va, 8)), Some(npx));

    h.vm_write(len_va, &8u32.to_le_bytes());
    assert_eq!(h.call_ok(SYS_GETSOCKOPT, s2, SOL_SOCKET_LEVEL as u64, SO_NP_EXTENSIONS_OPT as u64, out_va, len_va, 0), 0);
    assert_eq!(SoNpExtensionsWire::decode_le(&h.vm_read(out_va, 8)), Some(SoNpExtensionsWire::default()));
    h.close_all(&[s1, s2]);
}

#[test]
fn test_p60_13_multisegment_large_payload_packet_counter_and_rcv_wnd_dynamics() {
    let mut h = TestHarness::new(6013);
    let (srv, cli, acc) = h.setup_ipv4_loopback_pair(46_013);
    h.vm_write(h.va + 0x1000, &vec![0xA5u8; 3_000]);
    assert_eq!(h.call_ok(SYS_SENDTO, cli, h.va + 0x1000, 3_000, 0, 0, 0), 3_000);

    let (ci, ai) = (h.getsockopt_tcp_info(cli), h.getsockopt_tcp_info(acc));
    assert_eq!((ci.tcpi_txbytes, ci.tcpi_txpackets, ai.tcpi_rxbytes, ai.tcpi_rxpackets), (3_000, 3, 3_000, 3));
    assert_eq!(ai.tcpi_rcv_wnd, DARWIN_DEFAULT_SOCK_WND - 3_000);
    assert_eq!((h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(acc, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (3_000, 3));

    assert_eq!(h.call_ok(SYS_RECVFROM, acc, h.va + 0x2000, 3_000, 0, 0, 0), 3_000);
    let ai_after = h.getsockopt_tcp_info(acc);
    assert_eq!((ai_after.tcpi_rcv_wnd, ai_after.tcpi_rxbytes, ai_after.tcpi_rxpackets), (DARWIN_DEFAULT_SOCK_WND, 3_000, 3));
    h.close_all(&[acc, cli, srv]);
}

#[test]
fn test_p60_14_non_loopback_tcp_maxseg_1448_and_readonly_sol_socket_rejects() {
    let mut h = TestHarness::new(6014);
    let fd = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let info = h.getsockopt_tcp_info(fd);
    assert_eq!((info.tcpi_state, info.tcpi_maxseg), (TCPS_CLOSED, DARWIN_ETHERNET_TCP_MAXSEG));
    assert_eq!(h.getsockopt_u32(fd, IPPROTO_TCP_LEVEL, TCP_MAXSEG_OPT), 1_448);

    h.vm_write(h.va + 0x100, &0u32.to_le_bytes());
    for ro_opt in [SO_NREAD_OPT, SO_NWRITE_OPT, SO_NUMRCVPKT] {
        assert_eq!(h.call_err(SYS_SETSOCKOPT, fd, SOL_SOCKET_LEVEL as u64, ro_opt as u64, h.va + 0x100, 4, 0), Errno::Enoprotoopt.code());
    }
    h.close_all(&[fd]);
}

#[test]
fn test_p60_15_udp_dgram_sol_socket_so_nread_so_numrcvpkt_and_so_np_extensions() {
    let mut h = TestHarness::new(6015);
    let rx_udp = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    let tx_udp = h.call_ok(SYS_SOCKET, AF_INET as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    h.vm_write(h.va, &SockAddrIn { ip: [127, 0, 0, 1], port: 46_015 }.encode_darwin());
    assert_eq!(h.call_ok(SYS_BIND, rx_udp, h.va, 16, 0, 0, 0), 0);
    assert_eq!((h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NREAD_OPT), h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (0, 0));

    h.vm_write(h.va + 0x200, b"UDP_INTROSPECT_21B!!!");
    assert_eq!(h.call_ok(SYS_SENDTO, tx_udp, h.va + 0x200, 21, 0, h.va, 16), 21);
    assert_eq!(h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NREAD_OPT), 21);
    assert_eq!((h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NWRITE_OPT), h.getsockopt_u32(rx_udp, SOL_SOCKET_LEVEL, SO_NUMRCVPKT)), (0, 1));
    h.close_all(&[rx_udp, tx_udp]);
}
