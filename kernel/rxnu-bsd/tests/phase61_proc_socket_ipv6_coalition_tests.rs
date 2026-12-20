#![forbid(unsafe_code)]

//! Phase LXI (`v60.0.0` GA — `M302`) Integration Tests:
//! Darwin 25 `#336 proc_info` Dual-Stack IPv6 `PROC_PIDFDSOCKETINFO` (`INI_IPV6`), IPv4 Regression,
//! and `AF_UNIX` `socketpair` `unsi_caddr` (Part 1: `01..08`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{
    SYS_ACCEPT, SYS_BIND, SYS_CLOSE, SYS_CONNECT, SYS_LISTEN, SYS_PROC_INFO, SYS_SENDTO,
    SYS_SHUTDOWN, SYS_SOCKET, SYS_SOCKETPAIR,
};
use rxnu_bsd::syscall::proc_info_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{SockAddrIn, SockAddrIn6, AF_INET, AF_INET6, SHUT_WR, SOCK_DGRAM, SOCK_STREAM};

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

struct TestEnv {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestEnv {
    fn new(pid: u32, ppid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, ppid, 0, vfs, false);
        let va = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
            .unwrap();
        let _ = proc
            .task
            .vm
            .lock()
            .map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW)
            .unwrap();
        Self { router, proc, va, stats: SyscallStats::default() }
    }

    fn dispatch_for(&mut self, p: &Arc<BsdProcess>, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallAction {
        let f = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
            arg0_rdi: a0, arg1_rsi: a1, arg2_rdx: a2, arg3_r10: a3, arg4_r8: a4, arg5_r9: a5,
            user_rip: 0x1000_0100, user_rsp: USER_RSP_VA, user_rflags: 0x202,
            rbx: 0, rbp: 0, r12: 0, r13: 0, r14: 0, r15: 0,
        };
        self.router.dispatch(p, &f, &mut self.stats)
    }

    fn ok(&mut self, num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        let p = Arc::clone(&self.proc);
        match self.dispatch_for(&p, num, a0, a1, a2, a3, a4, a5) {
            SyscallAction::ReturnToUser(v) => v,
            other => panic!("syscall #{num} failed: {other:?}"),
        }
    }

    fn write_vm(&self, addr: u64, data: &[u8]) {
        self.proc.task.vm.lock().write_user_bytes(addr, data).unwrap();
    }

    fn read_vm(&self, addr: u64, len: usize) -> Vec<u8> {
        self.proc.task.vm.lock().read_user_bytes(addr, len).unwrap()
    }

    fn sock_fdinfo(&mut self, fd: u64) -> Vec<u8> {
        let out_va = self.va + 0x2000;
        self.write_vm(out_va, &[0xCC; SIZEOF_SOCKET_FDINFO]);
        let n = self.ok(
            SYS_PROC_INFO,
            PROC_INFO_CALL_PIDFDINFO as u64,
            self.proc.pid as u64,
            PROC_PIDFDSOCKETINFO as u64,
            fd,
            out_va,
            SIZEOF_SOCKET_FDINFO as u64,
        );
        assert_eq!(n, SIZEOF_SOCKET_FDINFO as i64);
        self.read_vm(out_va, SIZEOF_SOCKET_FDINFO)
    }
}

fn rd_i16(b: &[u8], o: usize) -> i16 { i16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn rd_u16(b: &[u8], o: usize) -> u16 { u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) }
fn rd_i32(b: &[u8], o: usize) -> i32 { i32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn rd_u64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
fn nbo_port_i32(port: u16) -> i32 { (port.to_be() as u32) as i32 }

#[test]
fn test_p61_01_proc_info_m302_darwin25_constants_and_wire_sizes() {
    assert_eq!((INI_IPV4, INI_IPV6), (0x1, 0x2));
    assert_eq!((SOI_S_ACCEPTCONN, SOI_S_ISCONNECTED), (0x0001, 0x0002));
    assert_eq!((TSI_S_CLOSING, TSI_S_LAST_ACK, TSI_S_FIN_WAIT_2, TSI_S_TIME_WAIT), (7, 8, 9, 10));
    assert_eq!((PROC_PIDUNIQIDENTIFIERINFO, PROC_PIDCOALITIONINFO, PROC_PIDORIGINATORINFO), (17, 20, 1021));
    assert_eq!((SIZEOF_PROC_UNIQIDENTIFIERINFO, SIZEOF_PROC_PIDCOALITIONINFO, SIZEOF_PROC_ORIGINATORINFO), (56, 24, 36));
    assert_eq!(SIZEOF_SOCKET_FDINFO, 792);
}

#[test]
fn test_p61_02_ipv6_tcp_listener_proc_pidfdsocketinfo_ini_ipv6_and_soi_s_acceptconn() {
    let mut e = TestEnv::new(6102, 1);
    let srv6 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    e.write_vm(e.va, &SockAddrIn6::loopback(47_102).encode_darwin());
    assert_eq!(e.ok(SYS_BIND, srv6, e.va, 28, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_LISTEN, srv6, 8, 0, 0, 0, 0), 0);

    let info = e.sock_fdinfo(srv6);
    let psi = &info[24..792];
    let proto = &psi[240..];
    assert_eq!((rd_i32(psi, 152), rd_i32(psi, 156), rd_i32(psi, 160)), (1, 6, AF_INET6 as i32));
    assert_ne!(rd_i16(psi, 168) & SOI_S_ACCEPTCONN, 0);
    assert_eq!(rd_i16(psi, 168) & SOI_S_ISCONNECTED, 0);
    assert_eq!(rd_i16(psi, 174), 128);
    assert_eq!(rd_i32(psi, 232), SOCKINFO_TCP);
    assert_eq!((proto[24], proto[25]), (INI_IPV6, 64));
    assert_eq!((rd_i32(proto, 0), rd_i32(proto, 4)), (0, nbo_port_i32(47_102)));
    assert_eq!(&proto[32..48], &SockAddrIn6::UNSPEC_ADDR);
    assert_eq!(&proto[48..64], &SockAddrIn6::LOOPBACK_ADDR);
    assert_eq!((rd_i32(proto, 80), rd_i32(proto, 100)), (TSI_S_LISTEN, 16_344));
    assert_eq!(e.ok(SYS_CLOSE, srv6, 0, 0, 0, 0, 0), 0);
}

#[test]
fn test_p61_03_ipv6_tcp_established_client_and_accepted_server_dual_endpoint_parity() {
    let mut e = TestEnv::new(6103, 1);
    let srv6 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let cli6 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    e.write_vm(e.va, &SockAddrIn6::loopback(47_103).encode_darwin());
    assert_eq!(e.ok(SYS_BIND, srv6, e.va, 28, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_LISTEN, srv6, 8, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_CONNECT, cli6, e.va, 28, 0, 0, 0), 0);
    let acc6 = e.ok(SYS_ACCEPT, srv6, 0, 0, 0, 0, 0) as u64;

    let msg = b"M302_IPV6_PROC_SOCKETINFO_29B";
    e.write_vm(e.va + 0x200, msg);
    assert_eq!(e.ok(SYS_SENDTO, cli6, e.va + 0x200, msg.len() as u64, 0, 0, 0), 29);

    let (ci, ai) = (e.sock_fdinfo(cli6), e.sock_fdinfo(acc6));
    let (cpsi, apsi) = (&ci[24..], &ai[24..]);
    let (cp, ap) = (&cpsi[240..], &apsi[240..]);
    assert_ne!(rd_i16(cpsi, 168) & SOI_S_ISCONNECTED, 0);
    assert_ne!(rd_i16(apsi, 168) & SOI_S_ISCONNECTED, 0);
    assert_eq!((rd_i32(cpsi, 232), rd_i32(apsi, 232)), (SOCKINFO_TCP, SOCKINFO_TCP));
    assert_eq!((cp[24], ap[24]), (INI_IPV6, INI_IPV6));
    assert_eq!((rd_i32(cp, 0), rd_i32(ap, 4)), (nbo_port_i32(47_103), nbo_port_i32(47_103)));
    assert_eq!(rd_i32(cp, 4), rd_i32(ap, 0));
    assert_ne!(rd_i32(cp, 4), 0);
    assert_eq!((&cp[32..48], &cp[48..64]), (&SockAddrIn6::LOOPBACK_ADDR[..], &SockAddrIn6::LOOPBACK_ADDR[..]));
    assert_eq!((&ap[32..48], &ap[48..64]), (&SockAddrIn6::LOOPBACK_ADDR[..], &SockAddrIn6::LOOPBACK_ADDR[..]));
    assert_eq!((rd_i32(cp, 80), rd_i32(ap, 80)), (TSI_S_ESTABLISHED, TSI_S_ESTABLISHED));
    assert_eq!((rd_i32(cp, 100), rd_i32(ap, 100)), (16_344, 16_344));
    assert_eq!(rd_u32(apsi, 184), 29);
    for fd in [acc6, cli6, srv6] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}

#[test]
fn test_p61_04_ipv6_tcp_half_close_finwait1_closewait_and_last_ack_states() {
    let mut e = TestEnv::new(6104, 1);
    let srv6 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let cli6 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    e.write_vm(e.va, &SockAddrIn6::loopback(47_104).encode_darwin());
    assert_eq!(e.ok(SYS_BIND, srv6, e.va, 28, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_LISTEN, srv6, 8, 0, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_CONNECT, cli6, e.va, 28, 0, 0, 0), 0);
    let acc6 = e.ok(SYS_ACCEPT, srv6, 0, 0, 0, 0, 0) as u64;

    assert_eq!(e.ok(SYS_SHUTDOWN, cli6, SHUT_WR as u64, 0, 0, 0, 0), 0);
    let (ci, ai) = (e.sock_fdinfo(cli6), e.sock_fdinfo(acc6));
    assert_eq!(rd_i32(&ci[264..], 80), TSI_S_FIN_WAIT_1);
    assert_ne!(rd_i16(&ci[24..], 168) & SOI_S_CANTSENDMORE, 0);
    assert_eq!(rd_i32(&ai[264..], 80), TSI_S_CLOSE_WAIT);
    for fd in [acc6, cli6, srv6] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}

#[test]
fn test_p61_05_ipv6_udp_dgram_sockinfo_in_bound_and_connected_addresses() {
    let mut e = TestEnv::new(6105, 1);
    let u1 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    let u2 = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_DGRAM as u64, 0, 0, 0, 0) as u64;
    e.write_vm(e.va, &SockAddrIn6::loopback(47_105).encode_darwin());
    e.write_vm(e.va + 64, &SockAddrIn6::loopback(47_106).encode_darwin());
    assert_eq!(e.ok(SYS_BIND, u1, e.va, 28, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_BIND, u2, e.va + 64, 28, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_CONNECT, u1, e.va + 64, 28, 0, 0, 0), 0);

    let info = e.sock_fdinfo(u1);
    let (psi, proto) = (&info[24..], &info[264..]);
    assert_eq!((rd_i32(psi, 152), rd_i32(psi, 156), rd_i32(psi, 160)), (SOCK_DGRAM, 17, AF_INET6 as i32));
    assert_eq!(rd_i32(psi, 232), SOCKINFO_IN);
    assert_ne!(rd_i16(psi, 168) & SOI_S_ISCONNECTED, 0);
    assert_eq!(proto[24], INI_IPV6);
    assert_eq!((rd_i32(proto, 0), rd_i32(proto, 4)), (nbo_port_i32(47_106), nbo_port_i32(47_105)));
    assert_eq!((&proto[32..48], &proto[48..64]), (&SockAddrIn6::LOOPBACK_ADDR[..], &SockAddrIn6::LOOPBACK_ADDR[..]));
    for fd in [u1, u2] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}

#[test]
fn test_p61_06_ipv6_link_local_scope_id_and_non_loopback_mss_1448() {
    let mut e = TestEnv::new(6106, 1);
    let fd = e.ok(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let unbound = e.sock_fdinfo(fd);
    assert_eq!((unbound[264 + 24], rd_i32(&unbound[264..], 100)), (INI_IPV6, 1_448));

    let ll_en0 = SockAddrIn6 {
        port: 47_107,
        flowinfo: 0x12345,
        addr: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0xAA, 0xBB, 0xFF, 0xFE, 0xCC, 0xDD, 0xEE],
        scope_id: 2,
    };
    e.write_vm(e.va, &ll_en0.encode_darwin());
    assert_eq!(e.ok(SYS_BIND, fd, e.va, 28, 0, 0, 0), 0);
    let bound = e.sock_fdinfo(fd);
    let proto = &bound[264..];
    assert_eq!(&proto[48..64], &ll_en0.addr);
    assert_eq!(rd_u16(proto, 76), 2);
    assert_eq!(rd_i32(proto, 100), 1_448);
    assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0);
}

#[test]
fn test_p61_07_ipv4_tcp_acceptconn_and_loopback_16344_mss_regression_guard() {
    let mut e = TestEnv::new(6107, 1);
    let srv = e.ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    let cli = e.ok(SYS_SOCKET, AF_INET as u64, SOCK_STREAM as u64, 0, 0, 0, 0) as u64;
    assert_eq!(rd_i32(&e.sock_fdinfo(cli)[264..], 100), 1_448);

    e.write_vm(e.va, &SockAddrIn { ip: [127, 0, 0, 1], port: 47_108 }.encode_darwin());
    assert_eq!(e.ok(SYS_BIND, srv, e.va, 16, 0, 0, 0), 0);
    assert_eq!(e.ok(SYS_LISTEN, srv, 8, 0, 0, 0, 0), 0);
    let si = e.sock_fdinfo(srv);
    assert_ne!(rd_i16(&si[24..], 168) & SOI_S_ACCEPTCONN, 0);
    assert_eq!((si[264 + 24], &si[264 + 60..264 + 64]), (INI_IPV4, &[127, 0, 0, 1][..]));

    assert_eq!(e.ok(SYS_CONNECT, cli, e.va, 16, 0, 0, 0), 0);
    let acc = e.ok(SYS_ACCEPT, srv, 0, 0, 0, 0, 0) as u64;
    let ci = e.sock_fdinfo(cli);
    assert_ne!(rd_i16(&ci[24..], 168) & SOI_S_ISCONNECTED, 0);
    assert_eq!((&ci[264 + 44..264 + 48], rd_i32(&ci[264..], 100)), (&[127, 0, 0, 1][..], 16_344));
    for fd in [acc, cli, srv] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}

#[test]
fn test_p61_08_af_unix_socketpair_peer_handles_and_anonymous_unsi_addr_caddr() {
    let mut e = TestEnv::new(6108, 1);
    assert_eq!(e.ok(SYS_SOCKETPAIR, 1, SOCK_STREAM as u64, 0, e.va, 0, 0), 0);
    let raw_sv = e.read_vm(e.va, 8);
    let (fd_a, fd_b) = (rd_i32(&raw_sv, 0) as u64, rd_i32(&raw_sv, 4) as u64);

    let (ia, ib) = (e.sock_fdinfo(fd_a), e.sock_fdinfo(fd_b));
    let (psia, psib) = (&ia[24..], &ib[24..]);
    let (pa, pb) = (&psia[240..], &psib[240..]);
    assert_eq!((rd_i32(psia, 232), rd_i32(psib, 232)), (SOCKINFO_UN, SOCKINFO_UN));
    assert_ne!(rd_i16(psia, 168) & SOI_S_ISCONNECTED, 0);
    // Cross-referenced soi_so <-> unsi_conn_so & soi_pcb <-> unsi_conn_pcb
    assert_eq!((rd_u64(pa, 0), rd_u64(pa, 8)), (rd_u64(psib, 136), rd_u64(psib, 144)));
    assert_eq!((rd_u64(pb, 0), rd_u64(pb, 8)), (rd_u64(psia, 136), rd_u64(psia, 144)));
    assert_eq!((pa[16], pa[17], pa[272], pa[273]), (2, 1, 2, 1));
    for fd in [fd_a, fd_b] { assert_eq!(e.ok(SYS_CLOSE, fd, 0, 0, 0, 0, 0), 0); }
}
