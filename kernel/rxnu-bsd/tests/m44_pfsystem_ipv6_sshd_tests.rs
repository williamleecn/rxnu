#![forbid(unsafe_code)]

//! Stage M44 (`v7.4.0`) Integration Tests (`tests/` only):
//! - Darwin `PF_SYSTEM` (`AF_SYSTEM = 32`) `SYSPROTO_CONTROL` (`CTLIOCGINFO`, `CTLIOCGCOUNT`, `sockaddr_ctl` `connect`)
//!   & `SYSPROTO_EVENT` (`SIOCSKEVFILT`, `SIOCGKEVFILT`, `SIOCGKEVID`, `SIOCGKEVVENDOR`).
//! - Dual-Stack IPv6 (`AF_INET6 = 30`, 28-byte `SockAddrIn6`, KAME embedded scope, `SIOCGIFINFO_IN6`,
//!   `SIOCGIFAFLAG_IN6`, `SIOCGIFALIFETIME_IN6`, `SIOCGIFCLAT46ADDR`/`SIOCGIFNAT64PREFIX` -> `ENOENT`,
//!   `NET_RT_IFLIST2` & `NET_RT_DUMP2` IPv6 wire structures).
//! - RFC 4443 `ICMPv6` Echo Request/Reply + Darwin 12-byte `cmsghdr` (`IPV6_HOPLIMIT` + `IPV6_PKTINFO`) via `recvmsg`.
//! - `net.inet.{tcp,udp,raw}.pcblist_n` `#pragma pack(4)` + `ROUNDUP64` tagged `XSO_*` binary `sysctl`.
//! - `SOL_SOCKET` / `SCM_RIGHTS` cross-process file-descriptor passing & OpenSSH `:22` + Ed25519 client/server provisioning.

extern crate alloc;
use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::*;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn unwrap_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn make_test_proc() -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(440, 0, vfs, false);
    let base_va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
        .expect("map scratch user buffer");
    (router, proc, base_va)
}

#[test]
fn test_m44_pf_system_control_and_event_ioctls() {
    let (router, proc, base_va) = make_test_proc();
    let mut stats = SyscallStats::default();

    // 1. Open `PF_SYSTEM` (`32`), `SOCK_DGRAM` (`2`), `SYSPROTO_CONTROL` (`2`)
    let ctl_fd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_SOCKET,
            AF_SYSTEM as u64,
            SOCK_DGRAM as u64,
            SYSPROTO_CONTROL as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ));
    assert!(ctl_fd >= 3);

    // 2. `CTLIOCGINFO` (`0xC064_4E03`) for `"com.apple.net.utun_control"` -> `ctl_id == 3`
    let ctl_info_va = base_va + 0x0000;
    let mut ctl_info = [0u8; 100];
    let name = b"com.apple.net.utun_control";
    ctl_info[4..4 + name.len()].copy_from_slice(name);
    proc.task
        .vm
        .lock()
        .write_user_bytes(ctl_info_va, &ctl_info)
        .unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, ctl_fd as u64, CTLIOCGINFO_DARWIN, ctl_info_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let out_id = proc.task.vm.lock().read_user_bytes(ctl_info_va, 4).unwrap();
    assert_eq!(u32::from_le_bytes(out_id.try_into().unwrap()), 3);

    // 3. `connect()` with 32-byte `struct sockaddr_ctl` (`sc_len=32, sc_family=32, ss_sysaddr=2, sc_id=3, sc_unit=1`)
    let sa_ctl_va = base_va + 0x0100;
    let mut sa_ctl = [0u8; 32];
    sa_ctl[0] = 32;
    sa_ctl[1] = AF_SYSTEM;
    sa_ctl[2..4].copy_from_slice(&AF_SYS_CONTROL.to_le_bytes());
    sa_ctl[4..8].copy_from_slice(&3u32.to_le_bytes());
    sa_ctl[8..12].copy_from_slice(&1u32.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(sa_ctl_va, &sa_ctl)
        .unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_CONNECT, ctl_fd as u64, sa_ctl_va, 32, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 4. Open `PF_SYSTEM` `SYSPROTO_EVENT` (`1`) and round-trip `SIOCSKEVFILT` / `SIOCGKEVFILT`
    let ev_fd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_SOCKET,
            AF_SYSTEM as u64,
            SOCK_RAW as u64,
            SYSPROTO_EVENT as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ));
    let kev_va = base_va + 0x0200;
    let mut kev_req = [0u8; 12];
    kev_req[0..4].copy_from_slice(&KEV_VENDOR_APPLE.to_le_bytes());
    kev_req[4..8].copy_from_slice(&KEV_NETWORK_CLASS.to_le_bytes());
    kev_req[8..12].copy_from_slice(&2u32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(kev_va, &kev_req).unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, ev_fd as u64, SIOCSKEVFILT_DARWIN, kev_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let kev_out_va = base_va + 0x0240;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, ev_fd as u64, SIOCGKEVFILT_DARWIN, kev_out_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let got_kev = proc.task.vm.lock().read_user_bytes(kev_out_va, 12).unwrap();
    assert_eq!(got_kev, kev_req);
}

#[test]
fn test_m44_icmpv6_echo_and_darwin_12byte_cmsghdr_pktinfo_hoplimit() {
    let (router, proc, base_va) = make_test_proc();
    let mut stats = SyscallStats::default();

    let fd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_SOCKET,
            AF_INET6 as u64,
            SOCK_DGRAM as u64,
            IPPROTO_ICMPV6 as u64,
            0,
            0,
            0,
        ),
        &mut stats,
    ));

    // Send 16-byte `ICMP6_ECHO_REQUEST` (`128`) to `::1` via `sendto`
    let pkt_va = base_va + 0x0400;
    let dst_va = base_va + 0x0500;
    let mut echo_req = [0u8; 16];
    echo_req[0] = ICMP6_ECHO_REQUEST;
    echo_req[4..6].copy_from_slice(&0x4401u16.to_be_bytes());
    echo_req[6..8].copy_from_slice(&1u16.to_be_bytes());
    echo_req[8..16].copy_from_slice(b"RXNUIPV6");
    let cksum = compute_icmpv6_checksum(
        SockAddrIn6::LOOPBACK_ADDR,
        SockAddrIn6::LOOPBACK_ADDR,
        &echo_req,
    );
    echo_req[2..4].copy_from_slice(&cksum.to_be_bytes());

    let dst_sa6 = SockAddrIn6::loopback(0).encode_darwin();
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(pkt_va, &echo_req).unwrap();
        vm.write_user_bytes(dst_va, &dst_sa6).unwrap();
    }
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SENDTO, fd as u64, pkt_va, 16, 0, dst_va, 28),
            &mut stats,
        )),
        16
    );

    // Receive via `recvmsg` (`struct msghdr` = 48 bytes) and verify `ICMP6_ECHO_REPLY` + 12B `cmsghdr`s!
    let msg_va = base_va + 0x0600;
    let from_va = base_va + 0x0680;
    let iov_va = base_va + 0x0700;
    let rbuf_va = base_va + 0x0800;
    let ctrl_va = base_va + 0x0900;
    {
        let mut vm = proc.task.vm.lock();
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&rbuf_va.to_le_bytes());
        iov[8..16].copy_from_slice(&64u64.to_le_bytes());
        vm.write_user_bytes(iov_va, &iov).unwrap();

        let mut mh = [0u8; 48];
        mh[0..8].copy_from_slice(&from_va.to_le_bytes());
        mh[8..12].copy_from_slice(&28u32.to_le_bytes());
        mh[16..24].copy_from_slice(&iov_va.to_le_bytes());
        mh[24..28].copy_from_slice(&1i32.to_le_bytes());
        mh[32..40].copy_from_slice(&ctrl_va.to_le_bytes());
        mh[40..44].copy_from_slice(&128u32.to_le_bytes());
        vm.write_user_bytes(msg_va, &mh).unwrap();
    }

    let n = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_RECVMSG, fd as u64, msg_va, 0, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(n, 16);

    let mut vm = proc.task.vm.lock();
    let reply = vm.read_user_bytes(rbuf_va, 16).unwrap();
    assert_eq!(reply[0], ICMP6_ECHO_REPLY);
    assert_eq!(&reply[8..16], b"RXNUIPV6");
    let expected_reply_cksum =
        compute_icmpv6_checksum(SockAddrIn6::LOOPBACK_ADDR, SockAddrIn6::LOOPBACK_ADDR, &reply);
    assert_eq!(
        u16::from_be_bytes([reply[2], reply[3]]),
        expected_reply_cksum
    );

    let mh_after = vm.read_user_bytes(msg_va, 48).unwrap();
    assert_eq!(u32::from_le_bytes(mh_after[8..12].try_into().unwrap()), 28);
    let ctrl_len = u32::from_le_bytes(mh_after[40..44].try_into().unwrap());
    assert_eq!(ctrl_len, 96); // (16B HOPLIMIT + 32B PKTINFO) * 2 (RFC 3542 + RFC 2292)

    let ctrl_raw = vm.read_user_bytes(ctrl_va, 48).unwrap();
    // First `cmsghdr`: `cmsg_len = 16`, `level = IPPROTO_IPV6 (41)`, `type = IPV6_3542HOPLIMIT (47)`, `data = 64`
    assert_eq!(u32::from_le_bytes(ctrl_raw[0..4].try_into().unwrap()), 16);
    assert_eq!(i32::from_le_bytes(ctrl_raw[4..8].try_into().unwrap()), 41);
    assert_eq!(i32::from_le_bytes(ctrl_raw[8..12].try_into().unwrap()), 47);
    assert_eq!(i32::from_le_bytes(ctrl_raw[12..16].try_into().unwrap()), 64);
    // Second `cmsghdr`: `cmsg_len = 32`, `level = 41`, `type = IPV6_3542PKTINFO (46)`, `addr = ::1`, `ifindex = 1`
    assert_eq!(u32::from_le_bytes(ctrl_raw[16..20].try_into().unwrap()), 32);
    assert_eq!(i32::from_le_bytes(ctrl_raw[20..24].try_into().unwrap()), 41);
    assert_eq!(i32::from_le_bytes(ctrl_raw[24..28].try_into().unwrap()), 46);
    assert_eq!(&ctrl_raw[28..44], &SockAddrIn6::LOOPBACK_ADDR);
    assert_eq!(u32::from_le_bytes(ctrl_raw[44..48].try_into().unwrap()), 1);
}
