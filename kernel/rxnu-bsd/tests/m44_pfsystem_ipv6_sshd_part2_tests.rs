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
use rxnu_bsd::errno::Errno;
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
fn test_m44_ipv6_ioctls_net_rt_iflist2_and_pcblist_n_sysctl() {
    let (router, proc, base_va) = make_test_proc();
    let mut stats = SyscallStats::default();

    let sfd = unwrap_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, AF_INET6 as u64, SOCK_STREAM as u64, 0, 0, 0, 0),
        &mut stats,
    ));
    let sa6_va = base_va + 0x1000;
    let sa6 = SockAddrIn6::loopback(2222).encode_darwin();
    proc.task.vm.lock().write_user_bytes(sa6_va, &sa6).unwrap();
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_BIND, sfd as u64, sa6_va, 28, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_LISTEN, sfd as u64, 16, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // `SIOCGIFCLAT46ADDR` (`_IOWR('i', 201, ...)` -> `0xC120_69C9`) must return `ENOENT` (`2`)!
    let ifr_va = base_va + 0x1100;
    let mut ifr = [0u8; 72];
    ifr[0..3].copy_from_slice(b"en0");
    proc.task.vm.lock().write_user_bytes(ifr_va, &ifr).unwrap();
    let clat_act = router.dispatch(
        &proc,
        &bsd_frame(SYS_IOCTL, sfd as u64, 0xC120_69C9, ifr_va, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(clat_act, SyscallAction::ReturnBsdError(c) if c == Errno::Enoent.code()));

    // `SIOCGIFINFO_IN6` (`_IOWR('i', 76, struct in6_ndireq[72])` -> `0xC048_694C`) writes `ND6_IFF_PERFORMNUD (1)` at `+36`!
    assert_eq!(
        unwrap_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, sfd as u64, 0xC048_694C, ifr_va, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let nd_flags = proc.task.vm.lock().read_user_bytes(ifr_va + 36, 4).unwrap();
    assert_eq!(u32::from_le_bytes(nd_flags.try_into().unwrap()), ND6_IFF_PERFORMNUD);

    // Verify `NET_RT_IFLIST2` with `AF_INET6` (`30`) contains 76-byte `RTM_NEWADDR` entries (`lo0` `::1` & `fe80:1::1`, `en0` `fe80:2::...`)
    let iflist_v6 = proc.vfs.net_stack.encode_net_rt_sysctl(NET_RT_IFLIST2, AF_INET6 as i32);
    assert_eq!(iflist_v6.len(), 180 + 76 + 76 + 180 + 76);

    // Verify `net.inet.tcp.pcblist_n` (`ROUNDUP64` chunks: `24 + (104 + 32 + 32 + 136 + 104 + 208) + 24 = 664` bytes)
    let pcb_tcp = proc.vfs.net_stack.encode_pcblist_n(IPPROTO_TCP);
    assert_eq!(pcb_tcp.len(), 24 + 616 + 24);
    assert_eq!(u32::from_le_bytes(pcb_tcp[4..8].try_into().unwrap()), 1); // xig_count == 1
}

#[test]
fn test_m44_scm_rights_fd_passing_and_openssh_port22_provisioning() {
    let (router, sender, base_va) = make_test_proc();
    let receiver = BsdProcess::spawn_new(441, 0, Arc::clone(&sender.vfs), false);
    let r_base_va = receiver
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x1_0000, 0, VmProt::RW)
        .unwrap();
    assert!(r_base_va > 0);
    let mut stats = SyscallStats::default();

    // Provision OpenSSH keys & verify `/private/etc/ssh/sshd_config_rxnu` (`Port 22`) + `/private/var/root/.ssh/id_ed25519`
    sender.vfs.provision_openssh_server_config([0x44; 32]);
    let cfg_src = sender
        .vfs
        .open_file_page_source("/private/etc/ssh/sshd_config_rxnu")
        .unwrap();
    let mut cfg_buf = vec![0u8; cfg_src.file_len() as usize];
    cfg_src.read_at(0, &mut cfg_buf).unwrap();
    let cfg_txt = core::str::from_utf8(&cfg_buf).unwrap();
    assert!(cfg_txt.contains("Port 22\n"));
    assert!(cfg_txt.contains("AuthorizedKeysFile /private/var/root/.ssh/authorized_keys"));
    assert!(sender
        .vfs
        .open_file_page_source("/private/var/root/.ssh/id_ed25519")
        .is_ok());

    // Create a `socketpair` in `sender`, transfer `sv[1]` to `receiver`, then pass a secret file FD via `SCM_RIGHTS`!
    let sv_va = base_va + 0x2000;
    assert_eq!(
        unwrap_ok(router.dispatch(
            &sender,
            &bsd_frame(SYS_SOCKETPAIR, 1, SOCK_STREAM as u64, 0, sv_va, 0, 0),
            &mut stats,
        )),
        0
    );
    let sv_raw = sender.task.vm.lock().read_user_bytes(sv_va, 8).unwrap();
    let fd_a = i32::from_le_bytes(sv_raw[0..4].try_into().unwrap());
    let fd_b_in_sender = i32::from_le_bytes(sv_raw[4..8].try_into().unwrap());
    let sock_b_file = sender.fds.lock().clone_open_file(fd_b_in_sender).unwrap();
    let fd_b_in_receiver = receiver.fds.lock().install_open_file(sock_b_file, false).unwrap();

    sender
        .vfs
        .insert_file_with_mode("/tmp/scm_secret.txt", 0o100600, b"SCM_RIGHTS_OK".to_vec())
        .unwrap();
    let secret_fd = sender.fds.lock().open("/tmp/scm_secret.txt", 0).unwrap();

    // `sendmsg` on `fd_a` carrying `SOL_SOCKET (0xFFFF)` / `SCM_RIGHTS (1)` with `secret_fd`
    let msg_va = base_va + 0x2100;
    let iov_va = base_va + 0x2180;
    let data_va = base_va + 0x2200;
    let ctrl_va = base_va + 0x2280;
    {
        let mut vm = sender.task.vm.lock();
        vm.write_user_bytes(data_va, b"X").unwrap();
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&data_va.to_le_bytes());
        iov[8..16].copy_from_slice(&1u64.to_le_bytes());
        vm.write_user_bytes(iov_va, &iov).unwrap();

        let mut cmsg = [0u8; 16];
        cmsg[0..4].copy_from_slice(&16u32.to_le_bytes());
        cmsg[4..8].copy_from_slice(&0xFFFFi32.to_le_bytes());
        cmsg[8..12].copy_from_slice(&1i32.to_le_bytes());
        cmsg[12..16].copy_from_slice(&secret_fd.to_le_bytes());
        vm.write_user_bytes(ctrl_va, &cmsg).unwrap();

        let mut mh = [0u8; 48];
        mh[16..24].copy_from_slice(&iov_va.to_le_bytes());
        mh[24..28].copy_from_slice(&1i32.to_le_bytes());
        mh[32..40].copy_from_slice(&ctrl_va.to_le_bytes());
        mh[40..44].copy_from_slice(&16u32.to_le_bytes());
        vm.write_user_bytes(msg_va, &mh).unwrap();
    }
    assert_eq!(
        unwrap_ok(router.dispatch(
            &sender,
            &bsd_frame(SYS_SENDMSG, fd_a as u64, msg_va, 0, 0, 0, 0),
            &mut stats,
        )),
        1
    );
    // Close `secret_fd` in sender BEFORE `receiver` calls `recvmsg`!
    sender.fds.lock().close(secret_fd).unwrap();

    // `recvmsg` on `fd_b_in_receiver` in `receiver`
    let r_msg_va = r_base_va + 0x2100;
    let r_iov_va = r_base_va + 0x2180;
    let r_data_va = r_base_va + 0x2200;
    let r_ctrl_va = r_base_va + 0x2280;
    {
        let mut vm = receiver.task.vm.lock();
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&r_data_va.to_le_bytes());
        iov[8..16].copy_from_slice(&8u64.to_le_bytes());
        vm.write_user_bytes(r_iov_va, &iov).unwrap();
        let mut mh = [0u8; 48];
        mh[16..24].copy_from_slice(&r_iov_va.to_le_bytes());
        mh[24..28].copy_from_slice(&1i32.to_le_bytes());
        mh[32..40].copy_from_slice(&r_ctrl_va.to_le_bytes());
        mh[40..44].copy_from_slice(&64u32.to_le_bytes());
        vm.write_user_bytes(r_msg_va, &mh).unwrap();
    }
    assert_eq!(
        unwrap_ok(router.dispatch(
            &receiver,
            &bsd_frame(SYS_RECVMSG, fd_b_in_receiver as u64, r_msg_va, 0, 0, 0, 0),
            &mut stats,
        )),
        1
    );
    let r_cmsg = receiver.task.vm.lock().read_user_bytes(r_ctrl_va, 16).unwrap();
    assert_eq!(u32::from_le_bytes(r_cmsg[0..4].try_into().unwrap()), 16);
    assert_eq!(i32::from_le_bytes(r_cmsg[4..8].try_into().unwrap()), 0xFFFF);
    assert_eq!(i32::from_le_bytes(r_cmsg[8..12].try_into().unwrap()), 1);
    let received_fd = i32::from_le_bytes(r_cmsg[12..16].try_into().unwrap());

    let mut out_secret = [0u8; 13];
    let rn = receiver.fds.lock().read(received_fd, &mut out_secret).unwrap();
    assert_eq!(&out_secret[..rn], b"SCM_RIGHTS_OK");
}
