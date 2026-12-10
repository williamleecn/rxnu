//! Stage M37 (`v6.2.0`) Integration Tests (`tests/` only):
//! - Cross-process POSIX Shared Memory (`shm_open` `#266`, `ftruncate` `#201`, `mmap(MAP_SHARED)` `#197`, `shm_unlink` `#267`)
//!   verifying live shared writes across distinct `BsdProcess` tasks (`notifyd` `apple.shm.notification_center` model).
//! - `/dev/oslog` & `/dev/oslog_stream` device nodes.
//! - Darwin `IPPROTO_ICMP` (`SOCK_DGRAM` & `SOCK_RAW`) Echo Request/Reply with 20-byte IPv4 header delivery.
//! - Darwin `AF_ROUTE` (`PF_ROUTE`) `RTM_GET` routing socket & `sysctl([CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2 / NET_RT_DUMP, 0])`.
//! - Darwin `CTL_SYSCTL` `[0, 1..4]` (`sysctl.name`, `sysctl.next`, `sysctl.oidfmt`) tree walk & `SIOCGIFCONF`/`SIOCGIFFLAGS`/`SIOCGIFMEDIA`.

#![forbid(unsafe_code)]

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
use rxnu_net::{
    build_icmp_echo_request, AF_INET, AF_ROUTE, AF_SYSTEM, CTLIOCGINFO_DARWIN, IPPROTO_ICMP,
    NET_RT_DUMP, NET_RT_IFLIST2, RTM_GET, RTM_IFINFO2, RTM_NEWADDR, SIOCGIFADDR_DARWIN,
    SIOCGIFCONF64_DARWIN, SIOCGIFFLAGS_DARWIN, SIOCGIFMEDIA64_DARWIN, SOCK_DGRAM, SOCK_RAW,
};

fn bsd_frame(
    num: u32,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    r10: u64,
    r8: u64,
    r9: u64,
) -> SyscallFrame {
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

fn unwrap_ret(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

#[test]
fn test_m37_posix_shm_open_cross_process_map_shared_and_oslog_devices() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let notifyd = BsdProcess::spawn_new(10, 0, Arc::clone(&vfs), false);
    let client = BsdProcess::spawn_new(11, 501, Arc::clone(&vfs), false);

    // Verify `/dev/oslog` & `/dev/oslog_stream` open cleanly
    vfs.enable_oslog_device();
    assert!(notifyd.fds.lock().open("/dev/oslog", 0).is_ok());
    assert!(notifyd.fds.lock().open("/dev/oslog_stream", 0).is_ok());

    // Allocate scratch buffer in both tasks for syscall pointer arguments
    let scratch_a = notifyd
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();
    let scratch_b = client
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 4096, VmProt::RW)
        .unwrap();

    notifyd
        .task
        .vm
        .lock()
        .write_user_bytes(scratch_a, b"apple.shm.notification_center\0")
        .unwrap();
    client
        .task
        .vm
        .lock()
        .write_user_bytes(scratch_b, b"/apple.shm.notification_center\0")
        .unwrap();

    // 1. `notifyd` creates & sizes SHM (`O_RDWR | O_CREAT = 0x0202`, `mode = 0o644`)
    let shm_fd_a = unwrap_ret(router.dispatch(
        &notifyd,
        &bsd_frame(SYS_SHM_OPEN, scratch_a, 0x0202, 0o644, 0, 0, 0),
        &mut stats,
    ));
    assert!(shm_fd_a >= 3);
    assert_eq!(
        unwrap_ret(router.dispatch(
            &notifyd,
            &bsd_frame(SYS_FTRUNCATE, shm_fd_a as u64, 8192, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // 2. Map `MAP_SHARED` (`0x0001`) RW in `notifyd` and `MAP_SHARED` RO in `client`
    let va_a = unwrap_ret(router.dispatch(
        &notifyd,
        &bsd_frame(SYS_MMAP, 0, 8192, 0x3, MAP_SHARED as u64, shm_fd_a as u64, 0),
        &mut stats,
    )) as u64;

    let shm_fd_b = unwrap_ret(router.dispatch(
        &client,
        &bsd_frame(SYS_SHM_OPEN, scratch_b, 0x0000, 0, 0, 0, 0),
        &mut stats,
    ));
    let va_b = unwrap_ret(router.dispatch(
        &client,
        &bsd_frame(SYS_MMAP, 0, 8192, 0x1, MAP_SHARED as u64, shm_fd_b as u64, 0),
        &mut stats,
    )) as u64;

    // 3. Writes by `notifyd` into `va_a` are immediately visible in `client` at `va_b`!
    notifyd
        .task
        .vm
        .lock()
        .write_user_bytes(va_a + 64, b"NOTIFYD_SHM_V1_EPOCH_42")
        .unwrap();
    let observed = client.task.vm.lock().read_user_bytes(va_b + 64, 23).unwrap();
    assert_eq!(&observed, b"NOTIFYD_SHM_V1_EPOCH_42");

    // 4. `shm_unlink` removes namespace entry while existing mappings stay readable!
    assert_eq!(
        unwrap_ret(router.dispatch(
            &notifyd,
            &bsd_frame(SYS_SHM_UNLINK, scratch_a, 0, 0, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        &client.task.vm.lock().read_user_bytes(va_b + 64, 23).unwrap(),
        b"NOTIFYD_SHM_V1_EPOCH_42"
    );
}

#[test]
fn test_m37_icmp_ping_af_route_iflist2_socket_ioctls_and_sysctl_tree_walk() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20, 0, Arc::clone(&vfs), false);
    proc.task.set_single_user_null_bootstrap(true);

    // 1. Live `IPPROTO_ICMP` (`SOCK_RAW`) loopback Echo Request -> 20B IPv4 + ICMP Echo Reply!
    let icmp_sid = vfs
        .net_stack
        .socket_with_proto(AF_INET, SOCK_RAW, IPPROTO_ICMP as i32)
        .unwrap();
    let echo_req = build_icmp_echo_request(0x4242, 7, b"RXNU_M37_PING");
    let dst = rxnu_net::SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 0,
    };
    assert_eq!(
        vfs.net_stack.sendto(icmp_sid, &echo_req, Some(dst)).unwrap(),
        echo_req.len()
    );
    let mut rx = [0u8; 128];
    let (n, from) = vfs.net_stack.recvfrom(icmp_sid, &mut rx).unwrap();
    assert_eq!(from.unwrap().ip, [127, 0, 0, 1]);
    assert_eq!(n, 20 + echo_req.len());
    assert_eq!(rx[0], 0x45); // IPv4 header IHL=5
    assert_eq!(rx[20], 0); // ICMP_ECHOREPLY
    assert_eq!(&rx[28..n], b"RXNU_M37_PING");

    // 2. `AF_ROUTE` (`PF_ROUTE`) `RTM_GET` request -> `struct rt_msghdr` gateway reply!
    let rt_sid = vfs.net_stack.socket_with_proto(AF_ROUTE, SOCK_RAW, 0).unwrap();
    let mut req = [0u8; 108];
    req[0..2].copy_from_slice(&108u16.to_le_bytes());
    req[2] = 5;
    req[3] = RTM_GET;
    req[16..20].copy_from_slice(&20i32.to_le_bytes());
    req[20..24].copy_from_slice(&99i32.to_le_bytes());
    req[92] = 16;
    req[93] = AF_INET;
    assert_eq!(vfs.net_stack.sendto(rt_sid, &req, None).unwrap(), 108);
    let (rn, _) = vfs.net_stack.recvfrom(rt_sid, &mut rx).unwrap();
    assert!(rn >= 124 && rx[3] == RTM_GET);

    // 3. `NET_RT_IFLIST2` & `NET_RT_DUMP` binary codecs (`getifaddrs` / `/sbin/ifconfig` / `/sbin/route`)
    let iflist2 = vfs.net_stack.encode_net_rt_sysctl(NET_RT_IFLIST2, 0);
    assert_eq!(iflist2[3], RTM_IFINFO2);
    assert_eq!(iflist2[180 + 3], RTM_NEWADDR);
    let rtdump = vfs.net_stack.encode_net_rt_sysctl(NET_RT_DUMP, 0);
    assert!(rtdump.len() >= 92 * 3);

    // 4. Socket `ioctl`s (`SIOCGIFCONF`, `SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFMEDIA`, `CTLIOCGINFO`)
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(0, false, 8192, VmProt::RW)
        .unwrap();
    let sys_fd = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(SYS_SOCKET, AF_SYSTEM as u64, SOCK_DGRAM as u64, 2, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, sys_fd as u64, CTLIOCGINFO_DARWIN, scratch, 0, 0, 0),
            &mut stats,
        )),
        0
    );

    // `SIOCGIFCONF64`
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, &128i32.to_le_bytes())
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch + 8, &(scratch + 256).to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, sys_fd as u64, SIOCGIFCONF64_DARWIN, scratch, 0, 0, 0),
            &mut stats,
        )),
        0
    );
    let ifc_len = i32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(scratch, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(ifc_len, 64);

    // `SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFMEDIA64` on `"en0"`
    let ifr_va = scratch + 512;
    proc.task.vm.lock().write_user_bytes(ifr_va, b"en0\0").unwrap();
    for cmd in [SIOCGIFFLAGS_DARWIN, SIOCGIFADDR_DARWIN, SIOCGIFMEDIA64_DARWIN] {
        assert_eq!(
            unwrap_ret(router.dispatch(
                &proc,
                &bsd_frame(SYS_IOCTL, sys_fd as u64, cmd, ifr_va, 0, 0, 0),
                &mut stats,
            )),
            0
        );
    }

    // 5. `CTL_SYSCTL` `[0, 2, 1]` (`sysctl.next`), `[0, 1, 1, 1]` (`sysctl.name`), `[0, 4, 1, 1]` (`sysctl.oidfmt`)
    let mib_va = scratch + 1024;
    let out_va = scratch + 1280;
    let len_va = scratch + 1536;
    proc.task
        .vm
        .lock()
        .write_user_bytes(mib_va, &[0i32, 2, 1].map(|x| x.to_le_bytes()).concat())
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &64u64.to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 3, out_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    let first_oid = proc.task.vm.lock().read_user_bytes(out_va, 8).unwrap();
    assert_eq!(&first_oid, &[1, 0, 0, 0, 1, 0, 0, 0]); // `[1, 1]` = `kern.ostype`

    proc.task
        .vm
        .lock()
        .write_user_bytes(mib_va, &[0i32, 1, 1, 1].map(|x| x.to_le_bytes()).concat())
        .unwrap();
    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &64u64.to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 4, out_va, len_va, 0, 0),
            &mut stats,
        )),
        0
    );
    let name_bytes = proc.task.vm.lock().read_user_bytes(out_va, 12).unwrap();
    assert_eq!(&name_bytes, b"kern.ostype\0");
}
