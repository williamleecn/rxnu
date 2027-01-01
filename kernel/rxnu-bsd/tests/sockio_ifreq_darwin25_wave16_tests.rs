#![forbid(unsafe_code)]

//! Wave 16 Track 2 — Darwin 25 `bsd/sys/sockio.h` socket watermarks (`SIOCSHIWAT`/`SIOCGHIWAT`/
//! `SIOCSLOWAT`/`SIOCGLOWAT`), `SIOCATMARK`, `SIOCSPGRP`/`SIOCGPGRP` (unified with `FIOSETOWN`/
//! `FIOGETOWN` and `fcntl(F_SETOWN/F_GETOWN)`), and `struct ifreq` (`SIOCGIFBRDADDR`/
//! `SIOCGIFDSTADDR`/`SIOCGIFMETRIC`) integration tests.

extern crate alloc;

use alloc::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_FCNTL, SYS_IOCTL, SYS_SOCKET};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_net::{AF_INET, SIOCGIFBRDADDR_DARWIN, SIOCGIFDSTADDR_DARWIN, SIOCGIFMETRIC_DARWIN};

const SIOCSHIWAT: u64 = 0x8004_7300;
const SIOCGHIWAT: u64 = 0x4004_7301;
const SIOCSLOWAT: u64 = 0x8004_7302;
const SIOCGLOWAT: u64 = 0x4004_7303;
const SIOCATMARK: u64 = 0x4004_7307;
const SIOCSPGRP: u64 = 0x8004_7308;
const SIOCGPGRP: u64 = 0x4004_7309;
const FIOSETOWN: u64 = 0x8004_667C;
const FIOGETOWN: u64 = 0x4004_667B;
const F_GETOWN: u64 = 5;
const F_SETOWN: u64 = 6;
const SOCK_STREAM: u64 = 1;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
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

fn new_env(pid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, SyscallStats) {
    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let vfs = RamFs::new(true);
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 0, vfs, false);
    (router, proc, SyscallStats::default())
}

fn call_bsd(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    stats: &mut SyscallStats,
) -> i64 {
    match router.dispatch(proc, &bsd_frame(num, a0, a1, a2), stats) {
        SyscallAction::ReturnToUser(v) => v,
        SyscallAction::ReturnBsdError(e) => -(e as i64),
        _ => panic!("expected ReturnToUser or ReturnBsdError"),
    }
}

fn vm_alloc(proc: &BsdProcess, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, size, 0, VmProt::RW)
        .unwrap()
}

fn write_i32(proc: &BsdProcess, va: u64, val: i32) {
    proc.task
        .vm
        .lock()
        .write_user_bytes(va, &val.to_le_bytes())
        .unwrap();
}

fn read_i32(proc: &BsdProcess, va: u64) -> i32 {
    let b = proc.task.vm.lock().read_user_bytes(va, 4).unwrap();
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn write_ifreq_name(proc: &BsdProcess, va: u64, name: &str) {
    let mut ifr = [0u8; 32];
    let bytes = name.as_bytes();
    ifr[..bytes.len()].copy_from_slice(bytes);
    proc.task.vm.lock().write_user_bytes(va, &ifr).unwrap();
}

fn read_ifreq_sockaddr(proc: &BsdProcess, va: u64) -> [u8; 16] {
    let b = proc.task.vm.lock().read_user_bytes(va + 16, 16).unwrap();
    b.try_into().unwrap()
}

fn open_inet_stream(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    stats: &mut SyscallStats,
) -> u64 {
    let fd = call_bsd(router, proc, SYS_SOCKET, AF_INET as u64, SOCK_STREAM, 0, stats);
    assert!(fd >= 0, "socket() failed: {fd}");
    fd as u64
}

#[test]
fn test_w16_t2_hiwat_roundtrip_default_and_einval() {
    let (router, proc, mut stats) = new_env(16201);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);

    write_i32(&proc, va, -1);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGHIWAT, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 131_072);

    write_i32(&proc, va, 65_536);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCSHIWAT, va, &mut stats), 0);
    write_i32(&proc, va, 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGHIWAT, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 65_536);

    for bad in [0, -4096] {
        write_i32(&proc, va, bad);
        assert_eq!(
            call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCSHIWAT, va, &mut stats),
            -(Errno::Einval as i64)
        );
    }

    // Restore default removes override cleanly.
    write_i32(&proc, va, 131_072);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCSHIWAT, va, &mut stats), 0);
    write_i32(&proc, va, 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGHIWAT, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 131_072);
}

#[test]
fn test_w16_t2_lowat_roundtrip_default_and_einval() {
    let (router, proc, mut stats) = new_env(16202);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);

    write_i32(&proc, va, -1);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGLOWAT, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 1);

    write_i32(&proc, va, 2048);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCSLOWAT, va, &mut stats), 0);
    write_i32(&proc, va, 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGLOWAT, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 2048);

    for bad in [0, -1] {
        write_i32(&proc, va, bad);
        assert_eq!(
            call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCSLOWAT, va, &mut stats),
            -(Errno::Einval as i64)
        );
    }
}

#[test]
fn test_w16_t2_sockio_null_ptr_returns_efault() {
    let (router, proc, mut stats) = new_env(16203);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    for cmd in [
        SIOCSHIWAT, SIOCGHIWAT, SIOCSLOWAT, SIOCGLOWAT, SIOCATMARK, SIOCSPGRP, SIOCGPGRP,
    ] {
        assert_eq!(
            call_bsd(&router, &proc, SYS_IOCTL, fd, cmd, 0, &mut stats),
            -(Errno::Efault as i64),
            "expected EFAULT for cmd {cmd:#x}"
        );
    }
}

#[test]
fn test_w16_t2_siocatmark_returns_zero() {
    let (router, proc, mut stats) = new_env(16204);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);

    write_i32(&proc, va, 0x5A5A);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCATMARK, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 0);
}

#[test]
fn test_w16_t2_siocspgrp_gpgrp_cross_parity_with_fcntl_and_fiosetown() {
    let (router, proc, mut stats) = new_env(16205);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);

    // Default owner is 0 across all three APIs.
    write_i32(&proc, va, -99);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGPGRP, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 0);
    assert_eq!(call_bsd(&router, &proc, SYS_FCNTL, fd, F_GETOWN, 0, &mut stats), 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, FIOGETOWN, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 0);

    // Set via SIOCSPGRP (positive PID), verify via fcntl(F_GETOWN) and FIOGETOWN.
    write_i32(&proc, va, 4242);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCSPGRP, va, &mut stats), 0);
    assert_eq!(call_bsd(&router, &proc, SYS_FCNTL, fd, F_GETOWN, 0, &mut stats), 4242);
    write_i32(&proc, va, 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, FIOGETOWN, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 4242);

    // Set via FIOSETOWN (negative PGID), verify via SIOCGPGRP and fcntl(F_GETOWN).
    write_i32(&proc, va, -777);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, FIOSETOWN, va, &mut stats), 0);
    write_i32(&proc, va, 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGPGRP, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), -777);
    assert_eq!(call_bsd(&router, &proc, SYS_FCNTL, fd, F_GETOWN, 0, &mut stats), -777);

    // Set via fcntl(F_SETOWN), verify via SIOCGPGRP.
    assert_eq!(call_bsd(&router, &proc, SYS_FCNTL, fd, F_SETOWN, 1337, &mut stats), 0);
    write_i32(&proc, va, 0);
    assert_eq!(call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGPGRP, va, &mut stats), 0);
    assert_eq!(read_i32(&proc, va), 1337);
}

#[test]
fn test_w16_t2_ifreq_metric_known_and_enxio() {
    let (router, proc, mut stats) = new_env(16206);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);

    for iface in ["lo0", "en0", "utun0"] {
        write_ifreq_name(&proc, va, iface);
        write_i32(&proc, va + 16, 99);
        assert_eq!(
            call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFMETRIC_DARWIN, va, &mut stats),
            0
        );
        assert_eq!(read_i32(&proc, va + 16), 0);
    }

    write_ifreq_name(&proc, va, "bogus99");
    assert_eq!(
        call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFMETRIC_DARWIN, va, &mut stats),
        -(Errno::Enxio as i64)
    );
}

#[test]
fn test_w16_t2_ifreq_brdaddr_en0_lo0_utun_and_enxio() {
    let (router, proc, mut stats) = new_env(16207);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);
    let snap = proc.vfs.net_stack.interface_snapshot();
    let expected_bcast = [
        snap.local_ip[0] | !snap.subnet_mask[0],
        snap.local_ip[1] | !snap.subnet_mask[1],
        snap.local_ip[2] | !snap.subnet_mask[2],
        snap.local_ip[3] | !snap.subnet_mask[3],
    ];

    write_ifreq_name(&proc, va, "en0");
    assert_eq!(
        call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFBRDADDR_DARWIN, va, &mut stats),
        0
    );
    let sa = read_ifreq_sockaddr(&proc, va);
    assert_eq!(sa[0], 16);
    assert_eq!(sa[1], AF_INET);
    assert_eq!(&sa[4..8], &expected_bcast);

    for non_bcast in ["lo0", "utun0"] {
        write_ifreq_name(&proc, va, non_bcast);
        assert_eq!(
            call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFBRDADDR_DARWIN, va, &mut stats),
            -(Errno::Einval as i64)
        );
    }

    write_ifreq_name(&proc, va, "bogus99");
    assert_eq!(
        call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFBRDADDR_DARWIN, va, &mut stats),
        -(Errno::Enxio as i64)
    );
}

#[test]
fn test_w16_t2_ifreq_dstaddr_lo0_utun_en0_and_enxio() {
    let (router, proc, mut stats) = new_env(16208);
    let fd = open_inet_stream(&router, &proc, &mut stats);
    let va = vm_alloc(&proc, 64);

    for iface in ["lo0", "utun0"] {
        write_ifreq_name(&proc, va, iface);
        assert_eq!(
            call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFDSTADDR_DARWIN, va, &mut stats),
            0
        );
        let sa = read_ifreq_sockaddr(&proc, va);
        assert_eq!(sa[0], 16);
        assert_eq!(sa[1], AF_INET);
        assert_eq!(&sa[4..8], &[127, 0, 0, 1]);
    }

    write_ifreq_name(&proc, va, "en0");
    assert_eq!(
        call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFDSTADDR_DARWIN, va, &mut stats),
        -(Errno::Einval as i64)
    );

    write_ifreq_name(&proc, va, "bogus99");
    assert_eq!(
        call_bsd(&router, &proc, SYS_IOCTL, fd, SIOCGIFDSTADDR_DARWIN, va, &mut stats),
        -(Errno::Enxio as i64)
    );
}
