#![forbid(unsafe_code)]

//! Wave 17 Track 4 — Integration tests for Darwin 25 `ttycom.h` modem-control (`TIOCMODG`/`TIOCMODS`/
//! `TIOCMGET`/`TIOCMSET`/`TIOCMBIS`/`TIOCMBIC`/`TIOCM_*`), exclusive mode (`TIOCEXCL`/`TIOCNXCL`),
//! 44-byte ILP32 `struct termios32` (`TIOCGETA_32`/`TIOCSETA_32`/`TIOCSETAW_32`/`TIOCSETAF_32`),
//! and `ipc_tty` `IrqRwLock` concurrent shared-read scalability.

use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::ipc_tty::{
    DarwinTermios, PtyPair, ECHO, ICANON, ISIG, TIOCEXCL, TIOCGETA, TIOCGETA_32, TIOCMBIC,
    TIOCMBIS, TIOCMGET, TIOCMODG, TIOCMODS, TIOCMSET, TIOCM_CAR, TIOCM_CD, TIOCM_CTS,
    TIOCM_DEFAULT_ACTIVE, TIOCM_DSR, TIOCM_DTR, TIOCM_LE, TIOCM_RI, TIOCM_RNG, TIOCM_RTS,
    TIOCM_SR, TIOCM_ST, TIOCNXCL, TIOCSETA, TIOCSETAF_32, TIOCSETAW_32, TIOCSETA_32, VINTR,
    VMIN,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{SyscallAction, SyscallFrame, SYSCALL_CLASS_SHIFT, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mig_iokit::IokitMigServer;

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: ((SYSCALL_CLASS_UNIX as u64) << SYSCALL_CLASS_SHIFT) | (num as u64),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: 0,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_2000,
        user_rflags: 0x202,
        user_rsp: 0x7fff_5fbf_f000,
        rbp: 0,
        rbx: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn unwrap_ret(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        SyscallAction::ReturnBsdError(e) => -(e as i64),
        other => panic!("unexpected SyscallAction: {:?}", other),
    }
}

fn setup_proc_and_pty() -> (
    Arc<BsdProcess>,
    Arc<XnuSyscallRouter>,
    SyscallStats,
    i32,
    i32,
    u64,
) {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(700, 0, Arc::clone(&vfs), false);

    let scratch = proc
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            8192,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();

    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, b"/dev/ptmx\0")
        .unwrap();
    let mfd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, scratch, 2, 0), &mut stats))
        as i32;
    assert!(mfd >= 3, "open /dev/ptmx failed: {}", mfd);

    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, b"/dev/ttys000\0")
        .unwrap();
    let sfd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, scratch, 2, 0), &mut stats))
        as i32;
    assert!(sfd >= 3, "open /dev/ttys000 failed: {}", sfd);

    (proc, router, stats, mfd, sfd, scratch)
}

fn write_u32(proc: &BsdProcess, addr: u64, val: u32) {
    proc.task
        .vm
        .lock()
        .write_user_bytes(addr, &val.to_le_bytes())
        .unwrap();
}

fn read_u32(proc: &BsdProcess, addr: u64) -> u32 {
    let b = proc.task.vm.lock().read_user_bytes(addr, 4).unwrap();
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[test]
fn test_wave17_ttycom_constants_and_modem_bits_exact_values() {
    assert_eq!(TIOCM_LE, 0o0001);
    assert_eq!(TIOCM_DTR, 0o0002);
    assert_eq!(TIOCM_RTS, 0o0004);
    assert_eq!(TIOCM_ST, 0o0010);
    assert_eq!(TIOCM_SR, 0o0020);
    assert_eq!(TIOCM_CTS, 0o0040);
    assert_eq!(TIOCM_CAR, 0o0100);
    assert_eq!(TIOCM_CD, TIOCM_CAR);
    assert_eq!(TIOCM_RNG, 0o0200);
    assert_eq!(TIOCM_RI, TIOCM_RNG);
    assert_eq!(TIOCM_DSR, 0o0400);

    assert_eq!(TIOCMODG, 0x4004_7403);
    assert_eq!(TIOCMODS, 0x8004_7404);
    assert_eq!(TIOCEXCL, 0x2000_740D);
    assert_eq!(TIOCNXCL, 0x2000_740E);
    assert_eq!(TIOCGETA_32, 0x402C_7413);
    assert_eq!(TIOCSETA_32, 0x802C_7414);
    assert_eq!(TIOCSETAW_32, 0x802C_7415);
    assert_eq!(TIOCSETAF_32, 0x802C_7416);
    assert_eq!(TIOCMGET, 0x4004_746A);
    assert_eq!(TIOCMBIC, 0x8004_746B);
    assert_eq!(TIOCMBIS, 0x8004_746C);
    assert_eq!(TIOCMSET, 0x8004_746D);

    assert_eq!(DarwinTermios::SIZE, 72);
    assert_eq!(DarwinTermios::SIZE_32, 44);
    assert_eq!(
        TIOCM_DEFAULT_ACTIVE,
        TIOCM_DTR | TIOCM_RTS | TIOCM_CTS | TIOCM_CAR | TIOCM_DSR
    );
}

#[test]
fn test_wave17_modem_control_roundtrips_pty() {
    let (proc, router, mut stats, mfd, sfd, scratch) = setup_proc_and_pty();
    let buf = scratch + 256;

    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCMODG, buf), &mut stats)),
        0
    );
    assert_eq!(read_u32(&proc, buf), TIOCM_DEFAULT_ACTIVE);

    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCMGET, buf), &mut stats)),
        0
    );
    assert_eq!(read_u32(&proc, buf), TIOCM_DEFAULT_ACTIVE);

    let custom = TIOCM_DTR | TIOCM_CAR;
    write_u32(&proc, buf, custom);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCMODS, buf), &mut stats)),
        0
    );
    write_u32(&proc, buf, 0);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCMGET, buf), &mut stats)),
        0
    );
    assert_eq!(read_u32(&proc, buf), custom);

    write_u32(&proc, buf, TIOCM_RNG | TIOCM_ST);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCMBIS, buf), &mut stats)),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCMODG, buf), &mut stats)),
        0
    );
    assert_eq!(read_u32(&proc, buf), custom | TIOCM_RNG | TIOCM_ST);

    write_u32(&proc, buf, TIOCM_DTR | TIOCM_ST);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCMBIC, buf), &mut stats)),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCMGET, buf), &mut stats)),
        0
    );
    assert_eq!(read_u32(&proc, buf), TIOCM_CAR | TIOCM_RNG);

    let target = TIOCM_DSR | TIOCM_LE;
    write_u32(&proc, buf, target);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCMSET, buf), &mut stats)),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCMODG, buf), &mut stats)),
        0
    );
    assert_eq!(read_u32(&proc, buf), target);
}

#[test]
fn test_wave17_exclusive_mode_toggle_and_reset() {
    let (proc, router, mut stats, mfd, sfd, _scratch) = setup_proc_and_pty();
    let pty = proc.fds.lock().get_tty_pty(mfd).unwrap().unwrap();

    assert!(!pty.is_exclusive());
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCEXCL, 0), &mut stats)),
        0
    );
    assert!(pty.is_exclusive());

    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCNXCL, 0), &mut stats)),
        0
    );
    assert!(!pty.is_exclusive());

    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCEXCL, 0), &mut stats)),
        0
    );
    pty.set_modem_bits(TIOCM_RI);
    assert!(pty.is_exclusive());
    assert_eq!(pty.modem_bits(), TIOCM_RI);

    pty.reset_for_reuse();
    assert!(!pty.is_exclusive());
    assert_eq!(pty.modem_bits(), TIOCM_DEFAULT_ACTIVE);
}

#[test]
fn test_wave17_termios32_cross_abi_sync_with_termios64() {
    let (proc, router, mut stats, mfd, sfd, scratch) = setup_proc_and_pty();
    let buf32 = scratch + 512;
    let buf64 = scratch + 1024;

    let mut t32 = DarwinTermios::default();
    t32.c_lflag &= !(ECHO | ICANON);
    t32.c_lflag |= ISIG;
    t32.c_cc[VMIN] = 4;
    t32.c_cc[VINTR] = 0x07;
    t32.c_ispeed = 38_400;
    t32.c_ospeed = 57_600;
    proc.task
        .vm
        .lock()
        .write_user_bytes(buf32, &t32.encode_32())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSETA_32, buf32), &mut stats)),
        0
    );

    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCGETA, buf64), &mut stats)),
        0
    );
    let raw64 = proc
        .task
        .vm
        .lock()
        .read_user_bytes(buf64, DarwinTermios::SIZE)
        .unwrap();
    let decoded64 = DarwinTermios::decode(&raw64).unwrap();
    assert_eq!(decoded64.c_lflag, t32.c_lflag);
    assert_eq!(decoded64.c_cc[VMIN], 4);
    assert_eq!(decoded64.c_cc[VINTR], 0x07);
    assert_eq!(decoded64.c_ispeed, 38_400);
    assert_eq!(decoded64.c_ospeed, 57_600);

    let mut t64 = decoded64;
    t64.c_ispeed = 9_600;
    t64.c_ospeed = 19_200;
    t64.c_lflag |= ECHO;
    proc.task
        .vm
        .lock()
        .write_user_bytes(buf64, &t64.encode())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCSETA, buf64), &mut stats)),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCGETA_32, buf32), &mut stats)),
        0
    );
    let raw32 = proc
        .task
        .vm
        .lock()
        .read_user_bytes(buf32, DarwinTermios::SIZE_32)
        .unwrap();
    let decoded32 = DarwinTermios::decode_32(&raw32).unwrap();
    assert_eq!(decoded32.c_ispeed, 9_600);
    assert_eq!(decoded32.c_ospeed, 19_200);
    assert_ne!(decoded32.c_lflag & ECHO, 0);

    let pty = proc.fds.lock().get_tty_pty(mfd).unwrap().unwrap();
    let _ = pty.write_master(b"abc");
    assert!(pty.raw_slave_unread_bytes() >= 3);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSETAW_32, buf32), &mut stats)),
        0
    );
    assert!(pty.raw_slave_unread_bytes() >= 3);
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSETAF_32, buf32), &mut stats)),
        0
    );
    assert_eq!(pty.raw_slave_unread_bytes(), 0);
}

#[test]
fn test_wave17_efault_and_enotty_error_cases() {
    let (proc, router, mut stats, mfd, _sfd, scratch) = setup_proc_and_pty();

    for &cmd in &[
        TIOCMODG,
        TIOCMODS,
        TIOCMGET,
        TIOCMSET,
        TIOCMBIS,
        TIOCMBIC,
        TIOCGETA_32,
        TIOCSETA_32,
        TIOCSETAW_32,
        TIOCSETAF_32,
    ] {
        assert_eq!(
            unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, cmd, 0), &mut stats)),
            -(Errno::Efault as i64),
            "expected EFAULT for cmd {:#x}",
            cmd
        );
    }

    let path = b"/tmp/not_a_tty\0";
    proc.task.vm.lock().write_user_bytes(scratch, path).unwrap();
    let rfd = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, scratch, 0x0602, 0o644),
        &mut stats,
    )) as i32;
    assert!(rfd >= 3, "open regular file failed: {}", rfd);

    let buf = scratch + 128;
    for &cmd in &[TIOCEXCL, TIOCNXCL, TIOCMODG, TIOCMGET, TIOCGETA_32] {
        assert_eq!(
            unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, rfd as u64, cmd, buf), &mut stats)),
            -(Errno::Enotty as i64),
            "expected ENOTTY for cmd {:#x}",
            cmd
        );
    }
}

#[test]
fn test_wave17_concurrent_8_thread_pty_rwlock_reads() {
    let pty = PtyPair::new_with_geometry(42, 40, 120, 960, 640);
    pty.set_controlling_session(701, 702);

    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let p = Arc::clone(&pty);
        handles.push(thread::spawn(move || {
            for i in 0..1000u32 {
                let t = p.get_termios();
                assert_eq!(t.c_cc[VMIN], 1);
                let ws = p.winsize_bytes();
                let rows = u16::from_le_bytes([ws[0], ws[1]]);
                let cols = u16::from_le_bytes([ws[2], ws[3]]);
                assert!(rows >= 24 && cols >= 80);
                assert_eq!(p.foreground_pgid(), 702);
                assert_eq!(p.controlling_session(), Some(701));
                let _ = p.modem_bits();
                let _ = p.is_exclusive();
                if tid == 0 && i % 200 == 0 {
                    let mut next = [0u8; 8];
                    let r = 24u16 + ((i / 200) as u16) * 4;
                    let c = 80u16 + ((i / 200) as u16) * 10;
                    next[0..2].copy_from_slice(&r.to_le_bytes());
                    next[2..4].copy_from_slice(&c.to_le_bytes());
                    let _ = p.set_winsize_bytes(&next).unwrap();
                    let _ = p.bis_modem_bits(TIOCM_RNG);
                    p.set_exclusive((i / 200) % 2 == 0);
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(pty.modem_bits() & TIOCM_RNG, TIOCM_RNG);
    assert_eq!(pty.foreground_pgid(), 702);
    assert_eq!(pty.controlling_session(), Some(701));
}
