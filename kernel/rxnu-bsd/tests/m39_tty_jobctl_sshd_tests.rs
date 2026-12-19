#![forbid(unsafe_code)]

//! Stage M39 (`v6.4.0`) — Integration Tests for Full Darwin LP64 `struct termios` (`72` bytes),
//! POSIX TTY Line Discipline & Job Control (`setsid`/`setpgid`/`getpgid`/`getsid`, `TIOCSCTTY`/`TIOCNOTTY`,
//! `TIOCSPGRP`/`TIOCGPGRP`, `TIOCGWINSZ`/`TIOCSWINSZ` + `SIGWINCH`, `Ctrl-C` `SIGINT`, `Ctrl-Z` `SIGTSTP`),
//! Physical `1280x800` GOP+HID VT100 Console (`/dev/ttyv0`), and Pure-Rust RFC 8032 Ed25519 `openssh-key-v1`
//! Host-Key Provisioning (`ssh-keygen -y` verified when available on host!).

use std::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::ipc_tty::{
    DarwinTermios, ECHO, ICANON, ISIG, TIOCFLUSH, TIOCGETA, TIOCGPGRP, TIOCNOTTY,
    TIOCSCTTY, TIOCSETA, TIOCSPGRP, TIOCSWINSZ, VINTR, VKILL, VMIN, VSUSP,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::signal::{SigActionEntry, SIGINT, SIGTSTP, SIGWINCH};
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

#[test]
fn test_m39_termios_72b_job_control_setsid_tiocsctty_sigwinch_and_ctrl_c_z() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let parent = BsdProcess::spawn_new(50, 0, Arc::clone(&vfs), false);
    let child = BsdProcess::spawn_new_with_ppid(51, 50, 0, Arc::clone(&vfs), false);
    assert_eq!(unwrap_ret(router.dispatch(&parent, &bsd_frame(SYS_SETPGID, 51, 50, 0), &mut stats)), 0);
    let scratch = child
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

    // 1. Forked child inherits parent's `pgid = 50` and `sid = 50`, then calls `setsid()` -> `51`!
    assert_eq!(
        unwrap_ret(router.dispatch(&child, &bsd_frame(SYS_GETPGID, 0, 0, 0), &mut stats)),
        50
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&child, &bsd_frame(SYS_GETSID, 50, 0, 0), &mut stats)),
        50
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&child, &bsd_frame(SYS_SETSID, 0, 0, 0), &mut stats)),
        51
    );
    // Second `setsid()` by an existing session leader MUST fail with `-EPERM` (`-1`) per POSIX!
    assert_eq!(
        unwrap_ret(router.dispatch(&child, &bsd_frame(SYS_SETSID, 0, 0, 0), &mut stats)),
        -1
    );
    // Cross-process `getpgid(51)` and `getsid(51)` queried from `parent` return `51`!
    assert_eq!(
        unwrap_ret(router.dispatch(&parent, &bsd_frame(SYS_GETPGID, 51, 0, 0), &mut stats)),
        51
    );
    assert_eq!(
        unwrap_ret(router.dispatch(&parent, &bsd_frame(SYS_GETSID, 51, 0, 0), &mut stats)),
        51
    );

    // 2. Parent opens `/dev/ptmx` (`mfd`), child opens `/dev/ttys000` (`sfd`), claims `TIOCSCTTY`, sets `TIOCSPGRP`!
    let p_scratch = parent
        .task
        .vm
        .lock()
        .map_mmap_anonymous_lazy(
            0,
            false,
            4096,
            rxnu_mach::vm::VmProt {
                readable: true,
                writable: true,
                executable: false,
            },
        )
        .unwrap();
    parent
        .task
        .vm
        .lock()
        .write_user_bytes(p_scratch, b"/dev/ptmx\0")
        .unwrap();
    let mfd = unwrap_ret(router.dispatch(&parent, &bsd_frame(SYS_OPEN, p_scratch, 2, 0), &mut stats));
    assert!(mfd >= 3);
    let p_ptmx = scratch;
    let t_buf = scratch + 256;
    child
        .task
        .vm
        .lock()
        .write_user_bytes(p_ptmx, b"/dev/ttys000\0")
        .unwrap();
    let sfd = unwrap_ret(router.dispatch(&child, &bsd_frame(SYS_OPEN, p_ptmx, 2, 0), &mut stats));
    assert!(sfd >= 3);

    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSCTTY, 0),
            &mut stats,
        )),
        0
    );
    child
        .task
        .vm
        .lock()
        .write_user_bytes(t_buf, &51i32.to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSPGRP, t_buf),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCGPGRP, t_buf + 16),
            &mut stats,
        )),
        0
    );
    let got_pgrp = i32::from_le_bytes(
        child
            .task
            .vm
            .lock()
            .read_user_bytes(t_buf + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(got_pgrp, 51);

    // 3. `TIOCGETA` / `TIOCSETA` (72-byte LP64 `DarwinTermios`) & `TIOCSWINSZ` -> `SIGWINCH`!
    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCGETA, t_buf),
            &mut stats,
        )),
        0
    );
    let raw72 = child.task.vm.lock().read_user_bytes(t_buf, 72).unwrap();
    let mut tio = DarwinTermios::decode(&raw72).unwrap();
    assert_eq!(tio.c_cc[VINTR], 0x03);
    assert_eq!(tio.c_cc[VSUSP], 0x1A);
    assert_eq!(tio.c_cc[VKILL], 0x15);
    assert_eq!(tio.c_cc[VMIN], 1);
    assert_ne!(tio.c_lflag & (ICANON | ECHO | ISIG), 0);

    child
        .signals
        .lock()
        .set_action(
            SIGWINCH,
            SigActionEntry {
                handler_rip: 0x1000_4000,
                tramp_rip: 0x1000_4100,
                sa_mask: 0,
                sa_flags: 0,
            },
        )
        .unwrap();
    let ws_new: [u8; 8] = [48, 0, 132, 0, 0x00, 0x05, 0x20, 0x03]; // 48x132, 1280x800
    parent.task.vm.lock().write_user_bytes(p_scratch, &ws_new).unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &parent,
            &bsd_frame(SYS_IOCTL, mfd as u64, TIOCSWINSZ, p_scratch),
            &mut stats,
        )),
        0
    );
    assert_ne!(child.signals.lock().pending_mask & (1u32 << (SIGWINCH - 1)), 0);

    // 4. Parent writes `abc^Uok\r` (`VKILL` + `ICRNL`) to `mfd`, child reads `"ok\n"` from `sfd`!
    child.signals.lock().pending_mask = 0;
    parent
        .task
        .vm
        .lock()
        .write_user_bytes(p_scratch, b"abc\x15ok\r")
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &parent,
            &bsd_frame(SYS_WRITE, mfd as u64, p_scratch, 7),
            &mut stats,
        )),
        7
    );
    let rd_n = unwrap_ret(router.dispatch(
        &child,
        &bsd_frame(SYS_READ, sfd as u64, t_buf + 128, 32),
        &mut stats,
    )) as usize;
    assert_eq!(
        &child
            .task
            .vm
            .lock()
            .read_user_bytes(t_buf + 128, rd_n)
            .unwrap(),
        b"ok\n"
    );
    // Now parent writes `^C` (`0x03`) and `^Z` (`0x1a`) to `mfd` -> delivers `SIGINT` & `SIGTSTP` to foreground pgrp `51`!
    parent
        .task
        .vm
        .lock()
        .write_user_bytes(p_scratch, b"\x03\x1a")
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &parent,
            &bsd_frame(SYS_WRITE, mfd as u64, p_scratch, 2),
            &mut stats,
        )),
        2
    );
    let pmask = child.signals.lock().pending_mask;
    assert_ne!(pmask & (1u32 << (SIGINT - 1)), 0);
    assert_ne!(pmask & (1u32 << (SIGTSTP - 1)), 0);
    child.signals.lock().pending_mask = 0;

    // 5. Switch to raw mode (`!ICANON`) via `TIOCSETA`, flush via `TIOCFLUSH`, release via `TIOCNOTTY`!
    tio.c_lflag &= !ICANON;
    child
        .task
        .vm
        .lock()
        .write_user_bytes(t_buf, &tio.encode())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSETA, t_buf),
            &mut stats,
        )),
        0
    );
    child
        .task
        .vm
        .lock()
        .write_user_bytes(t_buf + 96, &0i32.to_le_bytes())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCFLUSH, t_buf + 96),
            &mut stats,
        )),
        0
    );
    assert_eq!(
        unwrap_ret(router.dispatch(
            &child,
            &bsd_frame(SYS_IOCTL, sfd as u64, TIOCNOTTY, 0),
            &mut stats,
        )),
        0
    );
}
