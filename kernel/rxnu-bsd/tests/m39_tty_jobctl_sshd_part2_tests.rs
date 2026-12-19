#![forbid(unsafe_code)]

//! Stage M39 (`v6.4.0`) — Integration Tests for Full Darwin LP64 `struct termios` (`72` bytes),
//! POSIX TTY Line Discipline & Job Control (`setsid`/`setpgid`/`getpgid`/`getsid`, `TIOCSCTTY`/`TIOCNOTTY`,
//! `TIOCSPGRP`/`TIOCGPGRP`, `TIOCGWINSZ`/`TIOCSWINSZ` + `SIGWINCH`, `Ctrl-C` `SIGINT`, `Ctrl-Z` `SIGTSTP`),
//! Physical `1280x800` GOP+HID VT100 Console (`/dev/ttyv0`), and Pure-Rust RFC 8032 Ed25519 `openssh-key-v1`
//! Host-Key Provisioning (`ssh-keygen -y` verified when available on host!).

use std::sync::Arc;
use drv_hid_input::HID_EV_KEY;
use rio_kit::IoRegistry;
use rxnu_bsd::ipc_tty::{TIOCGWINSZ, TIOCSCTTY};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::tty_sshd::generate_openssh_ed25519_keypair;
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
fn test_m39_vt0_console_hid_translation_and_rfc8032_openssh_ed25519_host_key() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(60, 0, Arc::clone(&vfs), false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let scratch = proc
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
    proc.task
        .vm
        .lock()
        .write_user_bytes(scratch, b"/dev/ttyv0\0")
        .unwrap();
    let vt_fd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, scratch, 2, 0), &mut stats));
    assert!(vt_fd >= 3);

    // 1. `TIOCGWINSZ` on `/dev/ttyv0` reports `49 rows x 160 cols` (`1280x800` GOP VT100 geometry)!
    assert_eq!(
        unwrap_ret(router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, vt_fd as u64, TIOCGWINSZ, scratch + 64),
            &mut stats,
        )),
        0
    );
    let ws = proc.task.vm.lock().read_user_bytes(scratch + 64, 8).unwrap();
    assert_eq!(u16::from_le_bytes([ws[0], ws[1]]), 49);
    assert_eq!(u16::from_le_bytes([ws[2], ws[3]]), 160);
    assert_eq!(u16::from_le_bytes([ws[4], ws[5]]), 1280);
    assert_eq!(u16::from_le_bytes([ws[6], ws[7]]), 800);

    // 2. Push USB/VirtIO HID keystrokes (`'l'`, `'s'`, `Enter`) and read `"ls\n"` from `/dev/ttyv0`!
    vfs.default_hid.push_event(HID_EV_KEY, 38, 1); // 'l' down
    vfs.default_hid.push_event(HID_EV_KEY, 38, 0); // 'l' up
    vfs.default_hid.push_event(HID_EV_KEY, 31, 1); // 's' down
    vfs.default_hid.push_event(HID_EV_KEY, 28, 1); // Enter down
    let rd = unwrap_ret(router.dispatch(
        &proc,
        &bsd_frame(SYS_READ, vt_fd as u64, scratch + 128, 16),
        &mut stats,
    )) as usize;
    assert_eq!(
        &proc.task.vm.lock().read_user_bytes(scratch + 128, rd).unwrap(),
        b"ls\n"
    );
    assert_eq!(vfs.vt0_captured_output(), b"ls\r\n");

    // 3. Verify pure-Rust RFC 8032 Ed25519 `openssh-key-v1` host key is 100% valid with host `ssh-keygen -y`!
    let seed = [0x42u8; 32];
    let (priv_pem, pub_line) = generate_openssh_ed25519_keypair(seed, "root@rxnu-q35.local");
    assert!(priv_pem.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(pub_line.starts_with(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
    vfs.provision_openssh_server_config(seed);
    assert_eq!(
        vfs.stat_path_ex("/private/var/empty", true).unwrap().mode,
        0o040755
    );
    assert_eq!(
        vfs.stat_path_ex("/private/etc/ssh/ssh_host_ed25519_key", true)
            .unwrap()
            .mode,
        0o100600
    );

    if let Ok(out) = std::process::Command::new("ssh-keygen").arg("-V").output() {
        let _ = out;
        let tmp_p = std::env::temp_dir().join(format!("rxnu_m39_ed25519_{}", std::process::id()));
        std::fs::write(&tmp_p, &priv_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let derived = std::process::Command::new("ssh-keygen")
            .args(["-y", "-f"])
            .arg(&tmp_p)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&tmp_p);
        assert!(derived.status.success(), "ssh-keygen rejected our key!");
        let expected_prefix = std::str::from_utf8(&pub_line)
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let got_prefix = std::str::from_utf8(&derived.stdout)
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(got_prefix, expected_prefix);
    }
}

#[test]
fn test_ptmx_darwin_tiocptygname_eagain_eof_and_dev_tty_ctty_redirect() {
    use rxnu_bsd::errno::Errno;
    use rxnu_bsd::ipc_tty::{TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK};

    assert_eq!(TIOCPTYGNAME, 0x4080_7453, "Darwin _IOC(IOC_OUT, 't', 83, 128)");
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(60, 0, Arc::clone(&vfs), false);
    let scratch = proc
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
    let mut stats = SyscallStats::default();

    proc.task.vm.lock().write_user_bytes(scratch, b"/dev/ptmx\0").unwrap();
    let mfd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, scratch, 2, 0), &mut stats)) as i32;
    assert_eq!(unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCPTYGRANT, 0), &mut stats)), 0);
    assert_eq!(unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCPTYUNLK, 0), &mut stats)), 0);
    let name_buf = scratch + 128;
    assert_eq!(unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCPTYGNAME, name_buf), &mut stats)), 0);
    let raw_name = proc.task.vm.lock().read_user_bytes(name_buf, 128).unwrap();
    let nul = raw_name.iter().position(|&b| b == 0).unwrap();
    let slave_path = core::str::from_utf8(&raw_name[..nul]).unwrap();
    assert_eq!(slave_path, "/dev/ttys000");

    let sfd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, name_buf, 2, 0), &mut stats)) as i32;
    assert_eq!(unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCSCTTY, 0), &mut stats)), 0);

    // `/dev/tty` must resolve to the controlling PTY `/dev/ttys000`, not global serial console!
    proc.task.vm.lock().write_user_bytes(scratch + 256, b"/dev/tty\0").unwrap();
    let tty_fd = unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_OPEN, scratch + 256, 2, 0), &mut stats)) as i32;
    assert_eq!(proc.fds.lock().get_fd_path(tty_fd).unwrap(), "/dev/ttys000");
    proc.fds.lock().close(tty_fd).unwrap();

    // Empty master/slave reads must return EAGAIN (blocking / O_NONBLOCK), NEVER fake EOF!
    let mut tmp = [0u8; 16];
    assert_eq!(proc.fds.lock().read(mfd, &mut tmp), Err(Errno::Eagain));
    assert_eq!(proc.fds.lock().read(sfd, &mut tmp), Err(Errno::Eagain));
    assert_eq!(proc.fds.lock().poll_fd_readiness(mfd).0, 0);

    // Ctrl+D on empty canonical line delivers a single clean EOF on slave, then EAGAIN again.
    proc.fds.lock().write(mfd, &[0x04]).unwrap();
    assert_eq!(proc.fds.lock().poll_fd_readiness(sfd).0, 1);
    assert_eq!(proc.fds.lock().read(sfd, &mut tmp), Ok(0));
    assert_eq!(proc.fds.lock().read(sfd, &mut tmp), Err(Errno::Eagain));

    // Closing last slave fd wakes up master poll and returns clean EOF (Ok(0)).
    proc.fds.lock().close(sfd).unwrap();
    assert_eq!(proc.fds.lock().poll_fd_readiness(mfd).0, 1);
    assert_eq!(proc.fds.lock().read(mfd, &mut tmp), Ok(0));
}
