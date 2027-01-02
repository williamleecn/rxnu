#![forbid(unsafe_code)]

//! Wave 19 Track 3 — Darwin 25 `bsd/sys/termios.h` complete input/output/control/local flags,
//! control-character indices, `tcsetattr`/`tcflush`/`tcflow` selectors, standard baud speeds,
//! `ISTRIP`/`INLCR`/`IGNCR`/`ICRNL` input line-discipline processing, and 64-bit `TIOCSETA` +
//! 32-bit `TIOCGETA_32` preservation tests.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::ipc_tty::{
    DarwinTermios, ALTWERASE, B0, B110, B115200, B1200, B134, B14400, B150, B1800, B19200, B200,
    B230400, B2400, B28800, B300, B38400, B4800, B50, B57600, B600, B7200, B75, B76800, B9600,
    BRKINT, BS0, BS1, BSDLY, CCAR_OFLOW, CCTS_OFLOW, CDSR_OFLOW, CDTR_IFLOW, CIGNORE, CLOCAL, CR0,
    CR1, CR2, CR3, CRDLY, CREAD, CRTSCTS, CRTS_IFLOW, CS5, CS6, CS7, CS8, CSIZE, CSTOPB, ECHO,
    ECHOCTL, ECHOE, ECHOK, ECHOKE, ECHONL, ECHOPRT, EXTA, EXTB, EXTPROC, FF0, FF1, FFDLY, FLUSHO,
    HUPCL, ICANON, ICRNL, IEXTEN, IGNBRK, IGNCR, IGNPAR, IMAXBEL, INLCR, INPCK, ISIG, ISTRIP,
    IUTF8, IXANY, IXOFF, IXON, MDMBUF, NCCS, NL0, NL1, NL2, NL3, NLDLY, NOFLSH, NOKERNINFO, OCRNL,
    OFDEL, OFILL, ONLCR, ONLRET, ONOCR, ONOEOT, OPOST, OXTABS, PARENB, PARMRK, PARODD, PENDIN,
    POSIX_VDISABLE, TAB0, TAB1, TAB2, TAB3, TABDLY, TCIFLUSH, TCIOFF, TCIOFLUSH, TCION, TCOFLUSH,
    TCOOFF, TCOON, TCSADRAIN, TCSAFLUSH, TCSANOW, TCSASOFT, TIOCGETA, TIOCGETA_32, TIOCSETA,
    TOSTOP, VDISCARD, VDSUSP, VEOF, VEOL, VEOL2, VERASE, VINTR, VKILL, VLNEXT, VMIN, VQUIT,
    VREPRINT, VSTART, VSTATUS, VSTOP, VSUSP, VT0, VT1, VTDLY, VTIME, VWERASE,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_IOCTL, SYS_OPEN};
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
    let proc = BsdProcess::spawn_new(719, 0, Arc::clone(&vfs), false);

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

#[test]
fn test_wave19_termios_iflag_and_oflag_exact_xnu_values() {
    assert_eq!(IGNBRK, 0x0000_0001);
    assert_eq!(BRKINT, 0x0000_0002);
    assert_eq!(IGNPAR, 0x0000_0004);
    assert_eq!(PARMRK, 0x0000_0008);
    assert_eq!(INPCK, 0x0000_0010);
    assert_eq!(ISTRIP, 0x0000_0020);
    assert_eq!(INLCR, 0x0000_0040);
    assert_eq!(IGNCR, 0x0000_0080);
    assert_eq!(ICRNL, 0x0000_0100);
    assert_eq!(IXON, 0x0000_0200);
    assert_eq!(IXOFF, 0x0000_0400);
    assert_eq!(IXANY, 0x0000_0800);
    assert_eq!(IMAXBEL, 0x0000_2000);
    assert_eq!(IUTF8, 0x0000_4000);

    assert_eq!(OPOST, 0x0000_0001);
    assert_eq!(ONLCR, 0x0000_0002);
    assert_eq!(OXTABS, 0x0000_0004);
    assert_eq!(ONOEOT, 0x0000_0008);
    assert_eq!(OCRNL, 0x0000_0010);
    assert_eq!(ONOCR, 0x0000_0020);
    assert_eq!(ONLRET, 0x0000_0040);
    assert_eq!(OFILL, 0x0000_0080);
    assert_eq!(NLDLY, 0x0000_0300);
    assert_eq!(TABDLY, 0x0000_0C04);
    assert_eq!(CRDLY, 0x0000_3000);
    assert_eq!(FFDLY, 0x0000_4000);
    assert_eq!(BSDLY, 0x0000_8000);
    assert_eq!(VTDLY, 0x0001_0000);
    assert_eq!(OFDEL, 0x0002_0000);

    assert_eq!(NL0, 0x0000_0000);
    assert_eq!(NL1, 0x0000_0100);
    assert_eq!(NL2, 0x0000_0200);
    assert_eq!(NL3, 0x0000_0300);
    assert_eq!(TAB0, 0x0000_0000);
    assert_eq!(TAB1, 0x0000_0400);
    assert_eq!(TAB2, 0x0000_0800);
    assert_eq!(TAB3, OXTABS);
    assert_eq!(CR0, 0x0000_0000);
    assert_eq!(CR1, 0x0000_1000);
    assert_eq!(CR2, 0x0000_2000);
    assert_eq!(CR3, 0x0000_3000);
    assert_eq!(FF0, 0x0000_0000);
    assert_eq!(FF1, 0x0000_4000);
    assert_eq!(BS0, 0x0000_0000);
    assert_eq!(BS1, 0x0000_8000);
    assert_eq!(VT0, 0x0000_0000);
    assert_eq!(VT1, 0x0001_0000);
}

#[test]
fn test_wave19_termios_cflag_and_lflag_exact_xnu_values() {
    assert_eq!(CIGNORE, 0x0000_0001);
    assert_eq!(CSIZE, 0x0000_0300);
    assert_eq!(CS5, 0x0000_0000);
    assert_eq!(CS6, 0x0000_0100);
    assert_eq!(CS7, 0x0000_0200);
    assert_eq!(CS8, 0x0000_0300);
    assert_eq!(CSTOPB, 0x0000_0400);
    assert_eq!(CREAD, 0x0000_0800);
    assert_eq!(PARENB, 0x0000_1000);
    assert_eq!(PARODD, 0x0000_2000);
    assert_eq!(HUPCL, 0x0000_4000);
    assert_eq!(CLOCAL, 0x0000_8000);
    assert_eq!(CCTS_OFLOW, 0x0001_0000);
    assert_eq!(CRTS_IFLOW, 0x0002_0000);
    assert_eq!(CRTSCTS, CCTS_OFLOW | CRTS_IFLOW);
    assert_eq!(CDTR_IFLOW, 0x0004_0000);
    assert_eq!(CDSR_OFLOW, 0x0008_0000);
    assert_eq!(CCAR_OFLOW, 0x0010_0000);
    assert_eq!(MDMBUF, CCAR_OFLOW);

    assert_eq!(ECHOKE, 0x0000_0001);
    assert_eq!(ECHOE, 0x0000_0002);
    assert_eq!(ECHOK, 0x0000_0004);
    assert_eq!(ECHO, 0x0000_0008);
    assert_eq!(ECHONL, 0x0000_0010);
    assert_eq!(ECHOPRT, 0x0000_0020);
    assert_eq!(ECHOCTL, 0x0000_0040);
    assert_eq!(ISIG, 0x0000_0080);
    assert_eq!(ICANON, 0x0000_0100);
    assert_eq!(ALTWERASE, 0x0000_0200);
    assert_eq!(IEXTEN, 0x0000_0400);
    assert_eq!(EXTPROC, 0x0000_0800);
    assert_eq!(TOSTOP, 0x0040_0000);
    assert_eq!(FLUSHO, 0x0080_0000);
    assert_eq!(NOKERNINFO, 0x0200_0000);
    assert_eq!(PENDIN, 0x2000_0000);
    assert_eq!(NOFLSH, 0x8000_0000);
}

#[test]
fn test_wave19_termios_cc_actions_selectors_and_baud_speeds() {
    assert_eq!(VEOF, 0);
    assert_eq!(VEOL, 1);
    assert_eq!(VEOL2, 2);
    assert_eq!(VERASE, 3);
    assert_eq!(VWERASE, 4);
    assert_eq!(VKILL, 5);
    assert_eq!(VREPRINT, 6);
    assert_eq!(VINTR, 8);
    assert_eq!(VQUIT, 9);
    assert_eq!(VSUSP, 10);
    assert_eq!(VDSUSP, 11);
    assert_eq!(VSTART, 12);
    assert_eq!(VSTOP, 13);
    assert_eq!(VLNEXT, 14);
    assert_eq!(VDISCARD, 15);
    assert_eq!(VMIN, 16);
    assert_eq!(VTIME, 17);
    assert_eq!(VSTATUS, 18);
    assert_eq!(NCCS, 20);
    assert_eq!(POSIX_VDISABLE, 0xFF);

    assert_eq!(TCSANOW, 0);
    assert_eq!(TCSADRAIN, 1);
    assert_eq!(TCSAFLUSH, 2);
    assert_eq!(TCSASOFT, 0x10);

    assert_eq!(TCIFLUSH, 1);
    assert_eq!(TCOFLUSH, 2);
    assert_eq!(TCIOFLUSH, 3);
    assert_eq!(TCOOFF, 1);
    assert_eq!(TCOON, 2);
    assert_eq!(TCIOFF, 3);
    assert_eq!(TCION, 4);

    assert_eq!(B0, 0);
    assert_eq!(B50, 50);
    assert_eq!(B75, 75);
    assert_eq!(B110, 110);
    assert_eq!(B134, 134);
    assert_eq!(B150, 150);
    assert_eq!(B200, 200);
    assert_eq!(B300, 300);
    assert_eq!(B600, 600);
    assert_eq!(B1200, 1200);
    assert_eq!(B1800, 1800);
    assert_eq!(B2400, 2400);
    assert_eq!(B4800, 4800);
    assert_eq!(B9600, 9600);
    assert_eq!(B19200, 19200);
    assert_eq!(B38400, 38400);
    assert_eq!(B7200, 7200);
    assert_eq!(B14400, 14400);
    assert_eq!(B28800, 28800);
    assert_eq!(B57600, 57600);
    assert_eq!(B76800, 76800);
    assert_eq!(B115200, 115200);
    assert_eq!(B230400, 230400);
    assert_eq!(EXTA, B19200);
    assert_eq!(EXTB, B38400);
}

#[test]
fn test_wave19_termios_istrip_inlcr_igncr_icrnl_processing() {
    let mut t = DarwinTermios::default();
    assert_eq!(t.process_input_slice(b"a\rb\nc"), b"a\nb\nc");
    assert_eq!(t.process_input_byte(0xC1), Some(0xC1));

    t.c_iflag = ISTRIP | ICRNL;
    assert_eq!(t.process_input_byte(b'A' | 0x80), Some(b'A'));
    assert_eq!(t.process_input_byte(b'\r' | 0x80), Some(b'\n'));
    assert_eq!(t.process_input_byte(b'\n' | 0x80), Some(b'\n'));

    t.c_iflag = IGNCR | ICRNL;
    assert_eq!(t.process_input_slice(b"x\ry\nz\r"), b"xy\nz");

    t.c_iflag = INLCR | ICRNL;
    assert_eq!(t.process_input_slice(b"a\rb\nc"), b"a\nb\rc");

    t.c_iflag = ISTRIP | INLCR | IGNCR;
    assert_eq!(
        t.process_input_slice(&[b'h' | 0x80, b'\r' | 0x80, b'i', b'\n' | 0x80]),
        b"hi\r"
    );
}

#[test]
fn test_wave19_tiocseta_64_and_tiocgeta_32_preserve_full_darwin25_flags() {
    let (proc, router, mut stats, mfd, sfd, scratch) = setup_proc_and_pty();
    let buf64 = scratch + 256;
    let buf32 = scratch + 512;

    let mut custom = DarwinTermios::default();
    custom.c_iflag = IGNBRK | BRKINT | ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXOFF | IUTF8;
    custom.c_oflag = OPOST | ONLCR | OXTABS | OCRNL | ONOCR | ONLRET | OFILL | OFDEL;
    custom.c_cflag = CS7 | CSTOPB | CREAD | PARENB | PARODD | HUPCL | CLOCAL | CRTSCTS;
    custom.c_lflag =
        ECHOKE | ECHOE | ECHOK | ECHO | ECHOPRT | ECHOCTL | ISIG | ICANON | ALTWERASE | IEXTEN
            | TOSTOP | NOFLSH;
    custom.c_cc[VDSUSP] = 0x19;
    custom.c_cc[VSTATUS] = 0x14;
    custom.c_cc[VMIN] = 3;
    custom.c_cc[VTIME] = 7;
    custom.c_ispeed = B57600;
    custom.c_ospeed = B230400;

    proc.task
        .vm
        .lock()
        .write_user_bytes(buf64, &custom.encode())
        .unwrap();
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, mfd as u64, TIOCSETA, buf64), &mut stats)),
        0
    );

    let out64 = proc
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
    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCGETA, out64), &mut stats)),
        0
    );
    let got64 = DarwinTermios::decode(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(out64, DarwinTermios::SIZE)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(got64, custom);

    assert_eq!(
        unwrap_ret(router.dispatch(&proc, &bsd_frame(SYS_IOCTL, sfd as u64, TIOCGETA_32, buf32), &mut stats)),
        0
    );
    let got32 = DarwinTermios::decode_32(
        &proc
            .task
            .vm
            .lock()
            .read_user_bytes(buf32, DarwinTermios::SIZE_32)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(got32, custom);
}

#[test]
fn test_wave19_termios_default_preserves_icrnl_and_standard_baud() {
    let d = DarwinTermios::default();
    assert_eq!(d.c_iflag, ICRNL | IXON | IXANY | IMAXBEL | IUTF8);
    assert_eq!(d.c_oflag, OPOST | ONLCR);
    assert_eq!(d.c_cflag, CS8 | CREAD | HUPCL);
    assert_eq!(
        d.c_lflag,
        ECHOKE | ECHOE | ECHOK | ECHO | ECHOCTL | ISIG | ICANON | IEXTEN
    );
    assert_eq!(d.c_ispeed, B115200);
    assert_eq!(d.c_ospeed, B115200);
    assert_eq!(d.c_iflag & (ISTRIP | INLCR | IGNCR), 0);
}
