//! Darwin LP64 `<sys/termios.h>`, `<sys/ttycom.h>`, `<sys/filio.h>`, & `<sys/conf.h>` Terminal ABI Constants.

// Terminal `ioctl` request numbers (`xnu/bsd/sys/ttycom.h` & `xnu/bsd/sys/filio.h`)
pub const TIOCMODG: u64 = 0x4004_7403;      // `_IOR('t', 3, int)` (get modem control state)
pub const TIOCMODS: u64 = 0x8004_7404;      // `_IOW('t', 4, int)` (set modem control state)
pub const TIOCEXCL: u64 = 0x2000_740D;      // `_IO('t', 13)` (set exclusive use of tty)
pub const TIOCNXCL: u64 = 0x2000_740E;      // `_IO('t', 14)` (reset exclusive use of tty)
pub const TIOCFLUSH: u64 = 0x8004_7410;     // `_IOW('t', 16, int)`
pub const TIOCGETA: u64 = 0x4048_7413;      // `_IOR('t', 19, struct termios)` (72B LP64)
pub const TIOCSETA: u64 = 0x8048_7414;      // `_IOW('t', 20, struct termios)`
pub const TIOCSETAW: u64 = 0x8048_7415;     // `_IOW('t', 21, struct termios)`
pub const TIOCSETAF: u64 = 0x8048_7416;     // `_IOW('t', 22, struct termios)`
pub const TIOCGETA_32: u64 = 0x402C_7413;   // `_IOR('t', 19, struct termios32)` (44B ILP32)
pub const TIOCSETA_32: u64 = 0x802C_7414;   // `_IOW('t', 20, struct termios32)`
pub const TIOCSETAW_32: u64 = 0x802C_7415;  // `_IOW('t', 21, struct termios32)`
pub const TIOCSETAF_32: u64 = 0x802C_7416;  // `_IOW('t', 22, struct termios32)`
pub const TIOCGETD: u64 = 0x4004_741A;      // `_IOR('t', 26, int)`
pub const TIOCSETD: u64 = 0x8004_741B;      // `_IOW('t', 27, int)`
pub const TIOCPTYUNLK: u64 = 0x2000_7452;   // `_IO('t', 82)` (`unlockpt`)
pub const TIOCPTYGNAME: u64 = 0x4080_7453;  // `_IOC(IOC_OUT, 't', 83, 128)` (`ptsname`)
pub const TIOCPTYGRANT: u64 = 0x2000_7454;  // `_IO('t', 84)` (`grantpt`)
pub const TIOCDRAIN: u64 = 0x2000_745E;     // `_IO('t', 94)` (`tcdrain`)
pub const TIOCSCTTY: u64 = 0x2000_7461;     // `_IO('t', 97)`
pub const TIOCGSID: u64 = 0x4004_7463;      // `_IOR('t', 99, int)` (`tcgetsid`)
pub const TIOCSTAT: u64 = 0x2000_7465;      // `_IO('t', 101)`
pub const TIOCSWINSZ: u64 = 0x8008_7467;    // `_IOW('t', 103, struct winsize)`
pub const TIOCGWINSZ: u64 = 0x4008_7468;    // `_IOR('t', 104, struct winsize)`
pub const TIOCMGET: u64 = 0x4004_746A;      // `_IOR('t', 106, int)` (get all modem bits)
pub const TIOCMBIC: u64 = 0x8004_746B;      // `_IOW('t', 107, int)` (bic modem bits)
pub const TIOCMBIS: u64 = 0x8004_746C;      // `_IOW('t', 108, int)` (bis modem bits)
pub const TIOCMSET: u64 = 0x8004_746D;      // `_IOW('t', 109, int)` (set all modem bits)
pub const TIOCSTART: u64 = 0x2000_746E;     // `_IO('t', 110)`
pub const TIOCSTOP: u64 = 0x2000_746F;      // `_IO('t', 111)`
pub const TIOCPKT: u64 = 0x8004_7470;       // `_IOW('t', 112, int)`
pub const TIOCNOTTY: u64 = 0x2000_7471;     // `_IO('t', 113)`
pub const TIOCOUTQ: u64 = 0x4004_7473;      // `_IOR('t', 115, int)`
pub const TIOCSPGRP: u64 = 0x8004_7476;     // `_IOW('t', 118, int)`
pub const TIOCGPGRP: u64 = 0x4004_7477;     // `_IOR('t', 119, int)`
pub const TIOCCBRK: u64 = 0x2000_747A;      // `_IO('t', 122)`
pub const TIOCSBRK: u64 = 0x2000_747B;      // `_IO('t', 123)`
pub const FIODTYPE: u64 = 0x4004_667A;      // `_IOR('f', 122, int)`

// Modem control line bits (`xnu/bsd/sys/ttycom.h`, octal)
pub const TIOCM_LE: u32 = 0o0001;           // line enable
pub const TIOCM_DTR: u32 = 0o0002;          // data terminal ready
pub const TIOCM_RTS: u32 = 0o0004;          // request to send
pub const TIOCM_ST: u32 = 0o0010;           // secondary transmit
pub const TIOCM_SR: u32 = 0o0020;           // secondary receive
pub const TIOCM_CTS: u32 = 0o0040;          // clear to send
pub const TIOCM_CAR: u32 = 0o0100;          // carrier detect
pub const TIOCM_CD: u32 = TIOCM_CAR;
pub const TIOCM_RNG: u32 = 0o0200;          // ring
pub const TIOCM_RI: u32 = TIOCM_RNG;
pub const TIOCM_DSR: u32 = 0o0400;          // data set ready
pub const TIOCM_DEFAULT_ACTIVE: u32 =
    TIOCM_DTR | TIOCM_RTS | TIOCM_CTS | TIOCM_CAR | TIOCM_DSR;

// Darwin `<sys/conf.h>` device type codes returned by `FIODTYPE`
pub const D_TAPE: i32 = 1;
pub const D_DISK: i32 = 2;
pub const D_TTY: i32 = 3;

// Darwin `c_cc` control-character indices (`NCCS = 20`, `xnu/bsd/sys/termios.h`)
pub const NCCS: usize = 20;
pub const VEOF: usize = 0;
pub const VEOL: usize = 1;
pub const VEOL2: usize = 2;
pub const VERASE: usize = 3;
pub const VWERASE: usize = 4;
pub const VKILL: usize = 5;
pub const VREPRINT: usize = 6;
pub const VINTR: usize = 8;
pub const VQUIT: usize = 9;
pub const VSUSP: usize = 10;
pub const VDSUSP: usize = 11;
pub const VSTART: usize = 12;
pub const VSTOP: usize = 13;
pub const VLNEXT: usize = 14;
pub const VDISCARD: usize = 15;
pub const VMIN: usize = 16;
pub const VTIME: usize = 17;
pub const VSTATUS: usize = 18;
pub const POSIX_VDISABLE: u8 = 0xFF;

// Darwin `c_iflag`, `c_oflag`, `c_cflag`, `c_lflag` bitmasks
pub const ICRNL: u64 = 0x0000_0100;
pub const IXON: u64 = 0x0000_0200;
pub const IXOFF: u64 = 0x0000_0400;
pub const IXANY: u64 = 0x0000_0800;
pub const IMAXBEL: u64 = 0x0000_2000;
pub const IUTF8: u64 = 0x0000_4000;

pub const OPOST: u64 = 0x0000_0001;
pub const ONLCR: u64 = 0x0000_0002;
pub const OXTABS: u64 = 0x0000_0004;

pub const CS8: u64 = 0x0000_0300;
pub const CREAD: u64 = 0x0000_0800;
pub const HUPCL: u64 = 0x0000_4000;

pub const ECHOKE: u64 = 0x0000_0001;
pub const ECHOE: u64 = 0x0000_0002;
pub const ECHOK: u64 = 0x0000_0004;
pub const ECHO: u64 = 0x0000_0008;
pub const ECHONL: u64 = 0x0000_0010;
pub const ECHOCTL: u64 = 0x0000_0040;
pub const ISIG: u64 = 0x0000_0080;
pub const ICANON: u64 = 0x0000_0100;
pub const IEXTEN: u64 = 0x0000_0400;

pub const NOFLSH: u64 = 0x8000_0000;
