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

// Darwin `c_iflag` — software input processing (`xnu/bsd/sys/termios.h`)
pub const IGNBRK: u64 = 0x0000_0001;
pub const BRKINT: u64 = 0x0000_0002;
pub const IGNPAR: u64 = 0x0000_0004;
pub const PARMRK: u64 = 0x0000_0008;
pub const INPCK: u64 = 0x0000_0010;
pub const ISTRIP: u64 = 0x0000_0020;
pub const INLCR: u64 = 0x0000_0040;
pub const IGNCR: u64 = 0x0000_0080;
pub const ICRNL: u64 = 0x0000_0100;
pub const IXON: u64 = 0x0000_0200;
pub const IXOFF: u64 = 0x0000_0400;
pub const IXANY: u64 = 0x0000_0800;
pub const IMAXBEL: u64 = 0x0000_2000;
pub const IUTF8: u64 = 0x0000_4000;

// Darwin `c_oflag` — software output processing (`xnu/bsd/sys/termios.h`)
pub const OPOST: u64 = 0x0000_0001;
pub const ONLCR: u64 = 0x0000_0002;
pub const OXTABS: u64 = 0x0000_0004;
pub const ONOEOT: u64 = 0x0000_0008;
pub const OCRNL: u64 = 0x0000_0010;
pub const ONOCR: u64 = 0x0000_0020;
pub const ONLRET: u64 = 0x0000_0040;
pub const OFILL: u64 = 0x0000_0080;
pub const NLDLY: u64 = 0x0000_0300;
pub const TABDLY: u64 = 0x0000_0C04;
pub const CRDLY: u64 = 0x0000_3000;
pub const FFDLY: u64 = 0x0000_4000;
pub const BSDLY: u64 = 0x0000_8000;
pub const VTDLY: u64 = 0x0001_0000;
pub const OFDEL: u64 = 0x0002_0000;
pub const NL0: u64 = 0x0000_0000;
pub const NL1: u64 = 0x0000_0100;
pub const NL2: u64 = 0x0000_0200;
pub const NL3: u64 = 0x0000_0300;
pub const TAB0: u64 = 0x0000_0000;
pub const TAB1: u64 = 0x0000_0400;
pub const TAB2: u64 = 0x0000_0800;
pub const TAB3: u64 = 0x0000_0004;
pub const CR0: u64 = 0x0000_0000;
pub const CR1: u64 = 0x0000_1000;
pub const CR2: u64 = 0x0000_2000;
pub const CR3: u64 = 0x0000_3000;
pub const FF0: u64 = 0x0000_0000;
pub const FF1: u64 = 0x0000_4000;
pub const BS0: u64 = 0x0000_0000;
pub const BS1: u64 = 0x0000_8000;
pub const VT0: u64 = 0x0000_0000;
pub const VT1: u64 = 0x0001_0000;

// Darwin `c_cflag` — hardware control of terminal (`xnu/bsd/sys/termios.h`)
pub const CIGNORE: u64 = 0x0000_0001;
pub const CSIZE: u64 = 0x0000_0300;
pub const CS5: u64 = 0x0000_0000;
pub const CS6: u64 = 0x0000_0100;
pub const CS7: u64 = 0x0000_0200;
pub const CS8: u64 = 0x0000_0300;
pub const CSTOPB: u64 = 0x0000_0400;
pub const CREAD: u64 = 0x0000_0800;
pub const PARENB: u64 = 0x0000_1000;
pub const PARODD: u64 = 0x0000_2000;
pub const HUPCL: u64 = 0x0000_4000;
pub const CLOCAL: u64 = 0x0000_8000;
pub const CCTS_OFLOW: u64 = 0x0001_0000;
pub const CRTS_IFLOW: u64 = 0x0002_0000;
pub const CRTSCTS: u64 = CCTS_OFLOW | CRTS_IFLOW;
pub const CDTR_IFLOW: u64 = 0x0004_0000;
pub const CDSR_OFLOW: u64 = 0x0008_0000;
pub const CCAR_OFLOW: u64 = 0x0010_0000;
pub const MDMBUF: u64 = 0x0010_0000;

// Darwin `c_lflag` — local flags (`xnu/bsd/sys/termios.h`)
pub const ECHOKE: u64 = 0x0000_0001;
pub const ECHOE: u64 = 0x0000_0002;
pub const ECHOK: u64 = 0x0000_0004;
pub const ECHO: u64 = 0x0000_0008;
pub const ECHONL: u64 = 0x0000_0010;
pub const ECHOPRT: u64 = 0x0000_0020;
pub const ECHOCTL: u64 = 0x0000_0040;
pub const ISIG: u64 = 0x0000_0080;
pub const ICANON: u64 = 0x0000_0100;
pub const ALTWERASE: u64 = 0x0000_0200;
pub const IEXTEN: u64 = 0x0000_0400;
pub const EXTPROC: u64 = 0x0000_0800;
pub const TOSTOP: u64 = 0x0040_0000;
pub const FLUSHO: u64 = 0x0080_0000;
pub const NOKERNINFO: u64 = 0x0200_0000;
pub const PENDIN: u64 = 0x2000_0000;
pub const NOFLSH: u64 = 0x8000_0000;

// Commands passed to `tcsetattr()` (`xnu/bsd/sys/termios.h`)
pub const TCSANOW: i32 = 0;
pub const TCSADRAIN: i32 = 1;
pub const TCSAFLUSH: i32 = 2;
pub const TCSASOFT: i32 = 0x10;

// `tcflush()` & `tcflow()` selectors (`xnu/bsd/sys/termios.h`)
pub const TCIFLUSH: i32 = 1;
pub const TCOFLUSH: i32 = 2;
pub const TCIOFLUSH: i32 = 3;
pub const TCOOFF: i32 = 1;
pub const TCOON: i32 = 2;
pub const TCIOFF: i32 = 3;
pub const TCION: i32 = 4;

// Standard baud speeds (`xnu/bsd/sys/termios.h`)
pub const B0: u64 = 0;
pub const B50: u64 = 50;
pub const B75: u64 = 75;
pub const B110: u64 = 110;
pub const B134: u64 = 134;
pub const B150: u64 = 150;
pub const B200: u64 = 200;
pub const B300: u64 = 300;
pub const B600: u64 = 600;
pub const B1200: u64 = 1200;
pub const B1800: u64 = 1800;
pub const B2400: u64 = 2400;
pub const B4800: u64 = 4800;
pub const B9600: u64 = 9600;
pub const B19200: u64 = 19200;
pub const B38400: u64 = 38400;
pub const B7200: u64 = 7200;
pub const B14400: u64 = 14400;
pub const B28800: u64 = 28800;
pub const B57600: u64 = 57600;
pub const B76800: u64 = 76800;
pub const B115200: u64 = 115200;
pub const B230400: u64 = 230400;
pub const EXTA: u64 = 19200;
pub const EXTB: u64 = 38400;
