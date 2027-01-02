//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) LP64 parity definitions for:
//! - `bsd/sys/ioccom.h` (`_IOC` / `_IO` / `_IOR` / `_IOW` / `_IOWR`)
//! - `bsd/sys/filio.h` (`FIO*`)
//! - `bsd/sys/sockio.h` + `bsd/sys/sockio_private.h` (`SIOC*`)
//! - `bsd/sys/ttycom.h` (`TIOC*`, `TIOCM_*`, `TIOCPKT_*`, line disciplines)
//! - `bsd/sys/select.h` + `bsd/sys/_types/_fd_def.h` (`FdSet1024` 128-byte wire codec)
//! - `bsd/sys/kern_memorystatus_freeze.h`, `bsd/sys/kern_memorystatus.h`, `osfmk/vm/vm_map_xnu.h`

#![forbid(unsafe_code)]

// 1. bsd/sys/ioccom.h — LP64 ioctl command encoding helpers

pub const IOCPARM_MASK: u32 = 0x1fff;
pub const IOCPARM_MAX: u32 = IOCPARM_MASK + 1;
pub const IOC_VOID: u32 = 0x2000_0000;
pub const IOC_OUT: u32 = 0x4000_0000;
pub const IOC_IN: u32 = 0x8000_0000;
pub const IOC_INOUT: u32 = IOC_IN | IOC_OUT;
pub const IOC_DIRMASK: u32 = 0xe000_0000;

#[inline] pub const fn ioc_encode(inout: u32, group: u8, num: u8, len: u32) -> u32 {
    inout | ((len & IOCPARM_MASK) << 16) | ((group as u32) << 8) | (num as u32)
}
#[inline] pub const fn ioc_io(group: u8, num: u8) -> u32 { ioc_encode(IOC_VOID, group, num, 0) }
#[inline] pub const fn ioc_ior(group: u8, num: u8, len: u32) -> u32 { ioc_encode(IOC_OUT, group, num, len) }
#[inline] pub const fn ioc_iow(group: u8, num: u8, len: u32) -> u32 { ioc_encode(IOC_IN, group, num, len) }
#[inline] pub const fn ioc_iowr(group: u8, num: u8, len: u32) -> u32 { ioc_encode(IOC_INOUT, group, num, len) }
#[inline] pub const fn ioc_parm_len(cmd: u32) -> u32 { (cmd >> 16) & IOCPARM_MASK }
#[inline] pub const fn ioc_base_cmd(cmd: u32) -> u32 { cmd & !(IOCPARM_MASK << 16) }
#[inline] pub const fn ioc_group(cmd: u32) -> u8 { ((cmd >> 8) & 0xff) as u8 }
#[inline] pub const fn ioc_dir(cmd: u32) -> u32 { cmd & IOC_DIRMASK }

// 2. LP64 Darwin ABI struct sizes referenced by ioctl encodings

pub const SIZEOF_CHAR: u32 = 1;
pub const SIZEOF_INT: u32 = 4;
pub const SIZEOF_WINSIZE: u32 = 8;
/// `struct ifconf` in `bsd/net/if.h` uses `#pragma pack(4)`: int (4) + ptr (8) = 12.
pub const SIZEOF_IFCONF: u32 = 12;
pub const SIZEOF_TIMEVAL_LP64: u32 = 16;
pub const SIZEOF_IF_CLONEREQ: u32 = 16;
pub const SIZEOF_RSLVMULTI_REQ: u32 = 16;
/// `struct ifreq` in `bsd/net/if.h`: ifr_name[16] + 16-byte union = 32.
pub const SIZEOF_IFREQ: u32 = 32;
/// `struct ifdrv` in `bsd/net/if.h` uses `#pragma pack(4)`: 16 + 8 + 8 + 8 = 40.
pub const SIZEOF_IFDRV: u32 = 40;
/// `struct ifmediareq` in `bsd/net/if.h` uses `#pragma pack(4)`: 16 + 5*4 + 8 = 44.
pub const SIZEOF_IFMEDIAREQ: u32 = 44;
pub const SIZEOF_IFALIASREQ: u32 = 64;
/// `struct termios` (LP64) in `bsd/sys/termios.h`: 4*8 + 20 + 4(pad) + 2*8 = 72.
pub const SIZEOF_TERMIOS_LP64: u32 = 72;
/// `struct ifstat` in `bsd/net/if.h`: ifr_name[16] + ascii[801] = 817.
pub const SIZEOF_IFSTAT: u32 = 817;
pub const SIZEOF_PTYGNAME: u32 = 128;

// 3. bsd/sys/filio.h — Generic file-descriptor ioctls

pub const FIOCLEX: u32 = ioc_io(b'f', 1);
pub const FIONCLEX: u32 = ioc_io(b'f', 2);
pub const FIONREAD: u32 = ioc_ior(b'f', 127, SIZEOF_INT);
pub const FIONBIO: u32 = ioc_iow(b'f', 126, SIZEOF_INT);
pub const FIOASYNC: u32 = ioc_iow(b'f', 125, SIZEOF_INT);
pub const FIOSETOWN: u32 = ioc_iow(b'f', 124, SIZEOF_INT);
pub const FIOGETOWN: u32 = ioc_ior(b'f', 123, SIZEOF_INT);
pub const FIODTYPE: u32 = ioc_ior(b'f', 122, SIZEOF_INT);
// KERNEL_PRIVATE
pub const FIODEVICELOCKED: u32 = ioc_io(b'f', 121);
pub const FIOPINSWAP: u32 = ioc_io(b'f', 120);
pub const FIODEVICEEPSTATE: u32 = ioc_ior(b'f', 119, SIZEOF_INT);
pub const FIODEVICECXSTATE: u32 = ioc_io(b'f', 118);

// 4. bsd/sys/sockio.h (+ bsd/sys/sockio_private.h) — Socket & interface ioctls

pub const SIOCSHIWAT: u32 = ioc_iow(b's', 0, SIZEOF_INT);
pub const SIOCGHIWAT: u32 = ioc_ior(b's', 1, SIZEOF_INT);
pub const SIOCSLOWAT: u32 = ioc_iow(b's', 2, SIZEOF_INT);
pub const SIOCGLOWAT: u32 = ioc_ior(b's', 3, SIZEOF_INT);
pub const SIOCATMARK: u32 = ioc_ior(b's', 7, SIZEOF_INT);
pub const SIOCSPGRP: u32 = ioc_iow(b's', 8, SIZEOF_INT);
pub const SIOCGPGRP: u32 = ioc_ior(b's', 9, SIZEOF_INT);

pub const SIOCSIFADDR: u32 = ioc_iow(b'i', 12, SIZEOF_IFREQ);
pub const SIOCSIFDSTADDR: u32 = ioc_iow(b'i', 14, SIZEOF_IFREQ);
pub const SIOCSIFFLAGS: u32 = ioc_iow(b'i', 16, SIZEOF_IFREQ);
pub const SIOCGIFFLAGS: u32 = ioc_iowr(b'i', 17, SIZEOF_IFREQ);
pub const SIOCSIFBRDADDR: u32 = ioc_iow(b'i', 19, SIZEOF_IFREQ);
pub const SIOCSIFNETMASK: u32 = ioc_iow(b'i', 22, SIZEOF_IFREQ);
pub const SIOCGIFMETRIC: u32 = ioc_iowr(b'i', 23, SIZEOF_IFREQ);
pub const SIOCSIFMETRIC: u32 = ioc_iow(b'i', 24, SIZEOF_IFREQ);
pub const SIOCDIFADDR: u32 = ioc_iow(b'i', 25, SIZEOF_IFREQ);
pub const SIOCAIFADDR: u32 = ioc_iow(b'i', 26, SIZEOF_IFALIASREQ);

pub const SIOCGIFADDR: u32 = ioc_iowr(b'i', 33, SIZEOF_IFREQ);
pub const SIOCGIFDSTADDR: u32 = ioc_iowr(b'i', 34, SIZEOF_IFREQ);
pub const SIOCGIFBRDADDR: u32 = ioc_iowr(b'i', 35, SIZEOF_IFREQ);
pub const SIOCGIFCONF: u32 = ioc_iowr(b'i', 36, SIZEOF_IFCONF);
pub const SIOCGIFNETMASK: u32 = ioc_iowr(b'i', 37, SIZEOF_IFREQ);
pub const SIOCAUTOADDR: u32 = ioc_iowr(b'i', 38, SIZEOF_IFREQ);
pub const SIOCAUTONETMASK: u32 = ioc_iow(b'i', 39, SIZEOF_IFREQ);
pub const SIOCARPIPLL: u32 = ioc_iowr(b'i', 40, SIZEOF_IFREQ);

pub const SIOCADDMULTI: u32 = ioc_iow(b'i', 49, SIZEOF_IFREQ);
pub const SIOCDELMULTI: u32 = ioc_iow(b'i', 50, SIZEOF_IFREQ);
pub const SIOCGIFMTU: u32 = ioc_iowr(b'i', 51, SIZEOF_IFREQ);
pub const SIOCSIFMTU: u32 = ioc_iow(b'i', 52, SIZEOF_IFREQ);
pub const SIOCGIFPHYS: u32 = ioc_iowr(b'i', 53, SIZEOF_IFREQ);
pub const SIOCSIFPHYS: u32 = ioc_iow(b'i', 54, SIZEOF_IFREQ);
pub const SIOCSIFMEDIA: u32 = ioc_iowr(b'i', 55, SIZEOF_IFREQ);
pub const SIOCGIFMEDIA: u32 = ioc_iowr(b'i', 56, SIZEOF_IFMEDIAREQ);
pub const SIOCSIFGENERIC: u32 = ioc_iow(b'i', 57, SIZEOF_IFREQ);
pub const SIOCGIFGENERIC: u32 = ioc_iowr(b'i', 58, SIZEOF_IFREQ);
pub const SIOCRSLVMULTI: u32 = ioc_iowr(b'i', 59, SIZEOF_RSLVMULTI_REQ);

pub const SIOCSIFLLADDR: u32 = ioc_iow(b'i', 60, SIZEOF_IFREQ);
pub const SIOCGIFSTATUS: u32 = ioc_iowr(b'i', 61, SIZEOF_IFSTAT);
pub const SIOCSIFPHYADDR: u32 = ioc_iow(b'i', 62, SIZEOF_IFALIASREQ);
pub const SIOCGIFPSRCADDR: u32 = ioc_iowr(b'i', 63, SIZEOF_IFREQ);
pub const SIOCGIFPDSTADDR: u32 = ioc_iowr(b'i', 64, SIZEOF_IFREQ);
pub const SIOCDIFPHYADDR: u32 = ioc_iow(b'i', 65, SIZEOF_IFREQ);

pub const SIOCGIFDEVMTU: u32 = ioc_iowr(b'i', 68, SIZEOF_IFREQ);
pub const SIOCSIFALTMTU: u32 = ioc_iow(b'i', 69, SIZEOF_IFREQ);
pub const SIOCSIFBOND: u32 = ioc_iow(b'i', 70, SIZEOF_IFREQ);
pub const SIOCGIFBOND: u32 = ioc_iowr(b'i', 71, SIZEOF_IFREQ);
/// Note: shares command number 72 with `SIOCGIFXMEDIA`; distinguished by `SIZEOF_IFREQ` (32) vs `SIZEOF_IFMEDIAREQ` (44).
pub const SIOCGIFALTMTU: u32 = ioc_iowr(b'i', 72, SIZEOF_IFREQ);
pub const SIOCGIFXMEDIA: u32 = ioc_iowr(b'i', 72, SIZEOF_IFMEDIAREQ);

pub const SIOCSIFCAP: u32 = ioc_iow(b'i', 90, SIZEOF_IFREQ);
pub const SIOCGIFCAP: u32 = ioc_iowr(b'i', 91, SIZEOF_IFREQ);
pub const SIOCSIFMANAGEMENT: u32 = ioc_iowr(b'i', 92, SIZEOF_IFREQ);

pub const SIOCIFCREATE: u32 = ioc_iowr(b'i', 120, SIZEOF_IFREQ);
pub const SIOCIFDESTROY: u32 = ioc_iow(b'i', 121, SIZEOF_IFREQ);
pub const SIOCIFCREATE2: u32 = ioc_iowr(b'i', 122, SIZEOF_IFREQ);
/// Note: shares command number 123 with `SIOCGDRVSPEC`; distinguished by `IOC_IN` vs `IOC_INOUT`.
pub const SIOCSDRVSPEC: u32 = ioc_iow(b'i', 123, SIZEOF_IFDRV);
pub const SIOCGDRVSPEC: u32 = ioc_iowr(b'i', 123, SIZEOF_IFDRV);

pub const SIOCGIFASYNCMAP: u32 = ioc_iowr(b'i', 124, SIZEOF_IFREQ);
pub const SIOCSIFASYNCMAP: u32 = ioc_iow(b'i', 125, SIZEOF_IFREQ);
pub const SIOCSIFVLAN: u32 = ioc_iow(b'i', 126, SIZEOF_IFREQ);
pub const SIOCGIFVLAN: u32 = ioc_iowr(b'i', 127, SIZEOF_IFREQ);
pub const SIOCSETVLAN: u32 = SIOCSIFVLAN;
pub const SIOCGETVLAN: u32 = SIOCGIFVLAN;
pub const SIOCIFGCLONERS: u32 = ioc_iowr(b'i', 129, SIZEOF_IF_CLONEREQ);
pub const SIOCGIFMAC: u32 = ioc_iowr(b'i', 130, SIZEOF_IFREQ);
pub const SIOCSIFMAC: u32 = ioc_iow(b'i', 131, SIZEOF_IFREQ);
pub const SIOCSIFKPI: u32 = ioc_iow(b'i', 134, SIZEOF_IFREQ);
pub const SIOCGIFKPI: u32 = ioc_iowr(b'i', 135, SIZEOF_IFREQ);
pub const SIOCGIFWAKEFLAGS: u32 = ioc_iowr(b'i', 136, SIZEOF_IFREQ);
// bsd/sys/sockio_private.h
pub const SIOCSETROUTERMODE: u32 = ioc_iowr(b'i', 141, SIZEOF_IFREQ);
pub const SIOCGIFEFLAGS: u32 = ioc_iowr(b'i', 142, SIZEOF_IFREQ);
pub const SIOCGIFFUNCTIONALTYPE: u32 = ioc_iowr(b'i', 173, SIZEOF_IFREQ);
pub const SIOCSIF6LOWPAN: u32 = ioc_iow(b'i', 196, SIZEOF_IFREQ);
pub const SIOCGIF6LOWPAN: u32 = ioc_iowr(b'i', 197, SIZEOF_IFREQ);
pub const SIOCGIFDIRECTLINK: u32 = ioc_iowr(b'i', 222, SIZEOF_IFREQ);

// 5. bsd/sys/ttycom.h — TTY ioctls, modem bits, packet mode & line disciplines

pub const TTYDISC: i32 = 0;
pub const TABLDISC: i32 = 3;
pub const SLIPDISC: i32 = 4;
pub const PPPDISC: i32 = 5;

pub const TIOCM_LE: i32 = 0o001;
pub const TIOCM_DTR: i32 = 0o002;
pub const TIOCM_RTS: i32 = 0o004;
pub const TIOCM_ST: i32 = 0o010;
pub const TIOCM_SR: i32 = 0o020;
pub const TIOCM_CTS: i32 = 0o040;
pub const TIOCM_CAR: i32 = 0o100;
pub const TIOCM_CD: i32 = TIOCM_CAR;
pub const TIOCM_RNG: i32 = 0o200;
pub const TIOCM_RI: i32 = TIOCM_RNG;
pub const TIOCM_DSR: i32 = 0o400;

pub const TIOCPKT_DATA: i32 = 0x00;
pub const TIOCPKT_FLUSHREAD: i32 = 0x01;
pub const TIOCPKT_FLUSHWRITE: i32 = 0x02;
pub const TIOCPKT_STOP: i32 = 0x04;
pub const TIOCPKT_START: i32 = 0x08;
pub const TIOCPKT_NOSTOP: i32 = 0x10;
pub const TIOCPKT_DOSTOP: i32 = 0x20;
pub const TIOCPKT_IOCTL: i32 = 0x40;

pub const TIOCMODG: u32 = ioc_ior(b't', 3, SIZEOF_INT);
pub const TIOCMODS: u32 = ioc_iow(b't', 4, SIZEOF_INT);
pub const TIOCEXCL: u32 = ioc_io(b't', 13);
pub const TIOCNXCL: u32 = ioc_io(b't', 14);
pub const TIOCFLUSH: u32 = ioc_iow(b't', 16, SIZEOF_INT);
pub const TIOCGETA: u32 = ioc_ior(b't', 19, SIZEOF_TERMIOS_LP64);
pub const TIOCSETA: u32 = ioc_iow(b't', 20, SIZEOF_TERMIOS_LP64);
pub const TIOCSETAW: u32 = ioc_iow(b't', 21, SIZEOF_TERMIOS_LP64);
pub const TIOCSETAF: u32 = ioc_iow(b't', 22, SIZEOF_TERMIOS_LP64);
pub const TIOCGETD: u32 = ioc_ior(b't', 26, SIZEOF_INT);
pub const TIOCSETD: u32 = ioc_iow(b't', 27, SIZEOF_INT);
pub const TIOCIXON: u32 = ioc_io(b't', 129);
pub const TIOCIXOFF: u32 = ioc_io(b't', 128);
pub const TIOCSBRK: u32 = ioc_io(b't', 123);
pub const TIOCCBRK: u32 = ioc_io(b't', 122);
pub const TIOCSDTR: u32 = ioc_io(b't', 121);
pub const TIOCCDTR: u32 = ioc_io(b't', 120);
pub const TIOCGPGRP: u32 = ioc_ior(b't', 119, SIZEOF_INT);
pub const TIOCSPGRP: u32 = ioc_iow(b't', 118, SIZEOF_INT);
pub const TIOCOUTQ: u32 = ioc_ior(b't', 115, SIZEOF_INT);
pub const TIOCSTI: u32 = ioc_iow(b't', 114, SIZEOF_CHAR);
pub const TIOCNOTTY: u32 = ioc_io(b't', 113);
pub const TIOCPKT: u32 = ioc_iow(b't', 112, SIZEOF_INT);
pub const TIOCSTOP: u32 = ioc_io(b't', 111);
pub const TIOCSTART: u32 = ioc_io(b't', 110);
pub const TIOCMSET: u32 = ioc_iow(b't', 109, SIZEOF_INT);
pub const TIOCMBIS: u32 = ioc_iow(b't', 108, SIZEOF_INT);
pub const TIOCMBIC: u32 = ioc_iow(b't', 107, SIZEOF_INT);
pub const TIOCMGET: u32 = ioc_ior(b't', 106, SIZEOF_INT);
pub const TIOCGWINSZ: u32 = ioc_ior(b't', 104, SIZEOF_WINSIZE);
pub const TIOCSWINSZ: u32 = ioc_iow(b't', 103, SIZEOF_WINSIZE);
pub const TIOCUCNTL: u32 = ioc_iow(b't', 102, SIZEOF_INT);
pub const TIOCSTAT: u32 = ioc_io(b't', 101);
pub const TIOCSCONS: u32 = ioc_io(b't', 99);
pub const TIOCCONS: u32 = ioc_iow(b't', 98, SIZEOF_INT);
pub const TIOCSCTTY: u32 = ioc_io(b't', 97);
pub const TIOCEXT: u32 = ioc_iow(b't', 96, SIZEOF_INT);
pub const TIOCSIG: u32 = ioc_io(b't', 95);
pub const TIOCDRAIN: u32 = ioc_io(b't', 94);
pub const TIOCMSDTRWAIT: u32 = ioc_iow(b't', 91, SIZEOF_INT);
pub const TIOCMGDTRWAIT: u32 = ioc_ior(b't', 90, SIZEOF_INT);
pub const TIOCTIMESTAMP: u32 = ioc_ior(b't', 89, SIZEOF_TIMEVAL_LP64);
pub const TIOCDCDTIMESTAMP: u32 = ioc_ior(b't', 88, SIZEOF_TIMEVAL_LP64);
pub const TIOCSDRAINWAIT: u32 = ioc_iow(b't', 87, SIZEOF_INT);
pub const TIOCGDRAINWAIT: u32 = ioc_ior(b't', 86, SIZEOF_INT);
pub const TIOCDSIMICROCODE: u32 = ioc_io(b't', 85);
pub const TIOCPTYGRANT: u32 = ioc_io(b't', 84);
pub const TIOCPTYGNAME: u32 = ioc_encode(IOC_OUT, b't', 83, SIZEOF_PTYGNAME);
pub const TIOCPTYUNLK: u32 = ioc_io(b't', 82);

// 6. bsd/sys/select.h + bsd/sys/_types/_fd_def.h — 128-byte Darwin fd_set

pub const FD_SETSIZE: usize = 1024;
pub const DARWIN_NBBY: usize = 8;
pub const NFDBITS: usize = core::mem::size_of::<i32>() * DARWIN_NBBY;
pub const FD_SET_WORDS: usize = FD_SETSIZE / NFDBITS;
pub const FD_SET_BYTES: usize = FD_SET_WORDS * core::mem::size_of::<i32>();

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdSet1024 {
    pub fds_bits: [i32; FD_SET_WORDS],
}

impl Default for FdSet1024 {
    fn default() -> Self {
        Self::zero()
    }
}

impl FdSet1024 {
    #[inline]
    pub const fn zero() -> Self {
        Self {
            fds_bits: [0i32; FD_SET_WORDS],
        }
    }

    #[inline]
    pub fn fd_zero(&mut self) {
        self.fds_bits = [0i32; FD_SET_WORDS];
    }

    #[inline]
    pub fn fd_set(&mut self, fd: i32) -> bool {
        if fd < 0 || (fd as usize) >= FD_SETSIZE {
            return false;
        }
        let idx = (fd as usize) / NFDBITS;
        let bit = (fd as usize) % NFDBITS;
        self.fds_bits[idx] |= 1i32 << bit;
        true
    }

    #[inline]
    pub fn fd_clr(&mut self, fd: i32) -> bool {
        if fd < 0 || (fd as usize) >= FD_SETSIZE {
            return false;
        }
        let idx = (fd as usize) / NFDBITS;
        let bit = (fd as usize) % NFDBITS;
        self.fds_bits[idx] &= !(1i32 << bit);
        true
    }

    #[inline]
    pub fn fd_isset(&self, fd: i32) -> bool {
        if fd < 0 || (fd as usize) >= FD_SETSIZE {
            return false;
        }
        let idx = (fd as usize) / NFDBITS;
        let bit = (fd as usize) % NFDBITS;
        (self.fds_bits[idx] & (1i32 << bit)) != 0
    }

    #[inline]
    pub fn count_set_below(&self, nfds: i32) -> usize {
        if nfds <= 0 {
            return 0;
        }
        let limit = (nfds as usize).min(FD_SETSIZE);
        let full_words = limit / NFDBITS;
        let rem_bits = limit % NFDBITS;
        let mut count = 0usize;
        for i in 0..full_words {
            count += (self.fds_bits[i] as u32).count_ones() as usize;
        }
        if rem_bits > 0 {
            let mask = (1u32 << rem_bits) - 1;
            count += ((self.fds_bits[full_words] as u32) & mask).count_ones() as usize;
        }
        count
    }

    pub fn to_le_bytes(&self) -> [u8; FD_SET_BYTES] {
        let mut out = [0u8; FD_SET_BYTES];
        for (i, word) in self.fds_bits.iter().enumerate() {
            let b = word.to_le_bytes();
            let off = i * 4;
            out[off..off + 4].copy_from_slice(&b);
        }
        out
    }

    pub fn from_le_bytes(bytes: &[u8; FD_SET_BYTES]) -> Self {
        let mut fds_bits = [0i32; FD_SET_WORDS];
        for (i, slot) in fds_bits.iter_mut().enumerate() {
            let o = i * 4;
            *slot = i32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        }
        Self { fds_bits }
    }
}

// 7. bsd/sys/kern_memorystatus_freeze.h & kern_memorystatus.h (Freeze/Demote)

pub const FREEZE_PROCESSES_MAX_DEFAULT: u32 = 20;
pub const FREEZE_PROCESSES_MAX_SWAP_ENABLED_DEFAULT: u32 = 36;
pub const FREEZE_SUSPENDED_THRESHOLD_DEFAULT: u32 = 4;
pub const FREEZE_DAILY_MB_MAX_DEFAULT: u32 = 2048;
pub const FREEZE_DEGRADATION_BUDGET_THRESHOLD: u32 = 25;
pub const MAX_FROZEN_SHARED_MB_PERCENT: u32 = 10;
pub const MAX_FROZEN_SHARED_MB_PER_PROCESS_PERCENT: u32 = 25;
pub const MAX_FROZEN_PROCESS_DEMOTIONS_DEFAULT: u32 = 2;
pub const MAX_FROZEN_PROCESS_DEMOTIONS_SWAP_ENABLED_DEFAULT: u32 = 4;
pub const MIN_THAW_DEMOTION_THRESHOLD_DEFAULT: u32 = 5;
pub const MIN_THAW_REFREEZE_THRESHOLD_DEFAULT: u32 = 3;
pub const FREEZE_USE_ELEVATED_INACTIVE_BAND: u32 = 1;

pub const FREEZER_CONTROL_GET_STATUS: i32 = 1;
pub const FREEZER_CONTROL_GET_PROCS: i32 = 2;
pub const FREEZER_CONTROL_GET_PROCS_MAX_COUNT: u32 = FREEZE_PROCESSES_MAX_DEFAULT * 2;
pub const FREEZER_CONTROL_SET_DASD_TRIAL_IDENTIFIERS: i32 = 3;
pub const FREEZER_CONTROL_RESET_STATE: i32 = 4;

// `memorystatus_freeze_skip_reason_t` from `bsd/sys/kern_memorystatus.h`
pub const FREEZE_SKIP_REASON_NONE: u32 = 0;
pub const FREEZE_SKIP_REASON_EXCESS_SHARED_MEMORY: u32 = 1;
pub const FREEZE_SKIP_REASON_LOW_PRIVATE_SHARED_RATIO: u32 = 2;
pub const FREEZE_SKIP_REASON_NO_COMPRESSOR_SPACE: u32 = 3;
pub const FREEZE_SKIP_REASON_NO_SWAP_SPACE: u32 = 4;
pub const FREEZE_SKIP_REASON_BELOW_MIN_PAGES: u32 = 5;
pub const FREEZE_SKIP_REASON_LOW_PROB_OF_USE: u32 = 6;
pub const FREEZE_SKIP_REASON_OTHER: u32 = 7;
pub const FREEZE_SKIP_REASON_OUT_OF_BUDGET: u32 = 8;
pub const FREEZE_SKIP_REASON_OUT_OF_SLOTS: u32 = 9;
pub const FREEZE_SKIP_REASON_DISABLED: u32 = 10;
pub const FREEZE_SKIP_REASON_ELEVATED: u32 = 11;
pub const FREEZE_SKIP_REASON_MAX: u32 = 12;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezeSkipReason {
    None = FREEZE_SKIP_REASON_NONE,
    ExcessSharedMemory = FREEZE_SKIP_REASON_EXCESS_SHARED_MEMORY,
    LowPrivateSharedRatio = FREEZE_SKIP_REASON_LOW_PRIVATE_SHARED_RATIO,
    NoCompressorSpace = FREEZE_SKIP_REASON_NO_COMPRESSOR_SPACE,
    NoSwapSpace = FREEZE_SKIP_REASON_NO_SWAP_SPACE,
    BelowMinPages = FREEZE_SKIP_REASON_BELOW_MIN_PAGES,
    LowProbOfUse = FREEZE_SKIP_REASON_LOW_PROB_OF_USE,
    Other = FREEZE_SKIP_REASON_OTHER,
    OutOfBudget = FREEZE_SKIP_REASON_OUT_OF_BUDGET,
    OutOfSlots = FREEZE_SKIP_REASON_OUT_OF_SLOTS,
    Disabled = FREEZE_SKIP_REASON_DISABLED,
    Elevated = FREEZE_SKIP_REASON_ELEVATED,
}

impl FreezeSkipReason {
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            FREEZE_SKIP_REASON_NONE => Some(Self::None),
            FREEZE_SKIP_REASON_EXCESS_SHARED_MEMORY => Some(Self::ExcessSharedMemory),
            FREEZE_SKIP_REASON_LOW_PRIVATE_SHARED_RATIO => Some(Self::LowPrivateSharedRatio),
            FREEZE_SKIP_REASON_NO_COMPRESSOR_SPACE => Some(Self::NoCompressorSpace),
            FREEZE_SKIP_REASON_NO_SWAP_SPACE => Some(Self::NoSwapSpace),
            FREEZE_SKIP_REASON_BELOW_MIN_PAGES => Some(Self::BelowMinPages),
            FREEZE_SKIP_REASON_LOW_PROB_OF_USE => Some(Self::LowProbOfUse),
            FREEZE_SKIP_REASON_OTHER => Some(Self::Other),
            FREEZE_SKIP_REASON_OUT_OF_BUDGET => Some(Self::OutOfBudget),
            FREEZE_SKIP_REASON_OUT_OF_SLOTS => Some(Self::OutOfSlots),
            FREEZE_SKIP_REASON_DISABLED => Some(Self::Disabled),
            FREEZE_SKIP_REASON_ELEVATED => Some(Self::Elevated),
            _ => None,
        }
    }
}

// `freezer_error_code_t` from `osfmk/vm/vm_map_xnu.h`
pub const FREEZER_ERROR_GENERIC: i32 = -1;
pub const FREEZER_ERROR_EXCESS_SHARED_MEMORY: i32 = -2;
pub const FREEZER_ERROR_LOW_PRIVATE_SHARED_RATIO: i32 = -3;
pub const FREEZER_ERROR_NO_COMPRESSOR_SPACE: i32 = -4;
pub const FREEZER_ERROR_NO_SWAP_SPACE: i32 = -5;
pub const FREEZER_ERROR_NO_SLOTS: i32 = -6;

#[inline]
pub const fn freezer_error_to_skip_reason(err: i32) -> FreezeSkipReason {
    match err {
        FREEZER_ERROR_EXCESS_SHARED_MEMORY => FreezeSkipReason::ExcessSharedMemory,
        FREEZER_ERROR_LOW_PRIVATE_SHARED_RATIO => FreezeSkipReason::LowPrivateSharedRatio,
        FREEZER_ERROR_NO_COMPRESSOR_SPACE => FreezeSkipReason::NoCompressorSpace,
        FREEZER_ERROR_NO_SWAP_SPACE => FreezeSkipReason::NoSwapSpace,
        FREEZER_ERROR_NO_SLOTS => FreezeSkipReason::OutOfSlots,
        _ => FreezeSkipReason::Other,
    }
}
