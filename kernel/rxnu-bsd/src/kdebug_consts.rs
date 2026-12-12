//! Darwin `kdebug` Kernel Trace & Signpost Constants (`xnu/bsd/sys/kdebug.h`,
//! `xnu/bsd/sys/kdebug_private.h`, `xnu/bsd/sys/sysctl.h`).

/// `CTL_KERN` (`1`) `KERN_KDEBUG` (`24`) (`xnu/bsd/sys/sysctl.h`).
pub const KERN_KDEBUG: i32 = 24;

/// `KERN_KDEBUG` sub-operations (`xnu/bsd/sys/sysctl.h`).
pub const KERN_KDEFLAGS: i32 = 1;
pub const KERN_KDDFLAGS: i32 = 2;
pub const KERN_KDENABLE: i32 = 3;
pub const KERN_KDSETBUF: i32 = 4;
pub const KERN_KDGETBUF: i32 = 5;
pub const KERN_KDSETUP: i32 = 6;
pub const KERN_KDREMOVE: i32 = 7;
pub const KERN_KDSETREG: i32 = 8;
pub const KERN_KDGETREG: i32 = 9;
pub const KERN_KDREADTR: i32 = 10;
pub const KERN_KDPIDTR: i32 = 11;
pub const KERN_KDTHRMAP: i32 = 12;
pub const KERN_KDPIDEX: i32 = 14;
pub const KERN_KDWRITETR: i32 = 17;
pub const KERN_KDWRITEMAP: i32 = 18;
pub const KERN_KDREADCURTHRMAP: i32 = 21;
pub const KERN_KDSET_TYPEFILTER: i32 = 22;
pub const KERN_KDBUFWAIT: i32 = 23;
pub const KERN_KDCPUMAP: i32 = 24;
pub const KERN_KDCPUMAP_EXT: i32 = 25;
pub const KERN_KDSET_EDM: i32 = 26;
pub const KERN_KDGET_EDM: i32 = 27;
pub const KERN_KDWRITETR_V3: i32 = 28;

/// `debugid` bit layout (`xnu/bsd/sys/kdebug.h`).
pub const KDBG_CLASS_MASK: u32 = 0xFF00_0000;
pub const KDBG_CLASS_OFFSET: u32 = 24;
pub const KDBG_SUBCLASS_MASK: u32 = 0x00FF_0000;
pub const KDBG_SUBCLASS_OFFSET: u32 = 16;
pub const KDBG_CSC_MASK: u32 = 0xFFFF_0000;
pub const KDBG_CODE_MASK: u32 = 0x0000_FFFC;
pub const KDBG_CODE_OFFSET: u32 = 2;
pub const KDBG_EVENTID_MASK: u32 = 0xFFFF_FFFC;
pub const KDBG_FUNC_MASK: u32 = 0x0000_0003;

pub const DBG_FUNC_NONE: u32 = 0;
pub const DBG_FUNC_START: u32 = 1;
pub const DBG_FUNC_END: u32 = 2;

/// Major `kdebug` event classes (`xnu/bsd/sys/kdebug.h`).
pub const DBG_MACH: u8 = 1;
pub const DBG_NETWORK: u8 = 2;
pub const DBG_FSYSTEM: u8 = 3;
pub const DBG_BSD: u8 = 4;
pub const DBG_IOKIT: u8 = 5;
pub const DBG_TRACE: u8 = 7;
pub const DBG_DYLD: u8 = 31;
pub const DBG_APPS: u8 = 33;

/// Subclasses for `DBG_MACH` (`1`) and `DBG_BSD` (`4`).
pub const DBG_MACH_SIGNPOST: u8 = 0x0A;
pub const DBG_MACH_EXCP_SC: u8 = 0x0C;
pub const DBG_MACH_IPC: u8 = 0x20;
pub const DBG_BSD_PROC: u8 = 0x01;
pub const DBG_BSD_MEMSTAT: u8 = 0x02;
pub const DBG_BSD_KEVENT: u8 = 0x03;
pub const DBG_BSD_EXCP_SC: u8 = 0x0C;

/// `kbufinfo_t.flags` (`xnu/bsd/sys/kdebug_private.h`).
pub const KDBG_INIT: u32 = 0x001;
pub const KDBG_TYPEFILTER_CHECK: u32 = 0x0040_0000;
pub const KDBG_LP64: u32 = 0x8000_0000;

/// Exact LP64 structure sizes (`xnu/bsd/sys/kdebug_private.h`).
pub const KD_BUF_SIZE: usize = 64;
pub const KBUFINFO_SIZE: usize = 20;
pub const KD_THREADMAP_SIZE: usize = 32;
pub const KD_CPUMAP_HEADER_SIZE: usize = 8;
pub const KD_CPUMAP_EXT_SIZE: usize = 40;
pub const KDBG_TYPEFILTER_BITMAP_SIZE: usize = 8192;

pub const DEFAULT_NKDBUFS: usize = 4096;
pub const MAX_NKDBUFS: usize = 32768;

#[inline]
pub const fn kdbg_eventid(class: u8, subclass: u8, code: u16) -> u32 {
    ((class as u32) << KDBG_CLASS_OFFSET)
        | ((subclass as u32) << KDBG_SUBCLASS_OFFSET)
        | (((code as u32) & 0x3FFF) << KDBG_CODE_OFFSET)
}
