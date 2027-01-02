#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6` / macOS 26.7.3 Tahoe) `kdebug` & `ktriage` Constants
//! (`bsd/sys/kdebug.h`, `bsd/sys/kdebug_private.h`, `bsd/sys/kdebug_triage.h`,
//! `bsd/sys/sysctl.h`).

/// `CTL_KERN` (`1`) `KERN_KDEBUG` (`24`) (`bsd/sys/sysctl.h`).
pub const KERN_KDEBUG: i32 = 24;

/// `KERN_KDEBUG` sub-operations (`bsd/sys/sysctl.h:896..923`).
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
/// Obsolete in Darwin 25 (`bsd/sys/sysctl.h:910`).
pub const KERN_KDSETRTCDEC: i32 = 15;
/// Obsolete in Darwin 25 (`bsd/sys/sysctl.h:911`).
pub const KERN_KDGETENTROPY: i32 = 16;
pub const KERN_KDWRITETR: i32 = 17;
pub const KERN_KDWRITEMAP: i32 = 18;
pub const KERN_KDTEST: i32 = 19;
pub const KERN_KDREADCURTHRMAP: i32 = 21;
pub const KERN_KDSET_TYPEFILTER: i32 = 22;
pub const KERN_KDBUFWAIT: i32 = 23;
pub const KERN_KDCPUMAP: i32 = 24;
pub const KERN_KDCPUMAP_EXT: i32 = 25;
pub const KERN_KDSET_EDM: i32 = 26;
pub const KERN_KDGET_EDM: i32 = 27;
pub const KERN_KDWRITETR_V3: i32 = 28;

/// `debugid` bit layout (`bsd/sys/kdebug.h:61..74`).
pub const KDBG_CLASS_MASK: u32 = 0xFF00_0000;
pub const KDBG_CLASS_OFFSET: u32 = 24;
pub const KDBG_CLASS_SHIFT: u32 = KDBG_CLASS_OFFSET;
pub const KDBG_CLASS_MAX: u32 = 0xFF;
pub const KDBG_SUBCLASS_MASK: u32 = 0x00FF_0000;
pub const KDBG_SUBCLASS_OFFSET: u32 = 16;
pub const KDBG_SUBCLASS_SHIFT: u32 = KDBG_SUBCLASS_OFFSET;
pub const KDBG_SUBCLASS_MAX: u32 = 0xFF;
pub const KDBG_CSC_MASK: u32 = 0xFFFF_0000;
pub const KDBG_CSC_OFFSET: u32 = KDBG_SUBCLASS_OFFSET;
pub const KDBG_CSC_MAX: u32 = 0xFFFF;
pub const KDBG_CODE_MASK: u32 = 0x0000_FFFC;
pub const KDBG_CODE_OFFSET: u32 = 2;
pub const KDBG_CODE_SHIFT: u32 = KDBG_CODE_OFFSET;
pub const KDBG_CODE_MAX: u32 = 0x3FFF;
pub const KDBG_EVENTID_MASK: u32 = 0xFFFF_FFFC;
pub const KDBG_FUNC_MASK: u32 = 0x0000_0003;

/// Function qualifiers for debug IDs (`bsd/sys/kdebug.h:95..97`).
pub const DBG_FUNC_NONE: u32 = 0;
pub const DBG_FUNC_START: u32 = 1;
pub const DBG_FUNC_END: u32 = 2;
pub const DBG_FUNC_ALL: u32 = DBG_FUNC_START | DBG_FUNC_END;

/// Major `kdebug` event classes (`bsd/sys/kdebug.h:102..135`).
pub const DBG_MACH: u8 = 1;
pub const DBG_NETWORK: u8 = 2;
pub const DBG_FSYSTEM: u8 = 3;
pub const DBG_BSD: u8 = 4;
pub const DBG_IOKIT: u8 = 5;
pub const DBG_DRIVERS: u8 = 6;
pub const DBG_TRACE: u8 = 7;
pub const DBG_DLIL: u8 = 8;
pub const DBG_PTHREAD: u8 = 9;
pub const DBG_CORESTORAGE: u8 = 10;
pub const DBG_CG: u8 = 11;
pub const DBG_MONOTONIC: u8 = 12;
pub const DBG_MISC: u8 = 20;
pub const DBG_SECURITY: u8 = 30;
pub const DBG_DYLD: u8 = 31;
pub const DBG_QT: u8 = 32;
pub const DBG_APPS: u8 = 33;
pub const DBG_LAUNCHD: u8 = 34;
pub const DBG_SILICON: u8 = 35;
pub const DBG_PERF: u8 = 37;
pub const DBG_IMPORTANCE: u8 = 38;
pub const DBG_BANK: u8 = 40;
pub const DBG_XPC: u8 = 41;
pub const DBG_ATM: u8 = 42;
pub const DBG_ARIADNE: u8 = 43;
pub const DBG_DAEMON: u8 = 44;
pub const DBG_ENERGYTRACE: u8 = 45;
pub const DBG_DISPATCH: u8 = 46;
pub const DBG_IMG: u8 = 49;
pub const DBG_UMALLOC: u8 = 51;
pub const DBG_TURNSTILE: u8 = 53;
pub const DBG_AUDIO: u8 = 54;
pub const DBG_MIG: u8 = 255;

/// Subclasses for `DBG_MACH` (`1`) and `DBG_BSD` (`4`) (`bsd/sys/kdebug.h`).
pub const DBG_MACH_EXCP_KTRAP_X86: u8 = 0x02;
pub const DBG_MACH_EXCP_SYNC_ARM: u8 = 0x03;
pub const DBG_MACH_EXCP_SERR_ARM: u8 = 0x04;
pub const DBG_MACH_EXCP_INTR: u8 = 0x05;
pub const DBG_MACH_EXCP_ALNG: u8 = 0x06;
pub const DBG_MACH_EXCP_UTRAP_X86: u8 = 0x07;
pub const DBG_MACH_EXCP_FP: u8 = 0x08;
pub const DBG_MACH_EXCP_DECI: u8 = 0x09;
pub const DBG_MACH_SIGNPOST: u8 = 0x0A;
pub const DBG_MACH_EXCP_SC: u8 = 0x0C;
pub const DBG_MACH_EXCP_TRACE: u8 = 0x0D;
pub const DBG_MACH_EXCP_EMUL: u8 = 0x0E;
pub const DBG_MACH_IHDLR: u8 = 0x10;
pub const DBG_MACH_IPC: u8 = 0x20;
pub const DBG_MACH_SUSPENSION: u8 = 0x21;
pub const DBG_MACH_RESOURCE: u8 = 0x25;
pub const DBG_MACH_EXCLAVES: u8 = 0x2A;
pub const DBG_MACH_EXCLAVES_SCHEDULER: u8 = 0x2B;
pub const DBG_MACH_EPOCH_SYNC: u8 = 0x2C;
pub const DBG_MACH_VM: u8 = 0x30;
pub const DBG_MACH_LEAKS: u8 = 0x31;
pub const DBG_MACH_WORKINGSET: u8 = 0x32;
pub const DBG_MACH_SCHED: u8 = 0x40;
pub const DBG_MACH_MSGID_INVALID: u8 = 0x50;
pub const DBG_MACH_LOCKS: u8 = 0x60;
pub const DBG_MACH_PMAP: u8 = 0x70;
pub const DBG_MACH_CLOCK: u8 = 0x80;
pub const DBG_MACH_MP: u8 = 0x90;
pub const DBG_MACH_VM_PRESSURE: u8 = 0xA0;
pub const DBG_MACH_STACKSHOT: u8 = 0xA1;
pub const DBG_MACH_SFI: u8 = 0xA2;
pub const DBG_MACH_ENERGY_PERF: u8 = 0xA3;
pub const DBG_MACH_SYSDIAGNOSE: u8 = 0xA4;
pub const DBG_MACH_ZALLOC: u8 = 0xA5;
pub const DBG_MACH_THREAD_GROUP: u8 = 0xA6;
pub const DBG_MACH_COALITION: u8 = 0xA7;
pub const DBG_MACH_SHAREDREGION: u8 = 0xA8;
pub const DBG_MACH_SCHED_CLUTCH: u8 = 0xA9;
pub const DBG_MACH_IO: u8 = 0xAA;
pub const DBG_MACH_WORKGROUP: u8 = 0xAB;
pub const DBG_MACH_HV: u8 = 0xAC;
pub const DBG_MACH_KCOV: u8 = 0xAD;
pub const DBG_MACH_VM_RECLAIM: u8 = 0xB0;
pub const DBG_MACH_VM_LOCK_PERF: u8 = 0xB1;
pub const DBG_MACH_MEMINFO: u8 = 0xB2;
pub const DBG_MACH_VM_COMPRESSOR: u8 = 0xB3;

pub const DBG_BSD_PROC: u8 = 0x01;
pub const DBG_BSD_MEMSTAT: u8 = 0x02;
pub const DBG_BSD_KEVENT: u8 = 0x03;
pub const DBG_BSD_EXCP_SC: u8 = 0x0C;
pub const DBG_BSD_AIO: u8 = 0x0D;
pub const DBG_BSD_SC_EXTENDED_INFO: u8 = 0x0E;
pub const DBG_BSD_SC_EXTENDED_INFO2: u8 = 0x0F;
pub const DBG_BSD_KDEBUG_TEST: u8 = 0xFF;

/// `kbufinfo_t.flags` (`bsd/sys/kdebug_private.h:345..383, 457..459`).
pub const KDBG_INIT: u32 = 0x0001;
pub const KDBG_NOWRAP: u32 = 0x0002;
pub const KDBG_FREERUN: u32 = 0x0004;
pub const KDBG_WRAPPED: u32 = 0x0008;
pub const KDBG_PIDCHECK: u32 = 0x0010;
pub const KDBG_MAPINIT: u32 = 0x0020;
pub const KDBG_PIDEXCLUDE: u32 = 0x0040;
pub const KDBG_LOCKINIT: u32 = 0x0080;
/// Authentic Darwin 25 `KDBG_LP64` flag (`bsd/sys/kdebug_private.h:361`).
pub const KDBG_LP64_DARWIN25: u32 = 0x0100;
pub const KDBG_CONTINUOUS_TIME: u32 = 0x0200;
pub const KDBG_DISABLE_COPROCS: u32 = 0x0400;
pub const KDBG_MATCH_DISABLE: u32 = 0x0800;
pub const KDBG_USERFLAGS: u32 =
    KDBG_NOWRAP | KDBG_CONTINUOUS_TIME | KDBG_DISABLE_COPROCS | KDBG_MATCH_DISABLE;
pub const KDBG_RANGECHECK: u32 = 0x0010_0000;
pub const KDBG_VALCHECK: u32 = 0x0020_0000;
pub const KDBG_TYPEFILTER_CHECK: u32 = 0x0040_0000;
pub const KDBG_DEBUGID_64: u32 = 0x0080_0000;
pub const KDBG_BUFINIT: u32 = 0x8000_0000;
/// Legacy RXNU alias preserved for `kdebug_ext.rs` compatibility (`== KDBG_BUFINIT`).
pub const KDBG_LP64: u32 = 0x8000_0000;

/// Exact LP64 structure sizes (`bsd/sys/kdebug_private.h`).
pub const KD_BUF_SIZE: usize = 64;
pub const KBUFINFO_SIZE: usize = 20;
pub const KD_THREADMAP_SIZE: usize = 32;
pub const KD_CPUMAP_HEADER_SIZE: usize = 8;
pub const KD_CPUMAP_EXT_SIZE: usize = 40;
pub const KDBG_TYPEFILTER_BITMAP_SIZE: usize = 8192;

pub const DEFAULT_NKDBUFS: usize = 4096;
pub const MAX_NKDBUFS: usize = 32768;

/// Encodes `(class, subclass, code)` into a 32-bit kdebug event ID (function bits zeroed).
#[inline]
pub const fn kdbg_eventid(class: u8, subclass: u8, code: u16) -> u32 {
    ((class as u32) << KDBG_CLASS_OFFSET)
        | ((subclass as u32) << KDBG_SUBCLASS_OFFSET)
        | (((code as u32) & 0x3FFF) << KDBG_CODE_OFFSET)
}

/// Alias matching Darwin `KDBG_CODE(Class, SubClass, Code)`.
#[inline]
pub const fn kdbg_code(class: u8, subclass: u8, code: u16) -> u32 {
    kdbg_eventid(class, subclass, code)
}

/// Strips the 2-bit function qualifier (`DBG_FUNC_START` / `DBG_FUNC_END`) from `debugid`.
#[inline]
pub const fn kdbg_extract_eventid(debugid: u32) -> u32 {
    debugid & KDBG_EVENTID_MASK
}

#[inline]
pub const fn kdbg_extract_class(debugid: u32) -> u8 {
    ((debugid & KDBG_CLASS_MASK) >> KDBG_CLASS_OFFSET) as u8
}

#[inline]
pub const fn kdbg_extract_subclass(debugid: u32) -> u8 {
    ((debugid & KDBG_SUBCLASS_MASK) >> KDBG_SUBCLASS_OFFSET) as u8
}

#[inline]
pub const fn kdbg_extract_csc(debugid: u32) -> u16 {
    ((debugid & KDBG_CSC_MASK) >> KDBG_CSC_OFFSET) as u16
}

#[inline]
pub const fn kdbg_extract_code(debugid: u32) -> u16 {
    ((debugid & KDBG_CODE_MASK) >> KDBG_CODE_OFFSET) as u16
}

// ---------------------------------------------------------------------------
// Darwin 25 `kdebug_triage.h` (`bsd/sys/kdebug_triage.h:26..223`)
// ---------------------------------------------------------------------------

pub const KDBG_TRIAGE_CLASS_MASK: u32 = 0xFF00_0000;
pub const KDBG_TRIAGE_CLASS_OFFSET: u32 = 24;
pub const KDBG_TRIAGE_CLASS_MAX: u32 = 0xFF;

pub const KDBG_TRIAGE_RESERVED: u32 = 0;
pub const KDBG_TRIAGE_RESERVED_MASK: u32 = 0x00FF_0000;
pub const KDBG_TRIAGE_RESERVED_OFFSET: u32 = 16;
pub const KDBG_TRIAGE_RESERVED_MAX: u32 = 0xFF;

pub const KDBG_TRIAGE_CODE_MASK: u32 = 0x0000_FFFC;
pub const KDBG_TRIAGE_CODE_OFFSET: u32 = 2;
pub const KDBG_TRIAGE_CODE_MAX: u32 = 0x3FFF;

pub const KDBG_TRIAGE_MAX_STRINGS: usize = 5;
pub const KDBG_TRIAGE_MAX_STRLEN: usize = 128;

/// `KDBG_TRIAGE_SUBSYS_*` subsystem IDs (`bsd/sys/kdebug_triage.h:54..223`).
pub const KDBG_TRIAGE_SUBSYS_VM: u8 = 1;
pub const KDBG_TRIAGE_SUBSYS_CLUSTER: u8 = 2;
pub const KDBG_TRIAGE_SUBSYS_SHARED_REGION: u8 = 3;
pub const KDBG_TRIAGE_SUBSYS_DYLD_PAGER: u8 = 4;
pub const KDBG_TRIAGE_SUBSYS_APPLE_PROTECT_PAGER: u8 = 5;
pub const KDBG_TRIAGE_SUBSYS_CORPSE: u8 = 6;
pub const KDBG_TRIAGE_SUBSYS_APFS: u8 = 7;
pub const KDBG_TRIAGE_SUBSYS_DECMPFS: u8 = 8;
pub const KDBG_TRIAGE_SUBSYS_VM_SANITIZE: u8 = 9;
pub const KDBG_TRIAGE_SUBSYS_MAX: u8 = KDBG_TRIAGE_SUBSYS_VM_SANITIZE;

/// Extracts the `ktriage` subsystem ID (`KDBG_TRIAGE_EXTRACT_CLASS`).
#[inline]
pub const fn ktriage_extract_subsystem(debugid: u32) -> u8 {
    ((debugid & KDBG_TRIAGE_CLASS_MASK) >> KDBG_TRIAGE_CLASS_OFFSET) as u8
}

/// Extracts the `ktriage` error code (`KDBG_TRIAGE_EXTRACT_CODE`).
#[inline]
pub const fn ktriage_extract_code(debugid: u32) -> u16 {
    ((debugid & KDBG_TRIAGE_CODE_MASK) >> KDBG_TRIAGE_CODE_OFFSET) as u16
}

/// Encodes a `ktriage` event ID (`KDBG_TRIAGE_EVENTID(subsys, 0, code)`).
#[inline]
pub const fn ktriage_encode_debugid(subsys: u8, code: u16) -> u32 {
    ((subsys as u32) << KDBG_TRIAGE_CLASS_OFFSET)
        | (((code as u32) & KDBG_TRIAGE_CODE_MAX) << KDBG_TRIAGE_CODE_OFFSET)
}
