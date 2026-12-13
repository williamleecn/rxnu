#![forbid(unsafe_code)]

//! Wave 1 Track A4 — Darwin 24.2 `x86_64` Runtime Parity Constants & Fixed-Size Wire Codecs for
//! Unmodified Native macOS `go` (`go1.23.x darwin/amd64`) and `python3` (`cpython-3.12 x86_64-apple-darwin`):
//! - `#53 sigaltstack` (`stack_t` `24B`, `SS_ONSTACK`, `SS_DISABLE`, `MINSIGSTKSZ = 32 KiB`),
//!   `#46 sigaction` (`SA_ONSTACK | SA_SIGINFO | SA_USERTRAMP | SA_64REGSET`), `#184 sigreturn`
//!   (`UC_TRAD = 1`, `UC_FLAVOR = 30`), `#328 __pthread_kill`, and Darwin `SIGURG = 16`
//! - Authentic `<sys/_types/_ucontext.h>` `ucontext64_t` (`56B`) + `<mach/i386/_structs.h>`
//!   `__darwin_mcontext64` (`712B`: `16B __es + 168B __ss + 528B __fs`) + `siginfo_t` (`104B`)
//! - `#366 bsdthread_register` (`PTHREAD_FEATURE_*` = `0x4000_00DF`, `_pthread_registration_data`
//!   `44B`) & `#360 bsdthread_create` (`PTHREAD_START_*`, `%gs:0x00` `tsd_offset = 0xE0`)
//! - `#362/#363/#369/#374 kqueue` `EVFILT_USER = -10` (`NOTE_TRIGGER`, `NOTE_FF*`), `#92 fcntl`
//!   (`F_GETPATH = 50`, `F_DUPFD_CLOEXEC = 67`, `F_SETNOSIGPIPE = 73`, `F_GETNOSIGPIPE = 74`),
//!   and `x86_64` `Commpage` (`0x0000_7FFF_FFE0_0000` native vs `0x0000_7FFE_FE00_0000` Rosetta).

// ── Darwin x86_64 BSD Syscall Numbers Required by Go 1.23 & CPython 3.12 ────

pub const SYS_SIGACTION_DARWIN: u32 = 46;
pub const SYS_SIGPROCMASK_DARWIN: u32 = 48;
pub const SYS_SIGALTSTACK_DARWIN: u32 = 53;
pub const SYS_MADVISE_DARWIN: u32 = 75;
pub const SYS_FCNTL_DARWIN: u32 = 92;
pub const SYS_SIGRETURN_DARWIN: u32 = 184;
pub const SYS_PTHREAD_KILL_DARWIN: u32 = 328;
pub const SYS_BSDTHREAD_CREATE_DARWIN: u32 = 360;
pub const SYS_KQUEUE_DARWIN: u32 = 362;
pub const SYS_KEVENT_DARWIN: u32 = 363;
pub const SYS_BSDTHREAD_REGISTER_DARWIN: u32 = 366;
pub const SYS_KEVENT64_DARWIN: u32 = 369;
pub const SYS_KEVENT_QOS_DARWIN: u32 = 374;
pub const SYS_GETATTRLISTBULK_DARWIN: u32 = 461;
pub const SYS_GETENTROPY_DARWIN: u32 = 500;
pub const SYS_ULOCK_WAIT_DARWIN: u32 = 515;
pub const SYS_ULOCK_WAKE_DARWIN: u32 = 516;
pub const SYS_ULOCK_WAIT2_DARWIN: u32 = 544;

// ── Darwin `<sys/signal.h>` Signal Numbers, `sigaction` Flags & `sigaltstack` ─

/// Darwin `SIGBUS` (`10`).
pub const DARWIN_SIGBUS: u32 = 10;
/// Darwin `SIGSEGV` (`11`).
pub const DARWIN_SIGSEGV: u32 = 11;
/// Darwin `SIGPIPE` (`13`).
pub const DARWIN_SIGPIPE: u32 = 13;
/// Darwin `SIGURG` (`16` — NOT Linux's `23`!): used by Go `darwin/amd64` (`sigPreempt`) via
/// `pthread_kill` (`#328`) for asynchronous goroutine preemption onto `m.gsignal`.
pub const DARWIN_SIGURG: u32 = 16;
/// Darwin `SIGCHLD` (`20`).
pub const DARWIN_SIGCHLD: u32 = 20;
/// Darwin `SIGIO` (`23`).
pub const DARWIN_SIGIO: u32 = 23;
/// Darwin `SIGPROF` (`27`).
pub const DARWIN_SIGPROF: u32 = 27;
/// Maximum valid Darwin signal number (`32`).
pub const DARWIN_NSIG_MAX: u32 = 32;

/// Deliver signal on per-thread `sigaltstack` (`gsignal` in Go runtime).
pub const SA_ONSTACK: i32 = 0x0001;
/// Restart syscall on signal return.
pub const SA_RESTART: i32 = 0x0002;
/// Reset signal disposition to `SIG_DFL` upon entry.
pub const SA_RESETHAND: i32 = 0x0004;
/// Do not generate `SIGCHLD` on child stop.
pub const SA_NOCLDSTOP: i32 = 0x0008;
/// Do not automatically mask the delivered signal during handler execution.
pub const SA_NODEFER: i32 = 0x0010;
/// Do not create zombies on child exit.
pub const SA_NOCLDWAIT: i32 = 0x0020;
/// Deliver 3-argument `(signo, *siginfo_t, *ucontext_t)` handler frame.
pub const SA_SIGINFO: i32 = 0x0040;
/// `struct __sigaction` supplies explicit user-space `_sigtramp` function pointer.
pub const SA_USERTRAMP: i32 = 0x0100;
/// Deliver 64-bit `__darwin_mcontext64` (`UC_FLAVOR = 30`) register set to `_sigtramp`.
pub const SA_64REGSET: i32 = 0x0200;

/// Thread is currently executing on its registered `sigaltstack`.
pub const SS_ONSTACK: i32 = 0x0001;
/// Per-thread `sigaltstack` is disabled.
pub const SS_DISABLE: i32 = 0x0004;

/// Darwin `<sys/signal.h>` `MINSIGSTKSZ` (`32 KiB`, matching Go `os_darwin.go` `malg(32*1024)`).
pub const DARWIN_MINSIGSTKSZ: u64 = 32_768;
/// Darwin `<sys/signal.h>` recommended `SIGSTKSZ` (`128 KiB`).
pub const DARWIN_SIGSTKSZ: u64 = 131_072;

/// System V AMD64 ABI leaf-function red-zone size (`128` bytes) preserved below interrupted `%rsp`.
pub const X86_64_RED_ZONE_BYTES: u64 = 128;

/// XNU `bsd/dev/i386/unix_signal.c` traditional `ucontext` flavor (`1`).
pub const UC_TRAD: u32 = 1;
/// XNU `bsd/dev/i386/unix_signal.c` 64-bit `ucontext64_t` flavor (`30`, selected by `SA_64REGSET`).
pub const UC_FLAVOR_64: u32 = 30;
/// XNU `sigreturn` flag marking altstack active (`0x4000_0000`).
pub const UC_SET_ALT_STACK: u32 = 0x4000_0000;
/// XNU `sigreturn` flag clearing altstack active state (`0x8000_0000`).
pub const UC_RESET_ALT_STACK: u32 = 0x8000_0000;

/// Canonical Ring-3 x86_64 `CS` selector (`0x2B` / `RPL=3`).
pub const USER64_CS_SELECTOR: u64 = 0x2B;
/// Canonical Ring-3 x86_64 `SS` selector (`0x23` / `RPL=3`).
pub const USER64_SS_SELECTOR: u64 = 0x23;
/// Mandatory Ring-3 `RFLAGS` (`IF = 0x200 | bit 1 = 0x002`).
pub const USER64_RFLAGS_IF_SET: u64 = 0x0202;
/// Allowed user-modifiable `RFLAGS` arithmetic/direction mask (`CF|PF|AF|ZF|SF|DF|OF`).
pub const USER64_RFLAGS_SAFE_MASK: u64 = 0x0CD5;

// ── Wire Sizes for Darwin `x86_64` Signal Delivery Structs ──────────────────

pub const DARWIN_STACK_T_WIRE_LEN: usize = 24;
pub const DARWIN_SIGINFO64_WIRE_LEN: usize = 104;
pub const DARWIN_X86_EXCEPTION_STATE64_LEN: usize = 16;
pub const DARWIN_X86_THREAD_STATE64_LEN: usize = 168;
pub const DARWIN_X86_FLOAT_STATE64_LEN: usize = 528;
pub const DARWIN_FXSAVE64_LEN: usize = 512;
pub const DARWIN_MCONTEXT64_WIRE_LEN: usize =
    DARWIN_X86_EXCEPTION_STATE64_LEN + DARWIN_X86_THREAD_STATE64_LEN + DARWIN_X86_FLOAT_STATE64_LEN;
pub const DARWIN_UCONTEXT64_WIRE_LEN: usize = 56;

// ── `#366 bsdthread_register` & `#360 bsdthread_create` ABI Constants ───────

pub const PTHREAD_FEATURE_DISPATCHFUNC: u32 = 0x0000_0001;
pub const PTHREAD_FEATURE_FINEPRIO: u32 = 0x0000_0002;
pub const PTHREAD_FEATURE_BSDTHREADCTL: u32 = 0x0000_0004;
pub const PTHREAD_FEATURE_SETSELF: u32 = 0x0000_0008;
pub const PTHREAD_FEATURE_QOS_MAINTENANCE: u32 = 0x0000_0010;
pub const PTHREAD_FEATURE_KEVENT: u32 = 0x0000_0040;
pub const PTHREAD_FEATURE_WORKLOOP: u32 = 0x0000_0080;
pub const PTHREAD_FEATURE_QOS_DEFAULT: u32 = 0x4000_0000;

/// Full Darwin 24.2 `bsdthread_register` feature bitmask (`0x4000_00DF`).
pub const DARWIN24_PTHREAD_FEATURES_DEFAULT: u32 = PTHREAD_FEATURE_DISPATCHFUNC
    | PTHREAD_FEATURE_FINEPRIO
    | PTHREAD_FEATURE_BSDTHREADCTL
    | PTHREAD_FEATURE_SETSELF
    | PTHREAD_FEATURE_QOS_MAINTENANCE
    | PTHREAD_FEATURE_KEVENT
    | PTHREAD_FEATURE_WORKLOOP
    | PTHREAD_FEATURE_QOS_DEFAULT;

/// `bsdthread_create` flag: caller supplied pre-allocated custom stack + `pthread_t` pointer.
pub const PTHREAD_START_CUSTOM: u32 = 0x0100_0000;
/// `bsdthread_create` flag: scheduling parameters attached.
pub const PTHREAD_START_SETSCHED: u32 = 0x0200_0000;
/// `bsdthread_create` flag: thread created detached.
pub const PTHREAD_START_DETACHED: u32 = 0x0400_0000;
/// `bsdthread_create` flag: QoS class encoded in low bits of `flags`.
pub const PTHREAD_START_QOSCLASS: u32 = 0x0800_0000;
/// Kernel -> `_pthread_start` `%r9` flag indicating `%gs` is already set to `pthread + tsd_offset`.
pub const PTHREAD_START_TSD_BASE_SET: u32 = 0x1000_0000;

/// Default offset of `tsd[0]` (`%gs:0x00` = `pthread_t` self; Go `g` slot at `%gs:0x30` = `tsd[6]`).
pub const DEFAULT_PTHREAD_TSD_OFFSET_X86_64: u32 = 0x00E0;
/// Default offset of `mach_thread_self` port name inside `struct _pthread_s`.
pub const DEFAULT_PTHREAD_MACH_SELF_OFFSET_X86_64: u32 = 0x00F8;
/// Default `pthread_t` structure allocation size (`4096` bytes / 1 page) when `pthsize == 0`.
pub const DEFAULT_PTHREAD_STRUCT_SIZE_X86_64: u32 = 4_096;
/// Default thread stack allocation base hint (`0x0000_7000_0000_0000`) written to `init_data + 0x24`.
pub const DEFAULT_PTHREAD_STACK_ADDR_HINT_X86_64: u64 = 0x0000_7000_0000_0000;
/// Default Darwin secondary `pthread` stack size (`512 KiB`) when caller passes `0`.
pub const DEFAULT_PTHREAD_STACK_SIZE_X86_64: u64 = 512 * 1024;
/// Guard page size placed below each kernel-allocated `pthread` stack (`4 KiB`).
pub const PTHREAD_GUARD_PAGE_BYTES: u64 = 4_096;
/// Minimum `pthread_init_data_size` (`0x2C` = `44` bytes) containing `stack_addr_hint` at `+0x24`.
pub const PTHREAD_INIT_DATA_MIN_WIRE_LEN: usize = 0x2C;

// ── `#92 fcntl`, `kqueue` `EVFILT_USER` & `Commpage` Constants ──────────────

pub const F_NOCACHE_DARWIN: i32 = 48;
pub const F_GETPATH_DARWIN: i32 = 50;
pub const F_FULLFSYNC_DARWIN: i32 = 51;
pub const F_DUPFD_CLOEXEC_DARWIN: i32 = 67;
pub const F_SETNOSIGPIPE_DARWIN: i32 = 73;
pub const F_GETNOSIGPIPE_DARWIN: i32 = 74;
pub const F_GETPATH_NOFIRMLINK_DARWIN: i32 = 102;
pub const FD_CLOEXEC_DARWIN: u32 = 1;
pub const DARWIN_MAXPATHLEN: usize = 1_024;

pub const EVFILT_READ_DARWIN: i16 = -1;
pub const EVFILT_WRITE_DARWIN: i16 = -2;
pub const EVFILT_USER_DARWIN: i16 = -10;

pub const EV_ADD_DARWIN: u16 = 0x0001;
pub const EV_DELETE_DARWIN: u16 = 0x0002;
pub const EV_ENABLE_DARWIN: u16 = 0x0004;
pub const EV_DISABLE_DARWIN: u16 = 0x0008;
pub const EV_ONESHOT_DARWIN: u16 = 0x0010;
pub const EV_CLEAR_DARWIN: u16 = 0x0020;
pub const EV_RECEIPT_DARWIN: u16 = 0x0040;
pub const EV_DISPATCH_DARWIN: u16 = 0x0080;
pub const EV_ERROR_DARWIN: u16 = 0x4000;

/// `EVFILT_USER` (`xnu/bsd/sys/event.h`): trigger knote ready for Go `netpollBreak` / `libdispatch`.
pub const NOTE_TRIGGER: u32 = 0x0100_0000;
pub const NOTE_FFNOP: u32 = 0x0000_0000;
pub const NOTE_FFAND: u32 = 0x4000_0000;
pub const NOTE_FFOR: u32 = 0x8000_0000;
pub const NOTE_FFCOPY: u32 = 0xC000_0000;
pub const NOTE_FFCTRLMASK: u32 = 0xC000_0000;
pub const NOTE_FFLAGSMASK: u32 = 0x00FF_FFFF;

pub const KEVENT_FLAG_IMMEDIATE_DARWIN: u32 = 0x0001;
pub const KEVENT_FLAG_ERROR_EVENTS_DARWIN: u32 = 0x0002;

/// Native 64-bit x86_64 XNU `_COMM_PAGE64_BASE_ADDRESS` read by `libSystem.B.dylib`.
pub const COMM_PAGE64_NATIVE_BASE_X86_64: u64 = 0x0000_7FFF_FFE0_0000;
/// Rosetta 2 `_COMM_PAGE64_ROSETTA_BASE_ADDRESS` (only referenced when `kIsTranslated` bit 62 = 1).
pub const COMM_PAGE64_ROSETTA_BASE_X86_64: u64 = 0x0000_7FFE_FE00_0000;

/// Applies XNU `filt_user` (`EVFILT_USER`) `NOTE_FF*` bitwise control algebra to `stored_fflags`.
#[inline]
pub const fn apply_evfilt_user_fflags(stored_fflags: u32, input_fflags: u32) -> u32 {
    let cur = stored_fflags & NOTE_FFLAGSMASK;
    let rhs = input_fflags & NOTE_FFLAGSMASK;
    match input_fflags & NOTE_FFCTRLMASK {
        NOTE_FFAND => cur & rhs,
        NOTE_FFOR => cur | rhs,
        NOTE_FFCOPY => rhs,
        _ => cur,
    }
}

/// Sanitizes an untrusted `RFLAGS` value from `ucontext64_t` during `SYS_sigreturn (#184)`.
#[inline]
pub const fn sanitize_ring3_rflags(raw_rflags: u64) -> u64 {
    (raw_rflags & USER64_RFLAGS_SAFE_MASK) | USER64_RFLAGS_IF_SET
}

/// 24-byte Darwin `x86_64` `stack_t` (`struct sigaltstack`, `<sys/_types/_sigaltstack.h>`):
/// - `[0..8]`   `ss_sp: u64`
/// - `[8..16]`  `ss_size: u64`
/// - `[16..20]` `ss_flags: i32`
/// - `[20..24]` `_pad: i32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarwinStackT {
    pub ss_sp: u64,
    pub ss_size: u64,
    pub ss_flags: i32,
    pub _pad: i32,
}

const _: () = assert!(core::mem::size_of::<DarwinStackT>() == DARWIN_STACK_T_WIRE_LEN);

impl DarwinStackT {
    pub const SIZE: usize = DARWIN_STACK_T_WIRE_LEN;

    #[inline]
    pub const fn disabled() -> Self {
        Self {
            ss_sp: 0,
            ss_size: 0,
            ss_flags: SS_DISABLE,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn new(ss_sp: u64, ss_size: u64, ss_flags: i32) -> Self {
        Self {
            ss_sp,
            ss_size,
            ss_flags,
            _pad: 0,
        }
    }

    #[inline]
    pub const fn contains_rsp(&self, rsp: u64) -> bool {
        if (self.ss_flags & SS_DISABLE) != 0 || self.ss_size == 0 {
            return false;
        }
        match self.ss_sp.checked_add(self.ss_size) {
            Some(top) => rsp >= self.ss_sp && rsp < top,
            None => false,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; DARWIN_STACK_T_WIRE_LEN] {
        let mut out = [0u8; DARWIN_STACK_T_WIRE_LEN];
        out[0..8].copy_from_slice(&self.ss_sp.to_le_bytes());
        out[8..16].copy_from_slice(&self.ss_size.to_le_bytes());
        out[16..20].copy_from_slice(&self.ss_flags.to_le_bytes());
        out[20..24].copy_from_slice(&self._pad.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DARWIN_STACK_T_WIRE_LEN {
            return None;
        }
        Some(Self {
            ss_sp: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            ss_size: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            ss_flags: i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            _pad: i32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// 16-byte Darwin `__darwin_x86_exception_state64` (`<mach/i386/_structs.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarwinX86ExceptionState64 {
    pub trapno: u16,
    pub cpu: u16,
    pub err: u32,
    pub faultvaddr: u64,
}

const _: () =
    assert!(core::mem::size_of::<DarwinX86ExceptionState64>() == DARWIN_X86_EXCEPTION_STATE64_LEN);

/// 168-byte (`21 * 8`) Darwin `__darwin_x86_thread_state64` (`<mach/i386/_structs.h>`),
/// matching Go `runtime/defs_darwin_amd64.go` `regs64` field order byte-for-byte!
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarwinX86ThreadState64 {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cs: u64,
    pub fs: u64,
    pub gs: u64,
}

const _: () =
    assert!(core::mem::size_of::<DarwinX86ThreadState64>() == DARWIN_X86_THREAD_STATE64_LEN);

/// 712-byte Darwin `struct __darwin_mcontext64` (`16B __es + 168B __ss + 528B __fs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinMContext64 {
    pub es: DarwinX86ExceptionState64,
    pub ss: DarwinX86ThreadState64,
    pub fpu_reserved: [u8; 8],
    pub fxsave64: [u8; DARWIN_FXSAVE64_LEN],
    pub fpu_reserved1: [u8; 8],
}

impl Default for DarwinMContext64 {
    fn default() -> Self {
        Self {
            es: DarwinX86ExceptionState64::default(),
            ss: DarwinX86ThreadState64::default(),
            fpu_reserved: [0u8; 8],
            fxsave64: [0u8; DARWIN_FXSAVE64_LEN],
            fpu_reserved1: [0u8; 8],
        }
    }
}

impl DarwinMContext64 {
    pub const SIZE: usize = DARWIN_MCONTEXT64_WIRE_LEN;

    pub fn encode(&self) -> [u8; DARWIN_MCONTEXT64_WIRE_LEN] {
        let mut out = [0u8; DARWIN_MCONTEXT64_WIRE_LEN];
        out[0..2].copy_from_slice(&self.es.trapno.to_le_bytes());
        out[2..4].copy_from_slice(&self.es.cpu.to_le_bytes());
        out[4..8].copy_from_slice(&self.es.err.to_le_bytes());
        out[8..16].copy_from_slice(&self.es.faultvaddr.to_le_bytes());

        let regs: [u64; 21] = [
            self.ss.rax,
            self.ss.rbx,
            self.ss.rcx,
            self.ss.rdx,
            self.ss.rdi,
            self.ss.rsi,
            self.ss.rbp,
            self.ss.rsp,
            self.ss.r8,
            self.ss.r9,
            self.ss.r10,
            self.ss.r11,
            self.ss.r12,
            self.ss.r13,
            self.ss.r14,
            self.ss.r15,
            self.ss.rip,
            self.ss.rflags,
            self.ss.cs,
            self.ss.fs,
            self.ss.gs,
        ];
        for (i, &val) in regs.iter().enumerate() {
            let base = 16 + i * 8;
            out[base..base + 8].copy_from_slice(&val.to_le_bytes());
        }
        out[184..192].copy_from_slice(&self.fpu_reserved);
        out[192..704].copy_from_slice(&self.fxsave64);
        out[704..712].copy_from_slice(&self.fpu_reserved1);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DARWIN_MCONTEXT64_WIRE_LEN {
            return None;
        }
        let reg_at = |idx: usize| -> u64 {
            let o = 16 + idx * 8;
            u64::from_le_bytes([
                raw[o],
                raw[o + 1],
                raw[o + 2],
                raw[o + 3],
                raw[o + 4],
                raw[o + 5],
                raw[o + 6],
                raw[o + 7],
            ])
        };
        let mut fpu_reserved = [0u8; 8];
        fpu_reserved.copy_from_slice(&raw[184..192]);
        let mut fxsave64 = [0u8; DARWIN_FXSAVE64_LEN];
        fxsave64.copy_from_slice(&raw[192..704]);
        let mut fpu_reserved1 = [0u8; 8];
        fpu_reserved1.copy_from_slice(&raw[704..712]);

        Some(Self {
            es: DarwinX86ExceptionState64 {
                trapno: u16::from_le_bytes([raw[0], raw[1]]),
                cpu: u16::from_le_bytes([raw[2], raw[3]]),
                err: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
                faultvaddr: u64::from_le_bytes([
                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
                ]),
            },
            ss: DarwinX86ThreadState64 {
                rax: reg_at(0),
                rbx: reg_at(1),
                rcx: reg_at(2),
                rdx: reg_at(3),
                rdi: reg_at(4),
                rsi: reg_at(5),
                rbp: reg_at(6),
                rsp: reg_at(7),
                r8: reg_at(8),
                r9: reg_at(9),
                r10: reg_at(10),
                r11: reg_at(11),
                r12: reg_at(12),
                r13: reg_at(13),
                r14: reg_at(14),
                r15: reg_at(15),
                rip: reg_at(16),
                rflags: reg_at(17),
                cs: reg_at(18),
                fs: reg_at(19),
                gs: reg_at(20),
            },
            fpu_reserved,
            fxsave64,
            fpu_reserved1,
        })
    }
}

/// 56-byte Darwin `x86_64` `ucontext_t` (`<sys/_types/_ucontext.h>`):
/// - `[0..4]`   `uc_onstack: i32`
/// - `[4..8]`   `uc_sigmask: u32`
/// - `[8..32]`  `uc_stack: DarwinStackT` (`24B`)
/// - `[32..40]` `uc_link: u64`
/// - `[40..48]` `uc_mcsize: u64` (`712` for `__darwin_mcontext64`)
/// - `[48..56]` `uc_mcontext: u64` (user VA of `DarwinMContext64` — read by Go `sigctxt.regs()`!)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarwinUContext64 {
    pub uc_onstack: i32,
    pub uc_sigmask: u32,
    pub uc_stack: DarwinStackT,
    pub uc_link: u64,
    pub uc_mcsize: u64,
    pub uc_mcontext: u64,
}

const _: () = assert!(core::mem::size_of::<DarwinUContext64>() == DARWIN_UCONTEXT64_WIRE_LEN);

impl DarwinUContext64 {
    pub const SIZE: usize = DARWIN_UCONTEXT64_WIRE_LEN;

    #[inline]
    pub fn encode(&self) -> [u8; DARWIN_UCONTEXT64_WIRE_LEN] {
        let mut out = [0u8; DARWIN_UCONTEXT64_WIRE_LEN];
        out[0..4].copy_from_slice(&self.uc_onstack.to_le_bytes());
        out[4..8].copy_from_slice(&self.uc_sigmask.to_le_bytes());
        out[8..32].copy_from_slice(&self.uc_stack.encode());
        out[32..40].copy_from_slice(&self.uc_link.to_le_bytes());
        out[40..48].copy_from_slice(&self.uc_mcsize.to_le_bytes());
        out[48..56].copy_from_slice(&self.uc_mcontext.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < DARWIN_UCONTEXT64_WIRE_LEN {
            return None;
        }
        let uc_stack = DarwinStackT::decode(&raw[8..32])?;
        Some(Self {
            uc_onstack: i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            uc_sigmask: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            uc_stack,
            uc_link: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            uc_mcsize: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
            uc_mcontext: u64::from_le_bytes([
                raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
            ]),
        })
    }
}

/// 104-byte Darwin `x86_64` `__darwin_siginfo` (`<sys/signal.h>`):
/// - `[0..4]`   `si_signo: i32`
/// - `[4..8]`   `si_errno: i32`
/// - `[8..12]`  `si_code: i32`
/// - `[12..16]` `si_pid: i32`
/// - `[16..20]` `si_uid: u32`
/// - `[20..24]` `si_status: i32`
/// - `[24..32]` `si_addr: u64` (faulting VA read by Go `sigpanic` on `SIGSEGV`/`SIGBUS`!)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DarwinSiginfo64 {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub si_pid: i32,
    pub si_uid: u32,
    pub si_status: i32,
    pub si_addr: u64,
    pub si_value: u64,
    pub si_band: i64,
}

impl DarwinSiginfo64 {
    pub const SIZE: usize = DARWIN_SIGINFO64_WIRE_LEN;

    #[inline]
    pub fn encode(&self) -> [u8; DARWIN_SIGINFO64_WIRE_LEN] {
        let mut out = [0u8; DARWIN_SIGINFO64_WIRE_LEN];
        out[0..4].copy_from_slice(&self.si_signo.to_le_bytes());
        out[4..8].copy_from_slice(&self.si_errno.to_le_bytes());
        out[8..12].copy_from_slice(&self.si_code.to_le_bytes());
        out[12..16].copy_from_slice(&self.si_pid.to_le_bytes());
        out[16..20].copy_from_slice(&self.si_uid.to_le_bytes());
        out[20..24].copy_from_slice(&self.si_status.to_le_bytes());
        out[24..32].copy_from_slice(&self.si_addr.to_le_bytes());
        out[32..40].copy_from_slice(&self.si_value.to_le_bytes());
        out[40..48].copy_from_slice(&self.si_band.to_le_bytes());
        out
    }
}

/// 44-byte prefix of Apple `libpthread` `struct _pthread_registration_data` passed via `r10`
/// into `#366 bsdthread_register`:
/// - `[0..8]`   `version: u64`
/// - `[8..16]`  `dispatch_queue_offset: u64`
/// - `[16..24]` `main_qos: u64`
/// - `[24..28]` `tsd_offset: u32`
/// - `[28..32]` `return_zero: u32`
/// - `[32..36]` `mach_thread_self_offset: u32`
/// - `[36..44]` `stack_addr_hint: u64` (written out by kernel!)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PthreadRegistrationDataWire {
    pub version: u64,
    pub dispatch_queue_offset: u64,
    pub main_qos: u64,
    pub tsd_offset: u32,
    pub return_zero: u32,
    pub mach_thread_self_offset: u32,
    pub stack_addr_hint: u64,
}

impl PthreadRegistrationDataWire {
    pub const MIN_SIZE: usize = PTHREAD_INIT_DATA_MIN_WIRE_LEN;

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < PTHREAD_INIT_DATA_MIN_WIRE_LEN {
            return None;
        }
        Some(Self {
            version: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            dispatch_queue_offset: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            main_qos: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            tsd_offset: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            return_zero: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            mach_thread_self_offset: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            stack_addr_hint: u64::from_le_bytes([
                raw[36], raw[37], raw[38], raw[39], raw[40], raw[41], raw[42], raw[43],
            ]),
        })
    }

    #[inline]
    pub fn encode(&self) -> [u8; PTHREAD_INIT_DATA_MIN_WIRE_LEN] {
        let mut out = [0u8; PTHREAD_INIT_DATA_MIN_WIRE_LEN];
        out[0..8].copy_from_slice(&self.version.to_le_bytes());
        out[8..16].copy_from_slice(&self.dispatch_queue_offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.main_qos.to_le_bytes());
        out[24..28].copy_from_slice(&self.tsd_offset.to_le_bytes());
        out[28..32].copy_from_slice(&self.return_zero.to_le_bytes());
        out[32..36].copy_from_slice(&self.mach_thread_self_offset.to_le_bytes());
        out[36..44].copy_from_slice(&self.stack_addr_hint.to_le_bytes());
        out
    }
}
