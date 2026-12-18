#![forbid(unsafe_code)]

//! Fixed-size wire codecs for Darwin `x86_64` `__darwin_mcontext64` (`712B`),
//! `ucontext64_t` (`56B`), `siginfo_t` (`104B`), and `_pthread_registration_data` (`44B`).

use super::{
    DarwinStackT, DARWIN_FXSAVE64_LEN, DARWIN_MCONTEXT64_WIRE_LEN, DARWIN_SIGINFO64_WIRE_LEN,
    DARWIN_UCONTEXT64_WIRE_LEN, DARWIN_X86_EXCEPTION_STATE64_LEN, DARWIN_X86_THREAD_STATE64_LEN,
    PTHREAD_INIT_DATA_MIN_WIRE_LEN,
};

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
