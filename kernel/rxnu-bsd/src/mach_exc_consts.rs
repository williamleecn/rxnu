//! Stage M57 (`v10.2.0`) & Wave 24 Track 6 (Phase 145) — Darwin Mach Exception Types,
//! Exception Behaviors, `exc`/`mach_exc` MIG Routine Identifiers
//! (`xnu/osfmk/mach/exception_types.h`, `exc.defs`, `mach_exc.defs`),
//! `EXC_GUARD` namespace & decoders (`xnu/osfmk/kern/exc_guard.h`),
//! and BSD `#26 ptrace` Request Opcodes & Process Trace Flags (`xnu/bsd/sys/ptrace.h`, `proc.h`).

/// Darwin BSD `#26 ptrace(int request, pid_t pid, caddr_t addr, int data)` syscall number.
pub const SYS_PTRACE: u32 = 26;

/// `xnu/bsd/sys/ptrace.h` request codes (verified against `xnu-12377.121.6/bsd/sys/ptrace.h`).
pub const PT_TRACE_ME: i32 = 0;
pub const PT_READ_I: i32 = 1;
pub const PT_READ_D: i32 = 2;
pub const PT_READ_U: i32 = 3;
pub const PT_WRITE_I: i32 = 4;
pub const PT_WRITE_D: i32 = 5;
pub const PT_WRITE_U: i32 = 6;
pub const PT_CONTINUE: i32 = 7;
pub const PT_KILL: i32 = 8;
pub const PT_STEP: i32 = 9;
pub const PT_ATTACH: i32 = 10;
pub const PT_DETACH: i32 = 11;
pub const PT_SIGEXC: i32 = 12;
pub const PT_THUPDATE: i32 = 13;
pub const PT_ATTACHEXC: i32 = 14;
pub const PT_FORCEQUOTA: i32 = 30;
pub const PT_DENY_ATTACH: i32 = 31;
pub const PT_FIRSTMACH: i32 = 32;

/// Returns `true` when `request` is a valid non-machine-specific `xnu/bsd/sys/ptrace.h` opcode.
#[inline]
pub const fn is_valid_ptrace_request(request: i32) -> bool {
    (request >= PT_TRACE_ME && request <= PT_ATTACHEXC)
        || request == PT_FORCEQUOTA
        || request == PT_DENY_ATTACH
        || request >= PT_FIRSTMACH
}

/// Darwin `xnu/bsd/sys/proc.h` `p_flag` bits exposed via `kinfo_proc.kp_proc.p_flag` & `proc_bsdinfo`.
pub const P_TRACED: u32 = 0x0000_0800;
pub const P_LNOATTACH: u32 = 0x0000_1000;
pub const P_SIGEXC: u32 = 0x0000_2000;

/// Darwin `<sys/wait.h>` stop inspection flags (`WUNTRACED = 0x0002`, `_WSTOPPED = 0177 = 0x7F`).
pub const WUNTRACED_DARWIN: i32 = 0x0002;
pub const WSTOPPED_STATUS_LOW: i32 = 0x007F;
pub const DARWIN_SIGSTOP: u32 = 17;
pub const DARWIN_SIGTRAP: u32 = 5;

/// Machine-independent Mach exception types (`xnu/osfmk/mach/exception_types.h`).
pub const EXC_BAD_ACCESS: i32 = 1;
pub const EXC_BAD_INSTRUCTION: i32 = 2;
pub const EXC_ARITHMETIC: i32 = 3;
pub const EXC_EMULATION: i32 = 4;
pub const EXC_SOFTWARE: i32 = 5;
pub const EXC_BREAKPOINT: i32 = 6;
pub const EXC_SYSCALL: i32 = 7;
pub const EXC_MACH_SYSCALL: i32 = 8;
pub const EXC_RPC_ALERT: i32 = 9;
pub const EXC_CRASH: i32 = 10;
pub const EXC_RESOURCE: i32 = 11;
pub const EXC_GUARD: i32 = 12;
pub const EXC_CORPSE_NOTIFY: i32 = 13;

/// Mach exception bitmasks (`1 << EXC_*`).
pub const EXC_MASK_BAD_ACCESS: u32 = 1 << EXC_BAD_ACCESS;
pub const EXC_MASK_BAD_INSTRUCTION: u32 = 1 << EXC_BAD_INSTRUCTION;
pub const EXC_MASK_ARITHMETIC: u32 = 1 << EXC_ARITHMETIC;
pub const EXC_MASK_EMULATION: u32 = 1 << EXC_EMULATION;
pub const EXC_MASK_SOFTWARE: u32 = 1 << EXC_SOFTWARE;
pub const EXC_MASK_BREAKPOINT: u32 = 1 << EXC_BREAKPOINT;
pub const EXC_MASK_SYSCALL: u32 = 1 << EXC_SYSCALL;
pub const EXC_MASK_MACH_SYSCALL: u32 = 1 << EXC_MACH_SYSCALL;
pub const EXC_MASK_RPC_ALERT: u32 = 1 << EXC_RPC_ALERT;
pub const EXC_MASK_CRASH: u32 = 1 << EXC_CRASH;
pub const EXC_MASK_RESOURCE: u32 = 1 << EXC_RESOURCE;
pub const EXC_MASK_GUARD: u32 = 1 << EXC_GUARD;
pub const EXC_MASK_CORPSE_NOTIFY: u32 = 1 << EXC_CORPSE_NOTIFY;
pub const EXC_MASK_ALL: u32 = 0x0000_1DFE;
pub const EXC_MASK_VALID: u32 = 0x0000_3FFE;

/// Mach exception delivery behaviors (`xnu/osfmk/mach/exception_types.h`).
pub const EXCEPTION_DEFAULT: i32 = 1;
pub const EXCEPTION_STATE: i32 = 2;
pub const EXCEPTION_STATE_IDENTITY: i32 = 3;
pub const EXCEPTION_IDENTITY_PROTECTED: i32 = 4;
pub const EXCEPTION_STATE_IDENTITY_PROTECTED: i32 = 5;

/// High modifier flags ORed into `exception_behavior_t`.
pub const MACH_EXCEPTION_CODES_U32: u32 = 0x8000_0000;
pub const MACH_EXCEPTION_MODIFIER_MASK_U32: u32 = 0xE000_0000;

/// Software exception code for Unix signal conversion (`PT_SIGEXC` / `PT_ATTACHEXC`).
pub const EXC_SOFT_SIGNAL: i64 = 0x0001_0003;

/// MIG exception upcall message IDs (`exc 2401`, `mach_exc 2405`).
pub const MIG_EXCEPTION_RAISE_ID: i32 = 2401;
pub const MIG_MACH_EXCEPTION_RAISE_ID: i32 = 2405;

/// `EXC_GUARD` guard types (`xnu-12377.121.6/osfmk/kern/exc_guard.h`).
pub const GUARD_TYPE_NONE: u32 = 0x0;
pub const GUARD_TYPE_MACH_PORT: u32 = 0x1;
pub const GUARD_TYPE_FD: u32 = 0x2;
pub const GUARD_TYPE_USER: u32 = 0x3;
pub const GUARD_TYPE_VN: u32 = 0x4;
pub const GUARD_TYPE_VIRT_MEMORY: u32 = 0x5;
pub const GUARD_TYPE_REJECTED_SC: u32 = 0x6;
pub const GUARD_TYPE_FROZEN_SWAPIN: u32 = 0x7;

/// Bitfield layout for 64-bit `EXC_GUARD` `code[0]` (`xnu/osfmk/kern/exc_guard.h`):
/// `[63:61]` guard type (3 bits), `[60:32]` flavor (29 bits), `[31:0]` target (32 bits).
pub const EXC_GUARD_CODE_TYPE_SHIFT: u32 = 61;
pub const EXC_GUARD_CODE_TYPE_MASK: u64 = 0x7;
pub const EXC_GUARD_CODE_FLAVOR_SHIFT: u32 = 32;
pub const EXC_GUARD_CODE_FLAVOR_MASK: u64 = 0x1FFF_FFFF;
pub const EXC_GUARD_CODE_TARGET_MASK: u64 = 0xFFFF_FFFF;

/// Rust equivalent of `EXC_GUARD_DECODE_GUARD_TYPE(code)` in `xnu/osfmk/kern/exc_guard.h`.
#[inline]
pub const fn exc_guard_decode_guard_type(code: u64) -> u64 {
    (code >> EXC_GUARD_CODE_TYPE_SHIFT) & EXC_GUARD_CODE_TYPE_MASK
}

/// Rust equivalent of `EXC_GUARD_DECODE_GUARD_FLAVOR(code)` in `xnu/osfmk/kern/exc_guard.h`.
#[inline]
pub const fn exc_guard_decode_guard_flavor(code: u64) -> u64 {
    (code >> EXC_GUARD_CODE_FLAVOR_SHIFT) & EXC_GUARD_CODE_FLAVOR_MASK
}

/// Rust equivalent of `EXC_GUARD_DECODE_GUARD_TARGET(code)` in `xnu/osfmk/kern/exc_guard.h`.
#[inline]
pub const fn exc_guard_decode_guard_target(code: u64) -> u32 {
    (code & EXC_GUARD_CODE_TARGET_MASK) as u32
}

/// Packs `(guard_type, flavor, target)` into a 64-bit `EXC_GUARD` `code[0]` word
/// (`EXC_GUARD_ENCODE_TYPE` | `EXC_GUARD_ENCODE_FLAVOR` | `EXC_GUARD_ENCODE_TARGET`).
#[inline]
pub const fn exc_guard_encode_code(guard_type: u32, flavor: u32, target: u32) -> u64 {
    (((guard_type as u64) & EXC_GUARD_CODE_TYPE_MASK) << EXC_GUARD_CODE_TYPE_SHIFT)
        | (((flavor as u64) & EXC_GUARD_CODE_FLAVOR_MASK) << EXC_GUARD_CODE_FLAVOR_SHIFT)
        | ((target as u64) & EXC_GUARD_CODE_TARGET_MASK)
}
