//! Stage M57 (`v10.2.0`) — Darwin Mach Exception Types, Exception Behaviors, `exc`/`mach_exc`
//! MIG Routine Identifiers (`xnu/osfmk/mach/exception_types.h`, `exc.defs`, `mach_exc.defs`),
//! and BSD `#26 ptrace` Request Opcodes & Process Trace Flags (`xnu/bsd/sys/ptrace.h`, `proc.h`).

/// Darwin BSD `#26 ptrace(int request, pid_t pid, caddr_t addr, int data)` syscall number.
pub const SYS_PTRACE: u32 = 26;

/// `xnu/bsd/sys/ptrace.h` request codes.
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
