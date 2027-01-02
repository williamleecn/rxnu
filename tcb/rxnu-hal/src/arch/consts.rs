//! `x86_64` XNU Syscall Classes, Mach Trap Numbers, Segment Selectors & SIMD Defaults.

pub const SYSCALL_CLASS_SHIFT: u32 = 24;
pub const SYSCALL_CLASS_MASK: u64 = 0xFF << SYSCALL_CLASS_SHIFT;
pub const SYSCALL_NUMBER_MASK: u64 = 0x00FF_FFFF;

pub const SYSCALL_CLASS_MACH: u8 = 1;
pub const SYSCALL_CLASS_UNIX: u8 = 2;
pub const SYSCALL_CLASS_MDEP: u8 = 3;
pub const SYSCALL_CLASS_DIAG: u8 = 4;
pub const SYSCALL_CLASS_IPC: u8 = 5;

pub const MACH_TRAP_KERNELRPC_VM_ALLOCATE: u32 = 10;
pub const MACH_TRAP_KERNELRPC_VM_PURGABLE_CONTROL: u32 = 11;
pub const MACH_TRAP_KERNELRPC_VM_DEALLOCATE: u32 = 12;
pub const MACH_TRAP_TASK_DYLD_PROCESS_INFO_NOTIFY_GET: u32 = 13;
pub const MACH_TRAP_KERNELRPC_VM_PROTECT: u32 = 14;
pub const MACH_TRAP_KERNELRPC_VM_MAP: u32 = 15;
pub const MACH_TRAP_KERNELRPC_PORT_ALLOCATE: u32 = 16;
pub const MACH_TRAP_KERNELRPC_PORT_DEALLOCATE: u32 = 18;
pub const MACH_TRAP_KERNELRPC_PORT_MOD_REFS: u32 = 19;
pub const MACH_TRAP_KERNELRPC_PORT_MOVE_MEMBER: u32 = 20;
pub const MACH_TRAP_KERNELRPC_PORT_INSERT_RIGHT: u32 = 21;
pub const MACH_TRAP_KERNELRPC_PORT_INSERT_MEMBER: u32 = 22;
pub const MACH_TRAP_KERNELRPC_PORT_EXTRACT_MEMBER: u32 = 23;
pub const MACH_TRAP_KERNELRPC_PORT_CONSTRUCT: u32 = 24;
pub const MACH_TRAP_KERNELRPC_PORT_DESTRUCT: u32 = 25;
pub const MACH_TRAP_REPLY_PORT: u32 = 26;
pub const MACH_TRAP_THREAD_SELF: u32 = 27;
pub const MACH_TRAP_TASK_SELF: u32 = 28;
pub const MACH_TRAP_HOST_SELF: u32 = 29;
pub const MACH_TRAP_MACH_MSG: u32 = 31;
pub const MACH_TRAP_MACH_MSG_OVERWRITE: u32 = 32;
pub const MACH_TRAP_SEMAPHORE_SIGNAL: u32 = 33;
pub const MACH_TRAP_SEMAPHORE_SIGNAL_ALL: u32 = 34;
pub const MACH_TRAP_SEMAPHORE_SIGNAL_THREAD: u32 = 35;
pub const MACH_TRAP_SEMAPHORE_WAIT: u32 = 36;
pub const MACH_TRAP_SEMAPHORE_WAIT_SIGNAL: u32 = 37;
pub const MACH_TRAP_SEMAPHORE_TIMEDWAIT: u32 = 38;
pub const MACH_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL: u32 = 39;
pub const MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES_40: u32 = 40;
pub const MACH_TRAP_KERNELRPC_PORT_GUARD: u32 = 41;
pub const MACH_TRAP_KERNELRPC_PORT_UNGUARD: u32 = 42;
pub const MACH_TRAP_GENERATE_ACTIVITY_ID: u32 = 43;
pub const MACH_TRAP_TASK_NAME_FOR_PID: u32 = 44;
pub const MACH_TRAP_TASK_FOR_PID: u32 = 45;
pub const MACH_TRAP_PID_FOR_TASK: u32 = 46;
pub const MACH_TRAP_MACH_MSG2: u32 = 47;
pub const MACH_TRAP_THREAD_GET_SPECIAL_REPLY_PORT: u32 = 50;
pub const MACH_TRAP_SWTCH_PRI: u32 = 59;
pub const MACH_TRAP_SWTCH: u32 = 60;
pub const MACH_TRAP_THREAD_SWITCH: u32 = 61;
pub const MACH_TRAP_CLOCK_SLEEP: u32 = 62;
pub const MACH_TRAP_HOST_CREATE_MACH_VOUCHER: u32 = 70;
pub const MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: u32 = 72;
pub const MACH_TRAP_KERNELRPC_PORT_GET_ATTRIBUTES: u32 = 40;
pub const MACH_TRAP_KERNELRPC_PORT_TYPE: u32 = 76;
pub const MACH_TRAP_KERNELRPC_PORT_REQUEST_NOTIFICATION: u32 = 77;
pub const MACH_TRAP_MACH_TIMEBASE_INFO: u32 = 89;
pub const MACH_TRAP_MACH_WAIT_UNTIL: u32 = 90;
pub const MACH_TRAP_MK_TIMER_CREATE: u32 = 91;
pub const MACH_TRAP_MK_TIMER_DESTROY: u32 = 92;
pub const MACH_TRAP_MK_TIMER_ARM: u32 = 93;
pub const MACH_TRAP_MK_TIMER_CANCEL: u32 = 94;
pub const MACH_TRAP_MK_TIMER_ARM_LEEWAY: u32 = 95;
pub const MACH_TRAP_IOKIT_USER_CLIENT: u32 = 100;

pub const MDEP_THREAD_FAST_SET_CTHREAD_SELF64: u32 = 3;

pub const USER_CANONICAL_LIMIT: u64 = 0x0000_8000_0000_0000;
/// Guard page below `0x0000_8000_0000_0000` mitigating Intel `SYSRETQ` boundary `#GP` (CVE-2012-0217).
pub const USER_SYSRET_RIP_LIMIT: u64 = 0x0000_7FFF_FFFF_F000;
pub const USER_CS64_RPL3: u64 = 0x28 | 3;
pub const USER_DS64_RPL3: u64 = 0x20 | 3;
pub const USER_RFLAGS_IF_ENABLED: u64 = 0x202;
/// Allowed user-controlled `RFLAGS` bits (`CF|PF|AF|ZF|SF|TF|DF|OF|AC|ID`); strips `IOPL`, `NT`, `VM`, `VIF`, `VIP`!
pub const USER_RFLAGS_SAFE_MASK: u64 = 0x0024_0DD5;

pub const DEFAULT_X87_FCW: u16 = 0x037F;
pub const DEFAULT_SSE_MXCSR: u32 = 0x1F80;
pub const SAFE_SSE_MXCSR_MASK: u32 = 0x0000_FFFF;

// ---- Darwin 25 `osfmk/i386/proc_reg.h` Control Register CR0 Bits ----
pub const CR0_PE: u64 = 1 << 0;
pub const CR0_MP: u64 = 1 << 1;
pub const CR0_EM: u64 = 1 << 2;
pub const CR0_TS: u64 = 1 << 3;
pub const CR0_ET: u64 = 1 << 4;
pub const CR0_NE: u64 = 1 << 5;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_AM: u64 = 1 << 18;
pub const CR0_NW: u64 = 1 << 29;
pub const CR0_CD: u64 = 1 << 30;
pub const CR0_PG: u64 = 1 << 31;

// ---- Darwin 25 `osfmk/i386/proc_reg.h` Control Register CR4 Bits ----
pub const CR4_VME: u64 = 1 << 0;
pub const CR4_PVI: u64 = 1 << 1;
pub const CR4_TSD: u64 = 1 << 2;
pub const CR4_DE: u64 = 1 << 3;
pub const CR4_PSE: u64 = 1 << 4;
pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_MCE: u64 = 1 << 6;
pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_PCE: u64 = 1 << 8;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;
pub const CR4_UMIP: u64 = 1 << 11;
pub const CR4_LA57: u64 = 1 << 12;
pub const CR4_VMXE: u64 = 1 << 13;
pub const CR4_SMXE: u64 = 1 << 14;
pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_PCIDE: u64 = 1 << 17;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
pub const CR4_PKE: u64 = 1 << 22;

// ---- Darwin 25 `osfmk/i386/proc_reg.h` Architectural MSR Addresses ----
pub const MSR_IA32_APIC_BASE: u32 = 0x1B;
pub const MSR_IA32_PAT: u32 = 0x277;
pub const MSR_IA32_TSC_DEADLINE: u32 = 0x6E0;
pub const MSR_IA32_EFER: u32 = 0xC000_0080;
pub const MSR_IA32_STAR: u32 = 0xC000_0081;
pub const MSR_IA32_LSTAR: u32 = 0xC000_0082;
pub const MSR_IA32_CSTAR: u32 = 0xC000_0083;
pub const MSR_IA32_FMASK: u32 = 0xC000_0084;
pub const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
pub const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
pub const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
pub const MSR_IA32_TSC_AUX: u32 = 0xC000_0103;

// ---- `MSR_IA32_EFER` Bits ----
pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;

// ---- Darwin 25 `osfmk/i386/eflags.h` RFLAGS Bits ----
pub const RFLAGS_CF: u64 = 0x0000_0001;
pub const RFLAGS_PF: u64 = 0x0000_0004;
pub const RFLAGS_AF: u64 = 0x0000_0010;
pub const RFLAGS_ZF: u64 = 0x0000_0040;
pub const RFLAGS_SF: u64 = 0x0000_0080;
pub const RFLAGS_TF: u64 = 0x0000_0100;
pub const RFLAGS_IF: u64 = 0x0000_0200;
pub const RFLAGS_DF: u64 = 0x0000_0400;
pub const RFLAGS_OF: u64 = 0x0000_0800;
pub const RFLAGS_IOPL_MASK: u64 = 0x0000_3000;
pub const RFLAGS_NT: u64 = 0x0000_4000;
pub const RFLAGS_RF: u64 = 0x0001_0000;
pub const RFLAGS_VM: u64 = 0x0002_0000;
pub const RFLAGS_AC: u64 = 0x0004_0000;
pub const RFLAGS_VIF: u64 = 0x0008_0000;
pub const RFLAGS_VIP: u64 = 0x0010_0000;
pub const RFLAGS_ID: u64 = 0x0020_0000;

// ---- Darwin 25 `osfmk/i386/proc_reg.h` XCR0 (XFEM) Bits ----
pub const XCR0_X87: u64 = 1 << 0;
pub const XCR0_SSE: u64 = 1 << 1;
pub const XCR0_AVX: u64 = 1 << 2;
pub const XCR0_OPMASK: u64 = 1 << 5;
pub const XCR0_ZMM_HI256: u64 = 1 << 6;
pub const XCR0_HI16_ZMM: u64 = 1 << 7;

// ---- Darwin 25 `osfmk/i386/trap.h` x86_64 Hardware Exception Vectors ----
pub const T_DIVIDE_ERROR: u8 = 0;
pub const T_DEBUG: u8 = 1;
pub const T_NMI: u8 = 2;
pub const T_INT3: u8 = 3;
pub const T_OVERFLOW: u8 = 4;
pub const T_OUT_OF_BOUNDS: u8 = 5;
pub const T_INVALID_OPCODE: u8 = 6;
pub const T_NO_FPU: u8 = 7;
pub const T_DOUBLE_FAULT: u8 = 8;
pub const T_FPU_FAULT: u8 = 9;
pub const T_INVALID_TSS: u8 = 10;
pub const T_SEGMENT_NOT_PRESENT: u8 = 11;
pub const T_STACK_FAULT: u8 = 12;
pub const T_GENERAL_PROTECTION: u8 = 13;
pub const T_PAGE_FAULT: u8 = 14;
pub const T_FLOATING_POINT_ERROR: u8 = 16;
pub const T_ALIGNMENT_CHECK: u8 = 17;
/// XNU `trap.h` alias for vector 17 (`#AC` / watchpoint).
pub const T_WATCHPOINT: u8 = 17;
pub const T_MACHINE_CHECK: u8 = 18;
pub const T_SSE_FLOAT_ERROR: u8 = 19;
pub const T_VIRTUALIZATION: u8 = 20;
pub const T_CONTROL_PROTECTION: u8 = 21;
pub const T_PREEMPT: u8 = 255;

// ---- Darwin 25 `osfmk/i386/trap.h` Page-Fault Error-Code Flags (`#PF`) ----
pub const T_PF_PROT: u64 = 0x1;
pub const T_PF_WRITE: u64 = 0x2;
pub const T_PF_USER: u64 = 0x4;
pub const T_PF_RSVD: u64 = 0x8;
pub const T_PF_EXECUTE: u64 = 0x10;
pub const T_PF_PK: u64 = 0x20;

// ---- Darwin 25 `osfmk/i386/cpuid.h` Leaf 1 Features (`%ecx:%edx`) ----
pub const CPUID_FEATURE_FPU: u64 = 1u64 << 0;
pub const CPUID_FEATURE_VME: u64 = 1u64 << 1;
pub const CPUID_FEATURE_DE: u64 = 1u64 << 2;
pub const CPUID_FEATURE_PSE: u64 = 1u64 << 3;
pub const CPUID_FEATURE_TSC: u64 = 1u64 << 4;
pub const CPUID_FEATURE_MSR: u64 = 1u64 << 5;
pub const CPUID_FEATURE_PAE: u64 = 1u64 << 6;
pub const CPUID_FEATURE_MCE: u64 = 1u64 << 7;
pub const CPUID_FEATURE_CX8: u64 = 1u64 << 8;
pub const CPUID_FEATURE_APIC: u64 = 1u64 << 9;
pub const CPUID_FEATURE_SEP: u64 = 1u64 << 11;
pub const CPUID_FEATURE_MTRR: u64 = 1u64 << 12;
pub const CPUID_FEATURE_PGE: u64 = 1u64 << 13;
pub const CPUID_FEATURE_MCA: u64 = 1u64 << 14;
pub const CPUID_FEATURE_CMOV: u64 = 1u64 << 15;
pub const CPUID_FEATURE_PAT: u64 = 1u64 << 16;
pub const CPUID_FEATURE_PSE36: u64 = 1u64 << 17;
pub const CPUID_FEATURE_CLFSH: u64 = 1u64 << 19;
pub const CPUID_FEATURE_MMX: u64 = 1u64 << 23;
pub const CPUID_FEATURE_FXSR: u64 = 1u64 << 24;
pub const CPUID_FEATURE_SSE: u64 = 1u64 << 25;
pub const CPUID_FEATURE_SSE2: u64 = 1u64 << 26;
pub const CPUID_FEATURE_HTT: u64 = 1u64 << 28;

pub const CPUID_FEATURE_SSE3: u64 = 1u64 << (0 + 32);
pub const CPUID_FEATURE_PCLMULQDQ: u64 = 1u64 << (1 + 32);
pub const CPUID_FEATURE_MONITOR: u64 = 1u64 << (3 + 32);
pub const CPUID_FEATURE_SSSE3: u64 = 1u64 << (9 + 32);
pub const CPUID_FEATURE_FMA: u64 = 1u64 << (12 + 32);
pub const CPUID_FEATURE_CX16: u64 = 1u64 << (13 + 32);
pub const CPUID_FEATURE_PCID: u64 = 1u64 << (17 + 32);
pub const CPUID_FEATURE_SSE4_1: u64 = 1u64 << (19 + 32);
pub const CPUID_FEATURE_SSE4_2: u64 = 1u64 << (20 + 32);
pub const CPUID_FEATURE_X2APIC: u64 = 1u64 << (21 + 32);
pub const CPUID_FEATURE_MOVBE: u64 = 1u64 << (22 + 32);
pub const CPUID_FEATURE_POPCNT: u64 = 1u64 << (23 + 32);
pub const CPUID_FEATURE_TSCTMR: u64 = 1u64 << (24 + 32);
pub const CPUID_FEATURE_AES: u64 = 1u64 << (25 + 32);
pub const CPUID_FEATURE_XSAVE: u64 = 1u64 << (26 + 32);
pub const CPUID_FEATURE_OSXSAVE: u64 = 1u64 << (27 + 32);
pub const CPUID_FEATURE_AVX1_0: u64 = 1u64 << (28 + 32);
pub const CPUID_FEATURE_F16C: u64 = 1u64 << (29 + 32);
pub const CPUID_FEATURE_RDRAND: u64 = 1u64 << (30 + 32);
pub const CPUID_FEATURE_VMM: u64 = 1u64 << (31 + 32);

// ---- Darwin 25 `osfmk/i386/cpuid.h` Leaf 7, Subleaf 0 Features (`%ecx:%ebx`) ----
pub const CPUID_LEAF7_FEATURE_RDWRFSGS: u64 = 1u64 << 0;
pub const CPUID_LEAF7_FEATURE_TSC_THREAD_OFFSET: u64 = 1u64 << 1;
pub const CPUID_LEAF7_FEATURE_BMI1: u64 = 1u64 << 3;
pub const CPUID_LEAF7_FEATURE_AVX2: u64 = 1u64 << 5;
pub const CPUID_LEAF7_FEATURE_SMEP: u64 = 1u64 << 7;
pub const CPUID_LEAF7_FEATURE_BMI2: u64 = 1u64 << 8;
pub const CPUID_LEAF7_FEATURE_ERMS: u64 = 1u64 << 9;
pub const CPUID_LEAF7_FEATURE_INVPCID: u64 = 1u64 << 10;
pub const CPUID_LEAF7_FEATURE_AVX512F: u64 = 1u64 << 16;
pub const CPUID_LEAF7_FEATURE_RDSEED: u64 = 1u64 << 18;
pub const CPUID_LEAF7_FEATURE_ADX: u64 = 1u64 << 19;
pub const CPUID_LEAF7_FEATURE_SMAP: u64 = 1u64 << 20;
pub const CPUID_LEAF7_FEATURE_CLFLUSHOPT: u64 = 1u64 << 23;
pub const CPUID_LEAF7_FEATURE_CLWB: u64 = 1u64 << 24;
pub const CPUID_LEAF7_FEATURE_SHA: u64 = 1u64 << 29;

pub const CPUID_LEAF7_FEATURE_UMIP: u64 = 1u64 << (2 + 32);
pub const CPUID_LEAF7_FEATURE_PKU: u64 = 1u64 << (3 + 32);
pub const CPUID_LEAF7_FEATURE_OSPKE: u64 = 1u64 << (4 + 32);
pub const CPUID_LEAF7_FEATURE_VAES: u64 = 1u64 << (9 + 32);
pub const CPUID_LEAF7_FEATURE_VPCLMULQDQ: u64 = 1u64 << (10 + 32);

// ---- Darwin 25 `osfmk/i386/cpuid.h` Leaf 7, Subleaf 0 EDX Features ----
pub const CPUID_LEAF7_FEATURE_FSRM: u64 = 1u64 << 4;
pub const CPUID_LEAF7_FEATURE_IBRS_IBPB: u64 = 1u64 << 26;
pub const CPUID_LEAF7_FEATURE_STIBP: u64 = 1u64 << 27;
pub const CPUID_LEAF7_FEATURE_L1DF: u64 = 1u64 << 28;
pub const CPUID_LEAF7_FEATURE_ACAPMSR: u64 = 1u64 << 29;
pub const CPUID_LEAF7_FEATURE_SSBD: u64 = 1u64 << 31;

// ---- Darwin 25 `osfmk/i386/cpuid.h` Extended Leaf `0x8000_0001` Features (`%ecx:%edx`) ----
pub const CPUID_EXTFEATURE_SYSCALL: u64 = 1u64 << 11;
pub const CPUID_EXTFEATURE_XD: u64 = 1u64 << 20;
/// XNU `CPUID_EXTFEATURE_1GBPAGE` (Rust identifiers cannot begin with a digit).
pub const CPUID_EXTFEATURE_PDPE1GB: u64 = 1u64 << 26;
pub const CPUID_EXTFEATURE_RDTSCP: u64 = 1u64 << 27;
pub const CPUID_EXTFEATURE_EM64T: u64 = 1u64 << 29;

pub const CPUID_EXTFEATURE_LAHF: u64 = 1u64 << (0 + 32);
pub const CPUID_EXTFEATURE_LZCNT: u64 = 1u64 << (5 + 32);
pub const CPUID_EXTFEATURE_PREFETCHW: u64 = 1u64 << (8 + 32);


