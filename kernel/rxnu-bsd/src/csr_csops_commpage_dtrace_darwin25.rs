#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity module covering:
//! - `bsd/sys/csr.h` (SIP `CSR_ALLOW_*`, `CSR_SYSCALL_*`, `csr_check`)
//! - `bsd/sys/codesign.h` & `osfmk/kern/cs_blobs.h` (`CS_OPS_*`, `CS_*`, `csops` transitions)
//! - `osfmk/i386/{cpu_capabilities,commpage/commpage}.h` (4 KiB x86_64 CommPage + seqlock time)
//! - `bsd/sys/{dtrace,fasttrap}.h` (`DTRACEIOC_*`, `DTRACEACT_*`, safe DIF verifier & VM, USDT spec)
//!
//! Verified header notes in `xnu-12377.121.6`:
//! - `codesign.h` defines `CS_OPS_STATUS = 0` .. `CS_OPS_CDHASH_WITH_INFO = 18` (`4` commented out).
//! - `dtrace.h` defines `DTRACEIOC = _IO('d', 0)` on `__APPLE__` and `DIF_VERSION = 2`.

use alloc::vec;
use alloc::vec::Vec;

pub const EPERM: i32 = 1;
pub const EINVAL: i32 = 22;

// --- bsd/sys/csr.h ---
pub const CSR_ALLOW_UNTRUSTED_KEXTS: u32 = 1 << 0;
pub const CSR_ALLOW_UNRESTRICTED_FS: u32 = 1 << 1;
pub const CSR_ALLOW_TASK_FOR_PID: u32 = 1 << 2;
pub const CSR_ALLOW_KERNEL_DEBUGGER: u32 = 1 << 3;
pub const CSR_ALLOW_APPLE_INTERNAL: u32 = 1 << 4;
pub const CSR_ALLOW_DESTRUCTIVE_DTRACE: u32 = 1 << 5;
pub const CSR_ALLOW_UNRESTRICTED_DTRACE: u32 = 1 << 5;
pub const CSR_ALLOW_UNRESTRICTED_NVRAM: u32 = 1 << 6;
pub const CSR_ALLOW_DEVICE_CONFIGURATION: u32 = 1 << 7;
pub const CSR_ALLOW_ANY_RECOVERY_OS: u32 = 1 << 8;
pub const CSR_ALLOW_UNAPPROVED_KEXTS: u32 = 1 << 9;
pub const CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE: u32 = 1 << 10;
pub const CSR_ALLOW_UNAUTHENTICATED_ROOT: u32 = 1 << 11;
pub const CSR_ALLOW_RESEARCH_GUESTS: u32 = 1 << 12;

pub const CSR_VALID_FLAGS: u32 = CSR_ALLOW_UNTRUSTED_KEXTS
    | CSR_ALLOW_UNRESTRICTED_FS
    | CSR_ALLOW_TASK_FOR_PID
    | CSR_ALLOW_KERNEL_DEBUGGER
    | CSR_ALLOW_APPLE_INTERNAL
    | CSR_ALLOW_UNRESTRICTED_DTRACE
    | CSR_ALLOW_UNRESTRICTED_NVRAM
    | CSR_ALLOW_DEVICE_CONFIGURATION
    | CSR_ALLOW_ANY_RECOVERY_OS
    | CSR_ALLOW_UNAPPROVED_KEXTS
    | CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE
    | CSR_ALLOW_UNAUTHENTICATED_ROOT
    | CSR_ALLOW_RESEARCH_GUESTS;

pub const CSR_ALWAYS_ENFORCED_FLAGS: u32 = CSR_ALLOW_DEVICE_CONFIGURATION | CSR_ALLOW_ANY_RECOVERY_OS;
pub const CSR_DISABLE_FLAGS: u32 = CSR_ALLOW_UNTRUSTED_KEXTS
    | CSR_ALLOW_UNRESTRICTED_FS
    | CSR_ALLOW_TASK_FOR_PID
    | CSR_ALLOW_KERNEL_DEBUGGER
    | CSR_ALLOW_APPLE_INTERNAL
    | CSR_ALLOW_UNRESTRICTED_DTRACE
    | CSR_ALLOW_UNRESTRICTED_NVRAM;

pub const CSR_CAPABILITY_UNLIMITED: u32 = 1 << 0;
pub const CSR_CAPABILITY_CONFIG: u32 = 1 << 1;
pub const CSR_CAPABILITY_APPLE_INTERNAL: u32 = 1 << 2;
pub const CSR_VALID_CAPABILITIES: u32 =
    CSR_CAPABILITY_UNLIMITED | CSR_CAPABILITY_CONFIG | CSR_CAPABILITY_APPLE_INTERNAL;

pub const CSR_SYSCALL_CHECK: u32 = 0;
pub const CSR_SYSCALL_GET_ACTIVE_CONFIG: u32 = 1;

/// Evaluates `csr_check(mask)` against `active_config`. Returns `Ok(())` when
/// all requested policy bits are allowed, otherwise `Err(EPERM)`.
pub const fn csr_check(active_config: u32, mask: u32) -> Result<(), i32> {
    if (mask & !CSR_VALID_FLAGS) != 0 {
        return Err(EPERM);
    }
    if (active_config & mask) == mask {
        Ok(())
    } else {
        Err(EPERM)
    }
}

/// Evaluates `csr_get_active_config` masking out `CSR_ALWAYS_ENFORCED_FLAGS`.
pub const fn csr_effective_config(active_config: u32) -> u32 {
    active_config & CSR_VALID_FLAGS & !CSR_ALWAYS_ENFORCED_FLAGS
}

// --- bsd/sys/codesign.h & osfmk/kern/cs_blobs.h ---
pub const CS_OPS_STATUS: u32 = 0;
pub const CS_OPS_MARKINVALID: u32 = 1;
pub const CS_OPS_MARKHARD: u32 = 2;
pub const CS_OPS_MARKKILL: u32 = 3;
pub const CS_OPS_CDHASH: u32 = 5;
pub const CS_OPS_PIDOFFSET: u32 = 6;
pub const CS_OPS_ENTITLEMENTS_BLOB: u32 = 7;
pub const CS_OPS_MARKRESTRICT: u32 = 8;
pub const CS_OPS_SET_STATUS: u32 = 9;
pub const CS_OPS_BLOB: u32 = 10;
pub const CS_OPS_IDENTITY: u32 = 11;
pub const CS_OPS_CLEARINSTALLER: u32 = 12;
pub const CS_OPS_CLEARPLATFORM: u32 = 13;
pub const CS_OPS_TEAMID: u32 = 14;
pub const CS_OPS_CLEAR_LV: u32 = 15;
pub const CS_OPS_DER_ENTITLEMENTS_BLOB: u32 = 16;
pub const CS_OPS_VALIDATION_CATEGORY: u32 = 17;
pub const CS_OPS_CDHASH_WITH_INFO: u32 = 18;
pub const CS_MAX_TEAMID_LEN: usize = 64;

pub const CS_VALID: u32 = 0x0000_0001;
pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
pub const CS_INSTALLER: u32 = 0x0000_0008;
pub const CS_FORCED_LV: u32 = 0x0000_0010;
pub const CS_INVALID_ALLOWED: u32 = 0x0000_0020;
pub const CS_HARD: u32 = 0x0000_0100;
pub const CS_KILL: u32 = 0x0000_0200;
pub const CS_CHECK_EXPIRATION: u32 = 0x0000_0400;
pub const CS_RESTRICT: u32 = 0x0000_0800;
pub const CS_ENFORCEMENT: u32 = 0x0000_1000;
pub const CS_REQUIRE_LV: u32 = 0x0000_2000;
pub const CS_ENTITLEMENTS_VALIDATED: u32 = 0x0000_4000;
pub const CS_NVRAM_UNRESTRICTED: u32 = 0x0000_8000;
pub const CS_RUNTIME: u32 = 0x0001_0000;
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;
pub const CS_KILLED: u32 = 0x0100_0000;
pub const CS_PLATFORM_BINARY: u32 = 0x0400_0000;

pub const CS_VALIDATION_CATEGORY_INVALID: u32 = 0;
pub const CS_VALIDATION_CATEGORY_PLATFORM: u32 = 1;
pub const CS_VALIDATION_CATEGORY_TESTFLIGHT: u32 = 2;
pub const CS_VALIDATION_CATEGORY_DEVELOPMENT: u32 = 3;
pub const CS_VALIDATION_CATEGORY_APP_STORE: u32 = 4;
pub const CS_VALIDATION_CATEGORY_ENTERPRISE: u32 = 5;
pub const CS_VALIDATION_CATEGORY_DEVELOPER_ID: u32 = 6;
pub const CS_VALIDATION_CATEGORY_LOCAL_SIGNING: u32 = 7;
pub const CS_VALIDATION_CATEGORY_ROSETTA: u32 = 8;
pub const CS_VALIDATION_CATEGORY_OOPJIT: u32 = 9;
pub const CS_VALIDATION_CATEGORY_NONE: u32 = 10;

/// Process code-signing status state machine enforcing sticky flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsopsState {
    pub flags: u32,
    pub validation_category: u32,
    pub has_clear_lv_entitlement: bool,
}

impl CsopsState {
    pub const fn new(flags: u32, validation_category: u32, has_clear_lv_entitlement: bool) -> Self {
        Self { flags, validation_category, has_clear_lv_entitlement }
    }

    /// Applies a `CS_OPS_*` command with Darwin sticky-bit enforcement.
    pub fn apply_op(&mut self, op: u32, value: u32) -> Result<u32, i32> {
        match op {
            CS_OPS_STATUS => Ok(self.flags),
            CS_OPS_MARKINVALID => {
                self.flags &= !CS_VALID;
                if (self.flags & CS_KILL) != 0 {
                    self.flags |= CS_KILLED;
                }
                Ok(self.flags)
            }
            CS_OPS_MARKHARD => {
                self.flags |= CS_HARD;
                Ok(self.flags)
            }
            CS_OPS_MARKKILL => {
                self.flags |= CS_KILL;
                Ok(self.flags)
            }
            CS_OPS_MARKRESTRICT => {
                self.flags |= CS_RESTRICT;
                Ok(self.flags)
            }
            CS_OPS_SET_STATUS => {
                let allowed_set = CS_HARD | CS_KILL | CS_RESTRICT | CS_ENFORCEMENT | CS_REQUIRE_LV;
                if (value & !allowed_set) != 0 {
                    return Err(EPERM);
                }
                // Sticky bits cannot be cleared via SET_STATUS.
                self.flags |= value;
                Ok(self.flags)
            }
            CS_OPS_CLEARINSTALLER => {
                self.flags &= !CS_INSTALLER;
                Ok(self.flags)
            }
            CS_OPS_CLEARPLATFORM => {
                self.flags &= !CS_PLATFORM_BINARY;
                Ok(self.flags)
            }
            CS_OPS_CLEAR_LV => {
                if !self.has_clear_lv_entitlement || (self.flags & CS_FORCED_LV) != 0 {
                    return Err(EPERM);
                }
                self.flags &= !CS_REQUIRE_LV;
                Ok(self.flags)
            }
            CS_OPS_VALIDATION_CATEGORY => Ok(self.validation_category),
            _ => Err(EINVAL),
        }
    }
}

// --- osfmk/i386/cpu_capabilities.h & commpage.h ---
pub const COMM_PAGE64_BASE_ADDRESS: u64 = 0x0000_7fff_ffe0_0000;
pub const COMM_PAGE64_AREA_LENGTH: usize = 4096;
pub const COMM_PAGE_THIS_VERSION: u16 = 14;

pub const OFF_COMM_PAGE_SIGNATURE: usize = 0x000;
pub const COMM_PAGE_SIGNATURE_LEN: usize = 0x010;
pub const OFF_COMM_PAGE_CPU_CAPABILITIES64: usize = 0x010;
pub const OFF_COMM_PAGE_VERSION: usize = 0x01e;
pub const OFF_COMM_PAGE_CPU_CAPABILITIES: usize = 0x020;
pub const OFF_COMM_PAGE_NCPUS: usize = 0x022;
pub const OFF_COMM_PAGE_CACHE_LINESIZE: usize = 0x026;
pub const OFF_COMM_PAGE_MEMORY_PRESSURE: usize = 0x02c;
pub const OFF_COMM_PAGE_ACTIVE_CPUS: usize = 0x034;
pub const OFF_COMM_PAGE_PHYSICAL_CPUS: usize = 0x035;
pub const OFF_COMM_PAGE_LOGICAL_CPUS: usize = 0x036;
pub const OFF_COMM_PAGE_CPU_CLUSTERS: usize = 0x037;
pub const OFF_COMM_PAGE_MEMORY_SIZE: usize = 0x038;
pub const OFF_COMM_PAGE_CPUFAMILY: usize = 0x040;
pub const OFF_COMM_PAGE_KDEBUG_ENABLE: usize = 0x044;
pub const OFF_COMM_PAGE_ATM_DIAGNOSTIC_CONFIG: usize = 0x048;
pub const OFF_COMM_PAGE_DTRACE_DOF_ENABLED: usize = 0x04c;
pub const OFF_COMM_PAGE_KERNEL_PAGE_SHIFT: usize = 0x04d;
pub const OFF_COMM_PAGE_USER_PAGE_SHIFT_64: usize = 0x04e;
pub const OFF_COMM_PAGE_TIME_DATA_START: usize = 0x050;
pub const OFF_COMM_PAGE_NT_TSC_BASE: usize = 0x050;
pub const OFF_COMM_PAGE_NT_SCALE: usize = 0x058;
pub const OFF_COMM_PAGE_NT_SHIFT: usize = 0x05c;
pub const OFF_COMM_PAGE_NT_NS_BASE: usize = 0x060;
pub const OFF_COMM_PAGE_NT_GENERATION: usize = 0x068;
pub const OFF_COMM_PAGE_GTOD_GENERATION: usize = 0x06c;
pub const OFF_COMM_PAGE_GTOD_NS_BASE: usize = 0x070;
pub const OFF_COMM_PAGE_GTOD_SEC_BASE: usize = 0x078;
pub const OFF_COMM_PAGE_APPROX_TIME: usize = 0x080;
pub const OFF_COMM_PAGE_APPROX_TIME_SUPPORTED: usize = 0x088;
pub const OFF_COMM_PAGE_CONT_TIMEBASE: usize = 0x0c0;
pub const OFF_COMM_PAGE_BOOTTIME_USEC: usize = 0x0c8;
pub const OFF_COMM_PAGE_DYLD_FLAGS: usize = 0x100;
pub const OFF_COMM_PAGE_END: usize = 0xfff;

pub const K_HAS_AES: u64 = 0x0000_1000;
pub const K_UP: u64 = 0x0000_8000;
pub const K_HAS_AVX1_0: u64 = 0x0100_0000;
pub const K_HAS_AVX2_0: u64 = 0x2000_0000;
pub const K_HAS_AVX512F: u64 = 0x0000_0040_0000_0000;

/// Mirrors `struct commpage_time_data` (`_COMM_PAGE_TIME_DATA_START`, 48 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommPageTimeData {
    pub nt_tsc_base: u64,
    pub nt_scale: u32,
    pub nt_shift: u32,
    pub nt_ns_base: u64,
    pub nt_generation: u32,
    pub gtod_generation: u32,
    pub gtod_ns_base: u64,
    pub gtod_sec_base: u64,
}

impl CommPageTimeData {
    /// Computes `mach_absolute_time` in nanoseconds using 128-bit multiply + shift.
    pub const fn mach_absolute_time_ns(&self, tsc_now: u64) -> Option<u64> {
        if self.nt_generation == 0 || (self.nt_generation & 1) == 1 {
            return None;
        }
        let delta = tsc_now.saturating_sub(self.nt_tsc_base) as u128;
        let scaled = (delta * (self.nt_scale as u128)) >> self.nt_shift;
        Some(self.nt_ns_base.saturating_add(scaled as u64))
    }

    /// Computes `(sec, usec)` wall clock time from `gtod_*` seqlock fields.
    pub const fn gettimeofday(&self, tsc_now: u64) -> Option<(u64, u32)> {
        if self.gtod_generation == 0 || (self.gtod_generation & 1) == 1 {
            return None;
        }
        let abs_ns = match self.mach_absolute_time_ns(tsc_now) {
            Some(v) => v,
            None => return None,
        };
        let elapsed_ns = abs_ns.saturating_sub(self.gtod_ns_base);
        let sec = self.gtod_sec_base + (elapsed_ns / 1_000_000_000);
        let usec = ((elapsed_ns % 1_000_000_000) / 1_000) as u32;
        Some((sec, usec))
    }

    /// Writes `commpage_time_data` into a 4 KiB x86_64 CommPage buffer.
    pub fn write_to_page(&self, page: &mut [u8; COMM_PAGE64_AREA_LENGTH]) {
        page[OFF_COMM_PAGE_NT_TSC_BASE..OFF_COMM_PAGE_NT_TSC_BASE + 8]
            .copy_from_slice(&self.nt_tsc_base.to_le_bytes());
        page[OFF_COMM_PAGE_NT_SCALE..OFF_COMM_PAGE_NT_SCALE + 4]
            .copy_from_slice(&self.nt_scale.to_le_bytes());
        page[OFF_COMM_PAGE_NT_SHIFT..OFF_COMM_PAGE_NT_SHIFT + 4]
            .copy_from_slice(&self.nt_shift.to_le_bytes());
        page[OFF_COMM_PAGE_NT_NS_BASE..OFF_COMM_PAGE_NT_NS_BASE + 8]
            .copy_from_slice(&self.nt_ns_base.to_le_bytes());
        page[OFF_COMM_PAGE_NT_GENERATION..OFF_COMM_PAGE_NT_GENERATION + 4]
            .copy_from_slice(&self.nt_generation.to_le_bytes());
        page[OFF_COMM_PAGE_GTOD_GENERATION..OFF_COMM_PAGE_GTOD_GENERATION + 4]
            .copy_from_slice(&self.gtod_generation.to_le_bytes());
        page[OFF_COMM_PAGE_GTOD_NS_BASE..OFF_COMM_PAGE_GTOD_NS_BASE + 8]
            .copy_from_slice(&self.gtod_ns_base.to_le_bytes());
        page[OFF_COMM_PAGE_GTOD_SEC_BASE..OFF_COMM_PAGE_GTOD_SEC_BASE + 8]
            .copy_from_slice(&self.gtod_sec_base.to_le_bytes());
    }

    /// Reads `commpage_time_data` from a 4 KiB x86_64 CommPage buffer.
    pub fn read_from_page(page: &[u8; COMM_PAGE64_AREA_LENGTH]) -> Self {
        let r64 = |o: usize| {
            u64::from_le_bytes([
                page[o], page[o + 1], page[o + 2], page[o + 3],
                page[o + 4], page[o + 5], page[o + 6], page[o + 7],
            ])
        };
        let r32 = |o: usize| u32::from_le_bytes([page[o], page[o + 1], page[o + 2], page[o + 3]]);
        Self {
            nt_tsc_base: r64(OFF_COMM_PAGE_NT_TSC_BASE),
            nt_scale: r32(OFF_COMM_PAGE_NT_SCALE),
            nt_shift: r32(OFF_COMM_PAGE_NT_SHIFT),
            nt_ns_base: r64(OFF_COMM_PAGE_NT_NS_BASE),
            nt_generation: r32(OFF_COMM_PAGE_NT_GENERATION),
            gtod_generation: r32(OFF_COMM_PAGE_GTOD_GENERATION),
            gtod_ns_base: r64(OFF_COMM_PAGE_GTOD_NS_BASE),
            gtod_sec_base: r64(OFF_COMM_PAGE_GTOD_SEC_BASE),
        }
    }
}

/// Populates standard x86_64 4 KiB CommPage header fields.
pub fn populate_commpage64(
    page: &mut [u8; COMM_PAGE64_AREA_LENGTH],
    cpu_caps: u64,
    active_cpus: u8,
    memory_size: u64,
    time_data: &CommPageTimeData,
) {
    page.fill(0);
    page[OFF_COMM_PAGE_SIGNATURE..OFF_COMM_PAGE_SIGNATURE + 10].copy_from_slice(b"commpage64");
    page[OFF_COMM_PAGE_CPU_CAPABILITIES64..OFF_COMM_PAGE_CPU_CAPABILITIES64 + 8]
        .copy_from_slice(&cpu_caps.to_le_bytes());
    page[OFF_COMM_PAGE_VERSION..OFF_COMM_PAGE_VERSION + 2]
        .copy_from_slice(&COMM_PAGE_THIS_VERSION.to_le_bytes());
    page[OFF_COMM_PAGE_ACTIVE_CPUS] = active_cpus;
    page[OFF_COMM_PAGE_PHYSICAL_CPUS] = active_cpus;
    page[OFF_COMM_PAGE_LOGICAL_CPUS] = active_cpus;
    page[OFF_COMM_PAGE_KERNEL_PAGE_SHIFT] = 12;
    page[OFF_COMM_PAGE_USER_PAGE_SHIFT_64] = 12;
    page[OFF_COMM_PAGE_MEMORY_SIZE..OFF_COMM_PAGE_MEMORY_SIZE + 8]
        .copy_from_slice(&memory_size.to_le_bytes());
    time_data.write_to_page(page);
}

// --- bsd/sys/dtrace.h & bsd/sys/fasttrap.h ---
pub const DTRACEIOC: u64 = 0x2000_0000 | ((b'd' as u64) << 8);
pub const DTRACEIOC_PROVIDER: u64 = DTRACEIOC | 1;
pub const DTRACEIOC_PROBES: u64 = DTRACEIOC | 2;
pub const DTRACEIOC_BUFSNAP: u64 = DTRACEIOC | 4;
pub const DTRACEIOC_PROBEMATCH: u64 = DTRACEIOC | 5;
pub const DTRACEIOC_ENABLE: u64 = DTRACEIOC | 6;
pub const DTRACEIOC_CONF: u64 = DTRACEIOC | 10;
pub const DTRACEIOC_STATUS: u64 = DTRACEIOC | 11;
pub const DTRACEIOC_GO: u64 = DTRACEIOC | 12;
pub const DTRACEIOC_STOP: u64 = DTRACEIOC | 13;

pub const DTRACE_PROBESPEC_NONE: i32 = -1;
pub const DTRACE_PROBESPEC_PROVIDER: i32 = 0;
pub const DTRACE_PROBESPEC_MOD: i32 = 1;
pub const DTRACE_PROBESPEC_FUNC: i32 = 2;
pub const DTRACE_PROBESPEC_NAME: i32 = 3;

pub const DTRACEACT_NONE: u16 = 0;
pub const DTRACEACT_DIFEXPR: u16 = 1;
pub const DTRACEACT_EXIT: u16 = 2;
pub const DTRACEACT_PRINTF: u16 = 3;
pub const DTRACEACT_PROC_DESTRUCTIVE: u16 = 0x0200;
pub const DTRACEACT_STOP: u16 = DTRACEACT_PROC_DESTRUCTIVE + 1;
pub const DTRACEACT_KERNEL_DESTRUCTIVE: u16 = 0x0500;
pub const DTRACEACT_PANIC: u16 = DTRACEACT_KERNEL_DESTRUCTIVE + 2;

pub const fn dtrace_act_is_destructive(kind: u16) -> bool {
    let class = kind & 0xff00;
    class == DTRACEACT_PROC_DESTRUCTIVE || class == DTRACEACT_KERNEL_DESTRUCTIVE
}

pub const DIF_VERSION: u8 = 2;
pub const DIF_DIR_NREGS: u8 = 8;
pub const DIF_OP_OR: u8 = 1;
pub const DIF_OP_XOR: u8 = 2;
pub const DIF_OP_AND: u8 = 3;
pub const DIF_OP_SUB: u8 = 6;
pub const DIF_OP_ADD: u8 = 7;
pub const DIF_OP_MUL: u8 = 8;
pub const DIF_OP_UDIV: u8 = 10;
pub const DIF_OP_MOV: u8 = 14;
pub const DIF_OP_BA: u8 = 17;
pub const DIF_OP_RET: u8 = 35;
pub const DIF_OP_NOP: u8 = 36;
pub const DIF_OP_SETX: u8 = 37;

/// Decoded 32-bit DIF instruction: `[op: u8][r1: u8][r2: u8][rd: u8]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifInstr {
    pub op: u8,
    pub r1: u8,
    pub r2: u8,
    pub rd: u8,
}

impl DifInstr {
    pub const fn new(op: u8, r1: u8, r2: u8, rd: u8) -> Self {
        Self { op, r1, r2, rd }
    }
    pub const fn encode(self) -> u32 {
        ((self.op as u32) << 24)
            | ((self.r1 as u32) << 16)
            | ((self.r2 as u32) << 8)
            | (self.rd as u32)
    }
    pub const fn decode(word: u32) -> Self {
        Self {
            op: ((word >> 24) & 0xff) as u8,
            r1: ((word >> 16) & 0xff) as u8,
            r2: ((word >> 8) & 0xff) as u8,
            rd: (word & 0xff) as u8,
        }
    }
}

/// Verifies DIF bytecode rejects out-of-bounds registers and backward branches.
pub fn verify_dif_program(prog: &[DifInstr], inttab_len: usize) -> Result<(), i32> {
    if prog.is_empty() {
        return Err(EINVAL);
    }
    for (pc, ins) in prog.iter().enumerate() {
        match ins.op {
            DIF_OP_OR | DIF_OP_XOR | DIF_OP_AND | DIF_OP_SUB | DIF_OP_ADD | DIF_OP_MUL
            | DIF_OP_UDIV => {
                if ins.r1 >= DIF_DIR_NREGS || ins.r2 >= DIF_DIR_NREGS || ins.rd >= DIF_DIR_NREGS {
                    return Err(EINVAL);
                }
            }
            DIF_OP_MOV => {
                if ins.r1 >= DIF_DIR_NREGS || ins.rd >= DIF_DIR_NREGS {
                    return Err(EINVAL);
                }
            }
            DIF_OP_SETX => {
                if (ins.r1 as usize) >= inttab_len || ins.rd >= DIF_DIR_NREGS {
                    return Err(EINVAL);
                }
            }
            DIF_OP_BA => {
                let target = ins.rd as usize;
                if target <= pc || target >= prog.len() {
                    return Err(EINVAL);
                }
            }
            DIF_OP_RET => {
                if ins.rd >= DIF_DIR_NREGS {
                    return Err(EINVAL);
                }
            }
            DIF_OP_NOP => {}
            _ => return Err(EINVAL),
        }
    }
    if prog.last().map(|i| i.op) != Some(DIF_OP_RET) {
        return Err(EINVAL);
    }
    Ok(())
}

/// Executes a verified DIF program safely, returning `Err(EINVAL)` on divide-by-zero.
pub fn exec_dif_program(prog: &[DifInstr], inttab: &[u64]) -> Result<u64, i32> {
    verify_dif_program(prog, inttab.len())?;
    let mut regs = [0u64; DIF_DIR_NREGS as usize];
    let mut pc = 0usize;
    let mut steps = 0usize;
    while pc < prog.len() && steps <= prog.len() {
        steps += 1;
        let ins = prog[pc];
        match ins.op {
            DIF_OP_OR => regs[ins.rd as usize] = regs[ins.r1 as usize] | regs[ins.r2 as usize],
            DIF_OP_XOR => regs[ins.rd as usize] = regs[ins.r1 as usize] ^ regs[ins.r2 as usize],
            DIF_OP_AND => regs[ins.rd as usize] = regs[ins.r1 as usize] & regs[ins.r2 as usize],
            DIF_OP_SUB => regs[ins.rd as usize] = regs[ins.r1 as usize].wrapping_sub(regs[ins.r2 as usize]),
            DIF_OP_ADD => regs[ins.rd as usize] = regs[ins.r1 as usize].wrapping_add(regs[ins.r2 as usize]),
            DIF_OP_MUL => regs[ins.rd as usize] = regs[ins.r1 as usize].wrapping_mul(regs[ins.r2 as usize]),
            DIF_OP_UDIV => {
                let d = regs[ins.r2 as usize];
                if d == 0 {
                    return Err(EINVAL);
                }
                regs[ins.rd as usize] = regs[ins.r1 as usize] / d;
            }
            DIF_OP_MOV => regs[ins.rd as usize] = regs[ins.r1 as usize],
            DIF_OP_SETX => regs[ins.rd as usize] = inttab[ins.r1 as usize],
            DIF_OP_BA => {
                pc = ins.rd as usize;
                continue;
            }
            DIF_OP_RET => return Ok(regs[ins.rd as usize]),
            DIF_OP_NOP => {}
            _ => return Err(EINVAL),
        }
        pc += 1;
    }
    Err(EINVAL)
}

pub const FASTTRAPIOC: u64 = DTRACEIOC;
pub const FASTTRAPIOC_MAKEPROBE: u64 = FASTTRAPIOC | 1;
pub const FASTTRAPIOC_GETINSTR: u64 = FASTTRAPIOC | 2;
pub const DTFTP_PROVIDER_USDT: u32 = 1;
pub const DTFTP_PROVIDER_PID: u32 = 2;
pub const DTFTP_ENTRY: u32 = 1;
pub const DTFTP_RETURN: u32 = 2;

/// Mirrors key fields of `fasttrap_probe_spec_t` in `bsd/sys/fasttrap.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FasttrapProbeSpec {
    pub pid: i32,
    pub provider_type: u32,
    pub probe_type: u32,
    pub pc: u64,
    pub size: u64,
    pub offs: Vec<u64>,
}

impl FasttrapProbeSpec {
    pub fn new(pid: i32, provider_type: u32, probe_type: u32, pc: u64, size: u64) -> Self {
        Self { pid, provider_type, probe_type, pc, size, offs: vec![] }
    }
}
