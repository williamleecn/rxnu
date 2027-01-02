#![forbid(unsafe_code)]

//! Authoritative Darwin 25 (`xnu-12377.121.6`) `x86_64` spec parity for:
//! - `osfmk/i386/lbr.h` + `proc_reg.h` Architectural LBR MSRs & record decoder
//! - `osfmk/i386/ucode.h` + Intel SDM microcode update wire header & verifier
//! - `osfmk/i386/iopb.h` 65536-port TSS I/O Permission Bitmap + trailing `0xFF` barrier
//! - `osfmk/i386/mp_events.h` SMP IPI event selectors & sync modes
//! - `osfmk/i386/postcode.h` early-boot port `0x80` POST diagnostic codes
//! - `osfmk/i386/Diagnostics.h` `dgWork` diagnostic selector & flag constants

use crate::HalError;

// 1. LBR (`osfmk/i386/lbr.h`, `osfmk/i386/proc_reg.h`, Intel SDM Arch LBR)
pub const LBR_MAGIC: u64 = 0x5352_424C;
pub const LAST_BRANCH_MAX_COUNT: usize = 32;
pub const MSR_IA32_LBR_SELECT: u32 = 0x1C8;
pub const MSR_IA32_LER_FROM_IP: u32 = 0x1DD;
pub const MSR_IA32_LER_TO_IP: u32 = 0x1DE;
pub const MSR_IA32_LBR_INFO_0: u32 = 0x1200;
pub const MSR_IA32_LBR_CTL: u32 = 0x14CE;
pub const MSR_IA32_LBR_DEPTH: u32 = 0x14CF;

pub const LBR_SELECT_CPL_EQ_0: u64 = 1 << 0;
pub const LBR_SELECT_CPL_NEQ_0: u64 = 1 << 1;
pub const LBR_SELECT_JCC: u64 = 1 << 2;
pub const LBR_SELECT_NEAR_REL_CALL: u64 = 1 << 3;
pub const LBR_SELECT_NEAR_IND_CALL: u64 = 1 << 4;
pub const LBR_SELECT_NEAR_RET: u64 = 1 << 5;
pub const LBR_SELECT_NEAR_IND_JMP: u64 = 1 << 6;
pub const LBR_SELECT_NEAR_REL_JMP: u64 = 1 << 7;
pub const LBR_SELECT_FAR_BRANCH: u64 = 1 << 8;
pub const LBR_SELECT_HSW_EN_CALLSTACK1: u64 = 1 << 9;

pub const PERFCAP_LBR_FMT_MASK: u64 = 0x3F;
pub const LBR_TYPE_MISPRED: u8 = 3;
pub const LBR_TYPE_TSXINFO: u8 = 4;
pub const LBR_TYPE_EIP_WITH_LBRINFO: u8 = 5;

pub const MSR_IA32_LBRINFO_CYCLECNT_MASK: u64 = 0xFFFF;
pub const MSR_IA32_LBRINFO_BR_TYPE_SHIFT: u32 = 56;
pub const MSR_IA32_LBRINFO_BR_TYPE_MASK: u64 = 0xF;
pub const MSR_IA32_LBRINFO_CYC_CNT_VALID: u64 = 1 << 60;
pub const MSR_IA32_LBRINFO_TSX_ABORT: u64 = 1 << 61;
pub const MSR_IA32_LBRINFO_IN_TSX: u64 = 1 << 62;
pub const MSR_IA32_LBRINFO_MISPREDICT: u64 = 1 << 63;

/// Decoded Architectural LBR / SKL+ `IA32_LBR_INFO_x` MSR entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchLbrInfoRecord {
    pub mispred: bool,
    pub in_tsx: bool,
    pub tsx_abort: bool,
    pub cy_cnt_valid: bool,
    pub br_type: u8,
    pub cycle_count: u16,
}

impl ArchLbrInfoRecord {
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            mispred: (raw & MSR_IA32_LBRINFO_MISPREDICT) != 0,
            in_tsx: (raw & MSR_IA32_LBRINFO_IN_TSX) != 0,
            tsx_abort: (raw & MSR_IA32_LBRINFO_TSX_ABORT) != 0,
            cy_cnt_valid: (raw & MSR_IA32_LBRINFO_CYC_CNT_VALID) != 0,
            br_type: ((raw >> MSR_IA32_LBRINFO_BR_TYPE_SHIFT) & MSR_IA32_LBRINFO_BR_TYPE_MASK)
                as u8,
            cycle_count: (raw & MSR_IA32_LBRINFO_CYCLECNT_MASK) as u16,
        }
    }

    pub const fn to_u64(&self) -> u64 {
        let mut v = self.cycle_count as u64;
        v |= ((self.br_type as u64) & MSR_IA32_LBRINFO_BR_TYPE_MASK)
            << MSR_IA32_LBRINFO_BR_TYPE_SHIFT;
        if self.cy_cnt_valid {
            v |= MSR_IA32_LBRINFO_CYC_CNT_VALID;
        }
        if self.tsx_abort {
            v |= MSR_IA32_LBRINFO_TSX_ABORT;
        }
        if self.in_tsx {
            v |= MSR_IA32_LBRINFO_IN_TSX;
        }
        if self.mispred {
            v |= MSR_IA32_LBRINFO_MISPREDICT;
        }
        v
    }
}

/// Sign-extend a 48-bit canonical RIP extracted from legacy `LBR_FROM_x` MSRs.
pub const fn lbr_sign_extend_from_rip(raw_from_rip: u64) -> u64 {
    let low = raw_from_rip & 0x0000_FFFF_FFFF_FFFF;
    if (low & (1u64 << 47)) != 0 {
        low | 0xFFFF_0000_0000_0000
    } else {
        low
    }
}

// 2. Microcode Update (`osfmk/i386/ucode.h`, Intel SDM Vol. 3A)
pub const IA32_BIOS_UPDT_TRIG: u32 = 0x79;
pub const IA32_BIOS_SIGN_ID: u32 = 0x8B;
pub const INTEL_UCODE_HEADER_BYTES: usize = 48;
pub const INTEL_UCODE_DEFAULT_DATA_SIZE: usize = 2000;
pub const INTEL_UCODE_DEFAULT_TOTAL_SIZE: usize = 2048;
pub const INTEL_UCODE_EXT_HDR_BYTES: usize = 20;
pub const INTEL_UCODE_EXT_SIG_BYTES: usize = 12;

/// 48-byte Intel microcode update wire header (`struct intel_ucupdate` header).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntelMicrocodeHeaderWire {
    pub header_version: u32,
    pub update_revision: i32,
    pub date_bcd: u32,
    pub processor_sig: u32,
    pub checksum: u32,
    pub loader_revision: u32,
    pub processor_flags: u32,
    pub data_size: u32,
    pub total_size: u32,
}

impl IntelMicrocodeHeaderWire {
    pub fn from_le_bytes(buf: &[u8]) -> Result<Self, HalError> {
        if buf.len() < INTEL_UCODE_HEADER_BYTES {
            return Err(HalError::OutOfBounds);
        }
        let u = |off: usize| -> u32 {
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
        };
        Ok(Self {
            header_version: u(0),
            update_revision: u(4) as i32,
            date_bcd: u(8),
            processor_sig: u(12),
            checksum: u(16),
            loader_revision: u(20),
            processor_flags: u(24),
            data_size: u(28),
            total_size: u(32),
        })
    }

    pub fn effective_data_size(&self) -> usize {
        if self.data_size == 0 {
            INTEL_UCODE_DEFAULT_DATA_SIZE
        } else {
            self.data_size as usize
        }
    }

    pub fn effective_total_size(&self) -> usize {
        if self.total_size == 0 {
            INTEL_UCODE_DEFAULT_TOTAL_SIZE
        } else {
            self.total_size as usize
        }
    }
}

/// Extended processor signature entry inside an Intel microcode update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntelMicrocodeExtSig {
    pub processor_sig: u32,
    pub processor_flags: u32,
    pub checksum: u32,
}

fn dword_wrapping_sum_zero(bytes: &[u8]) -> bool {
    if bytes.len() % 4 != 0 {
        return false;
    }
    let mut sum = 0u32;
    for chunk in bytes.chunks_exact(4) {
        let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        sum = sum.wrapping_add(w);
    }
    sum == 0
}

/// Verify an Intel microcode update blob (header versions, sizing, and 32-bit zero-sum).
pub fn verify_intel_microcode_blob(blob: &[u8]) -> Result<IntelMicrocodeHeaderWire, HalError> {
    let hdr = IntelMicrocodeHeaderWire::from_le_bytes(blob)?;
    if hdr.header_version != 1 || hdr.loader_revision != 1 {
        return Err(HalError::InvalidArgument);
    }
    let data_sz = hdr.effective_data_size();
    let total_sz = hdr.effective_total_size();
    let min_sz = INTEL_UCODE_HEADER_BYTES
        .checked_add(data_sz)
        .ok_or(HalError::OutOfBounds)?;
    if total_sz < min_sz || total_sz % 4 != 0 || data_sz % 4 != 0 || blob.len() < total_sz {
        return Err(HalError::InvalidArgument);
    }
    if !dword_wrapping_sum_zero(&blob[..total_sz]) {
        return Err(HalError::InvalidArgument);
    }
    Ok(hdr)
}

/// Check whether a verified microcode blob matches `(cpuid_sig, platform_id)`
/// via the primary header or optional Extended Signature Table.
pub fn microcode_matches_cpu(
    blob: &[u8],
    hdr: &IntelMicrocodeHeaderWire,
    cpuid_sig: u32,
    platform_id: u8,
) -> Result<bool, HalError> {
    let plat_mask = 1u32.checked_shl(platform_id as u32).unwrap_or(0);
    if hdr.processor_sig == cpuid_sig && (hdr.processor_flags & plat_mask) != 0 {
        return Ok(true);
    }
    let data_sz = hdr.effective_data_size();
    let total_sz = hdr.effective_total_size();
    let ext_off = INTEL_UCODE_HEADER_BYTES
        .checked_add(data_sz)
        .ok_or(HalError::OutOfBounds)?;
    if total_sz <= ext_off {
        return Ok(false);
    }
    if blob.len() < total_sz || total_sz - ext_off < INTEL_UCODE_EXT_HDR_BYTES {
        return Err(HalError::InvalidArgument);
    }
    let ext_count = u32::from_le_bytes([
        blob[ext_off],
        blob[ext_off + 1],
        blob[ext_off + 2],
        blob[ext_off + 3],
    ]) as usize;
    let table_start = ext_off + INTEL_UCODE_EXT_HDR_BYTES;
    let table_bytes = ext_count
        .checked_mul(INTEL_UCODE_EXT_SIG_BYTES)
        .ok_or(HalError::OutOfBounds)?;
    let table_end = table_start
        .checked_add(table_bytes)
        .ok_or(HalError::OutOfBounds)?;
    if table_end > total_sz {
        return Err(HalError::InvalidArgument);
    }
    for i in 0..ext_count {
        let off = table_start + i * INTEL_UCODE_EXT_SIG_BYTES;
        let sig = IntelMicrocodeExtSig {
            processor_sig: u32::from_le_bytes([
                blob[off],
                blob[off + 1],
                blob[off + 2],
                blob[off + 3],
            ]),
            processor_flags: u32::from_le_bytes([
                blob[off + 4],
                blob[off + 5],
                blob[off + 6],
                blob[off + 7],
            ]),
            checksum: u32::from_le_bytes([
                blob[off + 8],
                blob[off + 9],
                blob[off + 10],
                blob[off + 11],
            ]),
        };
        let _ = sig.checksum;
        if sig.processor_sig == cpuid_sig && (sig.processor_flags & plat_mask) != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

// 3. TSS I/O Permission Bitmap (`osfmk/i386/iopb.h`, Intel SDM Vol. 1)
pub const IOPB_MAX: usize = 0xFFFF;
pub const IOPB_BYTES: usize = (IOPB_MAX + 1) / 8;

/// 65536-port I/O permission bitmap plus mandatory trailing `0xFF` sentinel byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IopbBitmap {
    pub bitmap: [u8; IOPB_BYTES],
    pub barrier: u8,
}

impl IopbBitmap {
    /// Allocate an all-denied bitmap (`1` = denied, `0` = allowed) with `0xFF` barrier.
    pub const fn new_all_denied() -> Self {
        Self {
            bitmap: [0xFF; IOPB_BYTES],
            barrier: 0xFF,
        }
    }

    pub fn iopb_allow_port(&mut self, port: u16) {
        let idx = (port as usize) / 8;
        let bit = (port as usize) % 8;
        self.bitmap[idx] &= !(1u8 << bit);
    }

    pub fn iopb_deny_port(&mut self, port: u16) {
        let idx = (port as usize) / 8;
        let bit = (port as usize) % 8;
        self.bitmap[idx] |= 1u8 << bit;
    }

    /// Check whether a `1`/`2`/`4`-byte I/O access at `port` is permitted across byte boundaries.
    pub fn iopb_is_port_allowed_width(&self, port: u16, width: u8) -> bool {
        if !matches!(width, 1 | 2 | 4) {
            return false;
        }
        let start = port as usize;
        let end = match start.checked_add(width as usize) {
            Some(e) if e <= IOPB_MAX + 1 => e,
            _ => return false,
        };
        for p in start..end {
            let byte_idx = p / 8;
            let bit = p % 8;
            let byte_val = if byte_idx < IOPB_BYTES {
                self.bitmap[byte_idx]
            } else {
                self.barrier
            };
            if (byte_val & (1u8 << bit)) != 0 {
                return false;
            }
        }
        true
    }
}

// 4. SMP IPI Events (`osfmk/i386/mp_events.h`)
pub const MP_TLB_FLUSH: u32 = 0;
pub const MP_KDP: u32 = 1;
pub const MP_KDB: u32 = 2;
pub const MP_AST: u32 = 3;
pub const MP_IDLE: u32 = 4;
pub const MP_UNIDLE: u32 = 5;
pub const MP_CALL: u32 = 6;
pub const MP_CALL_PM: u32 = 7;
pub const MP_MAINTENANCE: u32 = 8;
pub const MP_LAST: u32 = 9;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpSyncMode {
    Sync = 0,
    Async = 1,
    NoSync = 2,
}

// 5. POST Diagnostic Codes (`osfmk/i386/postcode.h`)
pub const POSTPORT: u16 = 0x80;
pub const PSTART_ENTRY: u8 = 0xFF;
pub const PSTART_REBASE: u8 = 0xFE;
pub const PSTART_VSTART: u8 = 0xFD;
pub const VSTART_ENTRY: u8 = 0xFC;
pub const VSTART_IDT_INIT: u8 = 0xFB;
pub const VSTART_IDLE_PTS_INIT: u8 = 0xFA;
pub const VSTART_PHYSMAP_INIT: u8 = 0xF9;
pub const VSTART_DESC_ALIAS_INIT: u8 = 0xF8;
pub const VSTART_SET_CR3: u8 = 0xF7;
pub const VSTART_CPU_DESC_INIT: u8 = 0xF6;
pub const VSTART_CPU_MODE_INIT: u8 = 0xF5;
pub const VSTART_EXIT: u8 = 0xF4;
pub const I386_INIT_ENTRY: u8 = 0xF3;
pub const CPU_INIT_D: u8 = 0xF2;
pub const PE_INIT_PLATFORM_D: u8 = 0xF1;
pub const SLAVE_STARTPROG_ENTRY: u8 = 0xEF;
pub const SLAVE_PSTART: u8 = 0xEE;
pub const I386_INIT_SLAVE: u8 = 0xED;
pub const PANIC_DOUBLE_FAULT: u8 = 0xDF;
pub const PANIC_MACHINE_CHECK: u8 = 0xDC;
pub const MP_KDP_ENTER: u8 = 0xDB;
pub const MP_KDP_EXIT: u8 = 0xDE;
pub const PANIC_HLT: u8 = 0xD1;
pub const BOOT_TRAP_HLT: u8 = 0xD0;
pub const ACPI_WAKE_START_ENTRY: u8 = 0xCF;
pub const ACPI_WAKE_PROT_ENTRY: u8 = 0xCE;
pub const ACPI_WAKE_PAGED_ENTRY: u8 = 0xCD;
pub const CPU_DESC_LOAD_ENTRY: u8 = 0xBF;
pub const CPU_DESC_LOAD_GS_BASE: u8 = 0xBE;
pub const CPU_DESC_LOAD_KERNEL_GS_BASE: u8 = 0xBD;
pub const CPU_DESC_LOAD_GDT: u8 = 0xBC;
pub const CPU_DESC_LOAD_IDT: u8 = 0xBB;
pub const CPU_DESC_LOAD_LDT: u8 = 0xBA;
pub const CPU_DESC_LOAD_TSS: u8 = 0xB9;
pub const CPU_DESC_LOAD_EXIT: u8 = 0xB7;

// 6. Diagnostics (`osfmk/i386/Diagnostics.h`)
pub const DIAG_SCNUM: u32 = 0x0000_6000;
pub const DG_ADJ_TB: u32 = 0;
pub const DG_LRA: u32 = 1;
pub const DG_PCPY: u32 = 2;
pub const DG_RESET: u32 = 3;
pub const DG_TEST: u32 = 4;
pub const DG_BM_PHYS: u32 = 5;
pub const DG_UNMAP: u32 = 6;
pub const DG_BOOT_SCREEN: u32 = 7;
pub const DG_FLUSH: u32 = 8;
pub const DG_ALIGN: u32 = 9;
pub const DG_GZALLOC_TEST: u32 = 10;
pub const DG_MCK: u32 = 11;
pub const DG_64: u32 = 12;
pub const DG_PROBE_READ: u32 = 13;
pub const DG_CP_NULL: u32 = 14;
pub const DG_PERF_MON: u32 = 15;
pub const DG_MAP_PAGE: u32 = 16;
pub const DG_POWER_STAT: u32 = 17;
pub const DG_BIND: u32 = 18;
pub const DG_ACNTG: u32 = 20;
pub const DG_KLRA: u32 = 21;
pub const DG_ENA_PMC: u32 = 22;
pub const DG_WAR: u32 = 23;
pub const DG_NAP_STAT: u32 = 24;
pub const DG_RUPT_STAT: u32 = 25;
pub const DG_PERM_CHECK: u32 = 26;

pub const ENA_EXP_TRACE: u32 = 0x0000_0001;
pub const ENA_USR_FCALL: u32 = 0x0000_0002;
pub const ENA_USR_PHY_MP: u32 = 0x0000_0004;
pub const ENA_DIAG_SCS: u32 = 0x0000_0008;
pub const ENA_DIAG_DM: u32 = 0x0000_0010;
pub const ENA_DIAG_EM: u32 = 0x0000_0020;
pub const ENA_DIAG_TRAP: u32 = 0x0000_0040;
pub const ENA_NOTIFY_EM: u32 = 0x0000_0080;
