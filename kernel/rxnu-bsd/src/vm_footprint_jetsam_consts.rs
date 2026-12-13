#![forbid(unsafe_code)]

//! Stage M173 (`v33.3.0`, Phase XXXV) — Darwin Mach `TASK_VM_INFO_REV5` `phys_footprint`
//! Physical Memory Ledger & `Jetsam` `kern_memorystatus` Watermark Freeze-to-Compressor
//! Arbiter (`/dev/vmledger`, `sysctl [1, 254]` `kern.vm_footprint_jetsam_summary`)
//! Constants, Ledger Bucket Tags, Jetsam Priority Bands, Watermark Sweep Modes,
//! `/dev/vmledger` Darwin `ioctl` Commands (`0xC030_4C01`, `0xC020_4C02`), and
//! Fixed-Size Little-Endian `48B` / `32B` Wire Codecs.

/// VFS character device path for the Darwin Mach `phys_footprint` Ledger & `Jetsam` Arbiter.
pub const DEV_VMLEDGER_PATH: &str = "/dev/vmledger";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.vm_footprint_jetsam_summary` (`[1, 254]`).
pub const KERN_VM_FOOTPRINT_JETSAM_SUMMARY_OID: i32 = 254;

/// Alias for `KERN_VM_FOOTPRINT_JETSAM_SUMMARY_OID` (`254`).
pub const CTL_KERN_VM_FOOTPRINT_JETSAM_SUMMARY: i32 = KERN_VM_FOOTPRINT_JETSAM_SUMMARY_OID;

/// Canonical `sysctl` MIB leaf name for `sysctl [1, 254]`.
pub const SYSCTL_KERN_VM_FOOTPRINT_JETSAM_SUMMARY_NAME: &str = "kern.vm_footprint_jetsam_summary";

/// Maximum concurrent tracked processes in the `phys_footprint` & `Jetsam` ledger table (`64`).
pub const VMLEDGER_MAX_PROCS: usize = 64;

/// Physical memory ledger bucket tag `1`: anonymous/internal dirty resident bytes (`internal_dirty`).
pub const VMLEDGER_TAG_INTERNAL_DIRTY: u8 = 1;

/// Physical memory ledger bucket tag `2`: `WKdm` VM compressor pool bytes (`compressed`).
pub const VMLEDGER_TAG_COMPRESSED: u8 = 2;

/// Physical memory ledger bucket tag `3`: `IOKit` / `IOMemoryDescriptor` wired bytes (`iokit_wired`).
pub const VMLEDGER_TAG_IOKIT_WIRED: u8 = 3;

/// Physical memory ledger bucket tag `4`: purgeable volatile cache bytes (`purgeable_volatile`),
/// tracked separately and excluded from Darwin `TASK_VM_INFO_REV5` `phys_footprint`.
pub const VMLEDGER_TAG_PURGEABLE_VOLATILE: u8 = 4;

/// `Jetsam` `kern_memorystatus` priority band `0`: idle / suspended daemon (`JETSAM_PRIORITY_IDLE`).
pub const JETSAM_BAND_IDLE: u8 = 0;

/// `Jetsam` `kern_memorystatus` priority band `4`: background application (`JETSAM_PRIORITY_BACKGROUND`).
pub const JETSAM_BAND_BACKGROUND: u8 = 4;

/// `Jetsam` `kern_memorystatus` priority band `10`: mail / background service (`JETSAM_PRIORITY_MAIL`).
pub const JETSAM_BAND_MAIL: u8 = 10;

/// `Jetsam` `kern_memorystatus` priority band `18`: active foreground / `RunningBoard`-boosted app.
pub const JETSAM_BAND_FOREGROUND: u8 = 18;

/// `Jetsam` `kern_memorystatus` priority band `19`: critical system service (`JETSAM_PRIORITY_IMPORTANT`).
pub const JETSAM_BAND_IMPORTANT: u8 = 19;

/// Maximum valid `Jetsam` priority band accepted by `/dev/vmledger` (`20`).
pub const JETSAM_BAND_MAX: u8 = 20;

/// Watermark sweep action mode `1`: Pass 1 only — purge `purgeable_volatile` memory on eligible bands.
pub const MEMSTAT_SWEEP_PURGE_VOLATILE: u32 = 1;

/// Watermark sweep action mode `2`: Pass 1 volatile purge followed by Pass 2 `50%` `WKdm` in-RAM
/// freeze-to-compressor sweep over `internal_dirty` pages when `reclaimed < target_reclaim_bytes`.
pub const MEMSTAT_SWEEP_FREEZE_COMPRESS: u32 = 2;

/// `VmFootprintLedgerWire::op` (`1`): configure `target_pid` `Jetsam` band, `RunningBoard` grant, & highwater limit.
pub const VMLEDGER_OP_CONFIGURE_PROC: u32 = 1;

/// `VmFootprintLedgerWire::op` (`2`): credit (`is_debit == 0`) or debit (`is_debit != 0`) a ledger tag bucket.
pub const VMLEDGER_OP_ACCOUNT_DELTA: u32 = 2;

/// `VmFootprintLedgerWire::op` (`3`): query `target_pid` `TASK_VM_INFO_REV5` `phys_footprint` & effective band.
pub const VMLEDGER_OP_QUERY: u32 = 3;

/// Fixed wire payload byte length (`48` bytes) for `VMLEDGER_IOC_UPDATE_QUERY`.
pub const VM_FOOTPRINT_LEDGER_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`32` bytes) for `VMLEDGER_IOC_WATERMARK_SWEEP`.
pub const JETSAM_WATERMARK_SWEEP_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('L', 0x01, VmFootprintLedgerWire)` (`48` bytes): configure, account delta, or query ledger.
pub const VMLEDGER_IOC_UPDATE_QUERY: u64 = 0xC030_4C01;

/// Darwin `ioctl` `_IOWR('L', 0x02, JetsamWatermarkSweepWire)` (`32` bytes): privileged Jetsam watermark sweep.
pub const VMLEDGER_IOC_WATERMARK_SWEEP: u64 = 0xC020_4C02;

/// Returns `true` iff `tag` is one of `VMLEDGER_TAG_INTERNAL_DIRTY..=VMLEDGER_TAG_PURGEABLE_VOLATILE` (`1..=4`).
#[inline]
pub const fn is_valid_vmledger_tag(tag: u8) -> bool {
    tag >= VMLEDGER_TAG_INTERNAL_DIRTY && tag <= VMLEDGER_TAG_PURGEABLE_VOLATILE
}

/// Returns `true` iff `action_mode` is `MEMSTAT_SWEEP_PURGE_VOLATILE` (`1`) or
/// `MEMSTAT_SWEEP_FREEZE_COMPRESS` (`2`).
#[inline]
pub const fn is_valid_memstat_sweep_mode(action_mode: u32) -> bool {
    action_mode == MEMSTAT_SWEEP_PURGE_VOLATILE || action_mode == MEMSTAT_SWEEP_FREEZE_COMPRESS
}

/// Computes effective `Jetsam` priority band incorporating `RunningBoard` foreground assertion grant:
/// `if rbs_fg { base_band.max(JETSAM_BAND_FOREGROUND) } else { base_band }`.
#[inline]
pub const fn compute_effective_jetsam_band(base_band: u8, rbs_fg: bool) -> u8 {
    if rbs_fg && base_band < JETSAM_BAND_FOREGROUND {
        JETSAM_BAND_FOREGROUND
    } else {
        base_band
    }
}

/// Computes Darwin Mach `TASK_VM_INFO_REV5` `phys_footprint`:
/// `internal_dirty + compressed + iokit_wired` (`purgeable_volatile` is strictly excluded).
#[inline]
pub const fn compute_darwin_phys_footprint(
    internal_dirty: u64,
    compressed: u64,
    iokit_wired: u64,
) -> u64 {
    internal_dirty
        .saturating_add(compressed)
        .saturating_add(iokit_wired)
}

/// 48-byte wire payload for `VMLEDGER_IOC_UPDATE_QUERY` (`0xC030_4C01`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `target_pid: u32`
/// - `[8]`      `tag: u8`
/// - `[9]`      `is_debit: u8`
/// - `[10]`     `jetsam_band: u8`
/// - `[11]`     `rbs_foreground_grant: u8`
/// - `[12..16]` `reserved0: [u8; 4]`
/// - `[16..24]` `delta_or_limit_bytes: u64`
/// - `[24..32]` `out_phys_footprint: u64`
/// - `[32..40]` `out_purgeable_volatile: u64`
/// - `[40..44]` `out_effective_band: u32`
/// - `[44..48]` `reserved1: [u8; 4]`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmFootprintLedgerWire {
    pub op: u32,
    pub target_pid: u32,
    pub tag: u8,
    pub is_debit: u8,
    pub jetsam_band: u8,
    pub rbs_foreground_grant: u8,
    pub reserved0: [u8; 4],
    pub delta_or_limit_bytes: u64,
    pub out_phys_footprint: u64,
    pub out_purgeable_volatile: u64,
    pub out_effective_band: u32,
    pub reserved1: [u8; 4],
}

impl VmFootprintLedgerWire {
    pub const SIZE: usize = VM_FOOTPRINT_LEDGER_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            target_pid: 0,
            tag: 0,
            is_debit: 0,
            jetsam_band: 0,
            rbs_foreground_grant: 0,
            reserved0: [0; 4],
            delta_or_limit_bytes: 0,
            out_phys_footprint: 0,
            out_purgeable_volatile: 0,
            out_effective_band: 0,
            reserved1: [0; 4],
        }
    }

    #[inline]
    pub const fn new_configure_proc(
        target_pid: u32,
        jetsam_band: u8,
        rbs_foreground_grant: u8,
        highwater_limit_bytes: u64,
    ) -> Self {
        Self {
            op: VMLEDGER_OP_CONFIGURE_PROC,
            target_pid,
            tag: 0,
            is_debit: 0,
            jetsam_band,
            rbs_foreground_grant,
            reserved0: [0; 4],
            delta_or_limit_bytes: highwater_limit_bytes,
            out_phys_footprint: 0,
            out_purgeable_volatile: 0,
            out_effective_band: 0,
            reserved1: [0; 4],
        }
    }

    #[inline]
    pub const fn new_account_delta(
        target_pid: u32,
        tag: u8,
        is_debit: u8,
        delta_bytes: u64,
    ) -> Self {
        Self {
            op: VMLEDGER_OP_ACCOUNT_DELTA,
            target_pid,
            tag,
            is_debit,
            jetsam_band: 0,
            rbs_foreground_grant: 0,
            reserved0: [0; 4],
            delta_or_limit_bytes: delta_bytes,
            out_phys_footprint: 0,
            out_purgeable_volatile: 0,
            out_effective_band: 0,
            reserved1: [0; 4],
        }
    }

    #[inline]
    pub const fn new_query(target_pid: u32) -> Self {
        Self {
            op: VMLEDGER_OP_QUERY,
            target_pid,
            tag: 0,
            is_debit: 0,
            jetsam_band: 0,
            rbs_foreground_grant: 0,
            reserved0: [0; 4],
            delta_or_limit_bytes: 0,
            out_phys_footprint: 0,
            out_purgeable_volatile: 0,
            out_effective_band: 0,
            reserved1: [0; 4],
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; VM_FOOTPRINT_LEDGER_WIRE_LEN] {
        let mut out = [0u8; VM_FOOTPRINT_LEDGER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_pid.to_le_bytes());
        out[8] = self.tag;
        out[9] = self.is_debit;
        out[10] = self.jetsam_band;
        out[11] = self.rbs_foreground_grant;
        out[12..16].copy_from_slice(&self.reserved0);
        out[16..24].copy_from_slice(&self.delta_or_limit_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.out_phys_footprint.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_purgeable_volatile.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_effective_band.to_le_bytes());
        out[44..48].copy_from_slice(&self.reserved1);
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < VM_FOOTPRINT_LEDGER_WIRE_LEN {
            return false;
        }
        dst[..VM_FOOTPRINT_LEDGER_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VM_FOOTPRINT_LEDGER_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            target_pid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            tag: raw[8],
            is_debit: raw[9],
            jetsam_band: raw[10],
            rbs_foreground_grant: raw[11],
            reserved0: [raw[12], raw[13], raw[14], raw[15]],
            delta_or_limit_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_phys_footprint: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_purgeable_volatile: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_effective_band: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            reserved1: [raw[44], raw[45], raw[46], raw[47]],
        })
    }
}

/// 32-byte wire payload for `VMLEDGER_IOC_WATERMARK_SWEEP` (`0xC020_4C02`).
///
/// Exact byte offsets:
/// - `[0..8]`   `target_reclaim_bytes: u64`
/// - `[8..12]`  `max_band_to_sweep: u32`
/// - `[12..16]` `action_mode: u32`
/// - `[16..24]` `out_reclaimed_bytes: u64`
/// - `[24..28]` `out_frozen_procs: u32`
/// - `[28..32]` `out_purged_procs: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JetsamWatermarkSweepWire {
    pub target_reclaim_bytes: u64,
    pub max_band_to_sweep: u32,
    pub action_mode: u32,
    pub out_reclaimed_bytes: u64,
    pub out_frozen_procs: u32,
    pub out_purged_procs: u32,
}

impl JetsamWatermarkSweepWire {
    pub const SIZE: usize = JETSAM_WATERMARK_SWEEP_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            target_reclaim_bytes: 0,
            max_band_to_sweep: 0,
            action_mode: 0,
            out_reclaimed_bytes: 0,
            out_frozen_procs: 0,
            out_purged_procs: 0,
        }
    }

    #[inline]
    pub const fn new(
        target_reclaim_bytes: u64,
        max_band_to_sweep: u32,
        action_mode: u32,
    ) -> Self {
        Self {
            target_reclaim_bytes,
            max_band_to_sweep,
            action_mode,
            out_reclaimed_bytes: 0,
            out_frozen_procs: 0,
            out_purged_procs: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; JETSAM_WATERMARK_SWEEP_WIRE_LEN] {
        let mut out = [0u8; JETSAM_WATERMARK_SWEEP_WIRE_LEN];
        out[0..8].copy_from_slice(&self.target_reclaim_bytes.to_le_bytes());
        out[8..12].copy_from_slice(&self.max_band_to_sweep.to_le_bytes());
        out[12..16].copy_from_slice(&self.action_mode.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_reclaimed_bytes.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_frozen_procs.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_purged_procs.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) -> bool {
        if dst.len() < JETSAM_WATERMARK_SWEEP_WIRE_LEN {
            return false;
        }
        dst[..JETSAM_WATERMARK_SWEEP_WIRE_LEN].copy_from_slice(&self.encode());
        true
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < JETSAM_WATERMARK_SWEEP_WIRE_LEN {
            return None;
        }
        Some(Self {
            target_reclaim_bytes: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            max_band_to_sweep: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            action_mode: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            out_reclaimed_bytes: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_frozen_procs: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_purged_procs: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
