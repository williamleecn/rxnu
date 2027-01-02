//! Stage M99 (`v18.4.0`) — PCIe Intel `6300ESB` Hardware Watchdog Timer (`-device i6300esb`,
//! PCI `8086:25ab`) & Intel VT-d IOMMU Domain `20` (`IOVA = 0x3D00_0000`) Register Offsets,
//! Two-Step BAR0 MMIO Unlock Sequence (`0x0080 -> 0x0086`), 20-Bit Stage Preload Conversion
//! Helpers, Supervisor Heartbeat DMA Wire Codec, and `SeqLock<I6300EsbWdogTelemetry>`.

/// Intel Corporation PCI Vendor ID.
pub const INTEL_VENDOR_ID: u16 = 0x8086;

/// Intel `6300ESB` Watchdog Timer PCI Device ID (`8086:25ab`).
pub const I6300ESB_WDOG_DEV_ID: u16 = 0x25AB;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `i6300esb` Watchdog Supervisor.
pub const I6300ESB_VTD_DOMAIN_ID: u16 = 20;

/// Base non-identity IOVA (`0x3D00_0000`) mapped in Intel VT-d Domain `20` for the 4 KiB supervisor heartbeat page.
pub const I6300ESB_IOVA_BASE: u64 = 0x0000_0000_3D00_0000;

/// Size in bytes of the 4 KiB `DmaCoherent` supervisor heartbeat page mapped at `I6300ESB_IOVA_BASE`.
pub const I6300ESB_HEARTBEAT_PAGE_BYTES: usize = 4096;

/// 64-bit ASCII signature (`"ESB6300W"`) written at offset `0` of the VT-d Domain `20` heartbeat DMA page.
pub const I6300ESB_HEARTBEAT_MAGIC: u64 = 0x4553_4236_3330_3057;

/// PCI configuration space offset `0x60` (`u16`): Watchdog Configuration Register (`ESB_CONFIG_REG`).
pub const ESB_CONFIG_REG: usize = 0x60;
/// `ESB_CONFIG_REG` bits `1:0`: Stage-1 interrupt type select mask (`0x03 = disabled`).
pub const ESB_WDT_INT_TYPE_MASK: u16 = 0x0003;
/// `ESB_CONFIG_REG` bit `2`: Watchdog reset output enable (`WDT_CONFIG.OUTPUT_EN`).
pub const ESB_WDT_OUTPUT_EN: u16 = 1 << 2;
/// `ESB_CONFIG_REG` bit `5`: Prescaler clock mode (`1 = ~1 kHz / 1 ms`, `0 = ~1 MHz / 1 us`).
pub const ESB_WDT_FREQ_1KHZ: u16 = 1 << 5;

/// PCI configuration space offset `0x68` (`u8`): Watchdog Lock Register (`ESB_LOCK_REG`).
pub const ESB_LOCK_REG: usize = 0x68;
/// `ESB_LOCK_REG` bit `0`: Locks `WDT_ENABLE` & `WDT_LOCK` bits until hard PCI reset.
pub const ESB_WDT_LOCK: u8 = 0x01;
/// `ESB_LOCK_REG` bit `1`: Enables the Intel `6300ESB` watchdog countdown hardware.
pub const ESB_WDT_ENABLE: u8 = 0x02;
/// `ESB_LOCK_REG` bit `2`: Watchdog timeout occurred status latch.
pub const ESB_WDT_TOUT: u8 = 0x04;

/// Minimum byte length of the 16-byte Intel `6300ESB` BAR0 MMIO register aperture.
pub const ESB_BAR0_MIN_BYTES: usize = 16;

/// BAR0 MMIO offset `0x00` (`u32`): Stage-1 Preload Value Register (`ESB_TIMER1_REG`, 20-bit).
pub const ESB_TIMER1_REG: usize = 0x00;

/// BAR0 MMIO offset `0x04` (`u32`): Stage-2 Preload Value Register (`ESB_TIMER2_REG`, 20-bit).
pub const ESB_TIMER2_REG: usize = 0x04;

/// 20-bit preload value mask (`0x000F_FFFF`, max `1_048_575` prescaled ticks per stage).
pub const ESB_TIMER_PRELOAD_MASK: u32 = 0x000F_FFFF;

/// BAR0 MMIO offset `0x08` (`u32`): General Interrupt Status Register (`ESB_GINTSR_REG`).
pub const ESB_GINTSR_REG: usize = 0x08;

/// BAR0 MMIO offset `0x0C` (`u16`): Unlock & Reload Control Register (`ESB_RELOAD_REG`).
pub const ESB_RELOAD_REG: usize = 0x0C;

/// Step 1 magic word written to `ESB_RELOAD_REG (0x0C)` in the Intel `6300ESB` unlock sequence.
pub const ESB_UNLOCK1: u16 = 0x0080;

/// Step 2 magic word written to `ESB_RELOAD_REG (0x0C)` in the Intel `6300ESB` unlock sequence.
pub const ESB_UNLOCK2: u16 = 0x0086;

/// Reload command bit (`bit 8`) written to `ESB_RELOAD_REG (0x0C)` after `0x0080 -> 0x0086` unlock.
pub const ESB_WDT_RELOAD: u16 = 0x0100;

/// Previous-timeout status/W1C bit (`bit 9`) in `ESB_RELOAD_REG (0x0C)`.
pub const ESB_WDT_TIMEOUT: u16 = 0x0200;

/// Default watchdog timeout in seconds (`30` seconds -> `30_000` ticks).
pub const DEFAULT_WDOG_TIMEOUT_SECS: u32 = 30;

/// Minimum supported watchdog timeout in seconds.
pub const MIN_WDOG_TIMEOUT_SECS: u32 = 1;

/// Maximum supported watchdog timeout in seconds (`1024` seconds -> `1_024_000 <= 0x000F_FFFF`).
pub const MAX_WDOG_TIMEOUT_SECS: u32 = 1024;

/// Prescaled Intel `6300ESB` stage tick frequency (`1_000` ticks/second, ~1 ms per tick).
pub const ESB_STAGE_TICKS_PER_SEC: u32 = 1000;

/// Returns the canonical two-step BAR0 MMIO unlock write sequence `[(0x0C, 0x0080), (0x0C, 0x0086)]`.
#[inline]
pub const fn esb_unlock_mmio_sequence() -> [(usize, u16); 2] {
    [(ESB_RELOAD_REG, ESB_UNLOCK1), (ESB_RELOAD_REG, ESB_UNLOCK2)]
}

/// Returns the canonical three-write BAR0 MMIO keepalive ping sequence (`0x0080 -> 0x0086 -> 0x0100`).
#[inline]
pub const fn esb_keepalive_mmio_sequence() -> [(usize, u16); 3] {
    [
        (ESB_RELOAD_REG, ESB_UNLOCK1),
        (ESB_RELOAD_REG, ESB_UNLOCK2),
        (ESB_RELOAD_REG, ESB_WDT_RELOAD),
    ]
}

/// Converts `secs` (`1..=1024`) to a 20-bit Intel `6300ESB` stage preload value (`1..=0x000F_FFFF`)
/// at ~1 kHz (`1 ms`) stage prescaling; returns `None` when `secs == 0 || secs > 1024`.
#[inline]
pub const fn seconds_to_esb_preload(secs: u32) -> Option<u32> {
    if secs < MIN_WDOG_TIMEOUT_SECS || secs > MAX_WDOG_TIMEOUT_SECS {
        return None;
    }
    let ticks = secs * ESB_STAGE_TICKS_PER_SEC;
    if ticks > ESB_TIMER_PRELOAD_MASK {
        Some(ESB_TIMER_PRELOAD_MASK)
    } else {
        Some(ticks)
    }
}

/// Converts a 20-bit Intel `6300ESB` stage preload value back into whole seconds (`0` if `preload` is `0`,
/// otherwise `>= 1` second).
#[inline]
pub const fn esb_preload_to_seconds(preload: u32) -> u32 {
    let masked = preload & ESB_TIMER_PRELOAD_MASK;
    if masked == 0 {
        return 0;
    }
    let secs = masked / ESB_STAGE_TICKS_PER_SEC;
    if secs == 0 {
        1
    } else {
        secs
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleIntel6300ESBWatchdog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I6300EsbWdogTelemetry {
    pub vtd_domain_id: u16,
    pub lock_reg: u8,
    pub armed: u8,
    pub timeout_secs: u32,
    pub preload_ticks: u32,
    pub keepalive_pings: u64,
    pub timeout_updates: u64,
    pub vtd_fault_checks: u64,
    pub last_vtd_fsts: u32,
}

impl Default for I6300EsbWdogTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl I6300EsbWdogTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vtd_domain_id: I6300ESB_VTD_DOMAIN_ID,
            lock_reg: 0,
            armed: 0,
            timeout_secs: 0,
            preload_ticks: 0,
            keepalive_pings: 0,
            timeout_updates: 0,
            vtd_fault_checks: 0,
            last_vtd_fsts: 0,
        }
    }
}

/// 48-byte little-endian supervisor heartbeat frame mirrored into the VT-d Domain `20` DMA page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EsbSupervisorHeartbeatRecord {
    pub magic: u64,
    pub vtd_domain_id: u16,
    pub lock_reg: u8,
    pub armed: u8,
    pub timeout_secs: u32,
    pub preload_ticks: u32,
    pub last_vtd_fsts: u32,
    pub keepalive_pings: u64,
    pub timeout_updates: u64,
    pub vtd_fault_checks: u64,
}

impl EsbSupervisorHeartbeatRecord {
    pub const SIZE: usize = 48;

    #[inline]
    pub const fn from_telemetry(t: I6300EsbWdogTelemetry) -> Self {
        Self {
            magic: I6300ESB_HEARTBEAT_MAGIC,
            vtd_domain_id: t.vtd_domain_id,
            lock_reg: t.lock_reg,
            armed: t.armed,
            timeout_secs: t.timeout_secs,
            preload_ticks: t.preload_ticks,
            last_vtd_fsts: t.last_vtd_fsts,
            keepalive_pings: t.keepalive_pings,
            timeout_updates: t.timeout_updates,
            vtd_fault_checks: t.vtd_fault_checks,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.magic.to_le_bytes());
        out[8..10].copy_from_slice(&self.vtd_domain_id.to_le_bytes());
        out[10] = self.lock_reg;
        out[11] = self.armed;
        out[12..16].copy_from_slice(&self.timeout_secs.to_le_bytes());
        out[16..20].copy_from_slice(&self.preload_ticks.to_le_bytes());
        out[20..24].copy_from_slice(&self.last_vtd_fsts.to_le_bytes());
        out[24..32].copy_from_slice(&self.keepalive_pings.to_le_bytes());
        out[32..40].copy_from_slice(&self.timeout_updates.to_le_bytes());
        out[40..48].copy_from_slice(&self.vtd_fault_checks.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let magic = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        if magic != I6300ESB_HEARTBEAT_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            vtd_domain_id: u16::from_le_bytes([raw[8], raw[9]]),
            lock_reg: raw[10],
            armed: raw[11],
            timeout_secs: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            preload_ticks: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            last_vtd_fsts: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            keepalive_pings: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            timeout_updates: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            vtd_fault_checks: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

// === WAVE 28 TRACK 3 (PHASE 170) SPEC PARITY ===
/// Canonical Intel `6300ESB` Watchdog PCI Vendor ID alias (`0x8086`).
pub const ESB_PCI_VENDOR_ID: u16 = INTEL_VENDOR_ID;

/// Canonical Intel `6300ESB` Watchdog PCI Device ID alias (`0x25AB`).
pub const ESB_PCI_DEVICE_ID: u16 = I6300ESB_WDOG_DEV_ID;

/// `ESB_CONFIG_REG` (`0x60`) stage-1 action/interrupt select mask (`bits 1:0`).
pub const ESB_WDT_ACT_MASK: u16 = ESB_WDT_INT_TYPE_MASK;

/// `ESB_CONFIG_REG` (`0x60`) reboot/reset output enable bit (`bit 2`).
pub const ESB_WDT_REBOOT: u16 = ESB_WDT_OUTPUT_EN;

/// `ESB_CONFIG_REG` (`0x60`) stage-1 interrupt mode encodings (`bits 1:0`).
pub const ESB_WDT_INT_IRQ: u16 = 0x0000;
pub const ESB_WDT_INT_SMI: u16 = 0x0002;
pub const ESB_WDT_INT_NONE: u16 = 0x0003;

/// `ESB_CONFIG_REG` (`0x60`) `WDT_FUNC` bit (`bit 4`): `0` = reboot, `1` = free-running.
pub const ESB_WDT_FUNC_REBOOT: u16 = 0x0000;
pub const ESB_WDT_FUNC_FREE_RUN: u16 = 1 << 4;

/// Prescaled 1 MHz clock frequency (`1_000_000` ticks/second, ~1 us per tick).
pub const ESB_STAGE_TICKS_PER_SEC_1MHZ: u32 = 1_000_000;

/// Converts `secs` to a 20-bit Intel `6300ESB` stage preload tick count at the default 1 kHz prescaler.
/// Returns `None` if `secs == 0 || secs > MAX_WDOG_TIMEOUT_SECS`.
#[inline]
pub const fn esb_seconds_to_preload_ticks(secs: u32) -> Option<u32> {
    seconds_to_esb_preload(secs)
}

/// Converts `secs` to a 20-bit Intel `6300ESB` stage preload tick count for either 1 kHz (`use_1khz = true`)
/// or 1 MHz (`use_1khz = false`) prescaling. Returns `None` if `secs == 0` or the tick count overflows 20 bits.
#[inline]
pub const fn esb_seconds_to_preload_ticks_prescaled(secs: u32, use_1khz: bool) -> Option<u32> {
    if secs == 0 {
        return None;
    }
    let rate = if use_1khz {
        ESB_STAGE_TICKS_PER_SEC
    } else {
        ESB_STAGE_TICKS_PER_SEC_1MHZ
    };
    match secs.checked_mul(rate) {
        Some(ticks) if ticks <= ESB_TIMER_PRELOAD_MASK => Some(ticks),
        _ => None,
    }
}
