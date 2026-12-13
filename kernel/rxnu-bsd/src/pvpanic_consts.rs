#![forbid(unsafe_code)]

//! Stage M104 (`v19.4.0`) — BSD `/dev/pvpanic0` QEMU `pvpanic-pci` (`1b36:0011`, Intel VT-d
//! Domain `21`, `IOVA = 0x3E00_0000`) Character Device `ioctl` Constants (`0x4004_5001`..`0x4020_5004`),
//! 64-Byte `PanicCrumbWire` Codec, Darwin `#185 sys_panic_with_data` Diagnostic Crumb Ring Bounds,
//! and `sysctl kern.pvpanic_summary` (`[1, 185]`) Telemetry Snapshot.

use alloc::format;
use alloc::string::String;

/// VFS character device path for the QEMU PCIe crash/panic telemetry controller `/dev/pvpanic0`.
pub const DEV_PVPANIC0_PATH: &str = "/dev/pvpanic0";

/// Darwin `ioctl` `_IOR('P', 1, u32)`: reads 32-bit `pvpanic` host event capability bitmask.
pub const PVPANIC_IOC_GET_CAPS: u64 = 0x4004_5001;

/// Darwin `ioctl` `_IO('P', 2)`: emits non-fatal `PVPANIC_CRASH_LOADED (0x02)` QMP handshake.
pub const PVPANIC_IOC_ARM_CRASH_LOADED: u64 = 0x2000_5002;

/// Darwin `ioctl` `_IOW('P', 3, [u8; 64])`: stages a 64-byte diagnostic panic crumb into the kernel ring.
pub const PVPANIC_IOC_STAGE_PANIC_CRUMB: u64 = 0x8040_5003;

/// Darwin `ioctl` `_IOR('P', 4, [u64; 4])`: reads 32-byte (`[u64; 4]`) lock-free `pvpanic` telemetry.
pub const PVPANIC_IOC_GET_TELEMETRY: u64 = 0x4020_5004;

/// Darwin BSD syscall `#185` (`sys_panic_with_data`).
pub const SYS_PANIC_WITH_DATA: u32 = 185;

/// Fixed circular ring capacity (`16` entries) for staged diagnostic `PanicCrumbRecord` items.
pub const PANIC_CRUMB_RING_CAPACITY: usize = 16;

/// Non-fatal diagnostic crumb capture flag (`0x8000_0000`) passed to `/dev/pvpanic0` & `#185`.
pub const PVPANIC_DIAG_NONFATAL_FLAG: u32 = 0x8000_0000;

/// `sysctl` MIB leaf OID for `kern.pvpanic_summary` (`[CTL_KERN = 1, 185]`).
pub const KERN_PVPANIC_SUMMARY_OID: i32 = 185;
pub const CTL_KERN_PVPANIC_SUMMARY: i32 = KERN_PVPANIC_SUMMARY_OID;

/// QEMU `pvpanic-pci` PCI identifiers & Intel VT-d IOMMU Domain `21` parameters.
pub const PVPANIC_PCI_VENDOR_ID: u16 = 0x1b36;
pub const PVPANIC_PCI_DEVICE_ID: u16 = 0x0011;
pub const PVPANIC_VTD_DOMAIN_ID: u16 = 21;
pub const PVPANIC_DMA_IOVA_BASE: u64 = 0x3E00_0000;

/// QEMU `pvpanic-pci` BAR0 `offset 0x00` event register bits (`0x01` = fatal VM pause, `0x02` = non-fatal QMP).
pub const PVPANIC_REG_EVENTS_OFFSET: usize = 0x00;
pub const PVPANIC_EVENT_PANICKED: u8 = 0x01;
pub const PVPANIC_EVENT_CRASH_LOADED: u8 = 0x02;
pub const PVPANIC_KNOWN_EVENTS_MASK: u8 = 0x03;

/// Hardware bridge hook command selectors for `PvPanicHwHookFn`:
/// `1 = arm_crash_loaded() -> Some(written_mask)`, `2 = read_host_caps() -> Some(host_caps)`.
pub const PVPANIC_HW_CMD_ARM_CRASH_LOADED: u32 = 1;
pub const PVPANIC_HW_CMD_GET_CAPS: u32 = 2;

/// Wire payload byte sizes for `/dev/pvpanic0` `ioctl` commands and `#185 sys_panic_with_data`.
pub const PVPANIC_CAPS_WIRE_LEN: usize = 4;
pub const PVPANIC_CRUMB_UUID_LEN: usize = 16;
pub const PVPANIC_CRUMB_MSG_MAX_LEN: usize = 40;
pub const PVPANIC_CRUMB_WIRE_LEN: usize = 64;
pub const PVPANIC_TELEMETRY_WORDS: usize = 4;
pub const PVPANIC_TELEMETRY_WIRE_LEN: usize = 32;
pub const PANIC_WITH_DATA_MAX_DATA_LEN: usize = 2048;
pub const PANIC_WITH_DATA_MAX_MSG_LEN: usize = 256;

/// Strictly strips `PVPANIC_EVENT_PANICKED (0x01)` on all non-fatal BSD/ioctl paths.
#[inline]
pub const fn mask_nonfatal_pvpanic_bits(val: u8) -> u8 {
    (val & PVPANIC_KNOWN_EVENTS_MASK) & !PVPANIC_EVENT_PANICKED
}

/// Packs `(hw_pci, host_caps, vtd_domain)` into word `0` of `PVPANIC_IOC_GET_TELEMETRY` (`[u64; 4]`).
#[inline]
pub const fn pack_pvpanic_status_word(hw_pci: bool, host_caps: u8, vtd_domain: u16) -> u64 {
    let online_bit = if hw_pci { 1u64 } else { 0u64 };
    online_bit | ((host_caps as u64) << 8) | ((vtd_domain as u64) << 16)
}

/// Encodes `[u64; 4]` telemetry words into a 32-byte little-endian `PVPANIC_IOC_GET_TELEMETRY` buffer.
#[inline]
pub fn encode_telemetry_words(words: &[u64; PVPANIC_TELEMETRY_WORDS]) -> [u8; PVPANIC_TELEMETRY_WIRE_LEN] {
    let mut out = [0u8; PVPANIC_TELEMETRY_WIRE_LEN];
    out[0..8].copy_from_slice(&words[0].to_le_bytes());
    out[8..16].copy_from_slice(&words[1].to_le_bytes());
    out[16..24].copy_from_slice(&words[2].to_le_bytes());
    out[24..32].copy_from_slice(&words[3].to_le_bytes());
    out
}

/// Decodes a 32-byte little-endian `PVPANIC_IOC_GET_TELEMETRY` buffer into `[u64; 4]`.
#[inline]
pub fn decode_telemetry_words(raw: &[u8]) -> Option<[u64; PVPANIC_TELEMETRY_WORDS]> {
    if raw.len() < PVPANIC_TELEMETRY_WIRE_LEN {
        return None;
    }
    Some([
        u64::from_le_bytes([raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]]),
        u64::from_le_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]),
        u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]),
        u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]),
    ])
}

/// 64-byte wire payload passed to `ioctl(fd, PVPANIC_IOC_STAGE_PANIC_CRUMB, &crumb)` (`0x8040_5003`):
/// - `[0..16]`  `uuid: [u8; 16]`
/// - `[16..20]` `flags: u32` (little-endian)
/// - `[20..24]` `msg_len: u32` (little-endian, `0..=40`)
/// - `[24..64]` `msg: [u8; 40]` (ASCII diagnostic message)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PanicCrumbWire {
    pub uuid: [u8; PVPANIC_CRUMB_UUID_LEN],
    pub flags: u32,
    pub msg_len: u32,
    pub msg: [u8; PVPANIC_CRUMB_MSG_MAX_LEN],
}

impl Default for PanicCrumbWire {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl PanicCrumbWire {
    pub const SIZE: usize = PVPANIC_CRUMB_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            uuid: [0u8; PVPANIC_CRUMB_UUID_LEN],
            flags: 0,
            msg_len: 0,
            msg: [0u8; PVPANIC_CRUMB_MSG_MAX_LEN],
        }
    }

    pub fn from_parts(uuid: [u8; PVPANIC_CRUMB_UUID_LEN], flags: u32, message: &[u8]) -> Self {
        let mut msg = [0u8; PVPANIC_CRUMB_MSG_MAX_LEN];
        let take = message.len().min(PVPANIC_CRUMB_MSG_MAX_LEN);
        msg[..take].copy_from_slice(&message[..take]);
        Self {
            uuid,
            flags,
            msg_len: take as u32,
            msg,
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..16].copy_from_slice(&self.uuid);
        out[16..20].copy_from_slice(&self.flags.to_le_bytes());
        out[20..24].copy_from_slice(&self.msg_len.to_le_bytes());
        out[24..64].copy_from_slice(&self.msg);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut uuid = [0u8; PVPANIC_CRUMB_UUID_LEN];
        uuid.copy_from_slice(&raw[0..16]);
        let flags = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let msg_len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        if (msg_len as usize) > PVPANIC_CRUMB_MSG_MAX_LEN {
            return None;
        }
        let mut msg = [0u8; PVPANIC_CRUMB_MSG_MAX_LEN];
        msg.copy_from_slice(&raw[24..64]);
        Some(Self {
            uuid,
            flags,
            msg_len,
            msg,
        })
    }

    #[inline]
    pub fn message_slice(&self) -> &[u8] {
        let bounded = (self.msg_len as usize).min(PVPANIC_CRUMB_MSG_MAX_LEN);
        if bounded > 0 {
            let slice = &self.msg[..bounded];
            let trimmed = slice.iter().position(|&b| b == 0).unwrap_or(bounded);
            &slice[..trimmed]
        } else {
            let nul = self
                .msg
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(PVPANIC_CRUMB_MSG_MAX_LEN);
            &self.msg[..nul]
        }
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot backing `sysctl [1, 185]` (`kern.pvpanic_summary`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PvPanicBsdTelemetrySnapshot {
    pub hw_pci: bool,
    pub vtd_domain: u16,
    pub host_caps: u8,
    pub crash_loaded: u64,
    pub staged_crumbs: u64,
    pub panic_data_calls: u64,
}

impl Default for PvPanicBsdTelemetrySnapshot {
    fn default() -> Self {
        Self::initial()
    }
}

impl PvPanicBsdTelemetrySnapshot {
    #[inline]
    pub const fn initial() -> Self {
        Self {
            hw_pci: false,
            vtd_domain: PVPANIC_VTD_DOMAIN_ID,
            host_caps: 0,
            crash_loaded: 0,
            staged_crumbs: 0,
            panic_data_calls: 0,
        }
    }

    #[inline]
    pub const fn telemetry_words(&self, hw_pci: bool) -> [u64; PVPANIC_TELEMETRY_WORDS] {
        [
            pack_pvpanic_status_word(hw_pci, self.host_caps, self.vtd_domain),
            self.crash_loaded,
            self.staged_crumbs,
            self.panic_data_calls,
        ]
    }

    #[inline]
    pub fn format_sysctl_summary(&self, hw_pci: bool, seqlock_seq: u64) -> String {
        format!(
            "hw_pci={} vtd_domain={} host_caps=0x{:x} crash_loaded={} staged_crumbs={} panic_data_calls={} seqlock_seq={}",
            u8::from(hw_pci),
            self.vtd_domain,
            self.host_caps,
            self.crash_loaded,
            self.staged_crumbs,
            self.panic_data_calls,
            seqlock_seq,
        )
    }
}
