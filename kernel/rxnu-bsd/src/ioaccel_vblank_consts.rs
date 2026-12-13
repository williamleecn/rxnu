#![forbid(unsafe_code)]

//! Stage M153 (`v29.3.0`) of Phase XXXI — Darwin IOKit `IOAcceleratorFamily2` / `IOFramebuffer`
//! (`/dev/ioaccel0`), `MTLSharedEvent` 64-Bit Monotonic Timeline Fence, W^X Command Buffer
//! Sanitizer, `CVDisplayLink` VBlank Phase Bus, `sysctl kern.ioaccel_vblank_summary` (`[1, 234]`),
//! and Fixed-Size Little-Endian `/dev/ioaccel0` `ioctl` Wire Codecs.

/// VFS character device path for Darwin IOKit `IOAcceleratorFamily2` & `IOFramebuffer` (`/dev/ioaccel0`).
pub const DEV_IOACCEL0_PATH: &str = "/dev/ioaccel0";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.ioaccel_vblank_summary` (`[1, 234]`).
pub const KERN_IOACCEL_VBLANK_SUMMARY_OID: i32 = 234;

/// Alias for `KERN_IOACCEL_VBLANK_SUMMARY_OID` (`234`).
pub const CTL_KERN_IOACCEL_VBLANK_SUMMARY: i32 = KERN_IOACCEL_VBLANK_SUMMARY_OID;

/// `IOAcceleratorFamily2` GPU command/resource buffer read protection bit (`1 << 0`).
pub const IOACCEL_MEM_READ: u32 = 1 << 0;

/// `IOAcceleratorFamily2` GPU command/resource buffer write protection bit (`1 << 1`).
pub const IOACCEL_MEM_WRITE: u32 = 1 << 1;

/// `IOAcceleratorFamily2` GPU shader executable memory protection bit (`1 << 2`).
pub const IOACCEL_MEM_EXEC_SHADER: u32 = 1 << 2;

/// Union of valid `IOACCEL_MEM_*` command buffer protection bits (`0x7`).
pub const IOACCEL_MEM_VALID_MASK: u32 =
    IOACCEL_MEM_READ | IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER;

/// Forbidden simultaneous writable + shader-executable (`W^X`) bit combination (`0x6`).
pub const IOACCEL_MEM_WX_MASK: u32 = IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER;

/// Nominal 60 Hz `CVDisplayLink` / `IOFramebuffer` vertical blanking interval in nanoseconds (`16_666_667` ns).
pub const CVDISPLAYLINK_REFRESH_60HZ_NS: u64 = 16_666_667;

/// `MtlSharedEventWire::op` selector to allocate a new 64-bit monotonic `MTLSharedEvent` (`1`).
pub const MTL_SHARED_EVENT_OP_CREATE: u32 = 1;

/// `MtlSharedEventWire::op` selector to signal an existing `MTLSharedEvent` monotonically (`2`).
pub const MTL_SHARED_EVENT_OP_SIGNAL: u32 = 2;

/// `MtlSharedEventWire::op` selector to query the current value of an `MTLSharedEvent` (`3`).
pub const MTL_SHARED_EVENT_OP_QUERY: u32 = 3;

/// Fixed byte length for `MtlSharedEventWire` (`24` bytes).
pub const MTL_SHARED_EVENT_WIRE_LEN: usize = 24;

/// Fixed byte length for `IoAccelCmdSubmitWire` (`24` bytes).
pub const IOACCEL_CMD_SUBMIT_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOWR('G', 1, MtlSharedEventWire)` (`24` bytes): create/signal/query `MTLSharedEvent`.
pub const IOACCEL_IOC_SHARED_EVENT: u64 = 0xC018_4701;

/// Darwin `ioctl` `_IOWR('G', 2, IoAccelCmdSubmitWire)` (`24` bytes): W^X-validated command buffer submit.
pub const IOACCEL_IOC_SUBMIT_CMD: u64 = 0xC018_4702;

/// 24-byte wire payload for `IOACCEL_IOC_SHARED_EVENT` (`0xC018_4701`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MtlSharedEventWire {
    /// Operation code (`1` = create, `2` = signal, `3` = query).
    pub op: u32,
    /// Kernel `MTLSharedEvent` identifier (`>= 1`).
    pub event_id: u32,
    /// Initial value (for `op == 1`) or monotonic target fence value (for `op == 2`).
    pub signal_value: u64,
    /// Current 64-bit timeline fence value returned by the kernel.
    pub out_current_value: u64,
}

impl MtlSharedEventWire {
    pub const SIZE: usize = MTL_SHARED_EVENT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            event_id: 0,
            signal_value: 0,
            out_current_value: 0,
        }
    }

    #[inline]
    pub const fn new(op: u32, event_id: u32, signal_value: u64) -> Self {
        Self {
            op,
            event_id,
            signal_value,
            out_current_value: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MTL_SHARED_EVENT_WIRE_LEN] {
        let mut out = [0u8; MTL_SHARED_EVENT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.event_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.signal_value.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_current_value.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MTL_SHARED_EVENT_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            event_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            signal_value: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_current_value: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}

/// 24-byte wire payload for `IOACCEL_IOC_SUBMIT_CMD` (`0xC018_4702`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoAccelCmdSubmitWire {
    /// Target `MTLSharedEvent` timeline fence identifier (`>= 1`).
    pub event_id: u32,
    /// `IOACCEL_MEM_*` memory protection flags (`W^X` enforced against `WRITE | EXEC_SHADER`).
    pub prot_flags: u32,
    /// Command buffer payload size in bytes (`> 0`).
    pub cmd_bytes: u64,
    /// Resulting `CVDisplayLink` VBlank phase sequence returned on successful submission.
    pub out_vblank_seq: u64,
}

impl IoAccelCmdSubmitWire {
    pub const SIZE: usize = IOACCEL_CMD_SUBMIT_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            event_id: 0,
            prot_flags: 0,
            cmd_bytes: 0,
            out_vblank_seq: 0,
        }
    }

    #[inline]
    pub const fn new(event_id: u32, prot_flags: u32, cmd_bytes: u64) -> Self {
        Self {
            event_id,
            prot_flags,
            cmd_bytes,
            out_vblank_seq: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOACCEL_CMD_SUBMIT_WIRE_LEN] {
        let mut out = [0u8; IOACCEL_CMD_SUBMIT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.event_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.prot_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.cmd_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.out_vblank_seq.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOACCEL_CMD_SUBMIT_WIRE_LEN {
            return None;
        }
        Some(Self {
            event_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            prot_flags: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            cmd_bytes: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            out_vblank_seq: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}
