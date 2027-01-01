#![forbid(unsafe_code)]

//! Stage M86 (`v16.1.0`) — Darwin `#496 mach_eventlink_signal`, `#497 mach_eventlink_wait_until`,
//! `#498 mach_eventlink_signal_wait_until` (`xnu/osfmk/mach/mach_eventlink_types.h`) &
//! `/dev/eventlink` Paired Mach Eventlink Real-Time Thread Handoff IPC ABI Constants & Wire Codecs.

/// Darwin BSD syscall `#496 mach_eventlink_signal(mach_port_name_t eventlink_port, uint64_t signal_count)`.
pub const SYS_MACH_EVENTLINK_SIGNAL_NUM: u32 = 496;

/// Darwin BSD syscall `#497 mach_eventlink_wait_until(mach_port_name_t eventlink_port, uint64_t wait_count, uint64_t deadline, kern_clock_id_t clock_id, mach_eventlink_signal_wait_option_t option)`.
pub const SYS_MACH_EVENTLINK_WAIT_UNTIL_NUM: u32 = 497;

/// Darwin BSD syscall `#498 mach_eventlink_signal_wait_until(mach_port_name_t eventlink_port, uint64_t wait_count, uint64_t signal_count, uint64_t deadline, kern_clock_id_t clock_id, mach_eventlink_signal_wait_option_t option)`.
pub const SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL_NUM: u32 = 498;

/// `CTL_KERN` leaf OID for `sysctl kern.mach_eventlink_summary` (`[1, 167]`).
pub const KERN_MACH_EVENTLINK_SUMMARY_OID: i32 = 167;
pub const CTL_KERN_MACH_EVENTLINK_SUMMARY: i32 = KERN_MACH_EVENTLINK_SUMMARY_OID;

/// VFS character device path for paired Mach Eventlink management (`/dev/eventlink`).
pub const DEV_EVENTLINK_PATH: &str = "/dev/eventlink";

/// Darwin `kern_clock_id_t` identifier for `KERN_CLOCK_MACH_ABSOLUTE_TIME`.
pub const KERN_CLOCK_MACH_ABSOLUTE_TIME: u32 = 1;

/// Darwin `mach_eventlink_create_option_t` flags (`xnu/osfmk/mach/mach_eventlink_types.h`).
pub const MELC_OPTION_NONE: u32 = 0;
pub const MELC_OPTION_NO_COPYIN: u32 = 0x1;
pub const MELC_OPTION_WITH_COPYIN: u32 = 0x2;
pub const MELC_VALID_OPTIONS_MASK: u32 = 0x3;

/// Darwin `mach_eventlink_signal_wait_option_t` flags (`xnu/osfmk/mach/mach_eventlink_types.h`).
pub const MELSW_OPTION_NONE: u32 = 0;
pub const MELSW_OPTION_NO_WAIT: u32 = 0x1;
pub const MELSW_VALID_OPTIONS_MASK: u32 = 0x1;

/// 64-bit packed return value encoding for Darwin `mach_eventlink_*` syscalls:
/// - Bits `0..=55`: 56-bit monotonic signal counter (`EVENTLINK_SIGNAL_COUNT_MASK`)
/// - Bits `56..=63`: 8-bit `kern_return_t` error code (`EVENTLINK_SIGNAL_ERROR_SHIFT`)
pub const EVENTLINK_SIGNAL_COUNT_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
pub const EVENTLINK_SIGNAL_ERROR_MASK: u64 = 0xFF;
pub const EVENTLINK_SIGNAL_ERROR_SHIFT: u32 = 56;

/// High-byte packed `kern_return_t` status codes for `mach_eventlink_*` return values.
pub const EVENTLINK_ERR_NONE: u8 = 0;
pub const EVENTLINK_ERR_INVALID_ARGUMENT: u8 = 4;
pub const EVENTLINK_ERR_ABORTED: u8 = 14;
pub const EVENTLINK_ERR_DESTROYED: u8 = 16;
pub const EVENTLINK_ERR_TIMED_OUT: u8 = 49;

/// Maximum concurrent active Mach Eventlink pairs tracked across the kernel.
pub const EVENTLINK_MAX_PAIRS: usize = 256;

/// Number of 64-byte cache-line-aligned `IrqRwLock` shards backing `MachEventlinkSubsystem`.
pub const EVENTLINK_SHARDS: usize = 16;

/// `/dev/eventlink` Darwin `ioctl` commands (`'E' = 0x45`).
///
/// - `EVENTLINK_IOC_CREATE_PAIR`: `_IOWR('E', 0x11, EventlinkCreateWire)` (`12` bytes)
/// - `EVENTLINK_IOC_DESTROY`: `_IOW('E', 0x12, uint32_t)` (`4` bytes)
pub const EVENTLINK_IOC_CREATE_PAIR: u64 = 0xC00C_4511;
pub const EVENTLINK_IOC_DESTROY: u64 = 0x8004_4512;

/// Fixed wire payload sizes for `/dev/eventlink` `ioctl` commands.
pub const EVENTLINK_CREATE_WIRE_LEN: usize = 12;
pub const EVENTLINK_DESTROY_WIRE_LEN: usize = 4;

/// Packs a 56-bit eventlink signal counter and 8-bit high-byte error code into a 64-bit return value.
#[inline]
pub const fn encode_eventlink_retval(count: u64, err: u8) -> u64 {
    (count & EVENTLINK_SIGNAL_COUNT_MASK)
        | (((err as u64) & EVENTLINK_SIGNAL_ERROR_MASK) << EVENTLINK_SIGNAL_ERROR_SHIFT)
}

/// Unpacks a 64-bit `mach_eventlink_*` return value into `(signal_count_56, error_code_u8)`.
#[inline]
pub const fn decode_eventlink_retval(retval: u64) -> (u64, u8) {
    (
        retval & EVENTLINK_SIGNAL_COUNT_MASK,
        ((retval >> EVENTLINK_SIGNAL_ERROR_SHIFT) & EVENTLINK_SIGNAL_ERROR_MASK) as u8,
    )
}

/// 12-byte wire structure passed to `ioctl(fd, EVENTLINK_IOC_CREATE_PAIR, &mut wire)` on `/dev/eventlink`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EventlinkCreateWire {
    pub option: u32,
    pub out_port_a: u32,
    pub out_port_b: u32,
}

const _: () = assert!(core::mem::size_of::<EventlinkCreateWire>() == EVENTLINK_CREATE_WIRE_LEN);

impl EventlinkCreateWire {
    pub const SIZE: usize = EVENTLINK_CREATE_WIRE_LEN;

    /// Constructs a new `EventlinkCreateWire` request payload.
    #[inline]
    pub const fn new(option: u32) -> Self {
        Self {
            option,
            out_port_a: 0,
            out_port_b: 0,
        }
    }

    /// Encodes `self` into a 12-byte little-endian `EVENTLINK_IOC_CREATE_PAIR` wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; EVENTLINK_CREATE_WIRE_LEN] {
        let mut out = [0u8; EVENTLINK_CREATE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.option.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_port_a.to_le_bytes());
        out[8..12].copy_from_slice(&self.out_port_b.to_le_bytes());
        out
    }

    /// Decodes a 12-byte little-endian `EVENTLINK_IOC_CREATE_PAIR` wire buffer.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < EVENTLINK_CREATE_WIRE_LEN {
            return None;
        }
        Some(Self {
            option: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            out_port_a: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            out_port_b: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        })
    }
}
