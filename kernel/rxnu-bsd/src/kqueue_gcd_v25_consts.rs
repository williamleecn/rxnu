#![forbid(unsafe_code)]

//! Stage M130 (`v25.0.0` Quarter-Bicentennial Milestone GA — 130th Milestone &
//! 26 Intel VT-d IOMMU Domains!) — Darwin `kqueue` Grand Central Dispatch (`GCD`)
//! Completeness (`EVFILT_MACHPORT = -8` Inline Receive & Port-Set Wakeup,
//! `EVFILT_USER = -10` `NOTE_TRIGGER` / `NOTE_FF*` Bitwise Algebra,
//! `EVFILT_SOCK = -13` Socket State Notifications, `#375 kevent_id` Dynamic Workloop Table)
//! & `sysctl [1, 211]` (`kern.kqueue_gcd_v25_summary`) Constants and 64-Byte Wire Codec.

/// XNU BSD syscall number `#369` (`kevent64`).
pub const SYS_KEVENT64_NUM: u32 = 369;

/// XNU BSD syscall number `#374` (`kevent_qos`).
pub const SYS_KEVENT_QOS_NUM: u32 = 374;

/// XNU BSD syscall number `#375` (`kevent_id`).
pub const SYS_KEVENT_ID_NUM: u32 = 375;

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.kqueue_gcd_v25_summary` (`[1, 211]`).
pub const KERN_KQUEUE_GCD_V25_SUMMARY_OID: i32 = 211;

/// Stage M130 (`Phase XXVI`) Quarter-Bicentennial Milestone GA release tag (`"v25.0.0"`).
pub const RXNU_V25_RELEASE_TAG: &str = "v25.0.0";

/// Cumulative completed RXNU milestone count at `v25.0.0` GA (`130`).
pub const RXNU_V25_MILESTONE_COUNT: u32 = 130;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v25.0.0` GA (`26`).
pub const RXNU_V25_VTD_DOMAINS: u32 = 26;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v25.0.0` GA (`455`).
pub const RXNU_V25_BSD_SYSCALL_PARITY: u32 = 455;

/// Darwin `xnu/bsd/sys/event.h` Mach port & port-set filter (`EVFILT_MACHPORT = -8`).
pub const EVFILT_MACHPORT_DARWIN: i16 = -8;

/// Darwin `xnu/bsd/sys/event.h` user-triggered GCD event filter (`EVFILT_USER = -10`).
pub const EVFILT_USER_DARWIN: i16 = -10;

/// Darwin `xnu/bsd/sys/event.h` socket state notification filter (`EVFILT_SOCK = -13`).
pub const EVFILT_SOCK_DARWIN: i16 = -13;

/// `EV_ADD` (`0x0001`): add event to workloop kqueue (`EV_ADD` implies enable unless `EV_DISABLE`).
pub const EV_ADD_FLAG: u16 = 0x0001;

/// `EV_DELETE` (`0x0002`): remove registered knote from workloop kqueue.
pub const EV_DELETE_FLAG: u16 = 0x0002;

/// `EV_ENABLE` (`0x0004`): permit `kevent_id` to return event when triggered.
pub const EV_ENABLE_FLAG: u16 = 0x0004;

/// `EV_DISABLE` (`0x0008`): suppress delivery of knote without deleting registration.
pub const EV_DISABLE_FLAG: u16 = 0x0008;

/// `EV_ONESHOT` (`0x0010`): automatically delete knote after first event delivery.
pub const EV_ONESHOT_FLAG: u16 = 0x0010;

/// `EV_CLEAR` (`0x0020`): reset ready/pending state after event is retrieved (edge-triggered).
pub const EV_CLEAR_FLAG: u16 = 0x0020;

/// `EV_RECEIPT` (`0x0040`): force `EV_ERROR` status receipt without draining pending events.
pub const EV_RECEIPT_FLAG: u16 = 0x0040;

/// `EV_DISPATCH` (`0x0080`): disable knote automatically after event delivery.
pub const EV_DISPATCH_FLAG: u16 = 0x0080;

/// `EV_ERROR` (`0x4000`): error status flag on output kevent entry.
pub const EV_ERROR_FLAG: u16 = 0x4000;

/// `EVFILT_USER` (`xnu/bsd/sys/event.h`): activate knote for delivery (`0x0100_0000`).
pub const NOTE_TRIGGER: u32 = 0x0100_0000;

/// `EVFILT_USER`: ignore input `fflags` data bits (`0x0000_0000`).
pub const NOTE_FFNOP: u32 = 0x0000_0000;

/// `EVFILT_USER`: bitwise AND stored 24-bit `fflags` with input (`0x4000_0000`).
pub const NOTE_FFAND: u32 = 0x4000_0000;

/// `EVFILT_USER`: bitwise OR stored 24-bit `fflags` with input (`0x8000_0000`).
pub const NOTE_FFOR: u32 = 0x8000_0000;

/// `EVFILT_USER`: copy input 24-bit `fflags` into knote (`0xC000_0000`).
pub const NOTE_FFCOPY: u32 = 0xC000_0000;

/// `EVFILT_USER`: 2-bit control operation mask (`0xC000_0000`).
pub const NOTE_FFCTRLMASK: u32 = 0xC000_0000;

/// `EVFILT_USER`: 24-bit user payload flags mask (`0x00FF_FFFF`).
pub const NOTE_FFLAGSMASK: u32 = 0x00FF_FFFF;

/// `EVFILT_SOCK` (`xnu/bsd/sys/event.h`): socket connection info updated (`0x0000_0001`).
pub const NOTE_CONNINFO_UPDATED: u32 = 0x0000_0001;

/// `EVFILT_SOCK` (`xnu/bsd/sys/event.h`): socket connected (`0x0000_0002`).
pub const NOTE_CONNECTED: u32 = 0x0000_0002;

/// `EVFILT_SOCK` (`xnu/bsd/sys/event.h`): socket disconnected (`0x0000_0004`).
pub const NOTE_DISCONNECTED: u32 = 0x0000_0004;

/// `EVFILT_MACHPORT`: `MACH_RCV_MSG` (`0x0000_0002`) inline Mach message receive flag.
pub const MACH_RCV_MSG_FFLAG: u32 = 0x0000_0002;

/// Canonical 64-byte wire size for `#375 kevent_id` `KeventIdQosWire` entries.
pub const KEVENT_ID_WIRE_LEN: usize = 64;

/// Maximum `#375 kevent_id` changelist entries copied per syscall batch (`64`).
pub const MAX_KEVENT_ID_CHANGES: usize = 64;

/// Bounded inline Mach message preview capacity stored per `EVFILT_MACHPORT` knote (`256` bytes).
pub const MAX_MACHPORT_INLINE_PREVIEW_LEN: usize = 256;

/// Applies exact XNU `filt_usertouch` (`NOTE_FFNOP` / `NOTE_FFAND` / `NOTE_FFOR` / `NOTE_FFCOPY`)
/// bitwise algebra onto the 24-bit `NOTE_FFLAGSMASK` state of an `EVFILT_USER` knote.
#[inline]
pub const fn apply_evfilt_user_fflags(current_fflags: u32, input_fflags: u32) -> u32 {
    let cur = current_fflags & NOTE_FFLAGSMASK;
    let arg = input_fflags & NOTE_FFLAGSMASK;
    match input_fflags & NOTE_FFCTRLMASK {
        NOTE_FFNOP => cur,
        NOTE_FFAND => cur & arg,
        NOTE_FFOR => cur | arg,
        NOTE_FFCOPY => arg,
        _ => cur,
    }
}

/// 64-byte wire descriptor for `#375 kevent_id` workloop batches (`struct kevent_qos_s`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct KeventIdQosWire {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub qos: i32,
    pub udata: u64,
    pub fflags: u32,
    pub xflags: u32,
    pub data: i64,
    pub ext: [u64; 4],
}

/// Alias for 64-byte `#375 kevent_id` QoS wire frame (`KeventIdQosWire`).
pub type KeventQos64Wire = KeventIdQosWire;

impl KeventIdQosWire {
    /// Wire length in bytes (`64`).
    pub const SIZE: usize = KEVENT_ID_WIRE_LEN;

    /// Encodes this `KeventIdQosWire` into its canonical 64-byte little-endian wire layout.
    #[inline]
    pub fn encode(&self) -> [u8; KEVENT_ID_WIRE_LEN] {
        let mut out = [0u8; KEVENT_ID_WIRE_LEN];
        out[0..8].copy_from_slice(&self.ident.to_le_bytes());
        out[8..10].copy_from_slice(&self.filter.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.qos.to_le_bytes());
        out[16..24].copy_from_slice(&self.udata.to_le_bytes());
        out[24..28].copy_from_slice(&self.fflags.to_le_bytes());
        out[28..32].copy_from_slice(&self.xflags.to_le_bytes());
        out[32..40].copy_from_slice(&self.data.to_le_bytes());
        out[40..48].copy_from_slice(&self.ext[0].to_le_bytes());
        out[48..56].copy_from_slice(&self.ext[1].to_le_bytes());
        out[56..64].copy_from_slice(&self.ext[2].to_le_bytes());
        out
    }

    /// Decodes a `KeventIdQosWire` from at least `KEVENT_ID_WIRE_LEN` (`64`) little-endian bytes.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < KEVENT_ID_WIRE_LEN {
            return None;
        }
        let ext3 = if bytes.len() >= 72 {
            u64::from_le_bytes([
                bytes[64], bytes[65], bytes[66], bytes[67], bytes[68], bytes[69], bytes[70],
                bytes[71],
            ])
        } else {
            0
        };
        Some(Self {
            ident: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            filter: i16::from_le_bytes([bytes[8], bytes[9]]),
            flags: u16::from_le_bytes([bytes[10], bytes[11]]),
            qos: i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            udata: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            fflags: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            xflags: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            data: i64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
            ext: [
                u64::from_le_bytes([
                    bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                    bytes[47],
                ]),
                u64::from_le_bytes([
                    bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54],
                    bytes[55],
                ]),
                u64::from_le_bytes([
                    bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62],
                    bytes[63],
                ]),
                ext3,
            ],
        })
    }
}
