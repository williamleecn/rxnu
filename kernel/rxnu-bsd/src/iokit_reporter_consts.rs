#![forbid(unsafe_code)]

//! Stage M168 (`v32.3.0`) of Phase XXXIV — Darwin IOKit `IOReporter` Multi-Channel Structured
//! Hardware Telemetry (`IOSimpleReporter` / `IOStateReporter` / `IOHistogramReporter` 64B
//! Snapshots), `MIG 2807 IOServiceAddInterestNotification` Subscription Bus (`/dev/ioreport`),
//! `sysctl kern.iokit_reporter_summary` (`[1, 249]`), and Fixed-Size Little-Endian `ioctl`
//! Wire Codecs (`IoReportChannelSampleWire` `64B`, `IoServiceInterestWire` `32B`).

/// VFS character device path for the Darwin IOKit `IOReporter` & `IOService` interest bus (`/dev/ioreport`).
pub const DEV_IOREPORT_PATH: &str = "/dev/ioreport";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_reporter_summary` (`[1, 249]`).
pub const KERN_IOKIT_REPORTER_SUMMARY_OID: i32 = 249;

/// Alias for `KERN_IOKIT_REPORTER_SUMMARY_OID` (`249`).
pub const CTL_KERN_IOKIT_REPORTER_SUMMARY: i32 = KERN_IOKIT_REPORTER_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitReporterSubsystem` (`kern.iokit_reporter_summary`).
pub const SYSCTL_IOKIT_REPORTER_SUMMARY_NAME: &str = "kern.iokit_reporter_summary";

/// `IOReport` channel format `1`: `IOSimpleReporter` monotonic counter/delta channel.
pub const IOREPORT_FMT_SIMPLE: u8 = 1;

/// `IOReport` channel format `2`: `IOStateReporter` 4-state transition & residency channel.
pub const IOREPORT_FMT_STATE: u8 = 2;

/// `IOReport` channel format `3`: `IOHistogramReporter` 4-bucket latency histogram channel.
pub const IOREPORT_FMT_HISTOGRAM: u8 = 3;

/// Number of hardware state residency slots per `IOStateReporter` channel (`4`).
pub const IOREPORT_STATE_SLOT_COUNT: usize = 4;

/// Number of power-of-two latency buckets per `IOHistogramReporter` channel (`4`).
pub const IOREPORT_HIST_BUCKET_COUNT: usize = 4;

/// Exclusive latency upper bound (in microseconds) for histogram bucket `0` (`< 16 us`).
pub const IOREPORT_HIST_B0_UPPER_US: u64 = 16;

/// Exclusive latency upper bound (in microseconds) for histogram bucket `1` (`16..64 us`).
pub const IOREPORT_HIST_B1_UPPER_US: u64 = 64;

/// Exclusive latency upper bound (in microseconds) for histogram bucket `2` (`64..256 us`; `>= 256 us` -> bucket `3`).
pub const IOREPORT_HIST_B2_UPPER_US: u64 = 256;

/// `IOReport` telemetry category `1`: power rails, P-states, and residency (`IOREPORT_CAT_POWER`).
pub const IOREPORT_CAT_POWER: u16 = 1;

/// `IOReport` telemetry category `2`: DMA & Intel VT-d / Apple DART IOMMU mappings (`IOREPORT_CAT_DMA_IOMMU`).
pub const IOREPORT_CAT_DMA_IOMMU: u16 = 2;

/// `IOReport` telemetry category `3`: NVMe / SCSI / AHCI storage HBA queues (`IOREPORT_CAT_STORAGE_HBA`).
pub const IOREPORT_CAT_STORAGE_HBA: u16 = 3;

/// `IOReport` telemetry category `4`: NIC / Rocker / DLIL network switch data plane (`IOREPORT_CAT_NET_SWITCH`).
pub const IOREPORT_CAT_NET_SWITCH: u16 = 4;

/// `IOReport` telemetry category `5`: IOAccelerator / GPU command submission (`IOREPORT_CAT_GPU`).
pub const IOREPORT_CAT_GPU: u16 = 5;

/// Maximum active kernel `IOReport` telemetry channels (`64`).
pub const IOREPORT_MAX_CHANNELS: usize = 64;

/// Maximum active `MIG 2807 IOServiceAddInterestNotification` subscriptions (`64`).
pub const IOREPORT_MAX_SUBSCRIPTIONS: usize = 64;

/// Maximum queued notification events per `IOService` interest subscription (`64`).
pub const IOREPORT_SUB_QUEUE_CAP: usize = 64;

/// Darwin IOKit `io_service_add_interest_notification` Mach MIG routine ID (`2807`).
pub const MIG_IOSERVICE_ADD_INTEREST_ID: u32 = 2807;

/// IOKit `gIOGeneralInterest` notification selector (`1`).
pub const IOINT_TYPE_GENERAL: u32 = 1;

/// IOKit `gIOBusyInterest` notification selector (`2`).
pub const IOINT_TYPE_BUSY: u32 = 2;

/// Darwin `kIOMessageDeviceHasPoweredOn` (`iokit_common_msg(0x230)` = `0xE000_0230`).
pub const IOMSG_DEVICE_HAS_POWERED_ON: u32 = 0xE000_0230;

/// Darwin `kIOMessageDeviceWillPowerOff` (`iokit_common_msg(0x250)` = `0xE000_0250`).
pub const IOMSG_DEVICE_WILL_POWER_OFF: u32 = 0xE000_0250;

/// Darwin `kIOMessageServiceIsTerminated` (`iokit_common_msg(0x010)` = `0xE000_0010`).
pub const IOMSG_SERVICE_IS_TERMINATED: u32 = 0xE000_0010;

/// Fixed byte length for `IoReportChannelSampleWire` (`64` bytes).
pub const IOREPORT_SAMPLE_WIRE_LEN: usize = 64;

/// Fixed byte length for `IoServiceInterestWire` (`32` bytes).
pub const IOSERVICE_INTEREST_WIRE_LEN: usize = 32;

/// Darwin `ioctl` `_IOWR('I', 1, IoReportChannelSampleWire)` (`64` bytes): record sample or read 64B snapshot.
pub const IOREP_IOC_UPDATE_SAMPLE: u64 = 0xC040_4901;

/// Darwin `ioctl` `_IOWR('I', 2, IoServiceInterestWire)` (`32` bytes): MIG 2807 interest subscribe/post/dequeue.
pub const IOREP_IOC_INTEREST_NOTIFY: u64 = 0xC020_4902;

/// `IoReportChannelSampleWire::op` (`1`): privileged hardware telemetry sample update (`caller_euid == 0`).
pub const IOREP_OP_RECORD_SAMPLE: u32 = 1;

/// `IoReportChannelSampleWire::op` (`2`): unprivileged 64-byte channel snapshot read.
pub const IOREP_OP_READ_SNAPSHOT: u32 = 2;

/// `IoServiceInterestWire::op` (`1`): register per-PID `MIG 2807` interest notification subscription.
pub const IOINT_OP_SUBSCRIBE: u32 = 1;

/// `IoServiceInterestWire::op` (`2`): privileged (`caller_euid == 0`) `IOService` interest event fanout broadcast.
pub const IOINT_OP_POST_EVENT: u32 = 2;

/// `IoServiceInterestWire::op` (`3`): owner-PID FIFO event dequeue from an active `sub_id`.
pub const IOINT_OP_DEQUEUE_EVENT: u32 = 3;

/// Returns `true` iff `format` is one of `IOREPORT_FMT_SIMPLE..=IOREPORT_FMT_HISTOGRAM` (`1..=3`).
#[inline]
pub const fn is_valid_ioreport_format(format: u8) -> bool {
    format >= IOREPORT_FMT_SIMPLE && format <= IOREPORT_FMT_HISTOGRAM
}

/// Returns `true` iff `category` is one of `IOREPORT_CAT_POWER..=IOREPORT_CAT_GPU` (`1..=5`).
#[inline]
pub const fn is_valid_ioreport_category(category: u16) -> bool {
    category >= IOREPORT_CAT_POWER && category <= IOREPORT_CAT_GPU
}

/// Returns `true` iff `interest_type` is `IOINT_TYPE_GENERAL` (`1`) or `IOINT_TYPE_BUSY` (`2`).
#[inline]
pub const fn is_valid_interest_type(interest_type: u32) -> bool {
    interest_type == IOINT_TYPE_GENERAL || interest_type == IOINT_TYPE_BUSY
}

/// Classifies a latency sample (in microseconds) into one of the 4 `IOHistogramReporter` buckets:
/// - `< 16` -> `0`
/// - `16..64` -> `1`
/// - `64..256` -> `2`
/// - `>= 256` -> `3`
#[inline]
pub const fn classify_histogram_bucket(latency_us: u64) -> usize {
    if latency_us < IOREPORT_HIST_B0_UPPER_US {
        0
    } else if latency_us < IOREPORT_HIST_B1_UPPER_US {
        1
    } else if latency_us < IOREPORT_HIST_B2_UPPER_US {
        2
    } else {
        3
    }
}

/// 64-byte wire payload for `IOREP_IOC_UPDATE_SAMPLE` (`0xC040_4901`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4]`      `format: u8`
/// - `[5]`      `state_index: u8`
/// - `[6..8]`   `category: u16`
/// - `[8..16]`  `channel_id: u64`
/// - `[16..24]` `registry_entry_id: u64`
/// - `[24..32]` `value_or_delta: u64`
/// - `[32..40]` `out_total_count: u64`
/// - `[40..48]` `out_accum_or_residency: u64`
/// - `[48..52]` `out_hist_b0: u32`
/// - `[52..56]` `out_hist_b1: u32`
/// - `[56..60]` `out_hist_b2: u32`
/// - `[60..64]` `out_hist_b3: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoReportChannelSampleWire {
    pub op: u32,
    pub format: u8,
    pub state_index: u8,
    pub category: u16,
    pub channel_id: u64,
    pub registry_entry_id: u64,
    pub value_or_delta: u64,
    pub out_total_count: u64,
    pub out_accum_or_residency: u64,
    pub out_hist_b0: u32,
    pub out_hist_b1: u32,
    pub out_hist_b2: u32,
    pub out_hist_b3: u32,
}

impl IoReportChannelSampleWire {
    pub const SIZE: usize = IOREPORT_SAMPLE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            format: 0,
            state_index: 0,
            category: 0,
            channel_id: 0,
            registry_entry_id: 0,
            value_or_delta: 0,
            out_total_count: 0,
            out_accum_or_residency: 0,
            out_hist_b0: 0,
            out_hist_b1: 0,
            out_hist_b2: 0,
            out_hist_b3: 0,
        }
    }

    #[inline]
    pub const fn new_record_sample(
        format: u8,
        state_index: u8,
        category: u16,
        channel_id: u64,
        registry_entry_id: u64,
        value_or_delta: u64,
    ) -> Self {
        Self {
            op: IOREP_OP_RECORD_SAMPLE,
            format,
            state_index,
            category,
            channel_id,
            registry_entry_id,
            value_or_delta,
            out_total_count: 0,
            out_accum_or_residency: 0,
            out_hist_b0: 0,
            out_hist_b1: 0,
            out_hist_b2: 0,
            out_hist_b3: 0,
        }
    }

    #[inline]
    pub const fn new_read_snapshot(channel_id: u64) -> Self {
        Self {
            op: IOREP_OP_READ_SNAPSHOT,
            format: 0,
            state_index: 0,
            category: 0,
            channel_id,
            registry_entry_id: 0,
            value_or_delta: 0,
            out_total_count: 0,
            out_accum_or_residency: 0,
            out_hist_b0: 0,
            out_hist_b1: 0,
            out_hist_b2: 0,
            out_hist_b3: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOREPORT_SAMPLE_WIRE_LEN] {
        let mut out = [0u8; IOREPORT_SAMPLE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4] = self.format;
        out[5] = self.state_index;
        out[6..8].copy_from_slice(&self.category.to_le_bytes());
        out[8..16].copy_from_slice(&self.channel_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.registry_entry_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.value_or_delta.to_le_bytes());
        out[32..40].copy_from_slice(&self.out_total_count.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_accum_or_residency.to_le_bytes());
        out[48..52].copy_from_slice(&self.out_hist_b0.to_le_bytes());
        out[52..56].copy_from_slice(&self.out_hist_b1.to_le_bytes());
        out[56..60].copy_from_slice(&self.out_hist_b2.to_le_bytes());
        out[60..64].copy_from_slice(&self.out_hist_b3.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOREPORT_SAMPLE_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            format: raw[4],
            state_index: raw[5],
            category: u16::from_le_bytes([raw[6], raw[7]]),
            channel_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            registry_entry_id: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            value_or_delta: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            out_total_count: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            out_accum_or_residency: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
            out_hist_b0: u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]),
            out_hist_b1: u32::from_le_bytes([raw[52], raw[53], raw[54], raw[55]]),
            out_hist_b2: u32::from_le_bytes([raw[56], raw[57], raw[58], raw[59]]),
            out_hist_b3: u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]]),
        })
    }
}

/// 32-byte wire payload for `IOREP_IOC_INTEREST_NOTIFY` (`0xC020_4902`, `MIG 2807`).
///
/// Exact byte offsets:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `interest_type: u32`
/// - `[8..16]`  `registry_entry_id: u64`
/// - `[16..20]` `sub_id: u32`
/// - `[20..24]` `msg_type_or_fanout: u32`
/// - `[24..28]` `out_pending_events: u32`
/// - `[28..32]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoServiceInterestWire {
    pub op: u32,
    pub interest_type: u32,
    pub registry_entry_id: u64,
    pub sub_id: u32,
    pub msg_type_or_fanout: u32,
    pub out_pending_events: u32,
    pub reserved: u32,
}

impl IoServiceInterestWire {
    pub const SIZE: usize = IOSERVICE_INTEREST_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            interest_type: 0,
            registry_entry_id: 0,
            sub_id: 0,
            msg_type_or_fanout: 0,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_subscribe(registry_entry_id: u64, interest_type: u32) -> Self {
        Self {
            op: IOINT_OP_SUBSCRIBE,
            interest_type,
            registry_entry_id,
            sub_id: 0,
            msg_type_or_fanout: 0,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_post_event(
        registry_entry_id: u64,
        interest_type: u32,
        msg_type: u32,
    ) -> Self {
        Self {
            op: IOINT_OP_POST_EVENT,
            interest_type,
            registry_entry_id,
            sub_id: 0,
            msg_type_or_fanout: msg_type,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_dequeue_event(sub_id: u32) -> Self {
        Self {
            op: IOINT_OP_DEQUEUE_EVENT,
            interest_type: 0,
            registry_entry_id: 0,
            sub_id,
            msg_type_or_fanout: 0,
            out_pending_events: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOSERVICE_INTEREST_WIRE_LEN] {
        let mut out = [0u8; IOSERVICE_INTEREST_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.interest_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.registry_entry_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.sub_id.to_le_bytes());
        out[20..24].copy_from_slice(&self.msg_type_or_fanout.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_pending_events.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOSERVICE_INTEREST_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            interest_type: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            registry_entry_id: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            sub_id: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            msg_type_or_fanout: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_pending_events: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            reserved: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        })
    }
}
