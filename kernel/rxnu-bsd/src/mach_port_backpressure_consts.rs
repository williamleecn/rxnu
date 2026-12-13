#![forbid(unsafe_code)]

//! Stage M201 (`v39.1.0`, Phase XLI) — Darwin 24.2 Mach `MACH_PORT_QLIMIT_MAX`
//! Per-Sender Token-Bucket Backpressure, Full-Queue Turnstile QoS Priority Wait
//! Queue & Starvation Guard (`/dev/machqlim`, `sysctl [1, 282]`
//! `kern.mach_port_backpressure_summary`) Constants, Validation Predicates,
//! Starvation-Guarded Effective Waiter QoS Helpers, and Fixed-Width Little-Endian
//! `48B` / `40B` `ioctl` Wire Codecs.

/// VFS character device path for Darwin 24.2 Mach `MACH_PORT_QLIMIT_MAX` Backpressure (`/dev/machqlim`).
pub const DEV_MACHQLIM_PATH: &str = "/dev/machqlim";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_port_backpressure_summary` (`[1, 282]`).
pub const KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID: i32 = 282;

/// Compatibility alias for `KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID` (`282`).
pub const CTL_KERN_MACH_PORT_BACKPRESSURE_SUMMARY: i32 = KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `sysctl [1, 282]` (`kern.mach_port_backpressure_summary`).
pub const KERN_MACH_PORT_BACKPRESSURE_SUMMARY_NAME: &str = "kern.mach_port_backpressure_summary";

/// Compatibility alias for `KERN_MACH_PORT_BACKPRESSURE_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_PORT_BACKPRESSURE_SUMMARY_NAME: &str =
    KERN_MACH_PORT_BACKPRESSURE_SUMMARY_NAME;

/// Minimum valid Mach port queue limit (`MACH_PORT_QLIMIT_MIN = 1`).
pub const MPL_QLIMIT_MIN: u16 = 1;

/// Darwin default Mach port message queue limit (`MACH_PORT_QLIMIT_DEFAULT = 5`).
pub const MPL_QLIMIT_DEFAULT: u16 = 5;

/// Darwin maximum Mach port message queue limit (`MACH_PORT_QLIMIT_MAX = 64`).
pub const MPL_QLIMIT_MAX: u16 = 64;

/// Maximum concurrent active backpressure-managed Mach ports across `/dev/machqlim` (`64`).
pub const MQLIM_MAX_PORTS: usize = 64;

/// Maximum parked Turnstile full-queue sender waiters per Mach port (`64`).
pub const MQLIM_MAX_WAITERS_PER_PORT: usize = 64;

/// Starvation-guard bypass threshold (`8` consecutive Turnstile wake rounds bypassed
/// promotes a parked low-QoS waiter's effective QoS tier by `+1` up to `6`).
pub const MQLIM_STARVATION_AGE_THRESHOLD: u32 = 8;

/// Minimum valid Darwin Mach Turnstile QoS tier (`QOS_CLASS_BACKGROUND = 1`).
pub const MQLIM_QOS_TIER_MIN: u8 = 1;

/// `QOS_CLASS_BACKGROUND` (`1`).
pub const MQLIM_QOS_TIER_BACKGROUND: u8 = 1;

/// `QOS_CLASS_UTILITY` (`2`).
pub const MQLIM_QOS_TIER_UTILITY: u8 = 2;

/// `QOS_CLASS_DEFAULT` (`3`).
pub const MQLIM_QOS_TIER_DEFAULT: u8 = 3;

/// `QOS_CLASS_USER_INITIATED` (`4`).
pub const MQLIM_QOS_TIER_USER_INITIATED: u8 = 4;

/// `QOS_CLASS_USER_INTERACTIVE` (`5`).
pub const MQLIM_QOS_TIER_USER_INTERACTIVE: u8 = 5;

/// Realtime / Urgent Mach IPC Turnstile QoS tier (`6`).
pub const MQLIM_QOS_TIER_REALTIME: u8 = 6;

/// Maximum valid Darwin Mach Turnstile QoS tier (`6`).
pub const MQLIM_QOS_TIER_MAX: u8 = 6;

/// `MachPortQlimConfigWire::op` (`1`): create or update `port_id` queue & per-sender limits.
pub const MQLIM_OP_CREATE_PORT: u32 = 1;

/// `MachPortQlimConfigWire::op` (`2`): dequeue 1 message and promote highest-QoS Turnstile waiter.
pub const MQLIM_OP_DEQUEUE_WAKE: u32 = 2;

/// `MachPortQlimConfigWire::op` (`3`): destroy `port_id` and release queued state.
pub const MQLIM_OP_DESTROY_PORT: u32 = 3;

/// Non-blocking send flag (`1 << 0`): throttle with `Errno::Eagain` + `sender_quota_throttles += 1`
/// when `per_sender_cap` or `qlimit` is reached.
pub const MQLIM_SEND_NONBLOCK: u32 = 1 << 0;

/// Full-queue Turnstile wait flag (`1 << 1`): when `queued_msgs >= qlimit`, park sender on the
/// port's Turnstile QoS priority wait queue and return `MQLIM_VERDICT_PARKED_TURNSTILE` (`2`).
pub const MQLIM_SEND_WAIT_TURNSTILE: u32 = 1 << 1;

/// Privileged `MACH_SEND_ALWAYS` kernel notification bypass (`1 << 2`): bypasses `qlimit` and
/// `per_sender_cap`; strictly requires `caller_euid == 0` (`Errno::Eperm` + `perm_denials += 1`).
pub const MQLIM_SEND_ALWAYS_PRIV: u32 = 1 << 2;

/// Bitmask of all defined `MachPortSendThrottleWire::send_flags` bits (`0x07`).
pub const MQLIM_SEND_FLAGS_ALL_MASK: u32 =
    MQLIM_SEND_NONBLOCK | MQLIM_SEND_WAIT_TURNSTILE | MQLIM_SEND_ALWAYS_PRIV;

/// `MachPortSendThrottleWire::out_verdict` (`1`): message admitted into port queue within limits.
pub const MQLIM_VERDICT_ENQUEUED: u32 = 1;

/// `MachPortSendThrottleWire::out_verdict` (`2`): sender parked in full-queue Turnstile wait list.
pub const MQLIM_VERDICT_PARKED_TURNSTILE: u32 = 2;

/// `MachPortSendThrottleWire::out_verdict` (`3`): root `MACH_SEND_ALWAYS` bypass enqueued message.
pub const MQLIM_VERDICT_BYPASS_ENQUEUED: u32 = 3;

/// Fixed wire payload byte length (`48` bytes) for `MQLIM_IOC_CONFIG_PORT`.
pub const MACH_PORT_QLIM_CONFIG_WIRE_LEN: usize = 48;

/// Fixed wire payload byte length (`40` bytes) for `MQLIM_IOC_ENQUEUE_ARBITRATE`.
pub const MACH_PORT_SEND_THROTTLE_WIRE_LEN: usize = 40;

/// Compatibility size alias for `MACH_PORT_QLIM_CONFIG_WIRE_LEN` (`48` bytes).
pub const MQLIM_CONFIG_WIRE_LEN: usize = MACH_PORT_QLIM_CONFIG_WIRE_LEN;

/// Compatibility size alias for `MACH_PORT_SEND_THROTTLE_WIRE_LEN` (`40` bytes).
pub const MQLIM_SEND_WIRE_LEN: usize = MACH_PORT_SEND_THROTTLE_WIRE_LEN;

/// Darwin `ioctl` `_IOWR('Q', 0x01, MachPortQlimConfigWire)` (`48` bytes):
/// create/update port (`1`), dequeue + Turnstile wake (`2`), or destroy port (`3`).
pub const MQLIM_IOC_CONFIG_PORT: u64 = 0xC030_5101;

/// Darwin `ioctl` `_IOWR('Q', 0x02, MachPortSendThrottleWire)` (`40` bytes):
/// per-sender token-bucket quota check, full-queue Turnstile QoS park, or `MACH_SEND_ALWAYS` bypass.
pub const MQLIM_IOC_ENQUEUE_ARBITRATE: u64 = 0xC028_5102;

/// Returns `true` when `qlimit` is in `1..=64` and `per_sender_cap` is in `1..=qlimit`.
#[inline]
pub const fn is_valid_mqlim_caps(qlimit: u16, per_sender_cap: u16) -> bool {
    qlimit >= MPL_QLIMIT_MIN
        && qlimit <= MPL_QLIMIT_MAX
        && per_sender_cap >= 1
        && per_sender_cap <= qlimit
}

/// Returns `true` when `qos_tier` lies within Darwin Mach Turnstile QoS tiers (`1..=6`).
#[inline]
pub const fn is_valid_mqlim_qos_tier(qos_tier: u8) -> bool {
    qos_tier >= MQLIM_QOS_TIER_MIN && qos_tier <= MQLIM_QOS_TIER_MAX
}

/// Returns `true` when `send_flags` contains only supported `MQLIM_SEND_*` bits (`0..=0x07`).
#[inline]
pub const fn is_valid_mqlim_send_flags(send_flags: u32) -> bool {
    (send_flags & !MQLIM_SEND_FLAGS_ALL_MASK) == 0
}

/// Returns `true` when `op` is one of `MQLIM_OP_CREATE_PORT..=MQLIM_OP_DESTROY_PORT` (`1..=3`).
#[inline]
pub const fn is_valid_mqlim_config_op(op: u32) -> bool {
    op >= MQLIM_OP_CREATE_PORT && op <= MQLIM_OP_DESTROY_PORT
}

/// Computes starvation-guarded effective Turnstile QoS tier (`1..=6`) for a parked sender
/// bypassed across `bypass_rounds` wake promotions (`+1` tier per `8` bypassed rounds, capped at `6`).
#[inline]
pub const fn effective_turnstile_waiter_qos(base_qos_tier: u8, bypass_rounds: u32) -> u8 {
    let raw_boost = bypass_rounds / MQLIM_STARVATION_AGE_THRESHOLD;
    let boost = if raw_boost > (MQLIM_QOS_TIER_MAX as u32) {
        MQLIM_QOS_TIER_MAX
    } else {
        raw_boost as u8
    };
    let boosted = base_qos_tier.saturating_add(boost);
    if boosted > MQLIM_QOS_TIER_MAX {
        MQLIM_QOS_TIER_MAX
    } else {
        boosted
    }
}

/// 48-byte little-endian wire payload for `MQLIM_IOC_CONFIG_PORT` (`0xC030_5101`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32` (`1 = CREATE_PORT`, `2 = DEQUEUE_WAKE`, `3 = DESTROY_PORT`)
/// - `[4..8]`   `port_id: u32`
/// - `[8..10]`  `qlimit: u16` (`1..=64`)
/// - `[10..12]` `per_sender_cap: u16` (`1..=qlimit`)
/// - `[12..16]` `reserved0: u32`
/// - `[16..24]` `context_cookie: u64`
/// - `[24..28]` `out_queued_msgs: u32`
/// - `[28..32]` `out_parked_waiters: u32`
/// - `[32..36]` `out_woken_sender_tid: u32`
/// - `[36..40]` `out_inherited_qos: u32`
/// - `[40..48]` `out_wake_promotions: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachPortQlimConfigWire {
    pub op: u32,
    pub port_id: u32,
    pub qlimit: u16,
    pub per_sender_cap: u16,
    pub reserved0: u32,
    pub context_cookie: u64,
    pub out_queued_msgs: u32,
    pub out_parked_waiters: u32,
    pub out_woken_sender_tid: u32,
    pub out_inherited_qos: u32,
    pub out_wake_promotions: u64,
}

impl MachPortQlimConfigWire {
    pub const SIZE: usize = MACH_PORT_QLIM_CONFIG_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            port_id: 0,
            qlimit: 0,
            per_sender_cap: 0,
            reserved0: 0,
            context_cookie: 0,
            out_queued_msgs: 0,
            out_parked_waiters: 0,
            out_woken_sender_tid: 0,
            out_inherited_qos: 0,
            out_wake_promotions: 0,
        }
    }

    #[inline]
    pub const fn new_create_port(
        port_id: u32,
        qlimit: u16,
        per_sender_cap: u16,
        context_cookie: u64,
    ) -> Self {
        Self {
            op: MQLIM_OP_CREATE_PORT,
            port_id,
            qlimit,
            per_sender_cap,
            context_cookie,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_dequeue_wake(port_id: u32) -> Self {
        Self {
            op: MQLIM_OP_DEQUEUE_WAKE,
            port_id,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_destroy_port(port_id: u32) -> Self {
        Self {
            op: MQLIM_OP_DESTROY_PORT,
            port_id,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_PORT_QLIM_CONFIG_WIRE_LEN] {
        let mut out = [0u8; MACH_PORT_QLIM_CONFIG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.port_id.to_le_bytes());
        out[8..10].copy_from_slice(&self.qlimit.to_le_bytes());
        out[10..12].copy_from_slice(&self.per_sender_cap.to_le_bytes());
        out[12..16].copy_from_slice(&self.reserved0.to_le_bytes());
        out[16..24].copy_from_slice(&self.context_cookie.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_queued_msgs.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_parked_waiters.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_woken_sender_tid.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_inherited_qos.to_le_bytes());
        out[40..48].copy_from_slice(&self.out_wake_promotions.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_PORT_QLIM_CONFIG_WIRE_LEN {
            dst[..MACH_PORT_QLIM_CONFIG_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_PORT_QLIM_CONFIG_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            port_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            qlimit: u16::from_le_bytes([raw[8], raw[9]]),
            per_sender_cap: u16::from_le_bytes([raw[10], raw[11]]),
            reserved0: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            context_cookie: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_queued_msgs: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_parked_waiters: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_woken_sender_tid: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_inherited_qos: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_wake_promotions: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte little-endian wire payload for `MQLIM_IOC_ENQUEUE_ARBITRATE` (`0xC028_5102`).
///
/// Exact byte layout:
/// - `[0..4]`   `port_id: u32`
/// - `[4..8]`   `sender_tid: u32`
/// - `[8..12]`  `send_flags: u32`
/// - `[12]`     `qos_tier: u8` (`1..=6`)
/// - `[13]`     `rel_prio: u8`
/// - `[14..16]` `msg_bytes: u16`
/// - `[16..24]` `msg_tag: u64`
/// - `[24..28]` `out_verdict: u32`
/// - `[28..32]` `out_queued_msgs: u32`
/// - `[32..36]` `out_sender_inflight: u32`
/// - `[36..40]` `out_inherited_qos: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachPortSendThrottleWire {
    pub port_id: u32,
    pub sender_tid: u32,
    pub send_flags: u32,
    pub qos_tier: u8,
    pub rel_prio: u8,
    pub msg_bytes: u16,
    pub msg_tag: u64,
    pub out_verdict: u32,
    pub out_queued_msgs: u32,
    pub out_sender_inflight: u32,
    pub out_inherited_qos: u32,
}

impl MachPortSendThrottleWire {
    pub const SIZE: usize = MACH_PORT_SEND_THROTTLE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            port_id: 0,
            sender_tid: 0,
            send_flags: 0,
            qos_tier: 0,
            rel_prio: 0,
            msg_bytes: 0,
            msg_tag: 0,
            out_verdict: 0,
            out_queued_msgs: 0,
            out_sender_inflight: 0,
            out_inherited_qos: 0,
        }
    }

    #[inline]
    pub const fn new_send(
        port_id: u32,
        sender_tid: u32,
        send_flags: u32,
        qos_tier: u8,
        rel_prio: u8,
        msg_bytes: u16,
        msg_tag: u64,
    ) -> Self {
        Self {
            port_id,
            sender_tid,
            send_flags,
            qos_tier,
            rel_prio,
            msg_bytes,
            msg_tag,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_PORT_SEND_THROTTLE_WIRE_LEN] {
        let mut out = [0u8; MACH_PORT_SEND_THROTTLE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.port_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.sender_tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.send_flags.to_le_bytes());
        out[12] = self.qos_tier;
        out[13] = self.rel_prio;
        out[14..16].copy_from_slice(&self.msg_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.msg_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_verdict.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_queued_msgs.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_sender_inflight.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_inherited_qos.to_le_bytes());
        out
    }

    #[inline]
    pub fn encode_into(&self, dst: &mut [u8]) {
        if dst.len() >= MACH_PORT_SEND_THROTTLE_WIRE_LEN {
            dst[..MACH_PORT_SEND_THROTTLE_WIRE_LEN].copy_from_slice(&self.encode());
        }
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_PORT_SEND_THROTTLE_WIRE_LEN {
            return None;
        }
        Some(Self {
            port_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            sender_tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            send_flags: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            qos_tier: raw[12],
            rel_prio: raw[13],
            msg_bytes: u16::from_le_bytes([raw[14], raw[15]]),
            msg_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_verdict: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_queued_msgs: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_sender_inflight: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_inherited_qos: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
