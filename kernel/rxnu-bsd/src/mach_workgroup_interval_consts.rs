#![forbid(unsafe_code)]

//! Stage M176 (`v34.1.0`, Phase XXXVI) — Darwin 24.2 Mach `os_workgroup` Cooperative Real-Time
//! Thread Group & Parallel `work_interval` Frame Deadline Arena (`/dev/machwg`, `sysctl [1, 257]`
//! `kern.mach_workgroup_interval_summary`), Constants, Keyed 64-Bit Join-Token Helpers, and
//! Fixed-Size `40B` / `48B` Little-Endian `ioctl` Wire Codecs.

/// VFS character device path for Darwin 24.2 Mach `os_workgroup` & `work_interval` arena (`/dev/machwg`).
pub const DEV_MACHWG_PATH: &str = "/dev/machwg";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mach_workgroup_interval_summary` (`[1, 257]`).
pub const KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID: i32 = 257;

/// Alias for `KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID` (`257`).
pub const CTL_KERN_MACH_WORKGROUP_INTERVAL_SUMMARY: i32 = KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_OID;

/// Canonical `sysctl` name for `sysctl [1, 257]` (`kern.mach_workgroup_interval_summary`).
pub const KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_NAME: &str = "kern.mach_workgroup_interval_summary";

/// Compatibility alias for `KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_NAME`.
pub const SYSCTL_KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_NAME: &str =
    KERN_MACH_WORKGROUP_INTERVAL_SUMMARY_NAME;

/// Maximum concurrent active `os_workgroup` arenas managed by `/dev/machwg` (`32`).
pub const MWG_MAX_GROUPS: usize = 32;

/// Maximum cooperative member threads `(pid, tid)` attached to a single `os_workgroup` (`32`).
pub const MWG_MAX_THREADS: usize = 32;

/// Minimum allocated `os_workgroup` identifier (`0xD101`).
pub const MWG_ID_BASE: u32 = 0xD101;

/// Minimum valid Mach thread QoS / scheduling priority target (`1`).
pub const MWG_QOS_MIN: u32 = 1;

/// Maximum valid Mach thread QoS / scheduling priority target (`63`).
pub const MWG_QOS_MAX: u32 = 63;

/// Darwin `os_workgroup` type: general cooperative worker thread group (`1`).
pub const MWG_TYPE_DEFAULT: u32 = 1;

/// Darwin `os_workgroup` type: privileged CoreAudio real-time I/O group (`2`, requires `euid == 0`).
pub const MWG_TYPE_COREAUDIO_REALTIME: u32 = 2;

/// Darwin `os_workgroup` type: parallel Metal command/render frame deadline group (`3`).
pub const MWG_TYPE_METAL_FRAME: u32 = 3;

/// Darwin `os_workgroup` type: WindowServer / HID low-latency compositor group (`4`).
pub const MWG_TYPE_HID_COMPOSITOR: u32 = 4;

/// `MachWorkgroupMembershipWire::op` selector to create a new `os_workgroup` (`1`).
pub const MWG_OP_CREATE_GROUP: u32 = 1;

/// `MachWorkgroupMembershipWire::op` selector to join `(caller_pid, tid)` with `join_token` (`2`).
pub const MWG_OP_JOIN_MEMBER: u32 = 2;

/// `MachWorkgroupMembershipWire::op` selector to remove `(caller_pid, tid)` from `wg_id` (`3`).
pub const MWG_OP_LEAVE_MEMBER: u32 = 3;

/// `MachWorkgroupMembershipWire::op` selector to destroy `wg_id` and all memberships (`4`).
pub const MWG_OP_DESTROY_GROUP: u32 = 4;

/// Fixed wire payload byte length (`40` bytes) for `MWG_IOC_MEMBERSHIP`.
pub const MACH_WG_MEMBERSHIP_WIRE_LEN: usize = 40;

/// Fixed wire payload byte length (`48` bytes) for `MWG_IOC_FRAME_DEADLINE`.
pub const MACH_WI_FRAME_WIRE_LEN: usize = 48;

/// Darwin `ioctl` `_IOWR('W', 1, MachWorkgroupMembershipWire)` (`40` bytes): `os_workgroup`
/// creation, keyed `join_token` member join/leave, and group destruction.
pub const MWG_IOC_MEMBERSHIP: u64 = 0xC028_5701;

/// Darwin `ioctl` `_IOWR('W', 2, MachWorkIntervalFrameWire)` (`48` bytes): parallel
/// `work_interval` frame deadline accounting and `< 25%` remaining-budget cooperative QoS boost.
pub const MWG_IOC_FRAME_DEADLINE: u64 = 0xC030_5702;

/// Default per-boot 128-bit SipHash-2-4 key half `k0` for `os_workgroup` `join_token` derivation.
pub const MWG_TOKEN_BOOT_K0: u64 = 0x4D41_4348_5747_3334;

/// Default per-boot 128-bit SipHash-2-4 key half `k1` for `os_workgroup` `join_token` derivation.
pub const MWG_TOKEN_BOOT_K1: u64 = 0x4461_7277_696E_5749;

/// Non-zero fallback sentinel if PRF output ever collides with `0`.
const MWG_NONZERO_TOKEN_FALLBACK: u64 = 0x9E37_79B9_7F4A_7C15;

/// Returns `true` when `wg_type` is a valid Darwin 24.2 `os_workgroup` class (`1..=4`).
#[inline]
pub const fn is_valid_workgroup_type(wg_type: u32) -> bool {
    wg_type >= MWG_TYPE_DEFAULT && wg_type <= MWG_TYPE_HID_COMPOSITOR
}

/// Returns `true` when `target_qos` lies within valid Mach thread QoS bounds (`1..=63`).
#[inline]
pub const fn is_valid_workgroup_qos(target_qos: u32) -> bool {
    target_qos >= MWG_QOS_MIN && target_qos <= MWG_QOS_MAX
}

/// Constant-time 64-bit `join_token` verification (`(expected ^ provided) == 0`).
#[inline]
pub const fn constant_time_token_eq(expected: u64, provided: u64) -> bool {
    (expected ^ provided) == 0
}

#[inline]
const fn sipround(mut v0: u64, mut v1: u64, mut v2: u64, mut v3: u64) -> (u64, u64, u64, u64) {
    v0 = v0.wrapping_add(v1);
    v1 = v1.rotate_left(13);
    v1 ^= v0;
    v0 = v0.rotate_left(32);
    v2 = v2.wrapping_add(v3);
    v3 = v3.rotate_left(16);
    v3 ^= v2;
    v0 = v0.wrapping_add(v3);
    v3 = v3.rotate_left(21);
    v3 ^= v0;
    v2 = v2.wrapping_add(v1);
    v1 = v1.rotate_left(17);
    v1 ^= v2;
    v2 = v2.rotate_left(32);
    (v0, v1, v2, v3)
}

/// Computes a non-zero 64-bit keyed SipHash-2-4 `os_workgroup` `join_token` binding `wg_id`,
/// `creator_pid`, `wg_type`, and monotonic allocation `nonce`.
pub fn compute_workgroup_join_token(
    k0: u64,
    k1: u64,
    wg_id: u32,
    creator_pid: u32,
    wg_type: u32,
    nonce: u64,
) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let m0 = (wg_id as u64) | ((creator_pid as u64) << 32);
    let m1 = nonce ^ ((wg_type as u64).rotate_left(32));
    let m2 = (20u64 << 56) | (wg_type as u64);

    for m in [m0, m1, m2] {
        v3 ^= m;
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
        v0 ^= m;
    }

    v2 ^= 0xff;
    for _ in 0..4 {
        (v0, v1, v2, v3) = sipround(v0, v1, v2, v3);
    }
    let digest = v0 ^ v1 ^ v2 ^ v3;
    if digest == 0 {
        MWG_NONZERO_TOKEN_FALLBACK
    } else {
        digest
    }
}

/// 40-byte little-endian wire payload for `MWG_IOC_MEMBERSHIP` (`0xC028_5701`).
///
/// Exact byte layout:
/// - `[0..4]`   `op: u32`
/// - `[4..8]`   `wg_id: u32`
/// - `[8..12]`  `wg_type: u32`
/// - `[12..16]` `tid: u32`
/// - `[16..24]` `join_token: u64`
/// - `[24..28]` `target_qos: u32`
/// - `[28..32]` `out_member_count: u32`
/// - `[32..36]` `out_effective_qos: u32`
/// - `[36..40]` `reserved: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachWorkgroupMembershipWire {
    pub op: u32,
    pub wg_id: u32,
    pub wg_type: u32,
    pub tid: u32,
    pub join_token: u64,
    pub target_qos: u32,
    pub out_member_count: u32,
    pub out_effective_qos: u32,
    pub reserved: u32,
}

impl MachWorkgroupMembershipWire {
    pub const SIZE: usize = MACH_WG_MEMBERSHIP_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            wg_id: 0,
            wg_type: 0,
            tid: 0,
            join_token: 0,
            target_qos: 0,
            out_member_count: 0,
            out_effective_qos: 0,
            reserved: 0,
        }
    }

    #[inline]
    pub const fn new_create_group(wg_type: u32, tid: u32, target_qos: u32) -> Self {
        Self {
            op: MWG_OP_CREATE_GROUP,
            wg_type,
            tid,
            target_qos,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_join_member(wg_id: u32, tid: u32, join_token: u64) -> Self {
        Self {
            op: MWG_OP_JOIN_MEMBER,
            wg_id,
            tid,
            join_token,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_leave_member(wg_id: u32, tid: u32) -> Self {
        Self {
            op: MWG_OP_LEAVE_MEMBER,
            wg_id,
            tid,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_destroy_group(wg_id: u32) -> Self {
        Self {
            op: MWG_OP_DESTROY_GROUP,
            wg_id,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_WG_MEMBERSHIP_WIRE_LEN] {
        let mut out = [0u8; MACH_WG_MEMBERSHIP_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.wg_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.wg_type.to_le_bytes());
        out[12..16].copy_from_slice(&self.tid.to_le_bytes());
        out[16..24].copy_from_slice(&self.join_token.to_le_bytes());
        out[24..28].copy_from_slice(&self.target_qos.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_member_count.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_effective_qos.to_le_bytes());
        out[36..40].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_WG_MEMBERSHIP_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            wg_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            wg_type: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            tid: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            join_token: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            target_qos: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_member_count: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_effective_qos: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            reserved: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}

/// 48-byte little-endian wire payload for `MWG_IOC_FRAME_DEADLINE` (`0xC030_5702`).
///
/// Exact byte layout:
/// - `[0..4]`   `wg_id: u32`
/// - `[4..8]`   `frame_seq: u32`
/// - `[8..16]`  `start_ns: u64`
/// - `[16..24]` `deadline_ns: u64`
/// - `[24..32]` `finish_ns: u64`
/// - `[32..36]` `consumer_waiting: u32`
/// - `[36..40]` `out_on_time: u32`
/// - `[40..44]` `out_coop_boosted: u32`
/// - `[44..48]` `out_delta_us: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MachWorkIntervalFrameWire {
    pub wg_id: u32,
    pub frame_seq: u32,
    pub start_ns: u64,
    pub deadline_ns: u64,
    pub finish_ns: u64,
    pub consumer_waiting: u32,
    pub out_on_time: u32,
    pub out_coop_boosted: u32,
    pub out_delta_us: u32,
}

impl MachWorkIntervalFrameWire {
    pub const SIZE: usize = MACH_WI_FRAME_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            wg_id: 0,
            frame_seq: 0,
            start_ns: 0,
            deadline_ns: 0,
            finish_ns: 0,
            consumer_waiting: 0,
            out_on_time: 0,
            out_coop_boosted: 0,
            out_delta_us: 0,
        }
    }

    #[inline]
    pub const fn new_frame(
        wg_id: u32,
        frame_seq: u32,
        start_ns: u64,
        deadline_ns: u64,
        finish_ns: u64,
        consumer_waiting: u32,
    ) -> Self {
        Self {
            wg_id,
            frame_seq,
            start_ns,
            deadline_ns,
            finish_ns,
            consumer_waiting,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; MACH_WI_FRAME_WIRE_LEN] {
        let mut out = [0u8; MACH_WI_FRAME_WIRE_LEN];
        out[0..4].copy_from_slice(&self.wg_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.frame_seq.to_le_bytes());
        out[8..16].copy_from_slice(&self.start_ns.to_le_bytes());
        out[16..24].copy_from_slice(&self.deadline_ns.to_le_bytes());
        out[24..32].copy_from_slice(&self.finish_ns.to_le_bytes());
        out[32..36].copy_from_slice(&self.consumer_waiting.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_on_time.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_coop_boosted.to_le_bytes());
        out[44..48].copy_from_slice(&self.out_delta_us.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < MACH_WI_FRAME_WIRE_LEN {
            return None;
        }
        Some(Self {
            wg_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            frame_seq: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            start_ns: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            deadline_ns: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            finish_ns: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            consumer_waiting: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_on_time: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_coop_boosted: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            out_delta_us: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}
