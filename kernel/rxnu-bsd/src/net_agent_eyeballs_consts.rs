#![forbid(unsafe_code)]

//! Stage M172 (`v33.2.0`, Phase XXXV) — Darwin `NetworkAgent` On-Demand Kernel Assertion Bus
//! (`PF_SYSTEM` `com.apple.net.netagent`) & IETF RFC 8305 `Happy Eyeballs v2` Dual-Stack
//! Connection Race Engine (`/dev/netagent` Character Device `ioctl` Wire Codecs and
//! `sysctl kern.net_agent_eyeballs_summary` `[1, 253]`).

/// Canonical Darwin `NetworkAgent` & `Happy Eyeballs v2` character device path (`/dev/netagent`).
pub const DEV_NETAGENT_PATH: &str = "/dev/netagent";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.net_agent_eyeballs_summary` (`[1, 253]`).
pub const KERN_NET_AGENT_EYEBALLS_SUMMARY_OID: i32 = 253;

/// Compatibility alias for `KERN_NET_AGENT_EYEBALLS_SUMMARY_OID` (`253`).
pub const CTL_KERN_NET_AGENT_EYEBALLS_SUMMARY: i32 = KERN_NET_AGENT_EYEBALLS_SUMMARY_OID;

/// Canonical `sysctl` node name for Stage M172 (`"kern.net_agent_eyeballs_summary"`).
pub const KERN_NET_AGENT_EYEBALLS_SUMMARY_NAME: &str = "kern.net_agent_eyeballs_summary";

/// Compatibility alias for `KERN_NET_AGENT_EYEBALLS_SUMMARY_NAME`.
pub const SYSCTL_KERN_NET_AGENT_EYEBALLS_SUMMARY_NAME: &str = KERN_NET_AGENT_EYEBALLS_SUMMARY_NAME;

/// Darwin `PF_SYSTEM` `SYSPROTO_CONTROL` kernel control domain name for `NetworkAgent`.
pub const NETAGENT_CONTROL_NAME: &str = "com.apple.net.netagent";

/// Maximum concurrently registered kernel `NetworkAgent` instances (`32`).
pub const NETAGENT_MAX_AGENTS: usize = 32;

/// `NetAgentControlWire::op` (`1`): register a new kernel `NetworkAgent` (root-only).
pub const NETAGENT_MSG_REGISTER: u32 = 1;

/// `NetAgentControlWire::op` (`2`): unregister an existing kernel `NetworkAgent` (root-only).
pub const NETAGENT_MSG_UNREGISTER: u32 = 2;

/// `NetAgentControlWire::op` (`3`): add a per-PID client assertion (`0 -> 1` triggers activation).
pub const NETAGENT_MSG_ASSERT: u32 = 3;

/// `NetAgentControlWire::op` (`4`): release a per-PID client assertion (`1 -> 0` deactivates).
pub const NETAGENT_MSG_UNASSERT: u32 = 4;

/// Darwin `netagent` flag (`1 << 0`): agent is registered with the kernel assertion bus.
pub const NETAGENT_FLAG_REGISTERED: u32 = 1 << 0;

/// Darwin `netagent` flag (`1 << 1`): agent is currently active and servicing flows.
pub const NETAGENT_FLAG_ACTIVE: u32 = 1 << 1;

/// Darwin `netagent` flag (`1 << 2`): agent was activated on-demand by a kernel client assertion.
pub const NETAGENT_FLAG_KERNEL_ACTIVATED: u32 = 1 << 2;

/// Darwin `netagent` flag (`1 << 3`): agent allows explicit user/UI activation.
pub const NETAGENT_FLAG_USER_ACTIVATED: u32 = 1 << 3;

/// Darwin `netagent` flag (`1 << 4`): voluntary agent (opt-in policy matching).
pub const NETAGENT_FLAG_VOLUNTARY: u32 = 1 << 4;

/// Darwin `netagent` flag (`1 << 5`): Skywalk / Network.framework nexus provider agent.
pub const NETAGENT_FLAG_NEXUS_PROVIDER: u32 = 1 << 5;

/// Bitmask of all valid `NETAGENT_FLAG_*` bits (`0x3F`).
pub const NETAGENT_FLAGS_VALID_MASK: u32 = 0x3F;

/// IETF RFC 8305 Section 3 DNS `Resolution Delay` (`50ms` = `50_000` microseconds).
pub const HEV2_RESOLUTION_DELAY_US: u32 = 50_000;

/// IETF RFC 8305 Section 5 `Connection Attempt Delay` (`250ms` = `250_000` microseconds).
pub const HEV2_CONN_ATTEMPT_DELAY_US: u32 = 250_000;

/// Maximum permitted RFC 8305 `Connection Attempt Delay` budget (`2s` = `2_000_000` microseconds).
pub const HEV2_MAX_DELAY_BUDGET_US: u32 = 2_000_000;

/// Happy Eyeballs v2 winner family selector for native Darwin `AF_INET6` (`30`).
pub const HEV2_WINNER_AF_INET6: u32 = 30;

/// Happy Eyeballs v2 winner family selector for native Darwin `AF_INET` (`2`).
pub const HEV2_WINNER_AF_INET: u32 = 2;

/// Happy Eyeballs v2 winner family selector for synthesized `CLAT46` / `NAT64` (`46`).
pub const HEV2_WINNER_CLAT46: u32 = 46;

/// Serialized wire length (`48` bytes) of `NetAgentControlWire`.
pub const NETAGENT_CONTROL_WIRE_LEN: usize = 48;

/// Serialized wire length (`40` bytes) of `HappyEyeballsRaceWire`.
pub const HAPPY_EYEBALLS_WIRE_LEN: usize = 40;

/// `/dev/netagent` `_IOWR('A', 1, NetAgentControlWire)` (`0xC030_4101`, `48` bytes):
/// register, unregister, assert, or unassert a Darwin `NetworkAgent` instance.
pub const NAGENT_IOC_CONTROL: u64 = 0xC030_4101;

/// `/dev/netagent` `_IOWR('A', 2, HappyEyeballsRaceWire)` (`0xC028_4102`, `40` bytes):
/// evaluate an IETF RFC 8305 `Happy Eyeballs v2` dual-stack / `CLAT46` connection race.
pub const NAGENT_IOC_EYEBALLS_RACE: u64 = 0xC028_4102;

/// Returns `true` iff `flags` contains no unknown bits outside `NETAGENT_FLAGS_VALID_MASK`.
#[inline]
pub const fn is_valid_netagent_flags(flags: u32) -> bool {
    (flags & !NETAGENT_FLAGS_VALID_MASK) == 0
}

/// 48-byte `/dev/netagent` `NAGENT_IOC_CONTROL` (`0xC030_4101`) wire payload:
/// - `[0..4]`   `op: u32`                  (`1 = REGISTER`, `2 = UNREGISTER`, `3 = ASSERT`, `4 = UNASSERT`)
/// - `[4..8]`   `agent_id: u32`            (allocated id on `REGISTER`, target id on `2..=4`)
/// - `[8..12]`  `flags: u32`               (`NETAGENT_FLAG_*` mask within `0x3F`)
/// - `[12..16]` `if_index: u32`            (bound Darwin interface index `>= 1`)
/// - `[16..32]` `agent_uuid: [u8; 16]`     (non-zero 128-bit Darwin `uuid_t`)
/// - `[32..36]` `out_effective_flags: u32` (resulting `NETAGENT_FLAG_*` bitmask)
/// - `[36..40]` `out_assert_count: u32`    (resulting active assertion reference count)
/// - `[40..44]` `out_triggers: u32`        (cumulative `0 -> 1` on-demand activation triggers)
/// - `[44..48]` `reserved: u32`            (reserved / zero padding)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetAgentControlWire {
    pub op: u32,
    pub agent_id: u32,
    pub flags: u32,
    pub if_index: u32,
    pub agent_uuid: [u8; 16],
    pub out_effective_flags: u32,
    pub out_assert_count: u32,
    pub out_triggers: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<NetAgentControlWire>() == NETAGENT_CONTROL_WIRE_LEN);

impl NetAgentControlWire {
    /// Serialized wire size of `NetAgentControlWire` (`48` bytes).
    pub const SIZE: usize = NETAGENT_CONTROL_WIRE_LEN;

    /// Returns a zero-initialized `NetAgentControlWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            agent_id: 0,
            flags: 0,
            if_index: 0,
            agent_uuid: [0u8; 16],
            out_effective_flags: 0,
            out_assert_count: 0,
            out_triggers: 0,
            reserved: 0,
        }
    }

    /// Constructs a `NETAGENT_MSG_REGISTER` (`1`) control request.
    #[inline]
    pub const fn new_register(flags: u32, if_index: u32, agent_uuid: [u8; 16]) -> Self {
        Self {
            op: NETAGENT_MSG_REGISTER,
            flags,
            if_index,
            agent_uuid,
            ..Self::zeroed()
        }
    }

    /// Constructs a `NETAGENT_MSG_UNREGISTER` (`2`) control request for `agent_id`.
    #[inline]
    pub const fn new_unregister(agent_id: u32) -> Self {
        Self {
            op: NETAGENT_MSG_UNREGISTER,
            agent_id,
            ..Self::zeroed()
        }
    }

    /// Constructs a `NETAGENT_MSG_ASSERT` (`3`) control request for `agent_id`.
    #[inline]
    pub const fn new_assert(agent_id: u32) -> Self {
        Self {
            op: NETAGENT_MSG_ASSERT,
            agent_id,
            ..Self::zeroed()
        }
    }

    /// Constructs a `NETAGENT_MSG_UNASSERT` (`4`) control request for `agent_id`.
    #[inline]
    pub const fn new_unassert(agent_id: u32) -> Self {
        Self {
            op: NETAGENT_MSG_UNASSERT,
            agent_id,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 48-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; NETAGENT_CONTROL_WIRE_LEN] {
        let mut out = [0u8; NETAGENT_CONTROL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.agent_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.if_index.to_le_bytes());
        out[16..32].copy_from_slice(&self.agent_uuid);
        out[32..36].copy_from_slice(&self.out_effective_flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_assert_count.to_le_bytes());
        out[40..44].copy_from_slice(&self.out_triggers.to_le_bytes());
        out[44..48].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    /// Decodes a 48-byte little-endian `NetAgentControlWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < NETAGENT_CONTROL_WIRE_LEN {
            return None;
        }
        let mut agent_uuid = [0u8; 16];
        agent_uuid.copy_from_slice(&raw[16..32]);
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            agent_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            flags: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            if_index: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            agent_uuid,
            out_effective_flags: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_assert_count: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            out_triggers: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
            reserved: u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]),
        })
    }
}

/// 40-byte `/dev/netagent` `NAGENT_IOC_EYEBALLS_RACE` (`0xC028_4102`) wire payload:
/// - `[0..4]`   `v6_if_index: u32`
/// - `[4..8]`   `v4_if_index: u32`
/// - `[8..12]`  `v6_srtt_us: u32`
/// - `[12..16]` `v4_srtt_us: u32`
/// - `[16]`     `v6_reachable: u8`
/// - `[17]`     `v4_reachable: u8`
/// - `[18]`     `clat46_available: u8`
/// - `[19]`     `reserved: u8`
/// - `[20..24]` `delay_budget_us: u32`          (`0` -> `250_000` us; `> 2_000_000` -> `Einval`)
/// - `[24..28]` `out_winner_family: u32`        (`30 = AF_INET6`, `2 = AF_INET`, `46 = CLAT46`)
/// - `[28..32]` `out_winner_if_index: u32`
/// - `[32..36]` `out_effective_latency_us: u32`
/// - `[36..40]` `out_v4_fallback_used: u32`     (`0` if native IPv6 won, `1` if IPv4/CLAT46 fallback)
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HappyEyeballsRaceWire {
    pub v6_if_index: u32,
    pub v4_if_index: u32,
    pub v6_srtt_us: u32,
    pub v4_srtt_us: u32,
    pub v6_reachable: u8,
    pub v4_reachable: u8,
    pub clat46_available: u8,
    pub reserved: u8,
    pub delay_budget_us: u32,
    pub out_winner_family: u32,
    pub out_winner_if_index: u32,
    pub out_effective_latency_us: u32,
    pub out_v4_fallback_used: u32,
}

const _: () = assert!(core::mem::size_of::<HappyEyeballsRaceWire>() == HAPPY_EYEBALLS_WIRE_LEN);

impl HappyEyeballsRaceWire {
    /// Serialized wire size of `HappyEyeballsRaceWire` (`40` bytes).
    pub const SIZE: usize = HAPPY_EYEBALLS_WIRE_LEN;

    /// Returns a zero-initialized `HappyEyeballsRaceWire`.
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            v6_if_index: 0,
            v4_if_index: 0,
            v6_srtt_us: 0,
            v4_srtt_us: 0,
            v6_reachable: 0,
            v4_reachable: 0,
            clat46_available: 0,
            reserved: 0,
            delay_budget_us: 0,
            out_winner_family: 0,
            out_winner_if_index: 0,
            out_effective_latency_us: 0,
            out_v4_fallback_used: 0,
        }
    }

    /// Constructs an input `HappyEyeballsRaceWire` descriptor with zeroed output fields.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn new_race(
        v6_if_index: u32,
        v4_if_index: u32,
        v6_srtt_us: u32,
        v4_srtt_us: u32,
        v6_reachable: u8,
        v4_reachable: u8,
        clat46_available: u8,
        delay_budget_us: u32,
    ) -> Self {
        Self {
            v6_if_index,
            v4_if_index,
            v6_srtt_us,
            v4_srtt_us,
            v6_reachable,
            v4_reachable,
            clat46_available,
            delay_budget_us,
            ..Self::zeroed()
        }
    }

    /// Encodes `self` into a 40-byte little-endian wire buffer.
    #[inline]
    pub fn encode(&self) -> [u8; HAPPY_EYEBALLS_WIRE_LEN] {
        let mut out = [0u8; HAPPY_EYEBALLS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.v6_if_index.to_le_bytes());
        out[4..8].copy_from_slice(&self.v4_if_index.to_le_bytes());
        out[8..12].copy_from_slice(&self.v6_srtt_us.to_le_bytes());
        out[12..16].copy_from_slice(&self.v4_srtt_us.to_le_bytes());
        out[16] = self.v6_reachable;
        out[17] = self.v4_reachable;
        out[18] = self.clat46_available;
        out[19] = self.reserved;
        out[20..24].copy_from_slice(&self.delay_budget_us.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_winner_family.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_winner_if_index.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_effective_latency_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_v4_fallback_used.to_le_bytes());
        out
    }

    /// Decodes a 40-byte little-endian `HappyEyeballsRaceWire` from `raw`.
    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HAPPY_EYEBALLS_WIRE_LEN {
            return None;
        }
        Some(Self {
            v6_if_index: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            v4_if_index: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            v6_srtt_us: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            v4_srtt_us: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            v6_reachable: raw[16],
            v4_reachable: raw[17],
            clat46_available: raw[18],
            reserved: raw[19],
            delay_budget_us: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_winner_family: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_winner_if_index: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_effective_latency_us: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_v4_fallback_used: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
