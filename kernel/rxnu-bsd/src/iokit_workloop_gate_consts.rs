#![forbid(unsafe_code)]

//! Stage M193 (`v37.3.0`) of Phase XXXIX — Darwin 24.2 IOKit `IOWorkLoop` & `IOCommandGate`
//! Single-Owner Serialized Action Executor, `IOInterruptEventSource` Two-Stage Filter/Action
//! Coalescing & Reentrancy Deadlock Guard (`/dev/iocommandgate`), `sysctl [1, 274]`
//! (`kern.iokit_workloop_gate_summary`), and Fixed-Size Little-Endian `ioctl` Wire Codecs
//! (`IoWorkLoopGateConfigWire` `48B`, `IoCommandActionRunWire` `40B`).

/// VFS character device path for the Darwin 24.2 IOKit `IOWorkLoop` / `IOCommandGate` executor.
pub const DEV_IOCOMMANDGATE_PATH: &str = "/dev/iocommandgate";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.iokit_workloop_gate_summary` (`[1, 274]`).
pub const KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID: i32 = 274;

/// Alias for `KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID` (`274`).
pub const CTL_KERN_IOKIT_WORKLOOP_GATE_SUMMARY: i32 = KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID;

/// Canonical `sysctl` MIB name for `IoKitWorkLoopGateSubsystem` (`kern.iokit_workloop_gate_summary`).
pub const SYSCTL_IOKIT_WORKLOOP_GATE_SUMMARY_NAME: &str = "kern.iokit_workloop_gate_summary";

/// Alias for `SYSCTL_IOKIT_WORKLOOP_GATE_SUMMARY_NAME`.
pub const SYSCTL_KERN_IOKIT_WORKLOOP_GATE_SUMMARY_NAME: &str =
    SYSCTL_IOKIT_WORKLOOP_GATE_SUMMARY_NAME;

/// Maximum number of concurrently active `IOWorkLoop` / `IOCommandGate` instances (`32`).
pub const IOCGATE_MAX_GATES: usize = 32;

/// `IOCommandGate` creation flag permitting reentrant same-thread `runAction` calls (`1 << 0`).
pub const IOCGATE_FLAG_ALLOW_RECURSIVE: u32 = 1 << 0;

/// `IOWorkLoop` creation flag elevating workloop thread priority to kernel real-time (`1 << 1`).
/// Requires `caller_euid == 0` (`Eperm` + `perm_denials` increment otherwise).
pub const IOCGATE_FLAG_KERNEL_RT_PRIORITY: u32 = 1 << 1;

/// Bitmask of all valid `IoWorkLoopGateConfigWire::flags` bits (`0x03`).
pub const IOCGATE_VALID_FLAGS_MASK: u32 =
    IOCGATE_FLAG_ALLOW_RECURSIVE | IOCGATE_FLAG_KERNEL_RT_PRIORITY;

/// `IOCommandGate` operational state `1`: enabled and accepting serialized `runAction` dispatches.
pub const IOCGATE_STATE_ENABLED: u32 = 1;

/// `IOCommandGate` operational state `2`: disabled / quiescing (`runAction` returns `Errno::Ebusy`).
pub const IOCGATE_STATE_DISABLED_DRAINING: u32 = 2;

/// Minimum primary interrupt filter burst count for `IOCGATE_OP_POST_IRQ_FILTER` (`1`).
pub const IOCGATE_MIN_IRQ_BURST: u32 = 1;

/// Maximum primary interrupt filter burst count for `IOCGATE_OP_POST_IRQ_FILTER` (`4096`).
pub const IOCGATE_MAX_IRQ_BURST: u32 = 4096;

/// Fixed byte length for `IoWorkLoopGateConfigWire` (`48` bytes).
pub const IOWORKLOOP_CONFIG_WIRE_LEN: usize = 48;

/// Fixed byte length for `IoCommandActionRunWire` (`40` bytes).
pub const IOCOMMAND_ACTION_WIRE_LEN: usize = 40;

/// Darwin `ioctl` `_IOWR('G', 1, IoWorkLoopGateConfigWire)` (`48` bytes): create gate, transition
/// enable/draining state, post primary `IOInterruptEventSource` filter bursts, or destroy gate.
pub const IOCGATE_IOC_CONFIG_GATE: u64 = 0xC030_4701;

/// Darwin `ioctl` `_IOWR('G', 2, IoCommandActionRunWire)` (`40` bytes): execute serialized
/// `IOCommandGate::runAction`, enforce reentrancy deadlock detection, and optionally drain
/// coalesced `IOInterruptEventSource` pending interrupts.
pub const IOCGATE_IOC_RUN_ACTION: u64 = 0xC028_4702;

/// `IoWorkLoopGateConfigWire::op` (`1`): allocate an active `IOCommandGate` on an `IOWorkLoop`.
pub const IOCGATE_OP_CREATE: u32 = 1;

/// `IoWorkLoopGateConfigWire::op` (`2`): update `enable_state` (`ENABLED` / `DISABLED_DRAINING`).
pub const IOCGATE_OP_SET_STATE: u32 = 2;

/// `IoWorkLoopGateConfigWire::op` (`3`): post primary `IOInterruptEventSource` filter IRQ burst.
pub const IOCGATE_OP_POST_IRQ_FILTER: u32 = 3;

/// `IoWorkLoopGateConfigWire::op` (`4`): tear down and remove an `IOCommandGate`.
pub const IOCGATE_OP_DESTROY: u32 = 4;

/// Returns `true` iff `flags` only sets bits within `IOCGATE_VALID_FLAGS_MASK` (`0x03`).
#[inline]
pub const fn is_valid_iocgate_flags(flags: u32) -> bool {
    (flags & !IOCGATE_VALID_FLAGS_MASK) == 0
}

/// Returns `true` iff `flags` allows recursive same-thread `runAction` reentrancy (`1 << 0`).
#[inline]
pub const fn allows_recursive_reentrancy(flags: u32) -> bool {
    (flags & IOCGATE_FLAG_ALLOW_RECURSIVE) != 0
}

/// Returns `true` iff `flags` requests kernel real-time workloop thread priority (`1 << 1`).
#[inline]
pub const fn requires_rt_privilege(flags: u32) -> bool {
    (flags & IOCGATE_FLAG_KERNEL_RT_PRIORITY) != 0
}

/// Returns `true` iff `enable_state` is `IOCGATE_STATE_ENABLED` (`1`) or
/// `IOCGATE_STATE_DISABLED_DRAINING` (`2`).
#[inline]
pub const fn is_valid_gate_enable_state(enable_state: u32) -> bool {
    enable_state >= IOCGATE_STATE_ENABLED && enable_state <= IOCGATE_STATE_DISABLED_DRAINING
}

/// Returns `true` iff `irq_burst_count` is within `1..=4096`.
#[inline]
pub const fn is_valid_irq_burst_count(irq_burst_count: u32) -> bool {
    irq_burst_count >= IOCGATE_MIN_IRQ_BURST && irq_burst_count <= IOCGATE_MAX_IRQ_BURST
}

/// Returns `true` iff `drain_irqs` is `0` or `1`.
#[inline]
pub const fn is_valid_drain_irqs_flag(drain_irqs: u32) -> bool {
    drain_irqs <= 1
}

/// Symbolic human-readable name for an `IOCommandGate` enable state.
#[inline]
pub const fn iocgate_state_name(enable_state: u32) -> &'static str {
    match enable_state {
        IOCGATE_STATE_ENABLED => "Enabled",
        IOCGATE_STATE_DISABLED_DRAINING => "DisabledDraining",
        _ => "InvalidState",
    }
}

/// 48-byte wire payload for `IOCGATE_IOC_CONFIG_GATE` (`0xC030_4701`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `op: u32` (`CREATE = 1`, `SET_STATE = 2`, `POST_IRQ_FILTER = 3`, `DESTROY = 4`)
/// - `[4..8]`   `gate_id_in: u32`
/// - `[8..12]`  `flags: u32`
/// - `[12..16]` `enable_state: u32`
/// - `[16..20]` `irq_burst_count: u32`
/// - `[20..24]` `reserved: u32`
/// - `[24..28]` `out_gate_id: u32`
/// - `[28..32]` `out_active_gates: u32`
/// - `[32..36]` `out_pending_irqs: u32`
/// - `[36..40]` `out_coalesced_irqs: u32`
/// - `[40..48]` `reserved_out: u64`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoWorkLoopGateConfigWire {
    pub op: u32,
    pub gate_id_in: u32,
    pub flags: u32,
    pub enable_state: u32,
    pub irq_burst_count: u32,
    pub reserved: u32,
    pub out_gate_id: u32,
    pub out_active_gates: u32,
    pub out_pending_irqs: u32,
    pub out_coalesced_irqs: u32,
    pub reserved_out: u64,
}

impl IoWorkLoopGateConfigWire {
    pub const SIZE: usize = IOWORKLOOP_CONFIG_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            op: 0,
            gate_id_in: 0,
            flags: 0,
            enable_state: 0,
            irq_burst_count: 0,
            reserved: 0,
            out_gate_id: 0,
            out_active_gates: 0,
            out_pending_irqs: 0,
            out_coalesced_irqs: 0,
            reserved_out: 0,
        }
    }

    #[inline]
    pub const fn new_create(flags: u32) -> Self {
        Self {
            op: IOCGATE_OP_CREATE,
            flags,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_set_state(gate_id_in: u32, enable_state: u32) -> Self {
        Self {
            op: IOCGATE_OP_SET_STATE,
            gate_id_in,
            enable_state,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_post_irq_filter(gate_id_in: u32, irq_burst_count: u32) -> Self {
        Self {
            op: IOCGATE_OP_POST_IRQ_FILTER,
            gate_id_in,
            irq_burst_count,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub const fn new_destroy(gate_id_in: u32) -> Self {
        Self {
            op: IOCGATE_OP_DESTROY,
            gate_id_in,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOWORKLOOP_CONFIG_WIRE_LEN] {
        let mut out = [0u8; IOWORKLOOP_CONFIG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.gate_id_in.to_le_bytes());
        out[8..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.enable_state.to_le_bytes());
        out[16..20].copy_from_slice(&self.irq_burst_count.to_le_bytes());
        out[20..24].copy_from_slice(&self.reserved.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_gate_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_active_gates.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_pending_irqs.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_coalesced_irqs.to_le_bytes());
        out[40..48].copy_from_slice(&self.reserved_out.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOWORKLOOP_CONFIG_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            gate_id_in: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            flags: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            enable_state: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            irq_burst_count: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            reserved: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            out_gate_id: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_active_gates: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_pending_irqs: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_coalesced_irqs: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
            reserved_out: u64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
        })
    }
}

/// 40-byte wire payload for `IOCGATE_IOC_RUN_ACTION` (`0xC028_4702`).
///
/// Exact little-endian byte offsets:
/// - `[0..4]`   `gate_id: u32`
/// - `[4..8]`   `caller_tid: u32`
/// - `[8..12]`  `simulated_held_tid: u32`
/// - `[12..16]` `drain_irqs: u32`
/// - `[16..24]` `action_tag: u64`
/// - `[24..28]` `out_actions_executed: u32`
/// - `[28..32]` `out_drained_irqs: u32`
/// - `[32..36]` `out_deadlocks_blocked: u32`
/// - `[36..40]` `out_gate_state: u32`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoCommandActionRunWire {
    pub gate_id: u32,
    pub caller_tid: u32,
    pub simulated_held_tid: u32,
    pub drain_irqs: u32,
    pub action_tag: u64,
    pub out_actions_executed: u32,
    pub out_drained_irqs: u32,
    pub out_deadlocks_blocked: u32,
    pub out_gate_state: u32,
}

impl IoCommandActionRunWire {
    pub const SIZE: usize = IOCOMMAND_ACTION_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            gate_id: 0,
            caller_tid: 0,
            simulated_held_tid: 0,
            drain_irqs: 0,
            action_tag: 0,
            out_actions_executed: 0,
            out_drained_irqs: 0,
            out_deadlocks_blocked: 0,
            out_gate_state: 0,
        }
    }

    #[inline]
    pub const fn new_run_action(
        gate_id: u32,
        caller_tid: u32,
        simulated_held_tid: u32,
        drain_irqs: u32,
        action_tag: u64,
    ) -> Self {
        Self {
            gate_id,
            caller_tid,
            simulated_held_tid,
            drain_irqs,
            action_tag,
            ..Self::zeroed()
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; IOCOMMAND_ACTION_WIRE_LEN] {
        let mut out = [0u8; IOCOMMAND_ACTION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.gate_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.caller_tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.simulated_held_tid.to_le_bytes());
        out[12..16].copy_from_slice(&self.drain_irqs.to_le_bytes());
        out[16..24].copy_from_slice(&self.action_tag.to_le_bytes());
        out[24..28].copy_from_slice(&self.out_actions_executed.to_le_bytes());
        out[28..32].copy_from_slice(&self.out_drained_irqs.to_le_bytes());
        out[32..36].copy_from_slice(&self.out_deadlocks_blocked.to_le_bytes());
        out[36..40].copy_from_slice(&self.out_gate_state.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < IOCOMMAND_ACTION_WIRE_LEN {
            return None;
        }
        Some(Self {
            gate_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            caller_tid: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            simulated_held_tid: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            drain_irqs: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            action_tag: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            out_actions_executed: u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
            out_drained_irqs: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
            out_deadlocks_blocked: u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]),
            out_gate_state: u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]),
        })
    }
}
