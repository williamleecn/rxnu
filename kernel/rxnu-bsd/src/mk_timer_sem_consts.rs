#![forbid(unsafe_code)]

//! Stage M136 (`v26.1.0`, Phase XXVIII) — Darwin Mach `mk_timer` (`Trap #91..#95` `IKOT_TIMER`
//! Critical/Leeway Deadline Port Delivery), Stateful `semaphore` (`MIG 3418/3419`,
//! `Trap #33..#39`), `lock_set` (`MIG 3426/3427`, `MIG 617000..617005`) & `Trap #61 thread_switch`
//! + `sysctl kern.mk_timer_sem_summary` (`[1, 217]`) ABI Constants & Wire Types.

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.mk_timer_sem_summary` (`[1, 217]`).
pub const KERN_MK_TIMER_SEM_SUMMARY_OID: i32 = 217;

/// Alias for `sysctl [1, 217]` (`CTL_KERN` leaf OID `217`).
pub const CTL_KERN_MK_TIMER_SEM_SUMMARY: i32 = KERN_MK_TIMER_SEM_SUMMARY_OID;

/// `osfmk/kern/ipc_kobject.h`: `IKOT_TIMER` Mach port kobject type (`8`).
pub const IKOT_TIMER: u32 = 8;

/// Mach trap `#33`: `semaphore_signal_trap`.
pub const TRAP_SEMAPHORE_SIGNAL: u32 = 33;

/// Mach trap `#34`: `semaphore_signal_all_trap`.
pub const TRAP_SEMAPHORE_SIGNAL_ALL: u32 = 34;

/// Mach trap `#35`: `semaphore_signal_thread_trap`.
pub const TRAP_SEMAPHORE_SIGNAL_THREAD: u32 = 35;

/// Mach trap `#36`: `semaphore_wait_trap`.
pub const TRAP_SEMAPHORE_WAIT: u32 = 36;

/// Mach trap `#37`: `semaphore_wait_signal_trap`.
pub const TRAP_SEMAPHORE_WAIT_SIGNAL: u32 = 37;

/// Mach trap `#38`: `semaphore_timedwait_trap`.
pub const TRAP_SEMAPHORE_TIMEDWAIT: u32 = 38;

/// Mach trap `#39`: `semaphore_timedwait_signal_trap`.
pub const TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL: u32 = 39;

/// Mach trap `#61`: `thread_switch` (`SWITCH_OPTION_*` directed scheduler handoff / depression).
pub const TRAP_THREAD_SWITCH: u32 = 61;

/// Mach trap `#91`: `mk_timer_create` (`IKOT_TIMER` kobject port allocation).
pub const TRAP_MK_TIMER_CREATE: u32 = 91;

/// Mach trap `#92`: `mk_timer_destroy`.
pub const TRAP_MK_TIMER_DESTROY: u32 = 92;

/// Mach trap `#93`: `mk_timer_arm`.
pub const TRAP_MK_TIMER_ARM: u32 = 93;

/// Mach trap `#94`: `mk_timer_cancel`.
pub const TRAP_MK_TIMER_CANCEL: u32 = 94;

/// Mach trap `#95`: `mk_timer_arm_leeway`.
pub const TRAP_MK_TIMER_ARM_LEEWAY: u32 = 95;

/// `osfmk/mach/mk_timer.h`: normal coalesced timer arming flag (`0`).
pub const MK_TIMER_NORMAL: u64 = 0;

/// `osfmk/mach/mk_timer.h`: critical low-jitter deadline timer arming flag (`1`).
pub const MK_TIMER_CRITICAL: u64 = 1;

/// `osfmk/mach/sync_policy.h`: `SYNC_POLICY_FIFO` (`0`) wait queue wakeup order.
pub const SYNC_POLICY_FIFO: i32 = 0;

/// `osfmk/mach/sync_policy.h`: `SYNC_POLICY_FIXED_PRIORITY` (`1`) priority-ordered wakeup policy.
pub const SYNC_POLICY_FIXED_PRIORITY: i32 = 1;

/// `osfmk/mach/sync_policy.h`: `SYNC_POLICY_REVERSED` (`2`) LIFO wait queue option.
pub const SYNC_POLICY_REVERSED: i32 = 2;

/// `osfmk/mach/thread_switch.h`: `SWITCH_OPTION_NONE` (`0`) immediate directed yield.
pub const SWITCH_OPTION_NONE: i32 = 0;

/// `osfmk/mach/thread_switch.h`: `SWITCH_OPTION_DEPRESS` (`1`) temporary priority depression.
pub const SWITCH_OPTION_DEPRESS: i32 = 1;

/// `osfmk/mach/thread_switch.h`: `SWITCH_OPTION_WAIT` (`2`) timed yield block.
pub const SWITCH_OPTION_WAIT: i32 = 2;

/// Mach `task` MIG routine `3418` (`semaphore_create`).
pub const MIG_SEMAPHORE_CREATE: u32 = 3418;

/// Mach `task` MIG routine `3419` (`semaphore_destroy`).
pub const MIG_SEMAPHORE_DESTROY: u32 = 3419;

/// Mach `task` MIG routine `3426` (`lock_set_create`).
pub const MIG_LOCK_SET_CREATE: u32 = 3426;

/// Mach `task` MIG routine `3427` (`lock_set_destroy`).
pub const MIG_LOCK_SET_DESTROY: u32 = 3427;

/// Mach `lock_set` subsystem (`osfmk/mach/lock_set.defs`) MIG base ID (`617000`).
pub const MIG_LOCK_SET_SUBSYSTEM_BASE: u32 = 617_000;

/// Mach `lock_set` MIG routine `617000` (`lock_acquire`).
pub const MIG_LOCK_ACQUIRE: u32 = 617_000;

/// Mach `lock_set` MIG routine `617001` (`lock_release`).
pub const MIG_LOCK_RELEASE: u32 = 617_001;

/// Mach `lock_set` MIG routine `617002` (`lock_try`).
pub const MIG_LOCK_TRY: u32 = 617_002;

/// Mach `lock_set` MIG routine `617003` (`lock_make_stable`).
pub const MIG_LOCK_MAKE_STABLE: u32 = 617_003;

/// Mach `lock_set` MIG routine `617004` (`lock_handoff`).
pub const MIG_LOCK_HANDOFF: u32 = 617_004;

/// Mach `lock_set` MIG routine `617005` (`lock_handoff_accept`).
pub const MIG_LOCK_HANDOFF_ACCEPT: u32 = 617_005;

/// Minimum lock count (`1`) allowed per Mach `lock_set`.
pub const LOCK_SET_MIN_LOCKS: u32 = 1;

/// Maximum lock count (`64`) allowed per Mach `lock_set`.
pub const LOCK_SET_MAX_LOCKS: u32 = 64;

/// Initial monotonic 32-bit `mk_timer` / `semaphore` / `lock_set` identifier (`1`).
pub const MK_TIMER_SEM_INITIAL_ID: u32 = 1;

/// Exact byte size (`24` bytes) of `MkTimerSemCtlWire` submitted via `sysctl [1, 217]`.
pub const MK_TIMER_SEM_CTL_WIRE_LEN: usize = 24;

/// `MkTimerSemCtlWire::op` (`1`): create an `IKOT_TIMER` (`mk_timer`) and arm with leeway
/// (`handle_id = notify_port`, `arg0 = flags`, `arg1 = leeway_ns`, `deadline_ns`).
pub const MKSEM_OP_TIMER_CREATE_ARM_LEEWAY: u32 = 1;

/// `MkTimerSemCtlWire::op` (`2`): fire or cancel an active `mk_timer`
/// (`handle_id = timer_id` or `0` for latest caller timer).
pub const MKSEM_OP_TIMER_FIRE_OR_CANCEL: u32 = 2;

/// `MkTimerSemCtlWire::op` (`3`): execute stateful Mach `semaphore` lifecycle
/// (create if `handle_id == 0` with `arg0 = policy`, `arg1 = init_val`, then signal + trywait).
pub const MKSEM_OP_SEM_LIFECYCLE: u32 = 3;

/// `MkTimerSemCtlWire::op` (`4`): execute Mach `lock_set` ownership handoff
/// (create with `arg0 = locks` if `handle_id == 0`, then handoff `lock_idx` to `new_owner_tid`).
pub const MKSEM_OP_LOCKSET_HANDOFF: u32 = 4;

/// 24-byte Ring-3 -> Ring-0 control wire submitted via `sysctl kern.mk_timer_sem_summary`
/// (`[1, 217]`) `newp`/`newlen` by `/usr/bin/mksemtimerctl`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct MkTimerSemCtlWire {
    pub op: u32,
    pub handle_id: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub deadline_ns: u64,
}

impl MkTimerSemCtlWire {
    /// Wire byte length (`24` bytes).
    pub const WIRE_LEN: usize = MK_TIMER_SEM_CTL_WIRE_LEN;

    /// Constructs a `MkTimerSemCtlWire` command packet.
    #[inline]
    pub const fn new(
        op: u32,
        handle_id: u32,
        arg0: u32,
        arg1: u32,
        deadline_ns: u64,
    ) -> Self {
        Self {
            op,
            handle_id,
            arg0,
            arg1,
            deadline_ns,
        }
    }

    /// Encodes `self` into a 24-byte little-endian `[u8; 24]` buffer.
    #[inline]
    pub fn encode(&self) -> [u8; MK_TIMER_SEM_CTL_WIRE_LEN] {
        let mut out = [0u8; MK_TIMER_SEM_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.handle_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg0.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg1.to_le_bytes());
        out[16..24].copy_from_slice(&self.deadline_ns.to_le_bytes());
        out
    }

    /// Decodes a `>= 24`-byte little-endian slice into `MkTimerSemCtlWire`.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < MK_TIMER_SEM_CTL_WIRE_LEN {
            return None;
        }
        Some(Self {
            op: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            handle_id: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            arg0: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            arg1: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            deadline_ns: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
        })
    }
}
