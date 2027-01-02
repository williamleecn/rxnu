#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/pthread/bsdthread_private.h`
//! - `bsd/pthread/priority_private.h`
//! - `bsd/pthread/workqueue_syscalls.h`
//!
//! Pure `#![no_std]` + `alloc` constants, bitfield codecs, and packed wire structs.

use crate::errno::{BsdResult, Errno};

// ============================================================================
// bsd/pthread/bsdthread_private.h
// ============================================================================

pub const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
pub const BSDTHREAD_CTL_GET_QOS: u64 = 0x20;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_START: u64 = 0x40;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_END: u64 = 0x80;
pub const BSDTHREAD_CTL_SET_SELF: u64 = 0x100;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_RESET: u64 = 0x200;
pub const BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH: u64 = 0x400;
pub const BSDTHREAD_CTL_QOS_DISPATCH_ASYNCHRONOUS_OVERRIDE_ADD: u64 = 0x401;
pub const BSDTHREAD_CTL_QOS_DISPATCH_ASYNCHRONOUS_OVERRIDE_RESET: u64 = 0x402;
pub const BSDTHREAD_CTL_QOS_MAX_PARALLELISM: u64 = 0x800;
pub const BSDTHREAD_CTL_WORKQ_ALLOW_KILL: u64 = 0x1000;
pub const BSDTHREAD_CTL_DISPATCH_APPLY_ATTR: u64 = 0x2000;
pub const BSDTHREAD_CTL_WORKQ_ALLOW_SIGMASK: u64 = 0x4000;

/// Flags for `BSDTHREAD_CTL_QOS_MAX_PARALLELISM`.
pub const _PTHREAD_QOS_PARALLELISM_COUNT_LOGICAL: u64 = 0x1;
pub const _PTHREAD_QOS_PARALLELISM_REALTIME: u64 = 0x2;
pub const _PTHREAD_QOS_PARALLELISM_CLUSTER_SHARED_RSRC: u64 = 0x4;

/// Flags for `BSDTHREAD_CTL_DISPATCH_APPLY_ATTR`.
pub const _PTHREAD_DISPATCH_APPLY_ATTR_CLUSTER_SHARED_RSRC_SET: u64 = 0x1;
pub const _PTHREAD_DISPATCH_APPLY_ATTR_CLUSTER_SHARED_RSRC_CLEAR: u64 = 0x2;

/// `bsdthread_create` start flags (`libpthread` / XNU ABI).
pub const PTHREAD_START_CUSTOM: u32 = 0x0100_0000;
pub const PTHREAD_START_SETSCHED: u32 = 0x0200_0000;
pub const PTHREAD_START_DETACHED: u32 = 0x0400_0000;
pub const PTHREAD_START_POLICY_BITSHIFT: u32 = 16;
pub const PTHREAD_START_IMPORTANCE_MASK: u32 = 0x0000_ffff;

// ============================================================================
// mach/thread_policy.h QoS classes (used by priority_private.h)
// ============================================================================

pub const THREAD_QOS_UNSPECIFIED: u8 = 0;
pub const THREAD_QOS_MAINTENANCE: u8 = 1;
pub const THREAD_QOS_BACKGROUND: u8 = 2;
pub const THREAD_QOS_UTILITY: u8 = 3;
pub const THREAD_QOS_LEGACY: u8 = 4;
pub const THREAD_QOS_USER_INITIATED: u8 = 5;
pub const THREAD_QOS_USER_INTERACTIVE: u8 = 6;
pub const THREAD_QOS_LAST: u8 = 7;

// ============================================================================
// bsd/pthread/priority_private.h
// ============================================================================

pub type PthreadPriorityCompact = u32;

pub const _PTHREAD_PRIORITY_OVERCOMMIT_FLAG: u32 = 0x8000_0000;
pub const _PTHREAD_PRIORITY_INHERIT_FLAG: u32 = 0x4000_0000;
pub const _PTHREAD_PRIORITY_ROOTQUEUE_FLAG: u32 = 0x2000_0000;
pub const _PTHREAD_PRIORITY_SCHED_PRI_FLAG: u32 = 0x2000_0000;
pub const _PTHREAD_PRIORITY_ENFORCE_FLAG: u32 = 0x1000_0000;
pub const _PTHREAD_PRIORITY_COOPERATIVE_FLAG: u32 = 0x0800_0000;
pub const _PTHREAD_PRIORITY_FALLBACK_FLAG: u32 = 0x0400_0000;
pub const _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG: u32 = 0x0200_0000;
pub const _PTHREAD_PRIORITY_NEEDS_UNBIND_FLAG: u32 = 0x0100_0000;
pub const _PTHREAD_PRIORITY_DEFAULTQUEUE_FLAG: u32 = _PTHREAD_PRIORITY_FALLBACK_FLAG;
pub const _PTHREAD_PRIORITY_OVERRIDE_QOS_FLAG: u32 = 0x0080_0000;

pub const _PTHREAD_PRIORITY_THREAD_TYPE_MASK: u32 =
    _PTHREAD_PRIORITY_COOPERATIVE_FLAG | _PTHREAD_PRIORITY_OVERCOMMIT_FLAG;

pub const _PTHREAD_PRIORITY_FLAGS_MASK: u32 = 0xff00_0000;
pub const _PTHREAD_PRIORITY_SCHED_PRI_MASK: u32 = 0x0000_ffff;
pub const _PTHREAD_PRIORITY_QOS_CLASS_MASK: u32 = 0x003f_ff00;
pub const _PTHREAD_PRIORITY_QOS_CLASS_SHIFT: u32 = 8;
pub const _PTHREAD_PRIORITY_VALID_QOS_CLASS_MASK: u32 = 0x0000_3f00;
pub const _PTHREAD_PRIORITY_VALID_OVERRIDE_QOS_MASK: u32 = 0x003f_c000;
pub const _PTHREAD_PRIORITY_QOS_OVERRIDE_SHIFT: u32 = 14;
pub const _PTHREAD_PRIORITY_PRIORITY_MASK: u32 = 0x0000_00ff;
pub const _PTHREAD_PRIORITY_PRIORITY_SHIFT: u32 = 0;

pub const _PTHREAD_PRIORITY_RELPRI_MIN: i8 = -15;
pub const _PTHREAD_PRIORITY_RELPRI_MAX: i8 = 0;

/// Equivalent of `__builtin_ffs(v)` for 32-bit unsigned values (1-based index of lowest set bit, or 0).
#[inline]
const fn ffs_u32(v: u32) -> u8 {
    if v == 0 {
        0
    } else {
        (v.trailing_zeros() + 1) as u8
    }
}

#[inline]
pub const fn pthread_priority_has_qos(pp: u32) -> bool {
    (pp & (_PTHREAD_PRIORITY_SCHED_PRI_FLAG | _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)) == 0
        && (pp & _PTHREAD_PRIORITY_VALID_QOS_CLASS_MASK) != 0
}

#[inline]
pub const fn pthread_priority_has_sched_pri(pp: u32) -> bool {
    (pp & _PTHREAD_PRIORITY_SCHED_PRI_FLAG) != 0
}

#[inline]
pub const fn pthread_priority_has_override_qos(pp: u32) -> bool {
    (pp & (_PTHREAD_PRIORITY_SCHED_PRI_FLAG | _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG)) == 0
        && (pp & _PTHREAD_PRIORITY_OVERRIDE_QOS_FLAG) != 0
        && (pp & _PTHREAD_PRIORITY_VALID_OVERRIDE_QOS_MASK) != 0
}

#[inline]
pub const fn pthread_priority_make_from_thread_qos(
    qos: u8,
    relpri: i8,
    flags: u32,
) -> PthreadPriorityCompact {
    let mut pp = flags & _PTHREAD_PRIORITY_FLAGS_MASK;
    if qos != 0 && qos < THREAD_QOS_LAST {
        pp |= 1u32 << (_PTHREAD_PRIORITY_QOS_CLASS_SHIFT + (qos as u32) - 1);
        let enc_relpri = (relpri as u8).wrapping_sub(1) as u32;
        pp |= enc_relpri & _PTHREAD_PRIORITY_PRIORITY_MASK;
    }
    pp
}

#[inline]
pub const fn pthread_priority_make_from_sched_pri(
    sched_pri: u16,
    flags: u32,
) -> PthreadPriorityCompact {
    (flags & _PTHREAD_PRIORITY_FLAGS_MASK)
        | _PTHREAD_PRIORITY_SCHED_PRI_FLAG
        | ((sched_pri as u32) & _PTHREAD_PRIORITY_SCHED_PRI_MASK)
}

#[inline]
pub const fn pthread_priority_make_from_thread_qos_and_override(
    req_qos: u8,
    relpri: i8,
    override_qos: u8,
    flags: u32,
) -> PthreadPriorityCompact {
    let mut pp = pthread_priority_make_from_thread_qos(req_qos, relpri, flags);
    if override_qos != 0 && override_qos < THREAD_QOS_LAST {
        pp |= 1u32 << (_PTHREAD_PRIORITY_QOS_OVERRIDE_SHIFT + (override_qos as u32) - 1);
        pp |= _PTHREAD_PRIORITY_OVERRIDE_QOS_FLAG;
    }
    pp
}

#[inline]
pub const fn pthread_event_manager_priority() -> PthreadPriorityCompact {
    _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG
}

#[inline]
pub const fn pthread_unspecified_priority() -> PthreadPriorityCompact {
    pthread_priority_make_from_thread_qos(THREAD_QOS_UNSPECIFIED, 0, 0)
}

#[inline]
pub const fn pthread_default_priority(flags: u32) -> PthreadPriorityCompact {
    pthread_priority_make_from_thread_qos(THREAD_QOS_LEGACY, 0, flags)
}

#[inline]
pub const fn pthread_priority_thread_qos_fast(pp: u32) -> u8 {
    let bits = (pp & _PTHREAD_PRIORITY_VALID_QOS_CLASS_MASK) >> _PTHREAD_PRIORITY_QOS_CLASS_SHIFT;
    let qos = ffs_u32(bits);
    if qos < THREAD_QOS_LAST { qos } else { THREAD_QOS_UNSPECIFIED }
}

#[inline]
pub const fn pthread_priority_thread_override_qos_fast(pp: u32) -> u8 {
    let bits =
        (pp & _PTHREAD_PRIORITY_VALID_OVERRIDE_QOS_MASK) >> _PTHREAD_PRIORITY_QOS_OVERRIDE_SHIFT;
    let qos = ffs_u32(bits);
    if qos < THREAD_QOS_LAST { qos } else { THREAD_QOS_UNSPECIFIED }
}

#[inline]
pub const fn pthread_priority_thread_qos(pp: u32) -> u8 {
    if pthread_priority_has_qos(pp) {
        pthread_priority_thread_qos_fast(pp)
    } else {
        THREAD_QOS_UNSPECIFIED
    }
}

#[inline]
pub const fn pthread_priority_thread_override_qos(pp: u32) -> u8 {
    if pthread_priority_has_override_qos(pp) {
        pthread_priority_thread_override_qos_fast(pp)
    } else {
        THREAD_QOS_UNSPECIFIED
    }
}

#[inline]
pub const fn pthread_priority_sched_pri(pp: u32) -> u16 {
    if pthread_priority_has_sched_pri(pp) {
        (pp & _PTHREAD_PRIORITY_SCHED_PRI_MASK) as u16
    } else {
        0
    }
}

#[inline]
pub const fn pthread_priority_relpri(pp: u32) -> i8 {
    if pthread_priority_has_qos(pp) {
        let raw = ((pp & _PTHREAD_PRIORITY_PRIORITY_MASK) >> _PTHREAD_PRIORITY_PRIORITY_SHIFT) as u8;
        (raw as i8).wrapping_add(1)
    } else {
        0
    }
}

#[inline]
pub const fn pthread_priority_is_overcommit(pp: u32) -> bool {
    (pp & _PTHREAD_PRIORITY_OVERCOMMIT_FLAG) != 0
}

#[inline]
pub const fn pthread_priority_is_cooperative(pp: u32) -> bool {
    (pp & _PTHREAD_PRIORITY_COOPERATIVE_FLAG) != 0
}

#[inline]
pub const fn pthread_priority_is_nonovercommit(pp: u32) -> bool {
    !pthread_priority_is_cooperative(pp) && !pthread_priority_is_overcommit(pp)
}

/// Matches XNU `_pthread_priority_normalize`: keeps manager, overcommit, cooperative, and
/// fallback flags, discards all other flags, and normalizes/validates QoS & relpri (`-15..=0`).
#[inline]
pub const fn pthread_priority_normalize(pp: u32) -> PthreadPriorityCompact {
    if (pp & _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) != 0 {
        return _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG;
    }
    let flags = pp
        & (_PTHREAD_PRIORITY_THREAD_TYPE_MASK | _PTHREAD_PRIORITY_FALLBACK_FLAG);
    let qos = pthread_priority_thread_qos(pp);
    if qos == THREAD_QOS_UNSPECIFIED {
        return flags;
    }
    let mut relpri = pthread_priority_relpri(pp);
    if relpri > _PTHREAD_PRIORITY_RELPRI_MAX {
        relpri = _PTHREAD_PRIORITY_RELPRI_MAX;
    } else if relpri < _PTHREAD_PRIORITY_RELPRI_MIN {
        relpri = _PTHREAD_PRIORITY_RELPRI_MIN;
    }
    pthread_priority_make_from_thread_qos(qos, relpri, flags)
}

/// Matches XNU `_pthread_priority_normalize_for_ipc`: keeps only event-manager flag,
/// discards all other flags, and normalizes QoS & relpri (`-15..=0`).
#[inline]
pub const fn pthread_priority_normalize_for_ipc(pp: u32) -> PthreadPriorityCompact {
    if (pp & _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) != 0 {
        return _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG;
    }
    let qos = pthread_priority_thread_qos(pp);
    if qos == THREAD_QOS_UNSPECIFIED {
        return 0;
    }
    let mut relpri = pthread_priority_relpri(pp);
    if relpri > _PTHREAD_PRIORITY_RELPRI_MAX {
        relpri = _PTHREAD_PRIORITY_RELPRI_MAX;
    } else if relpri < _PTHREAD_PRIORITY_RELPRI_MIN {
        relpri = _PTHREAD_PRIORITY_RELPRI_MIN;
    }
    pthread_priority_make_from_thread_qos(qos, relpri, 0)
}

/// Matches XNU `_pthread_priority_combine`: preserves flags from `base_pp` and returns
/// the priority with the maximum of `base_pp` and `_pthread_priority_make_from_thread_qos(qos, 0, 0)`.
#[inline]
pub const fn pthread_priority_combine(base_pp: u32, qos: u8) -> PthreadPriorityCompact {
    if (base_pp & _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG) != 0 {
        return _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG;
    }
    let flags = base_pp & _PTHREAD_PRIORITY_FLAGS_MASK;
    let base_qos = pthread_priority_thread_qos(base_pp);
    let eff_qos = if qos < THREAD_QOS_LAST && qos > base_qos {
        qos
    } else {
        base_qos
    };
    if eff_qos == THREAD_QOS_UNSPECIFIED {
        return flags;
    }
    let relpri = if eff_qos == base_qos {
        pthread_priority_relpri(base_pp)
    } else {
        0
    };
    pthread_priority_make_from_thread_qos(eff_qos, relpri, flags)
}

/// Matches XNU `kern_event.c` `knote_adjust_qos`: applies fallback-or-floor semantics to an
/// incoming event QoS against the knote's registered `kn_qos`.
#[inline]
pub const fn knote_effective_qos(kn_qos_pp: u32, incoming_qos: u8) -> u8 {
    let req_qos = pthread_priority_thread_qos(kn_qos_pp);
    if (kn_qos_pp & _PTHREAD_PRIORITY_FALLBACK_FLAG) != 0 {
        if incoming_qos == THREAD_QOS_UNSPECIFIED {
            req_qos
        } else {
            incoming_qos
        }
    } else if incoming_qos < req_qos {
        req_qos
    } else {
        incoming_qos
    }
}

// ============================================================================
// bsd/pthread/workqueue_syscalls.h
// ============================================================================

pub const WQOPS_THREAD_RETURN: i32 = 0x004;
pub const WQOPS_QUEUE_NEWSPISUPP: i32 = 0x010;
pub const WQOPS_QUEUE_REQTHREADS: i32 = 0x020;
pub const WQOPS_QUEUE_REQTHREADS2: i32 = 0x030;
pub const WQOPS_THREAD_KEVENT_RETURN: i32 = 0x040;
pub const WQOPS_SET_EVENT_MANAGER_PRIORITY: i32 = 0x080;
pub const WQOPS_THREAD_WORKLOOP_RETURN: i32 = 0x100;
pub const WQOPS_SHOULD_NARROW: i32 = 0x200;
pub const WQOPS_SETUP_DISPATCH: i32 = 0x400;

pub const WQ_FLAG_THREAD_PRIO_SCHED: u32 = 0x0000_8000;
pub const WQ_FLAG_THREAD_PRIO_QOS: u32 = 0x0000_4000;
pub const WQ_FLAG_THREAD_PRIO_MASK: u32 = 0x0000_0fff;
pub const WQ_FLAG_THREAD_OVERCOMMIT: u32 = 0x0001_0000;
pub const WQ_FLAG_THREAD_REUSE: u32 = 0x0002_0000;
pub const WQ_FLAG_THREAD_NEWSPI: u32 = 0x0004_0000;
pub const WQ_FLAG_THREAD_KEVENT: u32 = 0x0008_0000;
pub const WQ_FLAG_THREAD_EVENT_MANAGER: u32 = 0x0010_0000;
pub const WQ_FLAG_THREAD_TSD_BASE_SET: u32 = 0x0020_0000;
pub const WQ_FLAG_THREAD_WORKLOOP: u32 = 0x0040_0000;
pub const WQ_FLAG_THREAD_OUTSIDEQOS: u32 = 0x0080_0000;
pub const WQ_FLAG_THREAD_COOPERATIVE: u32 = 0x0100_0000;

pub const WQ_KEVENT_LIST_LEN: usize = 16;
pub const WQ_KEVENT_DATA_SIZE: usize = 32 * 1024;

pub const KQ_WORKLOOP_CREATE: usize = 0x01;
pub const KQ_WORKLOOP_DESTROY: usize = 0x02;

pub const KQ_WORKLOOP_CREATE_SCHED_PRI: u32 = 0x01;
pub const KQ_WORKLOOP_CREATE_SCHED_POL: u32 = 0x02;
pub const KQ_WORKLOOP_CREATE_CPU_PERCENT: u32 = 0x04;
pub const KQ_WORKLOOP_CREATE_WORK_INTERVAL: u32 = 0x08;
pub const KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD: u32 = 0x10;

pub const WQ_SETUP_NONE: u32 = 0;
pub const WQ_SETUP_FIRST_USE: u32 = 1;
pub const WQ_SETUP_CLEAR_VOUCHER: u32 = 2;
pub const WQ_SETUP_EXIT_THREAD: u32 = 8;

pub const WORKQ_DISPATCH_CONFIG_VERSION: u32 = 2;
pub const WORKQ_DISPATCH_MIN_SUPPORTED_VERSION: u32 = 1;
pub const WORKQ_DISPATCH_SUPPORTED_FLAGS: u32 = 0;

/// Packed 36-byte wire codec for XNU `struct kqueue_workloop_params`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KqueueWorkloopParamsWire {
    pub kqwlp_version: i32,
    pub kqwlp_flags: i32,
    pub kqwlp_id: u64,
    pub kqwlp_sched_pri: i32,
    pub kqwlp_sched_pol: i32,
    pub kqwlp_cpu_percent: i32,
    pub kqwlp_cpu_refillms: i32,
    pub kqwl_wi_port: u32,
}

impl KqueueWorkloopParamsWire {
    pub const WIRE_SIZE: usize = 36;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        let mut out = [0u8; Self::WIRE_SIZE];
        out[0..4].copy_from_slice(&self.kqwlp_version.to_le_bytes());
        out[4..8].copy_from_slice(&self.kqwlp_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.kqwlp_id.to_le_bytes());
        out[16..20].copy_from_slice(&self.kqwlp_sched_pri.to_le_bytes());
        out[20..24].copy_from_slice(&self.kqwlp_sched_pol.to_le_bytes());
        out[24..28].copy_from_slice(&self.kqwlp_cpu_percent.to_le_bytes());
        out[28..32].copy_from_slice(&self.kqwlp_cpu_refillms.to_le_bytes());
        out[32..36].copy_from_slice(&self.kqwl_wi_port.to_le_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> BsdResult<Self> {
        if buf.len() < Self::WIRE_SIZE {
            return Err(Errno::Einval);
        }
        Ok(Self {
            kqwlp_version: i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            kqwlp_flags: i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            kqwlp_id: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            kqwlp_sched_pri: i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            kqwlp_sched_pol: i32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            kqwlp_cpu_percent: i32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
            kqwlp_cpu_refillms: i32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
            kqwl_wi_port: u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]),
        })
    }
}

/// Packed 24-byte wire codec for XNU `struct workq_dispatch_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkqDispatchConfigWire {
    pub wdc_version: u32,
    pub wdc_flags: u32,
    pub wdc_queue_serialno_offs: u64,
    pub wdc_queue_label_offs: u64,
}

impl WorkqDispatchConfigWire {
    pub const WIRE_SIZE: usize = 24;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        let mut out = [0u8; Self::WIRE_SIZE];
        out[0..4].copy_from_slice(&self.wdc_version.to_le_bytes());
        out[4..8].copy_from_slice(&self.wdc_flags.to_le_bytes());
        out[8..16].copy_from_slice(&self.wdc_queue_serialno_offs.to_le_bytes());
        out[16..24].copy_from_slice(&self.wdc_queue_label_offs.to_le_bytes());
        out
    }

    pub fn decode_validated(buf: &[u8]) -> BsdResult<Self> {
        if buf.len() < Self::WIRE_SIZE {
            return Err(Errno::Einval);
        }
        let cfg = Self {
            wdc_version: u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]),
            wdc_flags: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            wdc_queue_serialno_offs: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            wdc_queue_label_offs: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
        };
        if cfg.wdc_version < WORKQ_DISPATCH_MIN_SUPPORTED_VERSION
            || cfg.wdc_version > WORKQ_DISPATCH_CONFIG_VERSION
            || (cfg.wdc_flags & !WORKQ_DISPATCH_SUPPORTED_FLAGS) != 0
        {
            return Err(Errno::Einval);
        }
        Ok(cfg)
    }
}
