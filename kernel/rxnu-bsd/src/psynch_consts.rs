//! Apple `libpthread` Kernel `psynch_*` (`libpthread/kern/synch_internal.h` & `kern_synch.c`)
//! & `workq_kernreturn` (`bsd/pthread/workqueue_syscalls.h`) Constants.

pub const PTHRW_COUNT_SHIFT: u32 = 8;
pub const PTHRW_INC: u32 = 1 << PTHRW_COUNT_SHIFT; // 0x100
pub const PTHRW_BIT_MASK: u32 = 0x0000_00FF;
pub const PTHRW_COUNT_MASK: u32 = !PTHRW_BIT_MASK;

pub const PTH_RWL_KBIT: u32 = 0x01; // Kernel wait queue active / lock granted bit
pub const PTH_RWL_EBIT: u32 = 0x02; // Exclusive / queue drained bit
pub const PTH_RWL_WBIT: u32 = 0x04; // Writer waiting in kernel bit
pub const PTH_RWL_MTX_WAIT: u32 = 0x20;
pub const PTH_RWL_UBIT: u32 = 0x40; // Lock unlocked bit
pub const PTH_RWL_MBIT: u32 = 0x40; // Overlapping shared reader grants from kernel
pub const PTH_RWL_IBIT: u32 = 0x80; // Lock reset/init bit

/// `PTHREAD_PROCESS_SHARED` vs `PTHREAD_PROCESS_PRIVATE` kernel flags (`libpthread/kern/synch_internal.h`).
pub const PTHREAD_PSHARED_FLAGS_MASK: u32 = 0x30;
pub const PTHRW_KERN_PROCESS_SHARED: u32 = 0x10;
pub const PTHRW_KERN_PROCESS_PRIVATE: u32 = 0x20;
pub const PTHREAD_MTX_OPT_PSHARED: u32 = 0x10;
pub const PTHREAD_MTX_OPT_NOTIFY: u32 = 0x1000;
pub const PTHREAD_MTX_OPT_MUTEX: u32 = 0x2000;
pub const PTHREAD_MTX_TID_SWITCHING: u64 = u64::MAX;

/// Canonical 64-bit `ksyn` waitqueue & Turnstile key namespace tags (`#![forbid(unsafe_code)]`):
/// - `0b01 << 62`: process-private `(pid << 48) | uaddr`
/// - `0b11 << 62`: cross-process `PTHREAD_PROCESS_SHARED` physical frame byte key
pub const PSYNCH_KEY_PRIVATE_TAG: u64 = 0b01u64 << 62;
pub const PSYNCH_KEY_SHARED_TAG: u64 = 0b11u64 << 62;
pub const PSYNCH_KEY_PHYS_MASK: u64 = 0x3FFF_FFFF_FFFF_FFFF;

/// Return value from `__psynch_cvsignal` / `__psynch_cvbroad` indicating a thread was woken (`PTHRW_INC`).
pub const KWQ_CV_WOKE_THREAD: u32 = 0x0100;

/// Exact `workq_kernreturn` (`#368`) operation codes (`darwin-xnu/bsd/pthread/workqueue_syscalls.h`).
pub const WQOPS_THREAD_RETURN: i32 = 0x0004;
pub const WQOPS_QUEUE_NEWSPISUPP: i32 = 0x0010;
pub const WQOPS_QUEUE_REQTHREADS: i32 = 0x0020;
pub const WQOPS_QUEUE_REQTHREADS2: i32 = 0x0030;
pub const WQOPS_THREAD_KEVENT_RETURN: i32 = 0x0040;
pub const WQOPS_SET_EVENT_MANAGER_PRIORITY: i32 = 0x0080;
pub const WQOPS_THREAD_WORKLOOP_RETURN: i32 = 0x0100;
pub const WQOPS_SHOULD_NARROW: i32 = 0x0200;
pub const WQOPS_SETUP_DISPATCH: i32 = 0x0400;
pub const WQOPS_SETUP_WQ: i32 = WQOPS_SETUP_DISPATCH;

/// `wqthread` Ring 3 upcall `flags` (`%r8`) (`darwin-xnu/bsd/pthread/workqueue_syscalls.h`).
pub const WQ_FLAG_THREAD_PRIO_MASK: u64 = 0x0000_0FFF;
pub const WQ_FLAG_THREAD_PRIO_QOS: u64 = 0x0000_4000;
pub const WQ_FLAG_THREAD_PRIO_SCHED: u64 = 0x0000_8000;
pub const WQ_FLAG_THREAD_OVERCOMMIT: u64 = 0x0001_0000;
pub const WQ_FLAG_THREAD_REUSE: u64 = 0x0002_0000;
pub const WQ_FLAG_THREAD_NEWSPI: u64 = 0x0004_0000;
pub const WQ_FLAG_THREAD_KEVENT: u64 = 0x0008_0000;
pub const WQ_FLAG_THREAD_EVENT_MANAGER: u64 = 0x0010_0000;
pub const WQ_FLAG_THREAD_TSD_BASE_SET: u64 = 0x0020_0000;
pub const WQ_FLAG_THREAD_WORKLOOP: u64 = 0x0040_0000;
pub const WQ_FLAG_THREAD_OUTSIDEQOS: u64 = 0x0080_0000;
pub const WQ_FLAG_THREAD_COOPERATIVE: u64 = 0x0100_0000;

/// Darwin `thread_qos_t` class numbers (`osfmk/mach/thread_policy.h`).
pub const WQ_THREAD_QOS_DEFAULT: u64 = 4;
pub const WQ_THREAD_QOS_USER_INITIATED: u64 = 5;

/// Shared kernel/userland `wqthread` kevent delivery buffer limits (`workqueue_syscalls.h`).
pub const WQ_KEVENT_LIST_LEN: usize = 16;
pub const WQ_KEVENT_DATA_SIZE: usize = 32 * 1024;

pub const MAX_WORKQ_THREADS_PER_PROC: u32 = 64;

// Apple libdispatch `dq_state` bitfield masks (`src/queue_internal.h` & `src/shims/lock.h`)
pub const DISPATCH_QUEUE_ENQUEUED: u64 = 0x0000_0000_0000_0001;
pub const DISPATCH_QUEUE_DRAIN_OWNER_MASK: u64 = 0x0000_0000_FFFF_FFFC;
pub const DISPATCH_QUEUE_ROLE_MASK: u64 = 0x0000_0030_0000_0000;
pub const DISPATCH_QUEUE_ROLE_BASE_WLH: u64 = 0x0000_0020_0000_0000;
pub const DISPATCH_QUEUE_ENQUEUED_ON_MGR: u64 = 0x0000_0040_0000_0000;

/// Apple `libpthread` `_PTHREAD_PRIORITY_EVENT_MANAGER_FLAG` (`1 << 25` in `kevent_qos_s.qos`).
pub const PTHREAD_PRIORITY_EVENT_MANAGER_FLAG: u32 = 0x0200_0000;
/// Apple `libpthread` `_PTHREAD_PRIORITY_COOPERATIVE_FLAG` (`1 << 27` in `pthread_priority_t`).
pub const PTHREAD_PRIORITY_COOPERATIVE_FLAG: u32 = 0x0800_0000;
