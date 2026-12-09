//! Apple `libpthread` Kernel `psynch_*` (`kern/kern_synch.c`) & `workq_kernreturn` Bitmask Constants.

pub const PTHRW_COUNT_SHIFT: u32 = 8;
pub const PTHRW_INC: u32 = 1 << PTHRW_COUNT_SHIFT; // 0x100
pub const PTHRW_BIT_MASK: u32 = 0x0000_00FF;
pub const PTHRW_COUNT_MASK: u32 = !PTHRW_BIT_MASK;

pub const PTH_RWL_KBIT: u32 = 0x01; // Kernel wait queue active / lock granted bit
pub const PTH_RWL_EBIT: u32 = 0x02; // Exclusive / queue drained bit
pub const PTH_RWL_WBIT: u32 = 0x04; // Writer waiting bit
pub const PTH_RWL_MTX_WAIT: u32 = 0x20;

/// Return value from `__psynch_cvsignal` / `__psynch_cvbroad` indicating a thread was woken (`PTHRW_INC`).
pub const KWQ_CV_WOKE_THREAD: u32 = 0x0100;

/// `workq_kernreturn` operation codes (`bsd/pthread/bsdthread_private.h`).
pub const WQOPS_THREAD_RETURN: i32 = 0x0004;
pub const WQOPS_QUEUE_NEWSPISUPP: i32 = 0x0010;
pub const WQOPS_QUEUE_REQTHREADS: i32 = 0x0020;
pub const WQOPS_QUEUE_REQTHREADS2: i32 = 0x0040;
pub const WQOPS_THREAD_KEVENT_RETURN: i32 = 0x0040 | 0x0100;
pub const WQOPS_SET_EVENT_MANAGER_PRIORITY: i32 = 0x0080;
pub const WQOPS_SETUP_WQ: i32 = 0x0200;

pub const MAX_WORKQ_THREADS_PER_PROC: u32 = 64;
