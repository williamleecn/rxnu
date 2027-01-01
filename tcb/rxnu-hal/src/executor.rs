//! Stackless `async/await` kernel executor supporting `rio-kit` async device probes & `IOConnectCallAsyncMethod`.

extern crate alloc;

use crate::sync::IrqRwLock;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

struct TaskWakerState {
    task_id: u64,
    ready_queue: Arc<IrqRwLock<VecDeque<u64>>>,
    ready_count: Arc<AtomicUsize>,
    queued: AtomicBool,
}

impl TaskWakerState {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        if !arc_self.queued.swap(true, Ordering::AcqRel) {
            let mut q = arc_self.ready_queue.write();
            q.push_back(arc_self.task_id);
            arc_self.ready_count.store(q.len(), Ordering::Release);
        }
    }
}

const WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(
    waker_clone,
    waker_wake,
    waker_wake_by_ref,
    waker_drop,
);

unsafe fn waker_clone(ptr: *const ()) -> RawWaker {
    Arc::increment_strong_count(ptr as *const TaskWakerState);
    RawWaker::new(ptr, &WAKER_VTABLE)
}

unsafe fn waker_wake(ptr: *const ()) {
    let arc = Arc::from_raw(ptr as *const TaskWakerState);
    TaskWakerState::wake_by_ref(&arc);
}

unsafe fn waker_wake_by_ref(ptr: *const ()) {
    let borrowed = core::mem::ManuallyDrop::new(Arc::from_raw(ptr as *const TaskWakerState));
    TaskWakerState::wake_by_ref(&borrowed);
}

unsafe fn waker_drop(ptr: *const ()) {
    let _ = Arc::from_raw(ptr as *const TaskWakerState);
}

fn build_waker(state: &Arc<TaskWakerState>) -> Waker {
    let raw = Arc::into_raw(Arc::clone(state)) as *const ();
    // SAFETY: `WAKER_VTABLE` upholds exact `Arc<TaskWakerState>` refcount invariants.
    unsafe { Waker::from_raw(RawWaker::new(raw, &WAKER_VTABLE)) }
}

struct TaskEntry {
    future: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    waker_state: Arc<TaskWakerState>,
}

// SAFETY: `TaskEntry` is private to this module and `KernelExecutor::tasks` is accessed
// exclusively under `IrqRwLock::write()` (never shared via `.read()`), so `TaskEntry` is
// never concurrently referenced across threads.
unsafe impl Sync for TaskEntry {}

/// Cooperative multi-task kernel executor for async driver workloops and deferred IRQ completions.
pub struct KernelExecutor {
    next_id: AtomicU64,
    task_count: AtomicUsize,
    ready_count: Arc<AtomicUsize>,
    tasks: IrqRwLock<BTreeMap<u64, TaskEntry>>,
    ready_queue: Arc<IrqRwLock<VecDeque<u64>>>,
}

impl KernelExecutor {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            task_count: AtomicUsize::new(0),
            ready_count: Arc::new(AtomicUsize::new(0)),
            tasks: IrqRwLock::new(BTreeMap::new()),
            ready_queue: Arc::new(IrqRwLock::new(VecDeque::new())),
        }
    }

    pub fn spawn<F>(&self, future: F) -> u64
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let waker_state = Arc::new(TaskWakerState {
            task_id: id,
            ready_queue: Arc::clone(&self.ready_queue),
            ready_count: Arc::clone(&self.ready_count),
            queued: AtomicBool::new(true),
        });
        {
            let mut tasks = self.tasks.write();
            tasks.insert(
                id,
                TaskEntry {
                    future: Box::pin(future),
                    waker_state,
                },
            );
            self.task_count.store(tasks.len(), Ordering::Release);
        }
        {
            let mut q = self.ready_queue.write();
            q.push_back(id);
            self.ready_count.store(q.len(), Ordering::Release);
        }
        id
    }

    fn poll_one_step(&self) -> Option<bool> {
        if self.ready_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let maybe_id = {
            let mut q = self.ready_queue.write();
            let id = q.pop_front();
            self.ready_count.store(q.len(), Ordering::Release);
            id
        };
        let id = maybe_id?;

        let mut removed_entry = {
            let mut tasks = self.tasks.write();
            let entry = tasks.remove(&id);
            self.task_count.store(tasks.len(), Ordering::Release);
            entry
        };
        let Some(ref mut entry) = removed_entry else {
            return Some(false);
        };
        entry.waker_state.queued.store(false, Ordering::Release);

        let waker = build_waker(&entry.waker_state);
        let mut cx = Context::from_waker(&waker);

        if entry.future.as_mut().poll(&mut cx).is_pending() {
            let mut tasks = self.tasks.write();
            tasks.insert(id, removed_entry.unwrap());
            self.task_count.store(tasks.len(), Ordering::Release);
        }
        Some(true)
    }

    /// Polls at most one ready task; takes 0 locks when `ready_count == 0`.
    pub fn poll_once(&self) -> bool {
        matches!(self.poll_one_step(), Some(true))
    }

    /// Polls all currently ready tasks until quiescence or completion, returning total poll steps executed.
    /// Takes 0 locks when `ready_count == 0`.
    pub fn run_until_idle(&self) -> usize {
        let mut steps = 0usize;
        while let Some(polled) = self.poll_one_step() {
            if polled {
                steps += 1;
            }
        }
        steps
    }

    /// Alias for `run_until_idle()` with zero-lock empty fast-path.
    #[inline]
    pub fn run_ready(&self) -> usize {
        self.run_until_idle()
    }

    #[inline]
    pub fn has_ready_tasks(&self) -> bool {
        self.ready_count.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub fn ready_task_count(&self) -> usize {
        self.ready_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_task_count(&self) -> usize {
        self.task_count.load(Ordering::Acquire)
    }
}

impl Default for KernelExecutor {
    fn default() -> Self {
        Self::new()
    }
}

/// Safe single-yield future allowing cooperative interleaving in kernel async workflows.
pub struct YieldOnce {
    yielded: bool,
}

impl YieldOnce {
    pub const fn new() -> Self {
        Self { yielded: false }
    }
}

impl Default for YieldOnce {
    fn default() -> Self {
        Self::new()
    }
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}
