//! Stackless `async/await` kernel executor supporting `rio-kit` async device probes & `IOConnectCallAsyncMethod`.

extern crate alloc;

use crate::sync::IrqSpinLock;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

struct TaskWakerState {
    task_id: u64,
    ready_queue: Arc<IrqSpinLock<VecDeque<u64>>>,
    queued: AtomicBool,
}

impl TaskWakerState {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        if !arc_self.queued.swap(true, Ordering::AcqRel) {
            arc_self.ready_queue.lock().push_back(arc_self.task_id);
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

/// Cooperative multi-task kernel executor for async driver workloops and deferred IRQ completions.
pub struct KernelExecutor {
    next_id: AtomicU64,
    tasks: IrqSpinLock<BTreeMap<u64, TaskEntry>>,
    ready_queue: Arc<IrqSpinLock<VecDeque<u64>>>,
}

impl KernelExecutor {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            tasks: IrqSpinLock::new(BTreeMap::new()),
            ready_queue: Arc::new(IrqSpinLock::new(VecDeque::new())),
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
            queued: AtomicBool::new(true),
        });
        self.tasks.lock().insert(
            id,
            TaskEntry {
                future: Box::pin(future),
                waker_state,
            },
        );
        self.ready_queue.lock().push_back(id);
        id
    }

    /// Polls all currently ready tasks until quiescence or completion, returning total poll steps executed.
    pub fn run_until_idle(&self) -> usize {
        let mut steps = 0usize;
        loop {
            let maybe_id = self.ready_queue.lock().pop_front();
            let Some(id) = maybe_id else {
                break;
            };

            let mut removed_entry = self.tasks.lock().remove(&id);
            let Some(ref mut entry) = removed_entry else {
                continue;
            };
            entry.waker_state.queued.store(false, Ordering::Release);

            let waker = build_waker(&entry.waker_state);
            let mut cx = Context::from_waker(&waker);
            steps += 1;

            if entry.future.as_mut().poll(&mut cx).is_pending() {
                self.tasks.lock().insert(id, removed_entry.unwrap());
            }
        }
        steps
    }

    pub fn active_task_count(&self) -> usize {
        self.tasks.lock().len()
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    #[test]
    fn test_kernel_executor_cooperative_tasks() {
        let exec = KernelExecutor::new();
        let sum = Arc::new(AtomicUsize::new(0));

        for i in 1..=4usize {
            let s = Arc::clone(&sum);
            exec.spawn(async move {
                YieldOnce::new().await;
                s.fetch_add(i * 10, Ordering::SeqCst);
            });
        }

        let polls = exec.run_until_idle();
        assert_eq!(polls, 8);
        assert_eq!(exec.active_task_count(), 0);
        assert_eq!(sum.load(Ordering::SeqCst), 100);
    }
}
