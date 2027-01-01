//! Singleton `/IOResources` service (`IoResourcesService`) & hierarchical `io_iterator_t`
//! cursor (`RegistryIterator`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KObjectOps, KernReturn, KernelObject};
use rxnu_osserialize::{OsValue, PropMap};

use crate::{hdix_controller, IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials};

/// Singleton `/IOResources` service backing `IOService::getResources()` & `IOService::publishResource`.
pub struct IoResourcesService {
    props: IrqRwLock<BTreeMap<String, OsValue>>,
    resources: Arc<IrqRwLock<BTreeSet<String>>>,
    registry_weak: IrqRwLock<Weak<IoRegistry>>,
}

impl IoResourcesService {
    pub(crate) fn new(resources: Arc<IrqRwLock<BTreeSet<String>>>) -> Arc<Self> {
        let mut props = BTreeMap::new();
        props.insert("IOName".to_string(), OsValue::string("IOResources"));
        props.insert("IOBSD".to_string(), OsValue::Bool(true));
        props.insert("IOCatalogue".to_string(), OsValue::Bool(true));
        {
            let mut r = resources.write();
            r.insert("IOBSD".to_string());
            r.insert("IOCatalogue".to_string());
        }
        Arc::new(Self {
            props: IrqRwLock::new(props),
            resources,
            registry_weak: IrqRwLock::new(Weak::new()),
        })
    }

    pub(crate) fn bind_registry(&self, registry: &Arc<IoRegistry>) {
        *self.registry_weak.write() = Arc::downgrade(registry);
    }

    pub fn set_resource(&self, key: &str, val: OsValue) {
        self.resources.write().insert(key.to_string());
        self.props.write().insert(key.to_string(), val);
        if key == hdix_controller::K_HDIX_LOAD_RESOURCE_KEY {
            if let Some(reg) = self.registry_weak.read().upgrade() {
                let _ = hdix_controller::publish_io_hdix_controller(&reg);
            }
        }
    }

    pub fn get_resource(&self, key: &str) -> Option<OsValue> {
        self.props.read().get(key).cloned()
    }
}

impl ServiceInstance for IoResourcesService {
    fn class_name(&self) -> &'static str {
        "IOResources"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        for (k, v) in self.props.read().iter() {
            out.insert(k.as_str(), v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        let mut load_hdix = false;
        {
            let mut r = self.resources.write();
            let mut p = self.props.write();
            for (k, v) in entries {
                if k == hdix_controller::K_HDIX_LOAD_RESOURCE_KEY {
                    load_hdix = true;
                }
                r.insert(k.clone());
                p.insert(k.clone(), v.clone());
            }
        }
        if load_hdix {
            if let Some(reg) = self.registry_weak.read().upgrade() {
                let _ = hdix_controller::publish_io_hdix_controller(&reg);
            }
        }
        Ok(())
    }
}

/// Thread-safe cursor over a snapshot of matching `RegistryEntry` items (`io_iterator_t`),
/// supporting hierarchical `io_registry_iterator_enter_entry` / `exit_entry` traversal.
pub struct RegistryIterator {
    state: IrqRwLock<RegistryIteratorState>,
    is_valid_atomic: AtomicBool,
    exhausted_atomic: AtomicBool,
}

struct RegistryIteratorState {
    initial_items: Vec<Arc<RegistryEntry>>,
    recursive: bool,
    stack: Vec<(Vec<Arc<RegistryEntry>>, usize)>,
    last_yielded: Option<Arc<RegistryEntry>>,
    is_notification: bool,
    armed: bool,
}

impl RegistryIterator {
    pub fn new(items: Vec<Arc<RegistryEntry>>) -> Arc<Self> {
        Self::new_tree(items, false)
    }

    pub fn new_notification(items: Vec<Arc<RegistryEntry>>) -> Arc<Self> {
        let initial = items.clone();
        Arc::new(Self {
            state: IrqRwLock::new(RegistryIteratorState {
                initial_items: initial,
                recursive: false,
                stack: alloc::vec![(items, 0)],
                last_yielded: None,
                is_notification: true,
                armed: false,
            }),
            is_valid_atomic: AtomicBool::new(true),
            // Leave false on empty notification iterator so first next()/next_entry() arms it.
            exhausted_atomic: AtomicBool::new(false),
        })
    }

    pub fn new_tree(items: Vec<Arc<RegistryEntry>>, recursive: bool) -> Arc<Self> {
        let is_empty = items.is_empty();
        let initial = items.clone();
        Arc::new(Self {
            state: IrqRwLock::new(RegistryIteratorState {
                initial_items: initial,
                recursive,
                stack: alloc::vec![(items, 0)],
                last_yielded: None,
                is_notification: false,
                armed: false,
            }),
            is_valid_atomic: AtomicBool::new(true),
            exhausted_atomic: AtomicBool::new(is_empty),
        })
    }

    /// Returns whether this iterator handle is still valid in **0 locks**.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.is_valid_atomic.load(Ordering::Acquire)
    }

    /// Returns whether this iterator cursor is currently exhausted in **0 locks**.
    #[inline]
    pub fn is_exhausted(&self) -> bool {
        self.exhausted_atomic.load(Ordering::Acquire)
    }

    /// Advances the iterator, returning `None` in **0 locks** when already exhausted.
    #[inline]
    pub fn next_entry(&self) -> Option<Arc<RegistryEntry>> {
        if self.exhausted_atomic.load(Ordering::Acquire) {
            return None;
        }
        self.next()
    }

    /// Appends a live matched/terminated `RegistryEntry` to a notification iterator.
    /// Returns `true` if the iterator was armed and empty (so caller must deliver a Mach ping).
    pub fn push_live(&self, entry: Arc<RegistryEntry>) -> bool {
        let mut st = self.state.write();
        if st.stack.is_empty() {
            st.stack.push((Vec::new(), 0));
        }
        let top = &mut st.stack[0];
        let had_unread = top.1 < top.0.len();
        top.0.push(entry);
        self.exhausted_atomic.store(false, Ordering::Release);
        if st.is_notification && st.armed && !had_unread {
            st.armed = false;
            true
        } else {
            false
        }
    }

    pub fn next(&self) -> Option<Arc<RegistryEntry>> {
        if self.exhausted_atomic.load(Ordering::Acquire) {
            return None;
        }
        let mut st = self.state.write();
        loop {
            let (items_len, cur_idx) = {
                let Some(top) = st.stack.last() else {
                    self.exhausted_atomic.store(true, Ordering::Release);
                    return None;
                };
                (top.0.len(), top.1)
            };
            if cur_idx < items_len {
                let top = st.stack.last_mut()?;
                let item = Arc::clone(&top.0[cur_idx]);
                top.1 += 1;
                if st.recursive {
                    let ch = item.children();
                    if !ch.is_empty() {
                        st.stack.push((ch, 0));
                    }
                }
                st.last_yielded = Some(Arc::clone(&item));
                return Some(item);
            }
            if st.recursive && st.stack.len() > 1 {
                st.stack.pop();
            } else {
                if st.is_notification {
                    st.armed = true;
                }
                self.exhausted_atomic.store(true, Ordering::Release);
                return None;
            }
        }
    }

    pub fn enter_entry(&self) {
        let mut st = self.state.write();
        if let Some(ref last) = st.last_yielded {
            let children = last.children();
            let has_children = !children.is_empty();
            st.stack.push((children, 0));
            if has_children {
                self.exhausted_atomic.store(false, Ordering::Release);
            }
        }
    }

    pub fn exit_entry(&self) -> bool {
        let mut st = self.state.write();
        if st.stack.len() > 1 {
            st.stack.pop();
            st.last_yielded = None;
            self.exhausted_atomic.store(false, Ordering::Release);
            true
        } else {
            false
        }
    }

    pub fn reset(&self) {
        let mut st = self.state.write();
        let init = st.initial_items.clone();
        let is_empty = init.is_empty();
        st.stack.clear();
        st.stack.push((init, 0));
        st.last_yielded = None;
        self.exhausted_atomic.store(is_empty, Ordering::Release);
    }

    pub fn len(&self) -> usize {
        self.state
            .read()
            .stack
            .first()
            .map(|(v, _)| v.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn into_iterator_port(self: Arc<Self>) -> Arc<IpcPort> {
        IpcPort::new_kobject(KernelObject::IoIterator(self))
    }
}

impl KObjectOps for RegistryIterator {
    fn type_name(&self) -> &'static str {
        "IOIterator"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
