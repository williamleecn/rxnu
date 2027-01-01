//! Singleton `/IOResources` service (`IoResourcesService`) & hierarchical `io_iterator_t`
//! cursor (`RegistryIterator`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;

use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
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
    state: IrqSpinLock<RegistryIteratorState>,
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
            state: IrqSpinLock::new(RegistryIteratorState {
                initial_items: initial,
                recursive: false,
                stack: alloc::vec![(items, 0)],
                last_yielded: None,
                is_notification: true,
                armed: false,
            }),
        })
    }

    pub fn new_tree(items: Vec<Arc<RegistryEntry>>, recursive: bool) -> Arc<Self> {
        let initial = items.clone();
        Arc::new(Self {
            state: IrqSpinLock::new(RegistryIteratorState {
                initial_items: initial,
                recursive,
                stack: alloc::vec![(items, 0)],
                last_yielded: None,
                is_notification: false,
                armed: false,
            }),
        })
    }

    /// Appends a live matched/terminated `RegistryEntry` to a notification iterator.
    /// Returns `true` if the iterator was armed and empty (so caller must deliver a Mach ping).
    pub fn push_live(&self, entry: Arc<RegistryEntry>) -> bool {
        let mut st = self.state.lock();
        if st.stack.is_empty() {
            st.stack.push((Vec::new(), 0));
        }
        let top = &mut st.stack[0];
        let had_unread = top.1 < top.0.len();
        top.0.push(entry);
        if st.is_notification && st.armed && !had_unread {
            st.armed = false;
            true
        } else {
            false
        }
    }

    pub fn next(&self) -> Option<Arc<RegistryEntry>> {
        let mut st = self.state.lock();
        loop {
            let (items_len, cur_idx) = {
                let top = st.stack.last()?;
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
                return None;
            }
        }
    }

    pub fn enter_entry(&self) {
        let mut st = self.state.lock();
        if let Some(ref last) = st.last_yielded {
            let children = last.children();
            st.stack.push((children, 0));
        }
    }

    pub fn exit_entry(&self) -> bool {
        let mut st = self.state.lock();
        if st.stack.len() > 1 {
            st.stack.pop();
            st.last_yielded = None;
            true
        } else {
            false
        }
    }

    pub fn reset(&self) {
        let mut st = self.state.lock();
        let init = st.initial_items.clone();
        st.stack.clear();
        st.stack.push((init, 0));
        st.last_yielded = None;
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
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
