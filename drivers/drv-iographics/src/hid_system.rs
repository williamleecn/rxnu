#![forbid(unsafe_code)]

//! macOS 15.2 `IOHIDSystem`, `EvOffsets` + `EvGlobals` shared event ring, Linux evdev -> `NXEvent`
//! translation, `IOHIDParamUserClient` (`type 0`), `IOHIDUserClient` (`type 1`, selectors `0..=14`),
//! and `IOHIDEventSystemUserClient` (`type 3`).

#[path = "hid_event_ring.rs"]
mod hid_event_ring;
#[path = "hid_system_p63.rs"]
mod hid_system_p63;
#[path = "hid_user_clients.rs"]
mod hid_user_clients;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub use self::hid_event_ring::register_hid_port_wake_hook;
use self::hid_event_ring::HidState;
pub use self::hid_user_clients::{IoHidParamUserClient, IoHidUserClient};
use crate::consts::*;
pub use crate::hid_keymap::*;
use crate::wire::IoGBounds;

pub(crate) struct HidCore {
    self_entry: IrqRwLock<Weak<RegistryEntry>>,
    next_client_id: AtomicU64,
    state: IrqSpinLock<HidState>,
}

impl HidCore {
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.self_entry.read().upgrade()
    }
}

/// Canonical singleton `IOHIDSystem` service translating evdev input into `EvGlobals` `NXEvent`s.
pub struct IoHidSystemService {
    core: Arc<HidCore>,
}

impl IoHidSystemService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(HidCore {
                self_entry: IrqRwLock::new(Weak::new()),
                next_client_id: AtomicU64::new(1),
                state: IrqSpinLock::new(HidState::new()),
            }),
        })
    }

    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.core.self_entry.write() = Arc::downgrade(entry);
    }

    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    pub fn set_cursor_bounds(&self, bounds: IoGBounds) {
        let mut st = self.core.state.lock();
        st.adopt_ring3_head();
        st.apply_bounds(bounds);
        st.clamp_cursor();
        st.sync_header();
    }

    pub fn cursor_bounds(&self) -> IoGBounds {
        self.core.state.lock().bounds
    }

    pub fn set_abs_range(&self, max_x: i32, max_y: i32) {
        let mut st = self.core.state.lock();
        st.abs_max_x = max_x.max(1);
        st.abs_max_y = max_y.max(1);
    }

    pub fn snapshot_ev_globals_bytes(&self) -> Vec<u8> {
        self.core.state.lock().ev_globals.snapshot_vec()
    }

    pub fn read_ring_event(&self, index: usize) -> Option<NxEventRecord> {
        if index >= EV_GLOBALS_RING_CAPACITY {
            return None;
        }
        let st = self.core.state.lock();
        let off = EV_GLOBALS_HEADER_SIZE + index * NX_EQ_ELEMENT_SIZE;
        let raw = st.ev_globals.read_bytes_vec(off, NX_EQ_ELEMENT_SIZE)?;
        NxEventRecord::decode(&raw)
    }

    pub fn pop_event(&self) -> Option<NxEventRecord> {
        self.core.state.lock().pop_nx_event()
    }

    pub fn event_counts(&self) -> (u32, u32, u64) {
        let mut st = self.core.state.lock();
        st.adopt_ring3_head();
        (st.head, st.tail, st.total_enqueued)
    }
}

impl ServiceInstance for IoHidSystemService {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let st = self.core.state.lock();
        out.insert("IOName", OsValue::string("IOHIDSystem"));
        out.insert(
            "IOUserClientClass",
            OsValue::string("IOHIDParamUserClient"),
        );
        out.insert(
            "HIDEventQueueCapacity",
            OsValue::u32(EV_GLOBALS_RING_CAPACITY as u32),
        );
        out.insert(
            "HIDParameters",
            OsValue::Dict(
                st.params
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
        );
        for (k, v) in &st.params {
            out.insert(k.as_str(), v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        let mut st = self.core.state.lock();
        for (k, v) in entries {
            st.set_param(k.clone(), v.clone());
        }
        Ok(())
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        match connect_type {
            K_IOHID_PARAM_CONNECT_TYPE => Ok(Arc::new(IoHidParamUserClient {
                core: Arc::clone(&self.core),
            })),
            K_IOHID_SERVER_CONNECT_TYPE => Ok(Arc::new(IoHidUserClient {
                core: Arc::clone(&self.core),
                client_id: self.core.next_client_id.fetch_add(1, Ordering::Relaxed),
                class_name: "IOHIDUserClient",
            })),
            K_IOHID_QUEUE_CONNECT_TYPE | K_IOHID_EVENT_SYSTEM_CONNECT_TYPE => {
                Ok(Arc::new(IoHidUserClient {
                    core: Arc::clone(&self.core),
                    client_id: self.core.next_client_id.fetch_add(1, Ordering::Relaxed),
                    class_name: "IOHIDEventSystemUserClient",
                }))
            }
            _ => Err(KernReturn::IoBadArgument),
        }
    }
}

/// Publishes the singleton `IOHIDSystem` node under `/IOResources` (`IOService:/IOResources/IOHIDSystem`).
pub fn publish_hid_system(
    registry: &Arc<IoRegistry>,
) -> (Arc<IoHidSystemService>, Arc<RegistryEntry>) {
    let svc = IoHidSystemService::new();
    let entry = registry.io_resources_entry().publish_named_child(
        "IOHIDSystem",
        "com.apple.iokit.IOHIDSystem",
        Arc::clone(&svc) as Arc<dyn ServiceInstance>,
    );
    svc.bind_entry(&entry);
    registry.publish_resource("IOHIDSystem");
    (svc, entry)
}
