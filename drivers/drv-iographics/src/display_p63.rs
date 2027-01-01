#![forbid(unsafe_code)]

//! System-wide `IODisplayWrangler` and `IoDisplayWranglerUserClient` coordinating
//! attached framebuffers, `WindowServer` activity ticks, and display power state.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rio_kit::{
    CountSpec, MethodArgs, MethodSpec, ServiceInstance, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::DISPLAY_WRANGLER_MAX_POWER_STATE;

const fn wrangler_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: true,
    }
}

static WRANGLER_METHODS: [MethodSpec; 17] = [
    wrangler_method(0),
    wrangler_method(1),
    wrangler_method(2),
    wrangler_method(3),
    wrangler_method(4),
    wrangler_method(5),
    wrangler_method(6),
    wrangler_method(7),
    wrangler_method(8),
    wrangler_method(9),
    wrangler_method(10),
    wrangler_method(11),
    wrangler_method(12),
    wrangler_method(13),
    wrangler_method(14),
    wrangler_method(15),
    wrangler_method(16),
];

struct WranglerCore {
    attached_framebuffers: IrqRwLock<Vec<u64>>,
    power_state: AtomicU32,
    activity_ticks: AtomicU64,
    graphics_flags: AtomicU32,
    custom_props: IrqRwLock<BTreeMap<String, OsValue>>,
    has_notify_ports: AtomicBool,
    notify_ports: IrqRwLock<Vec<(u32, Arc<IpcPort>, u64)>>,
}

impl WranglerCore {
    fn apply_properties(&self, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        if let Some(OsValue::Bool(idle)) = props.dict_get("IORequestIdle") {
            let next = if *idle {
                0
            } else {
                DISPLAY_WRANGLER_MAX_POWER_STATE
            };
            self.power_state.store(next, Ordering::Release);
            self.activity_ticks.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(state) = props.dict_get("DevicePowerState").and_then(OsValue::as_u64) {
            self.power_state.store(
                (state as u32).min(DISPLAY_WRANGLER_MAX_POWER_STATE),
                Ordering::Release,
            );
        }
        if let Some(flags) = props.dict_get("IOGraphicsFlags").and_then(OsValue::as_u64) {
            self.graphics_flags.store(flags as u32, Ordering::Release);
        }
        let mut g = self.custom_props.write();
        for (k, v) in entries {
            g.insert(k.clone(), v.clone());
        }
        Ok(())
    }
}

/// System-wide `IODisplayWrangler` coordinating attached framebuffers and display power state.
pub struct IoDisplayWranglerService {
    core: Arc<WranglerCore>,
}

impl IoDisplayWranglerService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(WranglerCore {
                attached_framebuffers: IrqRwLock::new(Vec::new()),
                power_state: AtomicU32::new(DISPLAY_WRANGLER_MAX_POWER_STATE),
                activity_ticks: AtomicU64::new(0),
                graphics_flags: AtomicU32::new(0),
                custom_props: IrqRwLock::new(BTreeMap::new()),
                has_notify_ports: AtomicBool::new(false),
                notify_ports: IrqRwLock::new(Vec::new()),
            }),
        })
    }

    pub fn attach_framebuffer(&self, entry_id: u64) {
        let mut g = self.core.attached_framebuffers.write();
        if !g.contains(&entry_id) {
            g.push(entry_id);
        }
    }

    pub fn attached_framebuffers(&self) -> Vec<u64> {
        self.core.attached_framebuffers.read().clone()
    }

    #[inline]
    pub fn has_notify_ports(&self) -> bool {
        self.core.has_notify_ports.load(Ordering::Acquire)
    }

    #[inline]
    pub fn power_state(&self) -> u32 {
        self.core.power_state.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_power_state(&self, state: u32) {
        self.core.power_state.store(
            state.min(DISPLAY_WRANGLER_MAX_POWER_STATE),
            Ordering::Release,
        );
    }

    #[inline]
    pub fn report_activity(&self) -> u64 {
        self.core.activity_ticks.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn activity_ticks(&self) -> u64 {
        self.core.activity_ticks.load(Ordering::Acquire)
    }
}

impl ServiceInstance for IoDisplayWranglerService {
    fn class_name(&self) -> &'static str {
        "IODisplayWrangler"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let cur = self.power_state();
        out.insert("IOName", OsValue::string("IODisplayWrangler"));
        out.insert(
            "IOPowerManagement",
            OsValue::Dict(vec![
                ("CurrentPowerState".to_string(), OsValue::u32(cur)),
                (
                    "MaxPowerState".to_string(),
                    OsValue::u32(DISPLAY_WRANGLER_MAX_POWER_STATE),
                ),
                ("DevicePowerState".to_string(), OsValue::u32(cur)),
            ]),
        );
        out.insert(
            "IOGraphicsFlags",
            OsValue::u32(self.core.graphics_flags.load(Ordering::Acquire)),
        );
        for (k, v) in self.core.custom_props.read().iter() {
            out.insert(k, v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.apply_properties(props)
    }

    /// Permits UID `88` (`_windowserver`) and any caller / `connect_type` to open `IODisplayWrangler`.
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(IoDisplayWranglerUserClient {
            core: Arc::clone(&self.core),
        }))
    }
}

/// `IOUserClient` for `IODisplayWrangler` supporting UID `88` `WindowServer` activity & power properties.
pub struct IoDisplayWranglerUserClient {
    core: Arc<WranglerCore>,
}

impl UserClient for IoDisplayWranglerUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &WRANGLER_METHODS
    }

    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        self.core.activity_ticks.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        self.core
            .notify_ports
            .write()
            .push((notify_type, port, refcon));
        self.core.has_notify_ports.store(true, Ordering::Release);
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.apply_properties(props)
    }
}
