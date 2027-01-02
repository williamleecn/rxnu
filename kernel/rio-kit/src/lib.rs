#![no_std]
#![forbid(unsafe_code)]

//! `rio-kit` — Pure-Rust, zero-`unsafe` modular driver & `IORegistry` framework for RXNU (M3..M282 ABI).

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KObjectOps, KernReturn, KernelObject};
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

pub mod apple_keystore;
pub mod apple_smc;
pub mod bus;
pub mod consts;
pub mod diskimages2;
pub mod hdix_controller;
pub mod iokit_families_darwin25;
pub mod iosurface_rtc_efi_darwin25;
pub mod libkern_oskext_panic_darwin25;
pub mod iodataqueue_paniclog_dt_darwin25;
pub mod ioreport_iohibernate_iorange_darwin25;
pub mod kxld_prelink_mkext_darwin25;
pub mod iomemorycursor_iostatistics_diag_darwin25;
pub mod iodmacommand_iomapper_memdesc_darwin25;
pub mod iorpc_workloop_eventsource_darwin25;
pub mod iopolled_ionvram_ioservicepm_darwin25;
pub mod iobuffer_cmdpool_filter_debug_darwin25;
pub mod iocatalogue_notifier_platactions_darwin25;
pub mod iocpu_irqctrl_sharedqueue_kextpriv_darwin25;
pub mod aks_cmdqueue_dmactrl_passthru_darwin25;
pub mod iocmd_dataq_privkeys_syncer_darwin25;
pub mod iopm_root_domain;
pub mod matching;
#[path = "registry_p64.rs"]
mod registry_p64;
pub mod resources_iter;
pub mod user_client;

pub use self::registry_p64::*;
pub use apple_keystore::*;
pub use apple_smc::*;
pub use bus::*;
pub use consts::RIO_KIT_ABI_FINGERPRINT;
pub use diskimages2::*;
pub use hdix_controller::*;
pub use iopm_root_domain::*;
pub use matching::os_value_matches;
pub use resources_iter::{IoResourcesService, RegistryIterator};
pub use user_client::*;

/// Returns the built-in Darwin superclass chain for `class_name` (immediate parent first).
pub fn builtin_superclasses(class_name: &str) -> &'static [&'static str] {
    for &(cls, supers) in consts::BUILTIN_CLASS_SUPERCLASSES {
        if cls == class_name {
            return supers;
        }
    }
    &[]
}

/// Returns the immediate superclass name for a Darwin IOKit class name.
pub fn builtin_superclass_name(class_name: &str) -> &'static str {
    if let Some(&first) = builtin_superclasses(class_name).first() {
        return first;
    }
    if class_name == "OSObject" {
        "OSObject"
    } else if class_name == "IOService" {
        "IORegistryEntry"
    } else {
        "IOService"
    }
}

pub trait ServiceInstance: Send + Sync + 'static {
    fn class_name(&self) -> &'static str;

    /// Ordered inheritance chain from immediate parent superclass up to `"IOService"`.
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let _ = out;
    }

    /// Optional exact property dictionary override matching XNU's `IODTNVRAM::serializeProperties`
    /// (which omits synthetic `IOClass`/`IORegistryEntryID` keys when enumerating `/options`).
    fn override_serialized_properties(&self) -> Option<PropMap> {
        None
    }

    /// Optional custom single-key lookup (used by `IODTNVRAM::copyProperty` for GUID-prefixed aliases).
    fn get_single_property(&self, key: &str) -> Option<OsValue> {
        let _ = key;
        None
    }

    /// Backs `IORegistryEntrySetCFProperties` / `IORegistryEntrySetCFProperty` (MIG `2828`).
    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let _ = (creds, props);
        Err(KernReturn::IoUnsupported)
    }

    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        let _ = (creds, connect_type, init_props);
        Err(KernReturn::IoUnsupported)
    }

    /// Optional hook invoked by `IOServiceWaitQuiet` (MIG `2832` / `2890`).
    fn wait_quiet(&self, _caller_pid: u32) -> Result<(), KernReturn> {
        Ok(())
    }

    fn on_unbind(&self) {}
}

pub type MachPortWakeHookFn = fn(&Arc<IpcPort>);

static HAS_MACH_PORT_WAKE_HOOK: AtomicBool = AtomicBool::new(false);
static MACH_PORT_WAKE_HOOK: IrqRwLock<Option<MachPortWakeHookFn>> = IrqRwLock::new(None);

pub fn register_mach_port_wake_hook(hook: MachPortWakeHookFn) {
    let mut guard = MACH_PORT_WAKE_HOOK.write();
    *guard = Some(hook);
    HAS_MACH_PORT_WAKE_HOOK.store(true, Ordering::Release);
}

pub fn wake_mach_port(port: &Arc<IpcPort>) {
    if !HAS_MACH_PORT_WAKE_HOOK.load(Ordering::Acquire) {
        return;
    }
    let hook_opt = *MACH_PORT_WAKE_HOOK.read();
    if let Some(hook) = hook_opt {
        hook(port);
    }
}

static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(consts::INITIAL_REGISTRY_ENTRY_ID);

pub struct RegistryEntry {
    entry_id: u64,
    name: String,
    class_name: String,
    static_props: IrqRwLock<PropMap>,
    service: IrqRwLock<Option<Arc<dyn ServiceInstance>>>,
    self_weak: IrqRwLock<Weak<RegistryEntry>>,
    kobject_port: IrqRwLock<Weak<IpcPort>>,
    parent: IrqRwLock<Option<Weak<RegistryEntry>>>,
    pub(crate) children: IrqRwLock<Vec<Arc<RegistryEntry>>>,
}

impl RegistryEntry {
    pub fn new(name: &str, class_name: &str, mut props: PropMap) -> Arc<Self> {
        let entry_id = NEXT_REGISTRY_ID.fetch_add(1, Ordering::Relaxed);
        props.insert("IOClass", OsValue::sym(class_name));
        props.insert("IORegistryEntryID", OsValue::u64(entry_id));
        let arc = Arc::new(Self {
            entry_id,
            name: name.to_string(),
            class_name: class_name.to_string(),
            static_props: IrqRwLock::new(props),
            service: IrqRwLock::new(None),
            self_weak: IrqRwLock::new(Weak::new()),
            kobject_port: IrqRwLock::new(Weak::new()),
            parent: IrqRwLock::new(None),
            children: IrqRwLock::new(Vec::new()),
        });
        *arc.self_weak.write() = Arc::downgrade(&arc);
        arc
    }

    pub fn with_service(
        name: &str,
        bundle_id: &str,
        service: Arc<dyn ServiceInstance>,
    ) -> Arc<Self> {
        let mut props = PropMap::new();
        props.insert("CFBundleIdentifier", OsValue::string(bundle_id));
        let cls = service.class_name();
        let node = Self::new(name, cls, props);
        *node.service.write() = Some(service);
        node
    }

    #[inline]
    pub fn entry_id(&self) -> u64 {
        self.entry_id
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub fn class_name(&self) -> &str {
        &self.class_name
    }

    pub fn service_instance(&self) -> Option<Arc<dyn ServiceInstance>> {
        self.service.read().clone()
    }

    /// Returns the ordered superclass chain for this `RegistryEntry` (immediate parent first).
    pub fn superclasses(&self) -> &'static [&'static str] {
        if let Some(svc) = self.service.read().as_ref() {
            let custom = svc.superclasses();
            if custom != ["IOService"] {
                return custom;
            }
        }
        let builtin = builtin_superclasses(&self.class_name);
        if !builtin.is_empty() || self.class_name == "OSObject" {
            return builtin;
        }
        &["IOService"]
    }

    /// Returns the immediate superclass name for this `RegistryEntry`.
    pub fn superclass_name(&self) -> &'static str {
        if let Some(&first) = self.superclasses().first() {
            return first;
        }
        if self.class_name != "IOService"
            && self.class_name != "IORegistryEntry"
            && self.class_name != "OSObject"
        {
            "IOService"
        } else {
            "OSObject"
        }
    }

    /// Returns `true` if this entry is an instance of or inherits from `class_name`.
    pub fn conforms_to(&self, class_name: &str) -> bool {
        if self.class_name == class_name {
            return true;
        }
        if matches!(class_name, "IORegistryEntry" | "OSObject") {
            return true;
        }
        if class_name == "IOService"
            && !matches!(self.class_name.as_str(), "IORegistryEntry" | "OSObject")
        {
            return true;
        }
        let supers = self.superclasses();
        if supers.contains(&class_name) {
            return true;
        }
        if builtin_superclasses(&self.class_name).contains(&class_name) {
            return true;
        }
        for &sup in supers {
            if builtin_superclasses(sup).contains(&class_name) {
                return true;
            }
        }
        false
    }

    /// Inserts or updates a single static property on this `RegistryEntry`.
    pub fn set_property(&self, key: &str, val: OsValue) {
        self.static_props.write().insert(key, val);
    }

    /// Creates a child `RegistryEntry` backed by `service` and attaches it to `self`.
    pub fn publish_child(&self, service: Arc<dyn ServiceInstance>) -> Arc<RegistryEntry> {
        let name = service.class_name();
        self.publish_named_child(name, "org.rxnu.iokit", service)
    }

    /// Creates a named child `RegistryEntry` with explicit bundle identifier and attaches it to `self`.
    pub fn publish_named_child(
        &self,
        name: &str,
        bundle_id: &str,
        service: Arc<dyn ServiceInstance>,
    ) -> Arc<RegistryEntry> {
        let child = Self::with_service(name, bundle_id, service);
        if let Some(parent_arc) = self.upgrade_self() {
            Self::attach_child(&parent_arc, Arc::clone(&child));
        } else {
            self.children.write().push(Arc::clone(&child));
        }
        child
    }

    pub fn attach_child(parent: &Arc<Self>, child: Arc<Self>) {
        *child.parent.write() = Some(Arc::downgrade(parent));
        parent.children.write().push(child);
    }

    pub fn detach_child(&self, child: &Arc<Self>) -> bool {
        let mut g = self.children.write();
        if let Some(pos) = g.iter().position(|c| c.entry_id() == child.entry_id()) {
            let removed = g.remove(pos);
            *removed.parent.write() = None;
            true
        } else {
            false
        }
    }

    pub fn wait_quiet(&self, caller_pid: u32) -> Result<(), KernReturn> {
        let svc_opt = self.service.read().clone();
        if let Some(svc) = svc_opt {
            svc.wait_quiet(caller_pid)
        } else {
            Ok(())
        }
    }

    pub fn upgrade_self(&self) -> Option<Arc<RegistryEntry>> {
        self.self_weak.read().upgrade()
    }

    pub fn parent(&self) -> Option<Arc<RegistryEntry>> {
        self.parent.read().as_ref().and_then(|w| w.upgrade())
    }

    pub fn children(&self) -> Vec<Arc<RegistryEntry>> {
        self.children.read().clone()
    }

    pub fn snapshot_properties(&self) -> PropMap {
        let mut map = self.static_props.read().clone();
        if let Some(ref svc) = *self.service.read() {
            svc.export_properties(&mut map);
        }
        map
    }

    /// Returns the user-facing serialized property dictionary (`IORegistryEntryCreateCFProperties`).
    pub fn snapshot_user_properties(&self) -> PropMap {
        if let Some(ref svc) = *self.service.read() {
            if let Some(custom) = svc.override_serialized_properties() {
                return custom;
            }
        }
        self.snapshot_properties()
    }

    /// Queries a single property by key, consulting any service-specific alias resolver first
    /// and normalizing `<GUID>:<Name>` NVRAM keys on `IODeviceTree:/options` (`IODTNVRAM`).
    pub fn lookup_service_property(&self, key: &str) -> Option<OsValue> {
        if let Some(ref svc) = *self.service.read() {
            if let Some(v) = svc.get_single_property(key) {
                return Some(v);
            }
        }
        let props = self.snapshot_user_properties();
        if let Some(v) = props.get(key) {
            return Some(v.clone());
        }
        if self.name == consts::DT_OPTIONS_CANONICAL_NAME
            || self.name == consts::SEEDED_DT_OPTIONS_NODE_NAME
            || self.conforms_to("IONVRAMController")
        {
            let norm = iopm_root_domain::normalize_dt_nvram_key(key);
            if let Some(v) = props.get(&norm) {
                return Some(v.clone());
            }
            if let Some((_, v)) = props
                .entries()
                .iter()
                .find(|(k, _)| iopm_root_domain::normalize_dt_nvram_key(k) == norm)
            {
                return Some(v.clone());
            }
        }
        None
    }

    /// Alias for `lookup_service_property` matching `IORegistryEntry::getProperty`.
    #[inline]
    pub fn get_property(&self, key: &str) -> Option<OsValue> {
        self.lookup_service_property(key)
    }

    /// Invokes `ServiceInstance::set_properties` (`IORegistryEntrySetCFProperties`, MIG `2828`).
    pub fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let guard = self.service.read();
        let svc = guard.as_ref().ok_or(KernReturn::IoUnsupported)?;
        svc.set_properties(creds, props)
    }

    pub fn serialize_properties_binary(&self) -> Result<Vec<u8>, KernReturn> {
        let val = self.snapshot_user_properties().into_os_value();
        encode_binary(&val).map_err(|_| KernReturn::Failure)
    }

    pub fn open_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        init_props: Option<&OsValue>,
    ) -> Result<Arc<IpcPort>, KernReturn> {
        let svc = self.service.read().clone().ok_or(KernReturn::IoUnsupported)?;
        let client = svc.new_user_client(creds, connect_type, init_props)?;
        let owner = client.service_entry().or_else(|| self.upgrade_self());
        Ok(UserClientKObject::into_port_with_service(client, owner))
    }

    pub fn into_service_port(self: &Arc<Self>) -> Arc<IpcPort> {
        if let Some(existing) = self.kobject_port.read().upgrade() {
            if existing.is_active() {
                return existing;
            }
        }
        let mut guard = self.kobject_port.write();
        if let Some(existing) = guard.upgrade() {
            if existing.is_active() {
                return existing;
            }
        }
        let port = IpcPort::new_kobject(KernelObject::IoService(
            Arc::clone(self) as Arc<dyn KObjectOps>,
        ));
        *guard = Arc::downgrade(&port);
        port
    }
}

impl KObjectOps for RegistryEntry {
    fn type_name(&self) -> &'static str {
        "IORegistryEntry"
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
}
