#![no_std]
#![forbid(unsafe_code)]

//! `rio-kit` — Pure-Rust, zero-`unsafe` modular driver & `IORegistry` framework for RXNU (M3..M282 ABI).

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KObjectOps, KernReturn, KernelObject};
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

pub mod bus;
pub mod consts;
pub mod hdix_controller;
pub mod iopm_root_domain;
pub mod matching;
pub mod resources_iter;
pub mod user_client;

pub use bus::*;
pub use consts::RIO_KIT_ABI_FINGERPRINT;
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

    fn on_unbind(&self) {}
}

static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(consts::INITIAL_REGISTRY_ENTRY_ID);

pub struct RegistryEntry {
    entry_id: u64,
    name: String,
    class_name: String,
    static_props: IrqSpinLock<PropMap>,
    service: IrqSpinLock<Option<Arc<dyn ServiceInstance>>>,
    self_weak: IrqSpinLock<Weak<RegistryEntry>>,
    kobject_port: IrqSpinLock<Weak<IpcPort>>,
    parent: IrqSpinLock<Option<Weak<RegistryEntry>>>,
    pub(crate) children: IrqSpinLock<Vec<Arc<RegistryEntry>>>,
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
            static_props: IrqSpinLock::new(props),
            service: IrqSpinLock::new(None),
            self_weak: IrqSpinLock::new(Weak::new()),
            kobject_port: IrqSpinLock::new(Weak::new()),
            parent: IrqSpinLock::new(None),
            children: IrqSpinLock::new(Vec::new()),
        });
        *arc.self_weak.lock() = Arc::downgrade(&arc);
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
        *node.service.lock() = Some(service);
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
        self.service.lock().clone()
    }

    /// Returns the ordered superclass chain for this `RegistryEntry` (immediate parent first).
    pub fn superclasses(&self) -> &'static [&'static str] {
        if let Some(svc) = self.service.lock().as_ref() {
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
        self.static_props.lock().insert(key, val);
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
            self.children.lock().push(Arc::clone(&child));
        }
        child
    }

    pub fn attach_child(parent: &Arc<Self>, child: Arc<Self>) {
        *child.parent.lock() = Some(Arc::downgrade(parent));
        parent.children.lock().push(child);
    }

    pub fn upgrade_self(&self) -> Option<Arc<RegistryEntry>> {
        self.self_weak.lock().upgrade()
    }

    pub fn parent(&self) -> Option<Arc<RegistryEntry>> {
        self.parent.lock().as_ref().and_then(|w| w.upgrade())
    }

    pub fn children(&self) -> Vec<Arc<RegistryEntry>> {
        self.children.lock().clone()
    }

    pub fn snapshot_properties(&self) -> PropMap {
        let mut map = self.static_props.lock().clone();
        if let Some(ref svc) = *self.service.lock() {
            svc.export_properties(&mut map);
        }
        map
    }

    /// Returns the user-facing serialized property dictionary (`IORegistryEntryCreateCFProperties`).
    pub fn snapshot_user_properties(&self) -> PropMap {
        if let Some(ref svc) = *self.service.lock() {
            if let Some(custom) = svc.override_serialized_properties() {
                return custom;
            }
        }
        self.snapshot_properties()
    }

    /// Queries a single property by key, consulting any service-specific alias resolver first
    /// and normalizing `<GUID>:<Name>` NVRAM keys on `IODeviceTree:/options` (`IODTNVRAM`).
    pub fn lookup_service_property(&self, key: &str) -> Option<OsValue> {
        if let Some(ref svc) = *self.service.lock() {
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
        let guard = self.service.lock();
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
        let svc = self.service.lock().clone().ok_or(KernReturn::IoUnsupported)?;
        let client = svc.new_user_client(creds, connect_type, init_props)?;
        let owner = client.service_entry().or_else(|| self.upgrade_self());
        Ok(UserClientKObject::into_port_with_service(client, owner))
    }

    pub fn into_service_port(self: &Arc<Self>) -> Arc<IpcPort> {
        let mut guard = self.kobject_port.lock();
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

pub struct IoRegistry {
    root: Arc<RegistryEntry>,
    resources: Arc<IrqSpinLock<BTreeSet<String>>>,
    io_resources_svc: Arc<IoResourcesService>,
    io_resources_entry: Arc<RegistryEntry>,
    platform_expert_entry: Arc<RegistryEntry>,
    pm_root_domain_svc: Arc<IoPmRootDomainService>,
    pm_root_domain_entry: Arc<RegistryEntry>,
}

impl IoRegistry {
    fn build_inner() -> Self {
        let root = RegistryEntry::new("Root", "IORegistryEntry", PropMap::new());
        let resources = Arc::new(IrqSpinLock::new(BTreeSet::new()));
        let io_resources_svc = IoResourcesService::new(Arc::clone(&resources));
        let io_resources_entry = root.publish_named_child(
            "IOResources",
            "com.apple.kernel.iokit",
            Arc::clone(&io_resources_svc) as Arc<dyn ServiceInstance>,
        );
        let platform_expert_svc = IoPlatformExpertService::new();
        let platform_expert_entry = root.publish_named_child(
            "AppleACPIPlatformExpert",
            "com.apple.driver.AppleACPIPlatform",
            platform_expert_svc as Arc<dyn ServiceInstance>,
        );
        let pm_root_domain_svc = IoPmRootDomainService::new();
        let pm_root_domain_entry = platform_expert_entry.publish_named_child(
            "IOPMrootDomain",
            "com.apple.kernel.iokit",
            Arc::clone(&pm_root_domain_svc) as Arc<dyn ServiceInstance>,
        );
        pm_root_domain_svc.bind_entry(&pm_root_domain_entry);
        iopm_root_domain::seed_platform_devicetree_nodes(&platform_expert_entry);
        Self {
            root,
            resources,
            io_resources_svc,
            io_resources_entry,
            platform_expert_entry,
            pm_root_domain_svc,
            pm_root_domain_entry,
        }
    }

    pub fn new() -> Arc<Self> {
        let arc = Arc::new(Self::build_inner());
        arc.io_resources_svc.bind_registry(&arc);
        arc
    }

    #[inline]
    pub fn root(&self) -> &Arc<RegistryEntry> {
        &self.root
    }

    /// Returns the singleton `/IOResources` child `RegistryEntry` under `Root`.
    #[inline]
    pub fn io_resources_entry(&self) -> &Arc<RegistryEntry> {
        &self.io_resources_entry
    }

    /// Returns the singleton `AppleACPIPlatformExpert` (`IOPlatformExpertDevice`) `RegistryEntry` under `Root`.
    #[inline]
    pub fn platform_expert_entry(&self) -> &Arc<RegistryEntry> {
        &self.platform_expert_entry
    }

    /// Returns the singleton `IOPMrootDomain` `RegistryEntry` under `IOPlatformExpertDevice`.
    #[inline]
    pub fn pm_root_domain_entry(&self) -> &Arc<RegistryEntry> {
        &self.pm_root_domain_entry
    }

    /// Returns the singleton `IoPmRootDomainService` backing `IOPMrootDomain`.
    #[inline]
    pub fn pm_root_domain_service(&self) -> &Arc<IoPmRootDomainService> {
        &self.pm_root_domain_svc
    }

    /// Publishes an IOKit global boolean resource flag (e.g. `"WindowServer"` -> `true`)
    /// and mirrors it onto the `/IOResources` `RegistryEntry`.
    pub fn publish_resource(&self, name: &str) {
        self.publish_resource_value(name, OsValue::Bool(true));
    }

    /// Publishes a key-value resource onto `/IOResources` (`IOService::publishResource(key, value)`).
    pub fn publish_resource_value(&self, key: &str, val: OsValue) {
        self.io_resources_svc.set_resource(key, val);
    }

    /// Queries a resource value from `/IOResources`.
    pub fn resource_property(&self, key: &str) -> Option<OsValue> {
        self.io_resources_svc.get_resource(key)
    }

    /// Returns `true` if `name` has been published on `/IOResources`.
    pub fn has_resource(&self, name: &str) -> bool {
        self.resources.lock().contains(name)
    }

    pub fn find_matching_services(&self, matching_dict: &OsValue) -> Arc<RegistryIterator> {
        let mut matches = Vec::new();
        matching::collect_matches_dfs(&self.root, matching_dict, &mut matches);
        RegistryIterator::new(matches)
    }
}

impl Default for IoRegistry {
    fn default() -> Self {
        Self::build_inner()
    }
}
