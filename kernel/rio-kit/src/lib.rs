#![no_std]
#![forbid(unsafe_code)]

//! `rio-kit` — Pure-Rust, zero-`unsafe` modular driver & `IORegistry` framework for RXNU (M3..M61 ABI).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KObjectOps, KernReturn, KernelObject, PortName};
use rxnu_osserialize::{encode_binary, OsValue, PropMap};

/// Stage M3 ABI & API contract fingerprint verified by `rxnu-rkext-loader`.
pub const RIO_KIT_ABI_FINGERPRINT: u64 = 0x5258_4E55_4D44_3000;

#[derive(Debug, Clone)]
pub struct TaskCredentials {
    pub pid: u32,
    pub uid: u32,
    pub is_root: bool,
}

impl TaskCredentials {
    pub const KERNEL_SELF: Self = Self {
        pid: 0,
        uid: 0,
        is_root: true,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountSpec {
    Exact(u32),
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeSpec {
    Exact(usize),
    Max(usize),
    Any,
}

#[derive(Debug, Clone, Copy)]
pub struct MethodSpec {
    pub selector: u32,
    pub scalar_in: CountSpec,
    pub struct_in: SizeSpec,
    pub scalar_out: CountSpec,
    pub struct_out: SizeSpec,
    pub allow_async: bool,
}

pub struct MethodArgs<'a> {
    pub scalars_in: &'a [u64],
    pub struct_in: &'a [u8],
    pub scalars_out: &'a mut Vec<u64>,
    pub struct_out: &'a mut Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OwnedMethodArgs {
    pub scalars_in: Vec<u64>,
    pub struct_in: Arc<Vec<u8>>,
    pub wake_port: PortName,
    pub async_ref: [u64; 8],
}

#[derive(Debug, Clone)]
pub struct AsyncResult {
    pub scalars_out: Vec<u64>,
    pub struct_out: Vec<u8>,
}

/// Physical page grant returned by `UserClient::client_memory_for_type` for `IOConnectMapMemory64` (MIG `2863`).
#[derive(Debug, Clone)]
pub struct SharedMemGrant {
    pub phys_frames: Vec<u64>,
    pub writable: bool,
}

/// Active `io_connect_t` driver connection endpoint (`IOUserClient` replacement).
pub trait UserClient: Send + Sync + 'static {
    fn client_class_name(&self) -> &'static str;
    fn method_table(&self) -> &'static [MethodSpec];

    /// Fast synchronous `IOConnectCallMethod` (MIG `2865` & `2872`) dispatch.
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn>;

    /// Async `IOConnectCallAsyncMethod` (MIG `2866`) dispatch returning a stackless `Future`.
    fn call_async<'a>(
        &'a self,
        selector: u32,
        args: OwnedMethodArgs,
    ) -> Pin<Box<dyn Future<Output = Result<AsyncResult, KernReturn>> + Send + 'a>> {
        let _ = (selector, args);
        Box::pin(async { Err(KernReturn::IoUnsupported) })
    }

    /// Backs `IOConnectMapMemory64` (MIG `2863`).
    fn client_memory_for_type(
        &self,
        memory_type: u32,
        flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        let _ = (memory_type, flags);
        Err(KernReturn::IoUnsupported)
    }

    /// Backs `IOConnectSetNotificationPort` (MIG `2867`).
    fn register_notification_port(
        &self,
        notification_type: u32,
        port: PortName,
        reference: u64,
    ) -> Result<(), KernReturn> {
        let _ = (notification_type, port, reference);
        Ok(())
    }

    /// Backs `IOConnectSetCFProperties` (MIG `2821`).
    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let _ = (creds, props);
        Err(KernReturn::IoUnsupported)
    }

    /// Fast-path Mach Trap `#100` (`iokit_user_client_trap`, up to 6 `u64` args).
    #[allow(clippy::too_many_arguments)]
    fn call_trap(
        &self,
        index: u32,
        p1: u64,
        p2: u64,
        p3: u64,
        p4: u64,
        p5: u64,
        p6: u64,
    ) -> Result<u64, KernReturn> {
        let _ = (index, p1, p2, p3, p4, p5, p6);
        Err(KernReturn::IoUnsupported)
    }

    fn client_close(&self) {}
}

pub fn validate_method_inputs(
    client: &dyn UserClient,
    selector: u32,
    scalars_in_len: usize,
    struct_in_len: usize,
    require_async: bool,
) -> Result<&'static MethodSpec, KernReturn> {
    let spec = client
        .method_table()
        .iter()
        .find(|m| m.selector == selector)
        .ok_or(KernReturn::IoUnsupported)?;

    if require_async && !spec.allow_async {
        return Err(KernReturn::IoUnsupported);
    }
    if let CountSpec::Exact(n) = spec.scalar_in {
        if scalars_in_len != (n as usize) {
            return Err(KernReturn::IoBadArgument);
        }
    }
    match spec.struct_in {
        SizeSpec::Exact(sz) if struct_in_len != sz => {
            return Err(KernReturn::IoBadArgument);
        }
        SizeSpec::Max(max_sz) if struct_in_len > max_sz => {
            return Err(KernReturn::IoBadArgument);
        }
        _ => {}
    }
    Ok(spec)
}

pub fn dispatch_sync_checked(
    client: &dyn UserClient,
    selector: u32,
    args: &mut MethodArgs<'_>,
) -> Result<(), KernReturn> {
    let spec = validate_method_inputs(
        client,
        selector,
        args.scalars_in.len(),
        args.struct_in.len(),
        false,
    )?;

    client.call_sync(selector, args)?;

    if let CountSpec::Exact(n) = spec.scalar_out {
        if args.scalars_out.len() != (n as usize) {
            return Err(KernReturn::IoBadArgument);
        }
    }
    Ok(())
}

pub struct UserClientKObject {
    client: Arc<dyn UserClient>,
}

impl UserClientKObject {
    pub fn into_port(client: Arc<dyn UserClient>) -> Arc<IpcPort> {
        IpcPort::new_kobject(KernelObject::IoUserClient(Arc::new(Self { client })))
    }

    #[inline]
    pub fn client(&self) -> &Arc<dyn UserClient> {
        &self.client
    }
}

impl KObjectOps for UserClientKObject {
    fn type_name(&self) -> &'static str {
        self.client.client_class_name()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn on_no_senders(&self) {
        self.client.client_close();
    }
}

pub trait ServiceInstance: Send + Sync + 'static {
    fn class_name(&self) -> &'static str;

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

pub trait Bus: Sized + Send + Sync + 'static {
    const NAME: &'static str;
    const PROVIDER_CLASS: &'static str;
    type Device: Send + Sync + 'static;
    type MatchRule: Send + Sync + 'static;

    fn matches(&self, dev: &Self::Device, rule: &Self::MatchRule) -> bool;
    fn device_name(&self, dev: &Self::Device) -> String;
    fn populate_bus_properties(&self, dev: &Self::Device, props: &mut PropMap);
}

pub trait Driver<B: Bus>: Send + Sync + 'static {
    fn driver_name(&self) -> &'static str;
    fn bundle_id(&self) -> &'static str;
    fn match_rules(&self) -> &[B::MatchRule];

    fn probe(&self, dev: &Arc<B::Device>) -> Result<Arc<dyn ServiceInstance>, KernReturn>;
}

static NEXT_REGISTRY_ID: AtomicU64 = AtomicU64::new(0x0000_0001_0000_0100);

pub struct RegistryEntry {
    entry_id: u64,
    name: String,
    class_name: String,
    static_props: IrqSpinLock<PropMap>,
    service: IrqSpinLock<Option<Arc<dyn ServiceInstance>>>,
    self_weak: IrqSpinLock<Weak<RegistryEntry>>,
    parent: IrqSpinLock<Option<Weak<RegistryEntry>>>,
    children: IrqSpinLock<Vec<Arc<RegistryEntry>>>,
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

    /// Queries a single property by key, consulting any service-specific alias resolver first.
    pub fn lookup_service_property(&self, key: &str) -> Option<OsValue> {
        if let Some(ref svc) = *self.service.lock() {
            if let Some(v) = svc.get_single_property(key) {
                return Some(v);
            }
        }
        self.snapshot_user_properties().get(key).cloned()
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
        let guard = self.service.lock();
        let svc = guard.as_ref().ok_or(KernReturn::IoUnsupported)?;
        let client = svc.new_user_client(creds, connect_type, init_props)?;
        Ok(UserClientKObject::into_port(client))
    }

    pub fn into_service_port(self: &Arc<Self>) -> Arc<IpcPort> {
        IpcPort::new_kobject(KernelObject::IoService(Arc::clone(self) as Arc<dyn KObjectOps>))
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

pub struct RegistryIterator {
    initial_items: Vec<Arc<RegistryEntry>>,
    recursive: bool,
    frames: IrqSpinLock<Vec<(Vec<Arc<RegistryEntry>>, usize)>>,
    last_returned: IrqSpinLock<Option<Arc<RegistryEntry>>>,
}

impl RegistryIterator {
    pub fn new(items: Vec<Arc<RegistryEntry>>) -> Arc<Self> {
        Self::new_tree(items, false)
    }

    pub fn new_tree(items: Vec<Arc<RegistryEntry>>, recursive: bool) -> Arc<Self> {
        Arc::new(Self {
            initial_items: items.clone(),
            recursive,
            frames: IrqSpinLock::new(alloc::vec![(items, 0)]),
            last_returned: IrqSpinLock::new(None),
        })
    }

    pub fn next(&self) -> Option<Arc<RegistryEntry>> {
        let mut stack = self.frames.lock();
        loop {
            let top = stack.last_mut()?;
            if top.1 < top.0.len() {
                let item = Arc::clone(&top.0[top.1]);
                top.1 += 1;
                if self.recursive {
                    let kids = item.children();
                    if !kids.is_empty() {
                        stack.push((kids, 0));
                    }
                }
                *self.last_returned.lock() = Some(Arc::clone(&item));
                return Some(item);
            }
            if !self.recursive || stack.len() <= 1 {
                return None;
            }
            let _ = stack.pop();
        }
    }

    pub fn enter_entry(&self) {
        if let Some(last) = self.last_returned.lock().clone() {
            self.frames.lock().push((last.children(), 0));
        }
    }

    pub fn exit_entry(&self) -> bool {
        let mut stack = self.frames.lock();
        if stack.len() > 1 {
            let _ = stack.pop();
            true
        } else {
            false
        }
    }

    pub fn reset(&self) {
        let mut stack = self.frames.lock();
        stack.clear();
        stack.push((self.initial_items.clone(), 0));
        *self.last_returned.lock() = None;
    }

    pub fn len(&self) -> usize {
        self.initial_items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.initial_items.is_empty()
    }

    pub fn into_iterator_port(self: &Arc<Self>) -> Arc<IpcPort> {
        IpcPort::new_kobject(KernelObject::IoIterator(Arc::clone(self) as Arc<dyn KObjectOps>))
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

pub struct IoRegistry {
    root: Arc<RegistryEntry>,
}

impl IoRegistry {
    pub fn new() -> Arc<Self> {
        let mut props = PropMap::new();
        props.insert("IOKitBuildVersion", OsValue::string("RXNU-Rust-0.3.0"));
        let root = RegistryEntry::new("Root", "IORegistryEntry", props);
        Arc::new(Self { root })
    }

    #[inline]
    pub fn root(&self) -> &Arc<RegistryEntry> {
        &self.root
    }

    pub fn find_matching_services(&self, matching_dict: &OsValue) -> Arc<RegistryIterator> {
        let mut matches = Vec::new();
        collect_matches_dfs(&self.root, matching_dict, &mut matches);
        RegistryIterator::new(matches)
    }
}

impl Default for IoRegistry {
    fn default() -> Self {
        let mut props = PropMap::new();
        props.insert("IOKitBuildVersion", OsValue::string("RXNU-Rust-0.3.0"));
        Self {
            root: RegistryEntry::new("Root", "IORegistryEntry", props),
        }
    }
}

fn collect_matches_dfs(
    node: &Arc<RegistryEntry>,
    matching: &OsValue,
    out: &mut Vec<Arc<RegistryEntry>>,
) {
    if entry_matches_dict(node, matching) {
        out.push(Arc::clone(node));
    }
    for child in node.children() {
        collect_matches_dfs(&child, matching, out);
    }
}

fn entry_matches_dict(node: &RegistryEntry, matching: &OsValue) -> bool {
    let OsValue::Dict(criteria) = matching else {
        return false;
    };
    if criteria.is_empty() {
        return false;
    }
    let props = node.snapshot_properties();

    for (k, v) in criteria {
        match k.as_str() {
            "IOProviderClass" | "IOClass" => {
                let Some(target_cls) = v.as_str() else {
                    return false;
                };
                if node.class_name() != target_cls && target_cls != "IOService" {
                    return false;
                }
            }
            "IONameMatch" => {
                let Some(target_name) = v.as_str() else {
                    return false;
                };
                let ioname_ok = props
                    .get("IOName")
                    .and_then(|p| p.as_str())
                    .is_some_and(|s| s == target_name);
                if node.name() != target_name && !ioname_ok {
                    return false;
                }
            }
            "IOPCIMatch" | "IOPCIPrimaryMatch" => {
                let Some(mask_str) = v.as_str() else {
                    return false;
                };
                let Some(vendor) = props.get("vendor-id").and_then(|p| p.as_u64()) else {
                    return false;
                };
                let Some(device) = props.get("device-id").and_then(|p| p.as_u64()) else {
                    return false;
                };
                let combined = ((device & 0xFFFF) << 16) | (vendor & 0xFFFF);
                if !pci_match_token_list(combined as u32, mask_str) {
                    return false;
                }
            }
            "IOPropertyMatch" => {
                let OsValue::Dict(sub) = v else {
                    return false;
                };
                for (sk, sv) in sub {
                    if props.get(sk) != Some(sv) {
                        return false;
                    }
                }
            }
            _ => {
                if props.get(k) != Some(v) {
                    return false;
                }
            }
        }
    }
    true
}

fn pci_match_token_list(dev_vendor_id: u32, expr: &str) -> bool {
    for token in expr.split_whitespace() {
        let mut parts = token.split('&');
        let Some(val_s) = parts.next() else {
            continue;
        };
        let mask_s = parts.next();
        let Some(target) = parse_hex_u32(val_s) else {
            continue;
        };
        let mask = mask_s.and_then(parse_hex_u32).unwrap_or(0xFFFF_FFFF);
        if (dev_vendor_id & mask) == (target & mask) {
            return true;
        }
    }
    false
}

fn parse_hex_u32(s: &str) -> Option<u32> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u32::from_str_radix(hex, 16).ok()
}

struct BoundDeviceRecord<B: Bus> {
    device: Arc<B::Device>,
    bus_entry: Arc<RegistryEntry>,
    bound_driver_bundle: Option<String>,
}

pub struct BusManager<B: Bus> {
    bus: B,
    bus_root_entry: Arc<RegistryEntry>,
    devices: IrqSpinLock<Vec<BoundDeviceRecord<B>>>,
    drivers: IrqSpinLock<Vec<Arc<dyn Driver<B>>>>,
}

impl<B: Bus> BusManager<B> {
    pub fn new(bus: B, registry: &IoRegistry) -> Arc<Self> {
        let bus_entry = RegistryEntry::new(B::NAME, "IOBusBridge", PropMap::new());
        RegistryEntry::attach_child(registry.root(), Arc::clone(&bus_entry));
        Arc::new(Self {
            bus,
            bus_root_entry: bus_entry,
            devices: IrqSpinLock::new(Vec::new()),
            drivers: IrqSpinLock::new(Vec::new()),
        })
    }

    pub fn add_device(&self, dev: B::Device) -> Arc<RegistryEntry> {
        let dev_arc = Arc::new(dev);
        let mut props = PropMap::new();
        self.bus.populate_bus_properties(&dev_arc, &mut props);
        let name = self.bus.device_name(&dev_arc);
        let entry = RegistryEntry::new(&name, B::PROVIDER_CLASS, props);
        RegistryEntry::attach_child(&self.bus_root_entry, Arc::clone(&entry));

        let mut bound_bundle = None;
        for drv in self.drivers.lock().iter() {
            if self.try_probe_pair(&dev_arc, &entry, drv) {
                bound_bundle = Some(drv.bundle_id().to_string());
                break;
            }
        }

        self.devices.lock().push(BoundDeviceRecord {
            device: dev_arc,
            bus_entry: Arc::clone(&entry),
            bound_driver_bundle: bound_bundle,
        });
        entry
    }

    pub fn register_driver(&self, driver: Arc<dyn Driver<B>>) -> usize {
        let mut bound_count = 0usize;
        {
            let mut devs = self.devices.lock();
            for rec in devs.iter_mut() {
                if rec.bound_driver_bundle.is_none()
                    && self.try_probe_pair(&rec.device, &rec.bus_entry, &driver)
                {
                    rec.bound_driver_bundle = Some(driver.bundle_id().to_string());
                    bound_count += 1;
                }
            }
        }
        self.drivers.lock().push(driver);
        bound_count
    }

    fn try_probe_pair(
        &self,
        dev: &Arc<B::Device>,
        bus_entry: &Arc<RegistryEntry>,
        drv: &Arc<dyn Driver<B>>,
    ) -> bool {
        let matched = drv
            .match_rules()
            .iter()
            .any(|rule| self.bus.matches(dev, rule));
        if !matched {
            return false;
        }
        match drv.probe(dev) {
            Ok(service) => {
                let svc_entry =
                    RegistryEntry::with_service(drv.driver_name(), drv.bundle_id(), service);
                RegistryEntry::attach_child(bus_entry, svc_entry);
                true
            }
            Err(_) => false,
        }
    }

    pub fn device_count(&self) -> usize {
        self.devices.lock().len()
    }
}
