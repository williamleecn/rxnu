#![forbid(unsafe_code)]

use super::device_service::{DiskImages2DeviceState, DI_DEVICE_UC_METHODS};
use super::*;

pub struct DiDeviceIoUserClient {
    pub(super) state: Arc<DiskImages2DeviceState>,
    pub(super) owner_task: IrqRwLock<Option<Arc<MachTaskContext>>>,
    pub(super) queue_depth: AtomicU32,
    pub(super) notify_ports: IrqRwLock<Vec<Option<Arc<IpcPort>>>>,
    pub(super) session: IrqRwLock<Option<Arc<DiskImages2Session>>>,
    pub(super) has_session: AtomicBool,
    pub(super) uc_entry: IrqRwLock<Option<Arc<RegistryEntry>>>,
}

impl DiDeviceIoUserClient {
    pub fn has_session(&self) -> bool {
        self.has_session.load(Ordering::Acquire)
    }
}

impl UserClient for DiDeviceIoUserClient {
    fn client_class_name(&self) -> &'static str {
        DI2_DEVICE_USER_CLIENT_CLASS_NAME
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &DI_DEVICE_UC_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.state.entry.read().upgrade()
    }

    fn bind_owner_task(&self, task: Arc<MachTaskContext>) {
        *self.owner_task.write() = Some(task);
    }

    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        _refcon: u64,
    ) -> Result<(), KernReturn> {
        let idx = notify_type as usize;
        let mut ports = self.notify_ports.write();
        if idx >= ports.len() {
            if idx >= DI2_MAX_QUEUE_DEPTH {
                return Err(KernReturn::IoBadArgument);
            }
            ports.resize(idx + 1, None);
        }
        ports[idx] = Some(port);
        Ok(())
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            2 => {
                let req = args.scalars_in[0] as usize;
                let depth = req.clamp(1, DI2_MAX_QUEUE_DEPTH);
                self.queue_depth.store(depth as u32, Ordering::Release);
                let mut ports = self.notify_ports.write();
                ports.clear();
                ports.resize(depth, None);
                args.scalars_out.clear();
                args.scalars_out.push(depth as u64);
                Ok(())
            }
            0 => {
                let s = args.struct_in;
                let abi_ver = u32::from_le_bytes(s[0..4].try_into().unwrap());
                if abi_ver != 9 {
                    return Err(KernReturn::IoBadArgument);
                }
                let command_queue_va = u64::from_le_bytes(s[0x20..0x28].try_into().unwrap());
                let shared_buffer_va = u64::from_le_bytes(s[0x28..0x30].try_into().unwrap());
                let max_io_size = u32::from_le_bytes(s[0x30..0x34].try_into().unwrap());
                let shared_buffer_size = u32::from_le_bytes(s[0x34..0x38].try_into().unwrap());
                let extra_buffers = u16::from_le_bytes(s[0x38..0x3a].try_into().unwrap()) as usize;
                let num_shared_buffers =
                    u16::from_le_bytes(s[0x3c..0x3e].try_into().unwrap()) as usize;
                let read_only = s[0x3e] != 0;

                if command_queue_va < 0x1000
                    || shared_buffer_va < 0x1000
                    || max_io_size == 0
                    || shared_buffer_size == 0
                {
                    return Err(KernReturn::IoBadArgument);
                }

                let depth = (self.queue_depth.load(Ordering::Acquire) as usize).max(1);
                let ports: Vec<Arc<IpcPort>> = {
                    let g = self.notify_ports.read();
                    if g.len() < depth {
                        return Err(KernReturn::IoNotReady);
                    }
                    let mut out = Vec::with_capacity(depth);
                    for p_opt in g.iter().take(depth) {
                        let Some(p) = p_opt else {
                            return Err(KernReturn::IoNotReady);
                        };
                        out.push(Arc::clone(p));
                    }
                    out
                };

                let owner_task = self
                    .owner_task
                    .read()
                    .clone()
                    .ok_or(KernReturn::IoNotReady)?;
                let owner_pid = owner_task.pid;

                let cache_url = read_cstr_slice(&s[0x40..0x440]);
                if !cache_url.is_empty() {
                    *self.state.cache_url.write() = cache_url;
                }
                let image_url = self.state.disk_image_url.clone();

                let base_bufs = (max_io_size as usize).div_ceil(shared_buffer_size as usize);
                let max_cmd_bufs = base_bufs.saturating_add(extra_buffers).max(1);
                let command_size = DI2_CMD_HEADER_SIZE + max_cmd_bufs * DI2_CMD_BUF_ENTRY_SIZE;
                let bufs_per_slot = (num_shared_buffers / depth).max(1);

                let mut slots = Vec::with_capacity(depth);
                for _ in 0..depth {
                    slots.push(CommandSlotState::new());
                }

                let session = Arc::new(DiskImages2Session {
                    owner_task,
                    owner_pid,
                    ports,
                    slots,
                    command_queue_va,
                    command_size,
                    max_cmd_bufs,
                    shared_buffer_va,
                    max_io_size,
                    shared_buffer_size,
                    bufs_per_slot,
                    block_count: self.state.block_count,
                    block_size: self.state.block_size,
                    read_only,
                    closed: AtomicBool::new(false),
                });

                *self.session.write() = Some(Arc::clone(&session));
                self.has_session.store(true, Ordering::Release);
                *self.state.session.write() = Some(Arc::clone(&session));
                self.state.has_session.store(true, Ordering::Release);

                if let Some(dev_entry) = self.state.entry.read().upgrade() {
                    let mut uc_props = PropMap::new();
                    uc_props.insert("CFBundleIdentifier", OsValue::string(DI2_BUNDLE_ID));
                    uc_props.insert("IOName", OsValue::string(DI2_DEVICE_USER_CLIENT_CLASS_NAME));
                    uc_props.insert(
                        "IOUserClientCreator",
                        OsValue::string(&format!("pid {}, diskimagesiod", owner_pid)),
                    );
                    let uc_node = RegistryEntry::new(
                        DI2_DEVICE_USER_CLIENT_CLASS_NAME,
                        DI2_DEVICE_USER_CLIENT_CLASS_NAME,
                        uc_props,
                    );
                    if let Some(old_uc) = self.uc_entry.write().replace(Arc::clone(&uc_node)) {
                        dev_entry.detach_child(&old_uc);
                    }
                    RegistryEntry::attach_child(&dev_entry, uc_node);
                }

                let hooks_opt = *DI2_HOOKS.read();
                if let (Some(hooks), Some(reg), Some(dev_entry)) = (
                    hooks_opt,
                    self.state.registry.upgrade(),
                    self.state.entry.read().upgrade(),
                ) {
                    let attached = (hooks.on_connect)(DiskImages2ConnectRequest {
                        device_entry: dev_entry,
                        registry: reg,
                        session,
                        block_count: self.state.block_count,
                        block_size: self.state.block_size,
                        read_only,
                        solid_state: self.state.solid_state,
                        instance_uuid: self.state.instance_uuid,
                        image_url,
                    })?;
                    self.state
                        .attached_unit
                        .store(attached.bsd_unit, Ordering::Release);
                }
                Ok(())
            }
            1 => {
                let slot_idx = args.scalars_in[0] as usize;
                let abs_errno = args.scalars_in[1];
                if !self.has_session.load(Ordering::Acquire) {
                    return Err(KernReturn::IoNotReady);
                }
                let sess = self.session.read().clone().ok_or(KernReturn::IoNotReady)?;
                sess.complete_slot(slot_idx, abs_errno)
            }
            3 => {
                args.scalars_out.clear();
                args.scalars_out.push(0);
                args.scalars_out.push(0);
                Ok(())
            }
            4 => {
                args.struct_out.clear();
                args.struct_out.resize(DI2_FETCH_REQ_STATS_OUT_SIZE, 0);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn on_client_close(&self) {
        self.has_session.store(false, Ordering::Release);
        if let Some(sess) = self.session.write().take() {
            sess.mark_closed();
        }
        self.state.has_session.store(false, Ordering::Release);
        if let Some(sess) = self.state.session.write().take() {
            sess.mark_closed();
        }
        let unit = self.state.attached_unit.swap(u32::MAX, Ordering::AcqRel);
        if unit != u32::MAX {
            let hooks_opt = *DI2_HOOKS.read();
            if let (Some(hooks), Some(reg), Some(dev_entry)) = (
                hooks_opt,
                self.state.registry.upgrade(),
                self.state.entry.read().upgrade(),
            ) {
                (hooks.on_close)(&reg, &dev_entry, unit);
            }
        }
        if let Some(dev_entry) = self.state.entry.read().upgrade() {
            if let Some(uc_node) = self.uc_entry.write().take() {
                dev_entry.detach_child(&uc_node);
            }
            if let Some(parent) = dev_entry.parent() {
                parent.detach_child(&dev_entry);
            }
            if let Some(reg) = self.state.registry.upgrade() {
                reg.notify_service_terminated(&dev_entry);
            }
        }
    }
}

static DI2_CONTROLLER_UC_METHODS: [MethodSpec; 2] = [
    // Selector 0: createDevice(struct_in[0x840], struct_out[0x0c])
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(DI2_CREATE_DEVICE_IN_SIZE),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(DI2_CREATE_DEVICE_OUT_SIZE),
        allow_async: false,
    },
    // Selector 1: setQuarantine / metadata(struct_in[..=8192])
    MethodSpec {
        selector: 1,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Max(8192),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct AppleDiskImagesControllerService {
    self_entry: IrqRwLock<Weak<RegistryEntry>>,
    registry: IrqRwLock<Weak<IoRegistry>>,
}

impl Default for AppleDiskImagesControllerService {
    fn default() -> Self {
        Self {
            self_entry: IrqRwLock::new(Weak::new()),
            registry: IrqRwLock::new(Weak::new()),
        }
    }
}

impl AppleDiskImagesControllerService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.self_entry.write() = Arc::downgrade(entry);
    }
    pub fn bind_registry(&self, registry: &Arc<IoRegistry>) {
        *self.registry.write() = Arc::downgrade(registry);
    }
}

impl ServiceInstance for AppleDiskImagesControllerService {
    fn class_name(&self) -> &'static str {
        DI2_CONTROLLER_CLASS_NAME
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(DI2_CONTROLLER_CLASS_NAME));
        out.insert(
            "IOUserClientClass",
            OsValue::string(DI2_CONTROLLER_USER_CLIENT_CLASS_NAME),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(AppleDiskImagesControllerUserClient {
            entry: self.self_entry.read().clone(),
            registry: self.registry.read().clone(),
        }))
    }
}

pub struct AppleDiskImagesControllerUserClient {
    entry: Weak<RegistryEntry>,
    registry: Weak<IoRegistry>,
}

impl UserClient for AppleDiskImagesControllerUserClient {
    fn client_class_name(&self) -> &'static str {
        DI2_CONTROLLER_USER_CLIENT_CLASS_NAME
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &DI2_CONTROLLER_UC_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.entry.upgrade()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            0 => {
                let s = args.struct_in;
                let abi_ver = u32::from_le_bytes(s[0..4].try_into().unwrap());
                if abi_ver != 9 {
                    return Err(KernReturn::IoBadArgument);
                }
                let flags = s[7];
                let solid_state = (flags & 1) != 0;
                let high_throughput = (flags & 2) != 0;
                let block_count = u64::from_le_bytes(s[8..16].try_into().unwrap());
                let block_size = u32::from_le_bytes(s[16..20].try_into().unwrap());
                if block_count == 0
                    || !(512..=65_536).contains(&block_size)
                    || !block_size.is_power_of_two()
                {
                    return Err(KernReturn::IoBadArgument);
                }
                let mut instance_uuid = [0u8; 16];
                instance_uuid.copy_from_slice(&s[0x28..0x38]);
                let disk_image_url = read_cstr_slice(&s[0x40..0x440]);
                let shadow_url = read_cstr_slice(&s[0x440..0x840]);

                let ctrl_entry = self.entry.upgrade().ok_or(KernReturn::IoNotReady)?;
                let state = Arc::new(DiskImages2DeviceState {
                    entry: IrqRwLock::new(Weak::new()),
                    registry: self.registry.clone(),
                    block_count,
                    block_size,
                    solid_state,
                    high_throughput,
                    instance_uuid,
                    disk_image_url,
                    shadow_url,
                    cache_url: IrqRwLock::new(String::new()),
                    session: IrqRwLock::new(None),
                    has_session: AtomicBool::new(false),
                    probed: AtomicBool::new(false),
                    attached_unit: AtomicU32::new(u32::MAX),
                });
                let dev_svc = Arc::new(AppleDiskImageDeviceService {
                    state: Arc::clone(&state),
                });
                let dev_entry = ctrl_entry.publish_named_child(
                    DI2_DEVICE_CLASS_NAME,
                    DI2_BUNDLE_ID,
                    dev_svc as Arc<dyn ServiceInstance>,
                );
                *state.entry.write() = Arc::downgrade(&dev_entry);

                args.struct_out.clear();
                args.struct_out
                    .extend_from_slice(&dev_entry.entry_id().to_le_bytes());
                // +0x08: `isNewDevice` (`1` = newly created, `0` = attaching to existing device).
                args.struct_out.extend_from_slice(&[1u8, 0, 0, 0]);
                Ok(())
            }
            1 => Ok(()),
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Publishes `AppleDiskImagesController` (`bundle_id = "com.apple.driver.DiskImages2"`)
/// under `/IOResources` idempotently.
pub fn publish_apple_disk_images_controller(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    let io_res = registry.io_resources_entry();
    if let Some(existing) = io_res
        .children()
        .into_iter()
        .find(|c| c.class_name() == DI2_CONTROLLER_CLASS_NAME)
    {
        return existing;
    }
    let svc = AppleDiskImagesControllerService::new();
    svc.bind_registry(registry);
    let entry = io_res.publish_named_child(
        DI2_CONTROLLER_CLASS_NAME,
        DI2_BUNDLE_ID,
        Arc::clone(&svc) as Arc<dyn ServiceInstance>,
    );
    svc.bind_entry(&entry);
    entry
}
