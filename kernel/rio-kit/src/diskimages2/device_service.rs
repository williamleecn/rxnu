#![forbid(unsafe_code)]

use super::*;

pub(super) struct DiskImages2DeviceState {
    pub(super) entry: IrqRwLock<Weak<RegistryEntry>>,
    pub(super) registry: Weak<IoRegistry>,
    pub(super) block_count: u64,
    pub(super) block_size: u32,
    pub(super) solid_state: bool,
    pub(super) high_throughput: bool,
    pub(super) instance_uuid: [u8; 16],
    pub(super) disk_image_url: String,
    pub(super) shadow_url: String,
    pub(super) cache_url: IrqRwLock<String>,
    pub(super) session: IrqRwLock<Option<Arc<DiskImages2Session>>>,
    pub(super) has_session: AtomicBool,
    pub(super) probed: AtomicBool,
    pub(super) attached_unit: AtomicU32,
}

impl DiskImages2DeviceState {
    fn maybe_probe_partitions(&self, _caller_pid: u32) -> Result<(), KernReturn> {
        if !self.has_session.load(Ordering::Acquire) {
            return Ok(());
        }
        let session_opt = self.session.read().clone();
        let Some(session) = session_opt else {
            return Ok(());
        };
        if session.is_closed() {
            return Ok(());
        }
        let unit = self.attached_unit.load(Ordering::Acquire);
        if unit == u32::MAX {
            return Ok(());
        }
        if self
            .probed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        let hooks_opt = *DI2_HOOKS.lock();
        let Some(hooks) = hooks_opt else {
            return Ok(());
        };
        let Some(reg) = self.registry.upgrade() else {
            return Ok(());
        };
        let Some(dev_entry) = self.entry.read().upgrade() else {
            return Ok(());
        };
        if let Err(e) = (hooks.on_probe)(&reg, &dev_entry, unit, &session) {
            self.probed.store(false, Ordering::Release);
            return Err(e);
        }
        Ok(())
    }
}

pub struct AppleDiskImageDeviceService {
    pub(super) state: Arc<DiskImages2DeviceState>,
}

impl ServiceInstance for AppleDiskImageDeviceService {
    fn class_name(&self) -> &'static str {
        DI2_DEVICE_CLASS_NAME
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &[
            "IOBlockStorageDevice",
            "IOService",
            "IORegistryEntry",
            "OSObject",
        ]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(DI2_DEVICE_CLASS_NAME));
        out.insert(
            "IOUserClientClass",
            OsValue::string(DI2_DEVICE_USER_CLIENT_CLASS_NAME),
        );
        out.insert(
            "Protocol Characteristics",
            OsValue::Dict(vec![
                (
                    String::from("Physical Interconnect"),
                    OsValue::string("Virtual Interface"),
                ),
                (
                    String::from("Physical Interconnect Location"),
                    OsValue::string("Internal"),
                ),
            ]),
        );
        let medium = if self.state.solid_state {
            "Solid State"
        } else {
            "Rotational"
        };
        out.insert(
            "Device Characteristics",
            OsValue::Dict(vec![
                (String::from("Vendor Name"), OsValue::string("Apple")),
                (String::from("Product Name"), OsValue::string("Disk Image")),
                (String::from("Medium Type"), OsValue::string(medium)),
                (
                    String::from("Logical Block Size"),
                    OsValue::u64(self.state.block_size as u64),
                ),
                (
                    String::from("Physical Block Size"),
                    OsValue::u64(self.state.block_size as u64),
                ),
            ]),
        );
        if self.state.high_throughput {
            out.insert("High Throughput", OsValue::Bool(true));
        }
        if !self.state.disk_image_url.is_empty() {
            out.insert("DiskImageURL", OsValue::string(&self.state.disk_image_url));
        }
        if !self.state.shadow_url.is_empty() {
            out.insert("ShadowURL", OsValue::string(&self.state.shadow_url));
        }
        let cache_url = self.state.cache_url.read().clone();
        if !cache_url.is_empty() {
            out.insert("CacheURL", OsValue::string(&cache_url));
        }
        if self.state.instance_uuid.iter().any(|&b| b != 0) {
            out.insert(
                "InstanceID",
                OsValue::string(&format_uuid_be(&self.state.instance_uuid)),
            );
        }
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
        Ok(Arc::new(DiDeviceIoUserClient {
            state: Arc::clone(&self.state),
            owner_task: IrqRwLock::new(None),
            queue_depth: AtomicU32::new(0),
            notify_ports: IrqRwLock::new(Vec::new()),
            session: IrqRwLock::new(None),
            has_session: AtomicBool::new(false),
            uc_entry: IrqRwLock::new(None),
        }))
    }

    fn wait_quiet(&self, caller_pid: u32) -> Result<(), KernReturn> {
        self.state.maybe_probe_partitions(caller_pid)
    }
}

pub(super) static DI_DEVICE_UC_METHODS: [MethodSpec; 5] = [
    // Selector 0: driverConnect(struct_in[0x440])
    MethodSpec {
        selector: 0,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(DI2_DRIVER_CONNECT_IN_SIZE),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 1: complete_function_uc(scalar_in=[slot_idx, abs_errno])
    MethodSpec {
        selector: 1,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 2: IOAllocatePortsArrayCallMethod(scalar_in=[req_depth], scalar_out=[actual_depth])
    MethodSpec {
        selector: 2,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 3: fetchCacheStat(scalar_out=[hits, misses])
    MethodSpec {
        selector: 3,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(2),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    // Selector 4: fetchRequestsStat(struct_out[0x784])
    MethodSpec {
        selector: 4,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Exact(DI2_FETCH_REQ_STATS_OUT_SIZE),
        allow_async: false,
    },
];

