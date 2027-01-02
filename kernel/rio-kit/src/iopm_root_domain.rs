#![forbid(unsafe_code)]

//! Built-in Darwin `IOPMrootDomain` (`IORegisterForSystemPower`) service and `RootDomainUserClient`,
//! plus re-exported `IOPlatformExpertDevice` and `IODeviceTree` (`/options`, `/efi`, `/rom@0`,
//! `/chosen`, `/filesystems`) services.

#[path = "iopm_devicetree.rs"]
mod iopm_devicetree;
pub use iopm_devicetree::{
    default_devicetree_options_props, default_platform_serial_data,
    lookup_devicetree_options_entry, normalize_dt_nvram_key, prune_seeded_devicetree_options,
    IoPlatformExpertService, DEFAULT_PLATFORM_SERIAL, DEFAULT_PLATFORM_UUID,
};
pub(crate) use iopm_devicetree::seed_platform_devicetree_nodes;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE;
use rxnu_hal::mm::{alloc_frame, PhysFrame, KERNEL_PMAP, PAGE_SIZE};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use crate::{
    CountSpec, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient,
};

/// Darwin `IOPMLibDefs.h` external method selectors (`0..=32`) for `RootDomainUserClient`.
pub const K_PM_SET_AGGRESSIVENESS: u32 = 0;
pub const K_PM_GET_AGGRESSIVENESS: u32 = 1;
pub const K_PM_SLEEP_SYSTEM: u32 = 2;
pub const K_PM_ALLOW_POWER_CHANGE: u32 = 3;
pub const K_PM_CANCEL_POWER_CHANGE: u32 = 4;
pub const K_PM_SHUTDOWN_SYSTEM: u32 = 5;
pub const K_PM_RESTART_SYSTEM: u32 = 6;
pub const K_PM_SLEEP_SYSTEM_OPTIONS: u32 = 7;
pub const K_PM_SET_MAINTENANCE_WAKE_CALENDAR: u32 = 8;
pub const K_PM_SET_USER_ASSERTION_LEVELS: u32 = 9;
pub const K_PM_ACTIVITY_TICKLE: u32 = 10;
pub const K_PM_GET_SYSTEM_SLEEP_TYPE: u32 = 11;
pub const K_PM_SET_CLAMSHELL_SLEEP_STATE: u32 = 12;
pub const K_PM_SLEEP_WAKE_WATCHDOG_ENABLE: u32 = 13;
pub const K_PM_SLEEP_WAKE_DEBUG_TRIG: u32 = 14;
pub const K_PM_SET_DISPLAY_POWER_ON: u32 = 15;

/// Default `kIOPMSleepTypeNormalSleep` (`1`) returned by `kPMGetSystemSleepType`.
pub const K_IOPM_SLEEP_TYPE_NORMAL_SLEEP: u32 = 1;
const SYNTHETIC_IOPM_SHMEM_PA: u64 = 0x7F00_0000;

const fn pm_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: true,
    }
}

static IOPM_ROOT_DOMAIN_METHODS: [MethodSpec; 33] = [
    pm_method(0), pm_method(1), pm_method(2), pm_method(3), pm_method(4), pm_method(5),
    pm_method(6), pm_method(7), pm_method(8), pm_method(9), pm_method(10), pm_method(11),
    pm_method(12), pm_method(13), pm_method(14), pm_method(15), pm_method(16), pm_method(17),
    pm_method(18), pm_method(19), pm_method(20), pm_method(21), pm_method(22), pm_method(23),
    pm_method(24), pm_method(25), pm_method(26), pm_method(27), pm_method(28), pm_method(29),
    pm_method(30), pm_method(31), pm_method(32),
];

struct PmRootState {
    aggressiveness: BTreeMap<u64, u64>,
    custom_props: BTreeMap<String, OsValue>,
    notify_ports: Vec<(u32, Arc<IpcPort>, u64)>,
    shmem_frame: Option<PhysFrame>,
    shmem_pa: u64,
}

impl PmRootState {
    fn new() -> Self {
        Self {
            aggressiveness: BTreeMap::new(),
            custom_props: BTreeMap::new(),
            notify_ports: Vec::new(),
            shmem_frame: None,
            shmem_pa: 0,
        }
    }

    fn prune_inactive_notify_ports(&mut self) -> usize {
        let before = self.notify_ports.len();
        self.notify_ports.retain(|(_, port, _)| port.is_active());
        before.saturating_sub(self.notify_ports.len())
    }

    fn ensure_shmem_pa(&mut self) -> u64 {
        if self.shmem_pa != 0 {
            return self.shmem_pa;
        }
        if let Ok(frame) = alloc_frame() {
            let zero = [0u8; PAGE_SIZE];
            let kva = PHYS_DIRECT_MAP_BASE + frame.phys_addr();
            let _ = KERNEL_PMAP.copy_to_mapped_vaddr(kva, &zero);
            let pa = frame.phys_addr();
            self.shmem_frame = Some(frame);
            self.shmem_pa = pa;
            pa
        } else {
            self.shmem_pa = SYNTHETIC_IOPM_SHMEM_PA;
            SYNTHETIC_IOPM_SHMEM_PA
        }
    }
}

struct PmRootCore {
    self_entry: IrqRwLock<Weak<RegistryEntry>>,
    sleep_type: AtomicU32,
    assertion_levels: AtomicU32,
    display_power_on: AtomicU32,
    allow_power_changes: AtomicU64,
    cancel_power_changes: AtomicU64,
    activity_tickles: AtomicU64,
    last_power_change_ref: AtomicU64,
    open_clients: AtomicU64,
    state: IrqRwLock<PmRootState>,
}

/// Singleton Darwin `IOPMrootDomain` service backing `IORegisterForSystemPower`,
/// `IOPMFindPowerManagement`, `IOAllowPowerChange`, `IOCancelPowerChange`, and `WindowServer` power assertions.
pub struct IoPmRootDomainService {
    core: Arc<PmRootCore>,
}

impl IoPmRootDomainService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            core: Arc::new(PmRootCore {
                self_entry: IrqRwLock::new(Weak::new()),
                sleep_type: AtomicU32::new(K_IOPM_SLEEP_TYPE_NORMAL_SLEEP),
                assertion_levels: AtomicU32::new(0),
                display_power_on: AtomicU32::new(1),
                allow_power_changes: AtomicU64::new(0),
                cancel_power_changes: AtomicU64::new(0),
                activity_tickles: AtomicU64::new(0),
                last_power_change_ref: AtomicU64::new(0),
                open_clients: AtomicU64::new(0),
                state: IrqRwLock::new(PmRootState::new()),
            }),
        })
    }

    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.core.self_entry.write() = Arc::downgrade(entry);
    }

    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.self_entry.read().upgrade()
    }

    #[inline]
    pub fn allow_power_change_count(&self) -> u64 { self.core.allow_power_changes.load(Ordering::Acquire) }

    #[inline]
    pub fn cancel_power_change_count(&self) -> u64 { self.core.cancel_power_changes.load(Ordering::Acquire) }

    #[inline]
    pub fn activity_tickle_count(&self) -> u64 { self.core.activity_tickles.load(Ordering::Acquire) }

    #[inline]
    pub fn last_power_change_ref(&self) -> u64 { self.core.last_power_change_ref.load(Ordering::Acquire) }

    #[inline]
    pub fn open_client_count(&self) -> u64 { self.core.open_clients.load(Ordering::Acquire) }

    /// Prunes dead (`!port.is_active()`) notification ports and returns how many were reclaimed.
    pub fn prune_inactive_notify_ports(&self) -> usize {
        if !self.core.state.read().notify_ports.iter().any(|(_, port, _)| !port.is_active()) {
            return 0;
        }
        self.core.state.write().prune_inactive_notify_ports()
    }

    /// Prunes inactive notification ports and returns the active notification port count.
    pub fn notify_port_count(&self) -> usize {
        {
            let st = self.core.state.read();
            if !st.notify_ports.iter().any(|(_, port, _)| !port.is_active()) {
                return st.notify_ports.len();
            }
        }
        let mut st = self.core.state.write();
        st.prune_inactive_notify_ports();
        st.notify_ports.len()
    }
}

impl ServiceInstance for IoPmRootDomainService {
    fn class_name(&self) -> &'static str { "IOPMrootDomain" }
    fn superclasses(&self) -> &'static [&'static str] { &["IOService"] }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string("IOPMrootDomain"));
        out.insert("IOUserClientClass", OsValue::string("RootDomainUserClient"));
        out.insert("IOSleepSupported", OsValue::Bool(true));
        out.insert("IOPMSystemSleepType", OsValue::u32(self.core.sleep_type.load(Ordering::Acquire)));
        out.insert("System Capabilities", OsValue::u32(0x0000_801F));
        out.insert("Hibernate Mode", OsValue::u64(0));
        out.insert(
            "Supported Features",
            OsValue::Dict(vec![
                ("System Sleep".to_string(), OsValue::u64(1)),
                ("Display Sleep".to_string(), OsValue::u64(1)),
                ("Disk Sleep".to_string(), OsValue::u64(1)),
                ("Wake On LAN".to_string(), OsValue::u64(1)),
                ("Hibernate Mode".to_string(), OsValue::u64(1)),
                ("Restarts Automatically".to_string(), OsValue::u64(1)),
            ]),
        );
        out.insert("Wake Type", OsValue::string("UserActivity Assertion"));
        out.insert("Wake Reason", OsValue::string("EC.PowerButton (User)"));
        out.insert(
            "IOPowerManagement",
            OsValue::Dict(vec![
                ("CurrentPowerState".to_string(), OsValue::u32(4)),
                ("MaxPowerState".to_string(), OsValue::u32(4)),
                ("DevicePowerState".to_string(), OsValue::u32(4)),
            ]),
        );
        for (k, v) in self.core.state.read().custom_props.iter() {
            out.insert(k, v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else { return Err(KernReturn::IoBadArgument); };
        let mut st = self.core.state.write();
        for (k, v) in entries {
            st.custom_props.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    /// Permits ANY `connect_type` (`0`, `1`, `3`, etc.) and ANY caller UID (`0` root, `88` `_windowserver`,
    /// `securityd`, unprivileged daemons) so `IORegisterForSystemPower` and `IOPMFindPowerManagement` always succeed.
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if self.core.state.read().notify_ports.iter().any(|(_, port, _)| !port.is_active()) {
            self.core.state.write().prune_inactive_notify_ports();
        }
        self.core.open_clients.fetch_add(1, Ordering::AcqRel);
        Ok(Arc::new(IoPmRootDomainUserClient {
            core: Arc::clone(&self.core),
            connect_type,
            closed: AtomicBool::new(false),
        }))
    }
}

/// `RootDomainUserClient` / `IOPMrootDomainUserClient` servicing `selectors 0..=32` and shared power-state memory.
pub struct IoPmRootDomainUserClient {
    core: Arc<PmRootCore>,
    connect_type: u32,
    closed: AtomicBool,
}

/// Type alias matching Apple's `IOPMrootDomainUserClient` naming.
pub type IOPMrootDomainUserClient = IoPmRootDomainUserClient;
/// Type alias matching Apple's XNU `RootDomainUserClient` C++ class name.
pub type RootDomainUserClient = IoPmRootDomainUserClient;

impl IoPmRootDomainUserClient {
    #[inline]
    pub fn connect_type(&self) -> u32 { self.connect_type }
}

impl UserClient for IoPmRootDomainUserClient {
    fn client_class_name(&self) -> &'static str { "RootDomainUserClient" }
    fn method_table(&self) -> &'static [MethodSpec] { &IOPM_ROOT_DOMAIN_METHODS }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> { self.core.self_entry.read().upgrade() }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_PM_SET_AGGRESSIVENESS => {
                let factor = args.scalars_in.first().copied().unwrap_or(0);
                let level = args.scalars_in.get(1).copied().unwrap_or(0);
                self.core.state.write().aggressiveness.insert(factor, level);
                args.scalars_out.push(0);
                Ok(())
            }
            K_PM_GET_AGGRESSIVENESS => {
                let factor = args.scalars_in.first().copied().unwrap_or(0);
                let val = self.core.state.read().aggressiveness.get(&factor).copied().unwrap_or(0);
                args.scalars_out.push(val);
                Ok(())
            }
            K_PM_ALLOW_POWER_CHANGE => {
                if let Some(&refcon) = args.scalars_in.first() {
                    self.core.last_power_change_ref.store(refcon, Ordering::Release);
                }
                self.core.allow_power_changes.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            K_PM_CANCEL_POWER_CHANGE => {
                if let Some(&refcon) = args.scalars_in.first() {
                    self.core.last_power_change_ref.store(refcon, Ordering::Release);
                }
                self.core.cancel_power_changes.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            K_PM_SET_USER_ASSERTION_LEVELS => {
                let lv = args.scalars_in.first().copied().unwrap_or(0) as u32;
                self.core.assertion_levels.store(lv, Ordering::Release);
                Ok(())
            }
            K_PM_ACTIVITY_TICKLE => {
                self.core.activity_tickles.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            K_PM_GET_SYSTEM_SLEEP_TYPE => {
                args.scalars_out.push(self.core.sleep_type.load(Ordering::Acquire) as u64);
                Ok(())
            }
            K_PM_SET_DISPLAY_POWER_ON => {
                let on = args.scalars_in.first().copied().unwrap_or(1) as u32;
                self.core.display_power_on.store(on, Ordering::Release);
                Ok(())
            }
            K_PM_SLEEP_SYSTEM
            | K_PM_SHUTDOWN_SYSTEM
            | K_PM_RESTART_SYSTEM
            | K_PM_SLEEP_SYSTEM_OPTIONS
            | K_PM_SET_MAINTENANCE_WAKE_CALENDAR
            | K_PM_SET_CLAMSHELL_SLEEP_STATE
            | K_PM_SLEEP_WAKE_WATCHDOG_ENABLE
            | K_PM_SLEEP_WAKE_DEBUG_TRIG
            | 16..=32 => Ok(()),
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(&self, _memory_type: u32, _flags: u32) -> Result<SharedMemGrant, KernReturn> {
        let pa = self.core.state.write().ensure_shmem_pa();
        Ok(SharedMemGrant::new(vec![pa], true))
    }

    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteBack, 0, 0)
    }

    fn register_notification_port_arc(&self, notify_type: u32, port: Arc<IpcPort>, refcon: u64) -> Result<(), KernReturn> {
        let mut st = self.core.state.write();
        st.prune_inactive_notify_ports();
        if port.is_active() {
            st.notify_ports.push((notify_type, port, refcon));
        }
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else { return Err(KernReturn::IoBadArgument); };
        let mut st = self.core.state.write();
        for (k, v) in entries {
            st.custom_props.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    fn client_close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let mut cur = self.core.open_clients.load(Ordering::Acquire);
            while cur > 0 {
                match self.core.open_clients.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => break,
                    Err(next) => cur = next,
                }
            }
        }
        if self.core.state.read().notify_ports.iter().any(|(_, port, _)| !port.is_active()) {
            self.core.state.write().prune_inactive_notify_ports();
        }
    }
}
