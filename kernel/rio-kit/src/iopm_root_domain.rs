#![forbid(unsafe_code)]

//! Built-in Darwin `IOPlatformExpertDevice`, `IODeviceTree` (`/options`, `/efi`, `/rom@0`, `/chosen`,
//! `/filesystems`), & `IOPMrootDomain` (`IORegisterForSystemPower`) services and `RootDomainUserClient`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE;
use rxnu_hal::mm::{alloc_frame, PhysFrame, KERNEL_PMAP, PAGE_SIZE};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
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

const NVRAM_EFI_BOOT_ORDER_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder";
const NVRAM_EFI_BOOT_CURRENT_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent";
const NVRAM_EFI_BOOT0080_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:Boot0080";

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

/// Normalizes `<GUID>:<Name>` NVRAM keys on `IODeviceTree:/options` (`IODTNVRAM` convention):
/// strips `7C436110-AB2A-4BBB-A880-FE41995C9F82:` and uppercases any other 36-char EFI GUID prefix.
pub fn normalize_dt_nvram_key(raw: &str) -> String {
    if let Some((prefix, rest)) = raw.split_once(':') {
        let b = prefix.as_bytes();
        let valid_guid = b.len() == 36
            && b.iter().enumerate().all(|(i, &ch)| {
                if matches!(i, 8 | 13 | 18 | 23) { ch == b'-' } else { ch.is_ascii_hexdigit() }
            });
        if valid_guid {
            if prefix.eq_ignore_ascii_case(APPLE_NVRAM_COMMON_GUID) {
                return rest.to_string();
            }
            return alloc::format!("{}:{}", prefix.to_ascii_uppercase(), rest);
        }
    }
    raw.to_string()
}

fn default_efi_boot0080_load_option() -> Vec<u8> {
    let mut out = Vec::with_capacity(70);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&(DEFAULT_EFI_BOOT_DEVICE_DATA.len() as u16).to_le_bytes());
    out.extend_from_slice(b"M\x00a\x00c\x00 \x00O\x00S\x00 \x00X\x00\x00\x00");
    out.extend_from_slice(&DEFAULT_EFI_BOOT_DEVICE_DATA);
    out
}

fn apply_dt_options_set_properties(
    vars: &IrqSpinLock<PropMap>,
    creds: &TaskCredentials,
    props: &OsValue,
) -> Result<(), KernReturn> {
    if !creds.is_root || creds.uid != 0 {
        return Err(KernReturn::IoNotPrivileged);
    }
    let OsValue::Dict(entries) = props else {
        return Err(KernReturn::IoBadArgument);
    };
    let mut g = vars.lock();
    for (raw_k, val) in entries {
        let norm = normalize_dt_nvram_key(raw_k);
        match norm.as_str() {
            IONVRAM_SYNCNOW_PROPERTY_KEY | IONVRAM_FORCESYNCNOW_PROPERTY_KEY => {}
            IONVRAM_DELETE_PROPERTY_KEY | IONVRAM_DELETEWRET_PROPERTY_KEY => {
                let target = match val {
                    OsValue::Str(s) | OsValue::Symbol(s) if !s.is_empty() => s.clone(),
                    OsValue::Data(b) if !b.is_empty() => {
                        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                        let s = core::str::from_utf8(&b[..end]).map_err(|_| KernReturn::IoBadArgument)?;
                        if s.is_empty() { return Err(KernReturn::IoBadArgument); }
                        s.to_string()
                    }
                    _ => return Err(KernReturn::IoBadArgument),
                };
                let tnorm = normalize_dt_nvram_key(&target);
                if tnorm.starts_with(NVRAM_KERNEL_ONLY_PREFIX) {
                    return Err(KernReturn::IoNotPrivileged);
                }
                if g.remove(&tnorm).is_none() && norm == IONVRAM_DELETEWRET_PROPERTY_KEY {
                    return Err(KernReturn::IoNotFound);
                }
            }
            _ => {
                if norm.is_empty() {
                    return Err(KernReturn::IoBadArgument);
                }
                if norm.starts_with(NVRAM_KERNEL_ONLY_PREFIX) {
                    return Err(KernReturn::IoNotPrivileged);
                }
                let clean = match val {
                    OsValue::Symbol(s) => OsValue::Str(s.clone()),
                    OsValue::Str(_) | OsValue::Data(_) | OsValue::Bool(_) | OsValue::Number { .. } => val.clone(),
                    _ => return Err(KernReturn::IoBadArgument),
                };
                g.insert(&norm, clean);
            }
        }
    }
    Ok(())
}

/// Builds the default `IODeviceTree:/options` NVRAM dictionary including `efi-boot-device`,
/// `efi-boot-device-data`, and `8BE4DF61-93CA-11D2-AA0D-00E098032B8C:{BootOrder,BootCurrent,Boot0080}`.
pub fn default_devicetree_options_props() -> PropMap {
    let mut m = PropMap::new();
    m.insert(NVRAM_AUTO_BOOT_KEY, OsValue::string(NVRAM_AUTO_BOOT_DEFAULT));
    m.insert(NVRAM_BOOT_ARGS_KEY, OsValue::string(NVRAM_BOOT_ARGS_DEFAULT));
    m.insert(NVRAM_CSR_ACTIVE_CONFIG_KEY, OsValue::Data(NVRAM_CSR_DEFAULT_BASESYSTEM_CONFIG.to_le_bytes().to_vec()));
    m.insert(NVRAM_ROS_SLEEP_ON_FAILURE_KEY, OsValue::Data(NVRAM_ROS_SLEEP_ON_FAILURE_DEFAULT.to_vec()));
    m.insert(NVRAM_SYSTEM_AUDIO_VOLUME_KEY, OsValue::Data(vec![NVRAM_SYSTEM_AUDIO_VOLUME_DEFAULT]));
    m.insert(NVRAM_EFI_BOOT_DEVICE_KEY, OsValue::string(DEFAULT_EFI_BOOT_DEVICE_XML));
    m.insert(NVRAM_EFI_BOOT_DEVICE_DATA_KEY, OsValue::Data(DEFAULT_EFI_BOOT_DEVICE_DATA.to_vec()));
    m.insert(NVRAM_EFI_BOOT_ORDER_KEY, OsValue::Data(vec![0x80, 0x00]));
    m.insert(NVRAM_EFI_BOOT_CURRENT_KEY, OsValue::Data(vec![0x80, 0x00]));
    m.insert(NVRAM_EFI_BOOT0080_KEY, OsValue::Data(default_efi_boot0080_load_option()));
    m.insert(NVRAM_FIRMWARE_FEATURES_KEY, OsValue::Data(DEFAULT_APPLE_FIRMWARE_FEATURES.to_le_bytes().to_vec()));
    m.insert(NVRAM_FIRMWARE_FEATURES_MASK_KEY, OsValue::Data(DEFAULT_APPLE_FIRMWARE_FEATURES_MASK.to_le_bytes().to_vec()));
    m.insert(NVRAM_EXT_FIRMWARE_FEATURES_KEY, OsValue::Data(DEFAULT_APPLE_EXT_FIRMWARE_FEATURES.to_le_bytes().to_vec()));
    m.insert(NVRAM_EXT_FIRMWARE_FEATURES_MASK_KEY, OsValue::Data(DEFAULT_APPLE_EXT_FIRMWARE_FEATURES_MASK.to_le_bytes().to_vec()));
    m.insert(NVRAM_APPLE_SECURE_BOOT_POLICY_KEY, OsValue::Data(vec![DEFAULT_APPLE_SECURE_BOOT_POLICY]));
    m.insert(NVRAM_STARTUP_MANAGER_POLICY_KEY, OsValue::Data(vec![DEFAULT_STARTUP_MANAGER_POLICY]));
    m.insert(NVRAM_TRB_FPW_STATUS_KEY, OsValue::Data(vec![0, 0, 0, 0]));
    m
}

struct SeededDtOptionsService {
    vars: Arc<IrqSpinLock<PropMap>>,
    self_entry: IrqSpinLock<Weak<RegistryEntry>>,
}

struct SeededDtOptionsUserClient {
    vars: Arc<IrqSpinLock<PropMap>>,
    entry: Weak<RegistryEntry>,
}

impl UserClient for SeededDtOptionsUserClient {
    fn client_class_name(&self) -> &'static str { "IONVRAMUserClient" }
    fn method_table(&self) -> &'static [MethodSpec] { &[] }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> { self.entry.upgrade() }
    fn call_sync(&self, _sel: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Err(KernReturn::IoUnsupported)
    }
    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        apply_dt_options_set_properties(&self.vars, creds, props)
    }
}

impl ServiceInstance for SeededDtOptionsService {
    fn class_name(&self) -> &'static str { "IORegistryEntry" }
    fn override_serialized_properties(&self) -> Option<PropMap> { Some(self.vars.lock().clone()) }
    fn get_single_property(&self, key: &str) -> Option<OsValue> {
        let norm = normalize_dt_nvram_key(key);
        let g = self.vars.lock();
        if let Some(v) = g.get(&norm) {
            return Some(v.clone());
        }
        g.entries()
            .iter()
            .find(|(k, _)| normalize_dt_nvram_key(k) == norm)
            .map(|(_, v)| v.clone())
    }
    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        apply_dt_options_set_properties(&self.vars, creds, props)
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(SeededDtOptionsUserClient {
            vars: Arc::clone(&self.vars),
            entry: self.self_entry.lock().clone(),
        }))
    }
}

/// Removes the initial `options@0` placeholder from `root` when `IODTNVRAM` (`"options"`) attaches.
pub fn prune_seeded_devicetree_options(root: &Arc<RegistryEntry>) {
    root.children.lock().retain(|c| c.name() != SEEDED_DT_OPTIONS_NODE_NAME);
}

/// Resolves the active `IODeviceTree:/options` node under `root` (preferring `"options"` over `"options@0"`).
pub fn lookup_devicetree_options_entry(root: &Arc<RegistryEntry>) -> Option<Arc<RegistryEntry>> {
    let children = root.children();
    children
        .iter()
        .find(|c| c.name() == DT_OPTIONS_CANONICAL_NAME)
        .or_else(|| children.iter().find(|c| c.name() == SEEDED_DT_OPTIONS_NODE_NAME))
        .cloned()
}

/// Seeds standard Intel `x86_64` `IODeviceTree` nodes (`/options@0`, `/efi`, `/efi/platform`, `/rom@0`,
/// `/chosen`, `/chosen/asmb`, `/chosen/memory-map`, `/filesystems`) under `platform_expert_entry`.
pub(crate) fn seed_platform_devicetree_nodes(platform_expert_entry: &Arc<RegistryEntry>) {
    let opt_svc = Arc::new(SeededDtOptionsService {
        vars: Arc::new(IrqSpinLock::new(default_devicetree_options_props())),
        self_entry: IrqSpinLock::new(Weak::new()),
    });
    let opt_entry = RegistryEntry::with_service(
        SEEDED_DT_OPTIONS_NODE_NAME,
        DT_OPTIONS_BUNDLE_ID,
        Arc::clone(&opt_svc) as Arc<dyn ServiceInstance>,
    );
    opt_entry.set_property("IOName", OsValue::string(DT_OPTIONS_CANONICAL_NAME));
    *opt_svc.self_entry.lock() = Arc::downgrade(&opt_entry);
    let opt_parent = platform_expert_entry.parent().unwrap_or_else(|| Arc::clone(platform_expert_entry));
    RegistryEntry::attach_child(&opt_parent, opt_entry);

    let mut efi_props = PropMap::new();
    efi_props.insert("firmware-vendor", OsValue::Data(b"A\x00p\x00p\x00l\x00e\x00\x00\x00".to_vec()));
    efi_props.insert("firmware-abi", OsValue::Data(b"EFI64\0".to_vec()));
    efi_props.insert("firmware-revision", OsValue::Data(0x0001_0000u32.to_le_bytes().to_vec()));
    let efi_entry = RegistryEntry::new("efi", "IORegistryEntry", efi_props);

    let mut efi_plat_props = PropMap::new();
    efi_plat_props.insert("FSBFrequency", OsValue::Data(100_000_000u64.to_le_bytes().to_vec()));
    efi_plat_props.insert("InitialTSC", OsValue::Data(0u64.to_le_bytes().to_vec()));
    efi_plat_props.insert("DevicePathsSupported", OsValue::Data(1u32.to_le_bytes().to_vec()));
    let efi_plat_entry = RegistryEntry::new("platform", "IORegistryEntry", efi_plat_props);
    RegistryEntry::attach_child(&efi_entry, efi_plat_entry);
    RegistryEntry::attach_child(platform_expert_entry, efi_entry);

    let mut rom_props = PropMap::new();
    rom_props.insert("firmware-features", OsValue::u64(0xFDDF_F576));
    rom_props.insert("firmware-features-mask", OsValue::u64(0xFFFF_FFF3));
    rom_props.insert("rom-version", OsValue::Data(b"1554.80.3.0.0\0".to_vec()));
    let rom_entry = RegistryEntry::new("rom@0", "IORegistryEntry", rom_props);
    RegistryEntry::attach_child(platform_expert_entry, rom_entry);

    let mut chosen_props = PropMap::new();
    chosen_props.insert("boot-args", OsValue::Data(b"dyld_flags=0x00000008\0".to_vec()));
    chosen_props.insert("boot-uuid", OsValue::Data(b"52584E55-1502-4000-8000-001122334455\0".to_vec()));
    chosen_props.insert("random-seed", OsValue::Data(vec![0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x24, 0xC1]));
    chosen_props.insert("machine-signature", OsValue::Data(0u32.to_le_bytes().to_vec()));
    let chosen_entry = RegistryEntry::new("chosen", "IORegistryEntry", chosen_props);
    let asmb_entry = RegistryEntry::new("asmb", "IORegistryEntry", PropMap::new());
    let memmap_entry = RegistryEntry::new("memory-map", "IORegistryEntry", PropMap::new());
    RegistryEntry::attach_child(&chosen_entry, asmb_entry);
    RegistryEntry::attach_child(&chosen_entry, memmap_entry);
    RegistryEntry::attach_child(platform_expert_entry, chosen_entry);

    let fs_entry = RegistryEntry::new("filesystems", "IORegistryEntry", PropMap::new());
    RegistryEntry::attach_child(platform_expert_entry, fs_entry);
}

/// Root platform node (`AppleACPIPlatformExpert` / `IOPlatformExpertDevice`) parenting `IOPMrootDomain`
/// and the `IODeviceTree:/` hardware plane root.
pub struct IoPlatformExpertService {
    custom_props: IrqSpinLock<BTreeMap<String, OsValue>>,
}

impl IoPlatformExpertService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { custom_props: IrqSpinLock::new(BTreeMap::new()) })
    }
}

impl Default for IoPlatformExpertService {
    fn default() -> Self {
        Self { custom_props: IrqSpinLock::new(BTreeMap::new()) }
    }
}

impl ServiceInstance for IoPlatformExpertService {
    fn class_name(&self) -> &'static str { "IOPlatformExpertDevice" }
    fn superclasses(&self) -> &'static [&'static str] { &["IOPlatformExpert", "IOService"] }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string("IOPlatformExpertDevice"));
        out.insert("IOPlatformUUID", OsValue::string("00000000-0000-1000-8000-52584E553031"));
        out.insert("IOPlatformSerialNumber", OsValue::string("RXNU1520X86"));
        out.insert("manufacturer", OsValue::Data(b"Apple Inc.\0".to_vec()));
        out.insert("model", OsValue::Data(b"MacBookPro16,1\0".to_vec()));
        out.insert("board-id", OsValue::Data(b"Mac-E1008331FDC96864\0".to_vec()));
        out.insert("compatible", OsValue::Data(b"MacBookPro16,1\0MacPro7,1\0".to_vec()));
        out.insert("target-type", OsValue::Data(b"Mac\0".to_vec()));
        out.insert("product-name", OsValue::Data(b"MacBook Pro\0".to_vec()));
        out.insert("system-type", OsValue::Data(vec![0x02]));
        for (k, v) in self.custom_props.lock().iter() {
            out.insert(k, v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else { return Err(KernReturn::IoBadArgument); };
        let mut g = self.custom_props.lock();
        for (k, v) in entries {
            g.insert(k.clone(), v.clone());
        }
        Ok(())
    }
}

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
    self_entry: IrqSpinLock<Weak<RegistryEntry>>,
    sleep_type: AtomicU32,
    assertion_levels: AtomicU32,
    display_power_on: AtomicU32,
    allow_power_changes: AtomicU64,
    cancel_power_changes: AtomicU64,
    activity_tickles: AtomicU64,
    last_power_change_ref: AtomicU64,
    open_clients: AtomicU64,
    state: IrqSpinLock<PmRootState>,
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
                self_entry: IrqSpinLock::new(Weak::new()),
                sleep_type: AtomicU32::new(K_IOPM_SLEEP_TYPE_NORMAL_SLEEP),
                assertion_levels: AtomicU32::new(0),
                display_power_on: AtomicU32::new(1),
                allow_power_changes: AtomicU64::new(0),
                cancel_power_changes: AtomicU64::new(0),
                activity_tickles: AtomicU64::new(0),
                last_power_change_ref: AtomicU64::new(0),
                open_clients: AtomicU64::new(0),
                state: IrqSpinLock::new(PmRootState::new()),
            }),
        })
    }

    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.core.self_entry.lock() = Arc::downgrade(entry);
    }

    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.self_entry.lock().upgrade()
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
        self.core.state.lock().prune_inactive_notify_ports()
    }

    /// Prunes inactive notification ports and returns the active notification port count.
    pub fn notify_port_count(&self) -> usize {
        let mut st = self.core.state.lock();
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
        for (k, v) in self.core.state.lock().custom_props.iter() {
            out.insert(k, v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else { return Err(KernReturn::IoBadArgument); };
        let mut st = self.core.state.lock();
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
        self.core.state.lock().prune_inactive_notify_ports();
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
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> { self.core.self_entry.lock().upgrade() }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_PM_SET_AGGRESSIVENESS => {
                let factor = args.scalars_in.first().copied().unwrap_or(0);
                let level = args.scalars_in.get(1).copied().unwrap_or(0);
                self.core.state.lock().aggressiveness.insert(factor, level);
                args.scalars_out.push(0);
                Ok(())
            }
            K_PM_GET_AGGRESSIVENESS => {
                let factor = args.scalars_in.first().copied().unwrap_or(0);
                let val = self.core.state.lock().aggressiveness.get(&factor).copied().unwrap_or(0);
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
        let pa = self.core.state.lock().ensure_shmem_pa();
        Ok(SharedMemGrant::new(vec![pa], true))
    }

    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteBack, 0, 0)
    }

    fn register_notification_port_arc(&self, notify_type: u32, port: Arc<IpcPort>, refcon: u64) -> Result<(), KernReturn> {
        let mut st = self.core.state.lock();
        st.prune_inactive_notify_ports();
        if port.is_active() {
            st.notify_ports.push((notify_type, port, refcon));
        }
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else { return Err(KernReturn::IoBadArgument); };
        let mut st = self.core.state.lock();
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
        self.core.state.lock().prune_inactive_notify_ports();
    }
}
