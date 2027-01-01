#![forbid(unsafe_code)]

//! Built-in Darwin `IOPlatformExpertDevice` and `IODeviceTree` (`/options`, `/efi`, `/rom@0`,
//! `/chosen`, `/filesystems`) services + `IONVRAMUserClient` property normalization.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
use crate::{MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, TaskCredentials, UserClient};

const NVRAM_EFI_BOOT_ORDER_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder";
const NVRAM_EFI_BOOT_CURRENT_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent";
const NVRAM_EFI_BOOT0080_KEY: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:Boot0080";

pub const DEFAULT_PLATFORM_SERIAL: &str = "C02RXNU0P7QM";
pub const DEFAULT_PLATFORM_UUID: &str = "00000000-0000-1000-8000-52584E553031";

/// 43-byte Apple EFI `serial-number` `OSData` (`[4-byte suffix, 9x NUL, 12-byte serial, 18x NUL]`).
pub fn default_platform_serial_data() -> Vec<u8> {
    let mut serial_data = [0u8; 43];
    serial_data[0..4].copy_from_slice(&DEFAULT_PLATFORM_SERIAL.as_bytes()[8..12]);
    serial_data[13..25].copy_from_slice(DEFAULT_PLATFORM_SERIAL.as_bytes());
    serial_data.to_vec()
}

struct CpuDeviceTreeNode;

impl ServiceInstance for CpuDeviceTreeNode {
    fn class_name(&self) -> &'static str {
        "IOACPIPlatformDevice"
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOPlatformDevice", "IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        // Apple `AppleSystemInfo::CopyCPUKind` reads 2-byte `[minor, major]` `cpu-type`
        // under `IODeviceTree:/cpus` and pairs it with `machdep.cpu.core_count`:
        // - `[0x02, 0x0F]` -> `8/12/16/18/24-Core Intel Xeon W` (MacPro7,1)
        // - `[0x01, 0x05]` -> `1/2/4/6-Core Intel Xeon`
        let cpus = rxnu_hal::apic::online_cpu_count();
        let cpu_type: [u8; 2] = if cpus >= 8 { [0x02, 0x0F] } else { [0x01, 0x05] };
        let hz = rxnu_hal::time::tsc_freq_hz();
        let clk_hz = if hz >= 100_000_000 {
            hz.min(u32::MAX as u64) as u32
        } else {
            3_500_000_000u32
        };
        out.insert("name", OsValue::Data(b"CP00\0".to_vec()));
        out.insert("device_type", OsValue::Data(b"processor\0".to_vec()));
        out.insert("cpu-type", OsValue::Data(cpu_type.to_vec()));
        out.insert("clock-frequency", OsValue::Data(clk_hz.to_le_bytes().to_vec()));
        out.insert("bus-frequency", OsValue::Data(100_000_000u32.to_le_bytes().to_vec()));
        out.insert(
            "timebase-frequency",
            OsValue::Data(1_000_000_000u32.to_le_bytes().to_vec()),
        );
        out.insert("processor-id", OsValue::u32(0));
        out.insert("processor-index", OsValue::u32(0));
        out.insert("processor-number", OsValue::u32(0));
        out.insert("processor-lapic", OsValue::u32(0));
    }
}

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
    root.children.write().retain(|c| c.name() != SEEDED_DT_OPTIONS_NODE_NAME);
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

    let mut cpus_props = PropMap::new();
    cpus_props.insert("name", OsValue::Data(b"cpus\0".to_vec()));
    let cpus_entry = RegistryEntry::new("cpus", "IOPlatformDevice", cpus_props);
    let cpu0_entry = RegistryEntry::with_service(
        "CP00@0",
        "com.apple.driver.AppleACPIPlatform",
        Arc::new(CpuDeviceTreeNode) as Arc<dyn ServiceInstance>,
    );
    RegistryEntry::attach_child(&cpus_entry, cpu0_entry);
    RegistryEntry::attach_child(platform_expert_entry, cpus_entry);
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
        out.insert("IOPlatformUUID", OsValue::string(DEFAULT_PLATFORM_UUID));
        out.insert("IOPlatformSerialNumber", OsValue::string(DEFAULT_PLATFORM_SERIAL));
        out.insert("serial-number", OsValue::Data(default_platform_serial_data()));
        out.insert("clock-frequency", OsValue::Data(100_000_000u32.to_le_bytes().to_vec()));
        out.insert("version", OsValue::Data(b"1.0\0".to_vec()));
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
