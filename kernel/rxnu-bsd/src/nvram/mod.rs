#![forbid(unsafe_code)]

//! Stage M61 (`v11.1.0`), Wave 13 (`Phase XLIX`, `M242`), Wave 15 (`Phase LI`, `M252`) &
//! Phase LVII (`M282b`, `v56.0.0` GA) — Apple `IODTNVRAM` (`IODeviceTree:/options`) Subsystem,
//! Case-Insensitive EFI `<GUID>:<Name>` Resolver, `efi-boot-device` / `efi-boot-device-data` &
//! UEFI `BootOrder` / `Boot0080` (`/usr/sbin/bless` & `Startup Disk.app`), SecureBoot /
//! FirmwareFeatures / TRB Seeds, `IONVRAMUserClient`, `csr-active-config` Mirror, UEFI `RXNV`
//! Handoff Decoder & Cold-Disk Persistence Engine.
//!
//! Models XNU's `IODTNVRAM` (`xnu/iokit/Kernel/IONVRAM.cpp`):
//! - Attaches as `/options` (`IOClass = "IODTNVRAM"`) directly under `IORegistry` `Root`, so
//!   `IORegistryEntryFromPath(mainPort, "IODeviceTree:/options")` (`MIG 2809`/`2886`) and
//!   `io_device_tree_entry_exists_with_name("options")` (`MIG 2887`) resolve natively for unmodified
//!   Apple `/usr/sbin/nvram`, `/usr/sbin/bless`, `/usr/bin/csrutil`, `Startup Disk.app`,
//!   `Startup Security Utility.app`, and `IOKit.framework`.
//! - `override_serialized_properties()` emits **only** the canonical NVRAM variable dictionary
//!   (omitting synthetic `IOClass`, `IORegistryEntryID`, and `CFBundleIdentifier` keys), matching
//!   `IODTNVRAM::serializeProperties` so `/usr/sbin/nvram -p` prints pure NVRAM variables.
//! - Normalizes `7C436110-AB2A-4BBB-A880-FE41995C9F82:<name>` (`gAppleNVRAMGuid`) to `<name>`,
//!   canonicalizes explicit `<GUID>:<name>` prefixes case-insensitively to uppercase ASCII across
//!   all reads, writes, and deletes, enforces root (`uid == 0`) and `"krn."` kernel-only guards,
//!   mirrors `csr-active-config` atomically, and flushes IEEE CRC-32 `RXNV` images.

mod codec_service;
pub use codec_service::*;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rio_kit::TaskCredentials;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::csr_maplink_consts::{
    CSR_DEFAULT_BASESYSTEM_CONFIG, CSR_NVRAM_ACTIVE_CONFIG_KEY, CSR_VALID_FLAGS_MASK,
};
use crate::nvram_consts::*;

pub type NvramPersistHookFn = fn(&[u8]) -> bool;

struct NvramRuntimeState {
    vars: PropMap,
    persist_hook: Option<NvramPersistHookFn>,
}

/// Backfills `8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder` (`[0x80, 0x00]`) and
/// `8BE4DF61-93CA-11D2-AA0D-00E098032B8C:Boot0080` (`70`-byte UEFI `EFI_LOAD_OPTION`)
/// if absent or empty on `RXNV` load so `/usr/sbin/bless` always finds a valid `BootOrder`.
pub fn backfill_missing_efi_boot_order_vars(vars: &mut PropMap) {
    let missing_order = match vars.get(NVRAM_EFI_BOOT_ORDER_KEY) {
        Some(OsValue::Data(d)) => d.len() < 2,
        _ => true,
    };
    if missing_order
        && (vars.len() < NVRAM_MAX_VARIABLES || vars.contains_key(NVRAM_EFI_BOOT_ORDER_KEY))
    {
        vars.insert(
            NVRAM_EFI_BOOT_ORDER_KEY,
            OsValue::Data(DEFAULT_EFI_BOOT_ORDER.to_vec()),
        );
    }
    let missing_boot80 = match vars.get(NVRAM_EFI_BOOT0080_KEY) {
        Some(OsValue::Data(d)) => d.is_empty(),
        _ => true,
    };
    if missing_boot80
        && (vars.len() < NVRAM_MAX_VARIABLES || vars.contains_key(NVRAM_EFI_BOOT0080_KEY))
    {
        vars.insert(
            NVRAM_EFI_BOOT0080_KEY,
            OsValue::Data(DEFAULT_EFI_BOOT0080_LOAD_OPTION.to_vec()),
        );
    }
}

fn default_platform_nvram_vars() -> PropMap {
    let mut m = PropMap::new();
    m.insert("auto-boot?", OsValue::string("true"));
    m.insert("boot-args", OsValue::string("dyld_flags=0x00000008"));
    m.insert(
        CSR_NVRAM_ACTIVE_CONFIG_KEY,
        OsValue::Data(CSR_DEFAULT_BASESYSTEM_CONFIG.to_le_bytes().to_vec()),
    );
    m.insert("ROS_SLEEP_ON_FAILURE", OsValue::Data(b"1".to_vec()));
    m.insert("SystemAudioVolume", OsValue::Data(alloc::vec![0x30]));
    m.insert(
        NVRAM_EFI_BOOT_DEVICE_KEY,
        OsValue::string(DEFAULT_EFI_BOOT_DEVICE_XML),
    );
    m.insert(
        NVRAM_EFI_BOOT_DEVICE_DATA_KEY,
        OsValue::Data(DEFAULT_EFI_BOOT_DEVICE_DATA.to_vec()),
    );
    m.insert(
        NVRAM_EFI_BOOT_ORDER_KEY,
        OsValue::Data(DEFAULT_EFI_BOOT_ORDER.to_vec()),
    );
    m.insert(
        NVRAM_EFI_BOOT0080_KEY,
        OsValue::Data(DEFAULT_EFI_BOOT0080_LOAD_OPTION.to_vec()),
    );
    m.insert(
        NVRAM_FIRMWARE_FEATURES_KEY,
        OsValue::Data(DEFAULT_APPLE_FIRMWARE_FEATURES.to_le_bytes().to_vec()),
    );
    m.insert(
        NVRAM_FIRMWARE_FEATURES_MASK_KEY,
        OsValue::Data(DEFAULT_APPLE_FIRMWARE_FEATURES_MASK.to_le_bytes().to_vec()),
    );
    m.insert(
        NVRAM_EXT_FIRMWARE_FEATURES_KEY,
        OsValue::Data(DEFAULT_APPLE_EXT_FIRMWARE_FEATURES.to_le_bytes().to_vec()),
    );
    m.insert(
        NVRAM_EXT_FIRMWARE_FEATURES_MASK_KEY,
        OsValue::Data(
            DEFAULT_APPLE_EXT_FIRMWARE_FEATURES_MASK
                .to_le_bytes()
                .to_vec(),
        ),
    );
    m.insert(
        NVRAM_APPLE_SECURE_BOOT_POLICY_KEY,
        OsValue::Data(alloc::vec![DEFAULT_APPLE_SECURE_BOOT_POLICY]),
    );
    m.insert(
        NVRAM_STARTUP_MANAGER_POLICY_KEY,
        OsValue::Data(alloc::vec![DEFAULT_STARTUP_MANAGER_POLICY]),
    );
    m.insert(
        NVRAM_TRB_FPW_STATUS_KEY,
        OsValue::Data(alloc::vec![0, 0, 0, 0]),
    );
    m
}

static HAS_GLOBAL_NVRAM_STATE: AtomicBool = AtomicBool::new(false);
static GLOBAL_NVRAM_STATE: IrqRwLock<Option<NvramRuntimeState>> = IrqRwLock::new(None);

static NVRAM_CSR_CONFIG_MIRROR: AtomicU32 = AtomicU32::new(CSR_DEFAULT_BASESYSTEM_CONFIG);
static NVRAM_CSR_CONFIG_CLEARED: AtomicBool = AtomicBool::new(false);

static NVRAM_UEFI_IMPORTED: AtomicU64 = AtomicU64::new(0);
static NVRAM_DISK_IMPORTED: AtomicU64 = AtomicU64::new(0);
static NVRAM_READ_OPS: AtomicU64 = AtomicU64::new(0);
static NVRAM_WRITE_OPS: AtomicU64 = AtomicU64::new(0);
static NVRAM_DELETE_OPS: AtomicU64 = AtomicU64::new(0);
static NVRAM_SYNC_OPS: AtomicU64 = AtomicU64::new(0);
static NVRAM_PERM_DENIALS: AtomicU64 = AtomicU64::new(0);
static NVRAM_PERSIST_FLUSHES: AtomicU64 = AtomicU64::new(0);
static NVRAM_LAST_CRC32: AtomicU64 = AtomicU64::new(0);

fn decode_osvalue_u32_le(val: &OsValue) -> Option<u32> {
    match val {
        OsValue::Data(d) if !d.is_empty() => {
            let mut b = [0u8; 4];
            let n = d.len().min(4);
            b[..n].copy_from_slice(&d[..n]);
            Some(u32::from_le_bytes(b))
        }
        OsValue::Number { value, .. } => Some(*value as u32),
        OsValue::Bool(b) => Some(u32::from(*b)),
        OsValue::Str(s) | OsValue::Symbol(s) => s.trim().parse::<u32>().ok(),
        _ => None,
    }
}

fn sync_csr_mirror_on_write(val: &OsValue) {
    if let Some(raw) = decode_osvalue_u32_le(val) {
        NVRAM_CSR_CONFIG_MIRROR.store(raw & CSR_VALID_FLAGS_MASK, Ordering::Release);
        NVRAM_CSR_CONFIG_CLEARED.store(false, Ordering::Release);
    }
}

fn sync_csr_mirror_from_map(vars: &PropMap) {
    if let Some(val) = vars.get(CSR_NVRAM_ACTIVE_CONFIG_KEY) {
        sync_csr_mirror_on_write(val);
    } else {
        NVRAM_CSR_CONFIG_MIRROR.store(0, Ordering::Release);
        NVRAM_CSR_CONFIG_CLEARED.store(true, Ordering::Release);
    }
}

/// Returns the lock-free `AtomicU32` mirror of `IODTNVRAM` `"csr-active-config"`.
#[inline]
pub fn nvram_csr_config_mirror() -> u32 {
    NVRAM_CSR_CONFIG_MIRROR.load(Ordering::Acquire)
}

/// Returns `true` when `"csr-active-config"` was explicitly deleted from `IODTNVRAM` (`csrutil clear`).
#[inline]
pub fn is_nvram_csr_config_cleared() -> bool {
    NVRAM_CSR_CONFIG_CLEARED.load(Ordering::Acquire)
}

fn with_nvram_state_read<R>(f: impl FnOnce(&NvramRuntimeState) -> R) -> R {
    if HAS_GLOBAL_NVRAM_STATE.load(Ordering::Acquire) {
        let guard = GLOBAL_NVRAM_STATE.read();
        if let Some(st) = guard.as_ref() {
            return f(st);
        }
    }
    with_nvram_state(|st| f(st))
}

fn with_nvram_state<R>(f: impl FnOnce(&mut NvramRuntimeState) -> R) -> R {
    let mut guard = GLOBAL_NVRAM_STATE.write();
    if guard.is_none() {
        let seed = default_platform_nvram_vars();
        sync_csr_mirror_from_map(&seed);
        *guard = Some(NvramRuntimeState {
            vars: seed,
            persist_hook: None,
        });
        HAS_GLOBAL_NVRAM_STATE.store(true, Ordering::Release);
    }
    f(guard.as_mut().unwrap())
}

fn extract_target_name(val: &OsValue) -> Option<String> {
    match val {
        OsValue::Str(s) | OsValue::Symbol(s) if !s.is_empty() => Some(s.clone()),
        OsValue::Data(b) if !b.is_empty() => {
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            let s = core::str::from_utf8(&b[..end]).ok()?;
            if s.is_empty() {
                None
            } else {
                Some(s.to_string())
            }
        }
        _ => None,
    }
}

fn sanitize_nvram_value(norm_key: &str, val: &OsValue) -> Result<OsValue, KernReturn> {
    if norm_key == "boot-args" {
        let len = match val {
            OsValue::Str(s) | OsValue::Symbol(s) => s.len(),
            OsValue::Data(b) => b.iter().position(|&c| c == 0).unwrap_or(b.len()),
            _ => return Err(KernReturn::IoBadArgument),
        };
        if len > NVRAM_BOOT_ARGS_MAX_LEN {
            return Err(KernReturn::NoSpace);
        }
    }
    match val {
        OsValue::Str(s) | OsValue::Symbol(s) => {
            if s.len() > NVRAM_MAX_VALUE_LEN {
                return Err(KernReturn::NoSpace);
            }
            Ok(OsValue::Str(s.clone()))
        }
        OsValue::Data(b) => {
            if b.len() > NVRAM_MAX_VALUE_LEN {
                return Err(KernReturn::NoSpace);
            }
            Ok(OsValue::Data(b.clone()))
        }
        OsValue::Bool(b) => Ok(OsValue::Bool(*b)),
        OsValue::Number { value, bit_width } => Ok(OsValue::Number {
            value: *value,
            bit_width: *bit_width,
        }),
        _ => Err(KernReturn::IoBadArgument),
    }
}

mod persist_p65;
pub(crate) use self::persist_p65::apply_nvram_set_properties;
pub use self::persist_p65::{set_kernel_nvram_data, get_kernel_nvram_data, get_kernel_nvram_u32_le, get_kernel_nvram_string, register_nvram_persist_hook, import_persisted_nvram_image, nvram_telemetry_summary};
