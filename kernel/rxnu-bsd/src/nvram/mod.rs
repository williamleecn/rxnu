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
use rxnu_hal::sync::IrqSpinLock;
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

static GLOBAL_NVRAM_STATE: IrqSpinLock<Option<NvramRuntimeState>> = IrqSpinLock::new(None);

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

fn with_nvram_state<R>(f: impl FnOnce(&mut NvramRuntimeState) -> R) -> R {
    let mut guard = GLOBAL_NVRAM_STATE.lock();
    if guard.is_none() {
        let seed = default_platform_nvram_vars();
        sync_csr_mirror_from_map(&seed);
        *guard = Some(NvramRuntimeState {
            vars: seed,
            persist_hook: None,
        });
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

fn apply_nvram_set_properties(creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
    if !creds.is_root || creds.uid != 0 {
        NVRAM_PERM_DENIALS.fetch_add(1, Ordering::Relaxed);
        return Err(KernReturn::IoNotPrivileged);
    }
    let OsValue::Dict(dict) = props else {
        return Err(KernReturn::IoBadArgument);
    };
    if dict.is_empty() {
        return Ok(());
    }

    let mut dirty = false;
    let mut force_sync = false;
    let mut flush_payload: Option<(NvramPersistHookFn, Vec<u8>, u32)> = None;

    with_nvram_state(|st| -> Result<(), KernReturn> {
        for (raw_key, val) in dict.iter() {
            let norm_ctrl = normalize_nvram_key(raw_key);
            match norm_ctrl.as_str() {
                IONVRAM_SYNCNOW_PROPERTY_KEY | IONVRAM_FORCESYNCNOW_PROPERTY_KEY => {
                    NVRAM_SYNC_OPS.fetch_add(1, Ordering::Relaxed);
                    force_sync = true;
                }
                IONVRAM_DELETE_PROPERTY_KEY | IONVRAM_DELETEWRET_PROPERTY_KEY => {
                    let must_exist = norm_ctrl == IONVRAM_DELETEWRET_PROPERTY_KEY;
                    let target = extract_target_name(val).ok_or(KernReturn::IoBadArgument)?;
                    let norm = normalize_nvram_key(&target);
                    if norm.starts_with(NVRAM_KERNEL_ONLY_PREFIX) {
                        NVRAM_PERM_DENIALS.fetch_add(1, Ordering::Relaxed);
                        return Err(KernReturn::IoNotPrivileged);
                    }
                    let removed = st.vars.remove(&norm);
                    if must_exist && removed.is_none() {
                        return Err(KernReturn::IoNotFound);
                    }
                    if norm == CSR_NVRAM_ACTIVE_CONFIG_KEY {
                        NVRAM_CSR_CONFIG_MIRROR.store(0, Ordering::Release);
                        NVRAM_CSR_CONFIG_CLEARED.store(true, Ordering::Release);
                    }
                    NVRAM_DELETE_OPS.fetch_add(1, Ordering::Relaxed);
                    if removed.is_some() {
                        dirty = true;
                    }
                }
                _ => {
                    if norm_ctrl.is_empty() || norm_ctrl.len() > NVRAM_MAX_KEY_LEN {
                        return Err(KernReturn::IoBadArgument);
                    }
                    if norm_ctrl.starts_with(NVRAM_KERNEL_ONLY_PREFIX) {
                        NVRAM_PERM_DENIALS.fetch_add(1, Ordering::Relaxed);
                        return Err(KernReturn::IoNotPrivileged);
                    }
                    let clean_val = sanitize_nvram_value(&norm_ctrl, val)?;
                    if !st.vars.contains_key(&norm_ctrl) && st.vars.len() >= NVRAM_MAX_VARIABLES {
                        return Err(KernReturn::NoSpace);
                    }
                    if norm_ctrl == CSR_NVRAM_ACTIVE_CONFIG_KEY {
                        sync_csr_mirror_on_write(&clean_val);
                    }
                    st.vars.insert(&norm_ctrl, clean_val);
                    NVRAM_WRITE_OPS.fetch_add(1, Ordering::Relaxed);
                    dirty = true;
                }
            }
        }

        if dirty || force_sync {
            let (disk_blk, crc) = encode_rxnv_disk_block(&st.vars);
            NVRAM_LAST_CRC32.store(crc as u64, Ordering::Relaxed);
            if let Some(hook) = st.persist_hook {
                flush_payload = Some((hook, disk_blk, crc));
            }
        }
        Ok(())
    })?;

    if let Some((hook, disk_blk, _crc)) = flush_payload {
        if !hook(&disk_blk) {
            return Err(KernReturn::Failure);
        }
        NVRAM_PERSIST_FLUSHES.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

/// Publishes a hardware-discovered or kernel-synced NVRAM data property into `IODTNVRAM` (`/options`).
pub fn set_kernel_nvram_data(key: &str, data: &[u8]) {
    let norm = normalize_nvram_key(key);
    with_nvram_state(|st| {
        if st.vars.len() < NVRAM_MAX_VARIABLES || st.vars.contains_key(&norm) {
            let os_val = OsValue::Data(data.to_vec());
            if norm == CSR_NVRAM_ACTIVE_CONFIG_KEY {
                sync_csr_mirror_on_write(&os_val);
            }
            st.vars.insert(&norm, os_val);
            let (_, crc) = encode_rxnv_image(&st.vars);
            NVRAM_LAST_CRC32.store(crc as u64, Ordering::Relaxed);
        }
    });
}

/// Reads raw byte payload of an NVRAM variable from `IODTNVRAM` (`/options`), normalizing `<GUID>:<name>`.
pub fn get_kernel_nvram_data(key: &str) -> Option<Vec<u8>> {
    let norm = normalize_nvram_key(key);
    with_nvram_state(|st| match st.vars.get(&norm) {
        Some(OsValue::Data(d)) => Some(d.clone()),
        Some(OsValue::Str(s)) | Some(OsValue::Symbol(s)) => Some(s.as_bytes().to_vec()),
        Some(OsValue::Bool(b)) => Some(alloc::vec![u8::from(*b)]),
        Some(OsValue::Number { value, bit_width }) => match *bit_width {
            8 => Some(alloc::vec![*value as u8]),
            16 => Some((*value as u16).to_le_bytes().to_vec()),
            32 => Some((*value as u32).to_le_bytes().to_vec()),
            _ => Some(value.to_le_bytes().to_vec()),
        },
        _ => None,
    })
}

/// Reads a little-endian 32-bit unsigned integer NVRAM variable (`csr-active-config`, `FirmwareFeatures`, etc.).
pub fn get_kernel_nvram_u32_le(key: &str) -> Option<u32> {
    let norm = normalize_nvram_key(key);
    with_nvram_state(|st| st.vars.get(&norm).and_then(decode_osvalue_u32_le))
}

/// Reads a string/data NVRAM variable (`boot-args`, `efi-boot-device`, etc.) from `IODTNVRAM` (`/options`).
pub fn get_kernel_nvram_string(key: &str) -> Option<String> {
    let norm = normalize_nvram_key(key);
    with_nvram_state(|st| match st.vars.get(&norm) {
        Some(OsValue::Str(s)) | Some(OsValue::Symbol(s)) => Some(s.clone()),
        Some(OsValue::Data(d)) => {
            let trimmed = d.split(|&b| b == 0).next().unwrap_or(d);
            core::str::from_utf8(trimmed).ok().map(String::from)
        }
        _ => None,
    })
}

/// Registers (or clears) the persistent cold-disk NVRAM flush hook (`8192`-byte `RXNV` image).
pub fn register_nvram_persist_hook(hook: Option<NvramPersistHookFn>) {
    with_nvram_state(|st| {
        st.persist_hook = hook;
    });
}

/// Merges a cold-disk persisted `RXNV` image (if valid) into the live `IODTNVRAM` variable store,
/// backfilling EFI `BootOrder` and `Boot0080` if missing.
pub fn import_persisted_nvram_image(raw: &[u8]) -> Result<usize, &'static str> {
    let decoded = decode_rxnv_image(raw)?;
    let count = decoded.len();
    with_nvram_state(|st| {
        for (k, v) in decoded.into_entries() {
            let norm = normalize_nvram_key(&k);
            if st.vars.len() < NVRAM_MAX_VARIABLES || st.vars.contains_key(&norm) {
                if norm == CSR_NVRAM_ACTIVE_CONFIG_KEY {
                    sync_csr_mirror_on_write(&v);
                }
                st.vars.insert(&norm, v);
            }
        }
        backfill_missing_efi_boot_order_vars(&mut st.vars);
        let (_, crc) = encode_rxnv_image(&st.vars);
        NVRAM_LAST_CRC32.store(crc as u64, Ordering::Relaxed);
    });
    if count > 0 {
        NVRAM_DISK_IMPORTED.fetch_add(count as u64, Ordering::Relaxed);
    }
    Ok(count)
}

/// Formats `sysctl kern.nvram_summary` (`[1, 142]`).
pub fn nvram_telemetry_summary() -> String {
    let var_cnt = with_nvram_state(|st| st.vars.len());
    format!(
        "vars={} uefi_imported={} disk_imported={} reads={} writes={} deletes={} syncs={} denials={} flushes={} crc32=0x{:08x}",
        var_cnt,
        NVRAM_UEFI_IMPORTED.load(Ordering::Relaxed),
        NVRAM_DISK_IMPORTED.load(Ordering::Relaxed),
        NVRAM_READ_OPS.load(Ordering::Relaxed),
        NVRAM_WRITE_OPS.load(Ordering::Relaxed),
        NVRAM_DELETE_OPS.load(Ordering::Relaxed),
        NVRAM_SYNC_OPS.load(Ordering::Relaxed),
        NVRAM_PERM_DENIALS.load(Ordering::Relaxed),
        NVRAM_PERSIST_FLUSHES.load(Ordering::Relaxed),
        NVRAM_LAST_CRC32.load(Ordering::Relaxed) as u32,
    )
}
