#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — NVRAM write/persist helpers.

use super::*;

pub(crate) fn apply_nvram_set_properties(creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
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
    with_nvram_state_read(|st| match st.vars.get(&norm) {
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
    with_nvram_state_read(|st| st.vars.get(&norm).and_then(decode_osvalue_u32_le))
}

/// Reads a string/data NVRAM variable (`boot-args`, `efi-boot-device`, etc.) from `IODTNVRAM` (`/options`).
pub fn get_kernel_nvram_string(key: &str) -> Option<String> {
    let norm = normalize_nvram_key(key);
    with_nvram_state_read(|st| match st.vars.get(&norm) {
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
    let var_cnt = with_nvram_state_read(|st| st.vars.len());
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
