//! `RXNV` IEEE CRC-32 Image Codec, EFI `<GUID>:<Name>` Normalizer, & `IODTNVRAM` IOKit Service.

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rio_kit::{
    prune_seeded_devicetree_options, IoRegistry, MethodArgs, MethodSpec, RegistryEntry,
    ServiceInstance, TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use super::{
    apply_nvram_set_properties, backfill_missing_efi_boot_order_vars, default_platform_nvram_vars,
    sync_csr_mirror_from_map, with_nvram_state, with_nvram_state_read, NVRAM_LAST_CRC32,
    NVRAM_READ_OPS, NVRAM_UEFI_IMPORTED,
};
use crate::nvram_consts::*;

pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn is_valid_guid_ascii(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        let expect_dash = matches!(idx, 8 | 13 | 18 | 23);
        if expect_dash {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Normalizes an NVRAM variable key according to XNU `IODTNVRAM::getNVRAMPropertyTypeAndGUID`:
/// - Strips `7C436110-AB2A-4BBB-A880-FE41995C9F82:` (case-insensitive) to unprefixed `<name>`.
/// - Uppercases any other valid 36-char `<GUID>:<name>` prefix.
pub fn normalize_nvram_key(raw: &str) -> String {
    if let Some((prefix, rest)) = raw.split_once(':') {
        if is_valid_guid_ascii(prefix) {
            if prefix.eq_ignore_ascii_case(APPLE_NVRAM_COMMON_GUID) {
                return rest.to_string();
            }
            let mut up = String::with_capacity(raw.len());
            for ch in prefix.chars() {
                up.push(ch.to_ascii_uppercase());
            }
            up.push(':');
            up.push_str(rest);
            return up;
        }
    }
    raw.to_string()
}

/// Encodes `PropMap` into an IEEE CRC-32 authenticated `RXNV` binary image (`<= RXNV_DISK_BYTES`).
pub fn encode_rxnv_image(vars: &PropMap) -> (Vec<u8>, u32) {
    let mut buf = alloc::vec![0u8; RXNV_HEADER_SIZE];
    let mut count = 0u32;

    for (k, v) in vars.entries().iter() {
        let kb = k.as_bytes();
        if kb.is_empty() || kb.len() > NVRAM_MAX_KEY_LEN {
            continue;
        }
        let (vtype, vb): (u8, Vec<u8>) = match v {
            OsValue::Data(d) => (RXNV_TYPE_DATA, d.clone()),
            OsValue::Str(s) | OsValue::Symbol(s) => (RXNV_TYPE_STRING, s.as_bytes().to_vec()),
            OsValue::Bool(b) => (RXNV_TYPE_BOOL, alloc::vec![u8::from(*b)]),
            OsValue::Number { value, .. } => (RXNV_TYPE_NUM64, value.to_le_bytes().to_vec()),
            _ => continue,
        };
        if vb.len() > NVRAM_MAX_VALUE_LEN {
            continue;
        }
        let rec_len = 8 + kb.len() + vb.len();
        if buf.len() + rec_len > RXNV_DISK_BYTES {
            break;
        }
        buf.push(vtype);
        buf.push(0);
        buf.extend_from_slice(&(kb.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(vb.len() as u32).to_le_bytes());
        buf.extend_from_slice(kb);
        buf.extend_from_slice(&vb);
        count += 1;
    }

    let payload_len = (buf.len() - RXNV_HEADER_SIZE) as u32;
    let crc = crc32_ieee(&buf[RXNV_HEADER_SIZE..]);
    buf[0..4].copy_from_slice(&RXNV_MAGIC);
    buf[4..8].copy_from_slice(&RXNV_VERSION.to_le_bytes());
    buf[8..12].copy_from_slice(&count.to_le_bytes());
    buf[12..16].copy_from_slice(&payload_len.to_le_bytes());
    buf[16..20].copy_from_slice(&crc.to_le_bytes());
    (buf, crc)
}

/// Encodes an `8192`-byte (`16`-sector) padded `RXNV` disk block ready for `VirtIO-Blk` LBA `32704`.
pub fn encode_rxnv_disk_block(vars: &PropMap) -> (Vec<u8>, u32) {
    let (mut img, crc) = encode_rxnv_image(vars);
    if img.len() < RXNV_DISK_BYTES {
        img.resize(RXNV_DISK_BYTES, 0);
    }
    (img, crc)
}

/// Verifies `RXNV` magic, version, bounds, and IEEE CRC-32, decoding all NVRAM variable records.
pub fn decode_rxnv_image(raw: &[u8]) -> Result<PropMap, &'static str> {
    if raw.len() < RXNV_HEADER_SIZE {
        return Err("rxnv_too_short");
    }
    if raw[0..4] != RXNV_MAGIC {
        return Err("rxnv_bad_magic");
    }
    let ver = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if ver != RXNV_VERSION {
        return Err("rxnv_bad_version");
    }
    let count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    let payload_len = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as usize;
    let expected_crc = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let end = RXNV_HEADER_SIZE
        .checked_add(payload_len)
        .ok_or("rxnv_len_overflow")?;
    if end > raw.len() || end > RXNV_DISK_BYTES {
        return Err("rxnv_payload_oob");
    }
    let actual_crc = crc32_ieee(&raw[RXNV_HEADER_SIZE..end]);
    if actual_crc != expected_crc {
        return Err("rxnv_crc_mismatch");
    }

    let mut map = PropMap::new();
    let mut pos = RXNV_HEADER_SIZE;
    let mut parsed = 0usize;
    while pos < end && parsed < count {
        if pos + 8 > end {
            return Err("rxnv_record_hdr_oob");
        }
        let vtype = raw[pos];
        let klen = u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        let vlen =
            u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        if klen == 0
            || klen > NVRAM_MAX_KEY_LEN
            || vlen > NVRAM_MAX_VALUE_LEN
            || pos + klen + vlen > end
        {
            return Err("rxnv_record_body_oob");
        }
        let key_str = core::str::from_utf8(&raw[pos..pos + klen]).map_err(|_| "rxnv_key_utf8")?;
        pos += klen;
        let vslice = &raw[pos..pos + vlen];
        pos += vlen;

        let norm_key = normalize_nvram_key(key_str);
        let os_val = match vtype {
            RXNV_TYPE_DATA => OsValue::Data(vslice.to_vec()),
            RXNV_TYPE_STRING => {
                let s = String::from_utf8_lossy(vslice).into_owned();
                OsValue::Str(s)
            }
            RXNV_TYPE_BOOL => OsValue::Bool(vslice.first().copied().unwrap_or(0) != 0),
            RXNV_TYPE_NUM64 if vslice.len() == 8 => {
                let n = u64::from_le_bytes(vslice.try_into().unwrap_or([0u8; 8]));
                OsValue::u64(n)
            }
            _ => OsValue::Data(vslice.to_vec()),
        };
        if map.len() < NVRAM_MAX_VARIABLES {
            map.insert(&norm_key, os_val);
        }
        parsed += 1;
    }
    Ok(map)
}

pub struct IoDtNvramUserClient {
    entry: Weak<RegistryEntry>,
}

impl UserClient for IoDtNvramUserClient {
    fn client_class_name(&self) -> &'static str {
        "IONVRAMUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.entry.upgrade()
    }
    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Err(KernReturn::IoUnsupported)
    }
    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        apply_nvram_set_properties(creds, props)
    }
}

pub struct IoDtNvramService {
    self_entry: IrqRwLock<Weak<RegistryEntry>>,
}

impl IoDtNvramService {
    pub fn new(boot_rxnv_opt: Option<&[u8]>) -> Arc<Self> {
        let mut seed = default_platform_nvram_vars();
        let mut imported = 0u64;
        if let Some(raw) = boot_rxnv_opt {
            if let Ok(decoded) = decode_rxnv_image(raw) {
                for (k, v) in decoded.into_entries() {
                    let norm = normalize_nvram_key(&k);
                    seed.insert(&norm, v);
                    imported += 1;
                }
            }
        }
        backfill_missing_efi_boot_order_vars(&mut seed);
        sync_csr_mirror_from_map(&seed);
        let (_, crc) = encode_rxnv_image(&seed);
        NVRAM_LAST_CRC32.store(crc as u64, Ordering::Relaxed);
        if imported > 0 {
            NVRAM_UEFI_IMPORTED.fetch_add(imported, Ordering::Relaxed);
        }
        with_nvram_state(|st| {
            st.vars = seed;
        });
        Arc::new(Self {
            self_entry: IrqRwLock::new(Weak::new()),
        })
    }
}

impl ServiceInstance for IoDtNvramService {
    fn class_name(&self) -> &'static str {
        "IODTNVRAM"
    }

    fn override_serialized_properties(&self) -> Option<PropMap> {
        NVRAM_READ_OPS.fetch_add(1, Ordering::Relaxed);
        Some(with_nvram_state_read(|st| st.vars.clone()))
    }

    fn get_single_property(&self, key: &str) -> Option<OsValue> {
        NVRAM_READ_OPS.fetch_add(1, Ordering::Relaxed);
        let norm = normalize_nvram_key(key);
        with_nvram_state_read(|st| st.vars.get(&norm).cloned())
    }

    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        apply_nvram_set_properties(creds, props)
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(IoDtNvramUserClient {
            entry: self.self_entry.read().clone(),
        }))
    }
}

/// Registers the `IODTNVRAM` service node as `/options` (`IODeviceTree:/options`) under `registry.root()`.
pub fn register_iodtnvram_service(
    registry: &Arc<IoRegistry>,
    boot_rxnv_opt: Option<&[u8]>,
) -> Arc<RegistryEntry> {
    prune_seeded_devicetree_options(registry.root());
    let svc = IoDtNvramService::new(boot_rxnv_opt);
    let node = RegistryEntry::with_service(
        "options",
        "com.apple.driver.AppleEFINVRAM",
        Arc::clone(&svc) as Arc<dyn ServiceInstance>,
    );
    *svc.self_entry.write() = Arc::downgrade(&node);
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    node
}
