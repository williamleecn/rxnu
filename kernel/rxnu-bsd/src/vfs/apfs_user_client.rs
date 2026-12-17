#![forbid(unsafe_code)]

//! Phase LIV (`M266`, `v53.0.0`) — `AppleAPFSContainer` `ServiceInstance` & `AppleAPFSUserClient`
//! (`APFS.framework` `2811.160.7` / `DiskManagement.framework` `DMAPFS` / `storagekitd`
//! `SKAPFSContainerDisk` & `SKAPFSDisk` external method selectors `0x04..=0x47`).

use crate::vfs::disk_consts::{APFS_CONTAINER_BLOCK_SIZE, SUPERS_IOSTORAGE};
use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use rio_kit::{
    CountSpec, MethodArgs, MethodSpec, ServiceInstance, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{encode_base64, OsValue, PropMap};

pub const APFS_UC_SEL_CONTAINER_RESIZE_PROGRESS: u32 = 0x04;
pub const APFS_UC_SEL_CONTAINER_GET_SPACE_INFO: u32 = 0x06;
pub const APFS_UC_SEL_VOLUME_GET_SPACE_INFO: u32 = 0x07;
pub const APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER: u32 = 0x08;
pub const APFS_UC_SEL_VOLUME_ROLE: u32 = 0x09;
pub const APFS_UC_SEL_CONTAINER_EFI_GET_VERSION: u32 = 0x0C;
pub const APFS_UC_SEL_VOLUME_QUERY_CRYPTO_PROGRESS: u32 = 0x12;
pub const APFS_UC_SEL_VOLUME_GET_VEK_STATE: u32 = 0x13;
pub const APFS_UC_SEL_CONTAINER_GET_DEFRAG: u32 = 0x17;
pub const APFS_UC_SEL_VOLUME_GET_DEFRAG: u32 = 0x19;
pub const APFS_UC_SEL_CONTAINER_GET_MINIMAL_SIZE: u32 = 0x22;
pub const APFS_UC_SEL_VOLGROUP_GET_VOLUMES: u32 = 0x2C;
pub const APFS_UC_SEL_VOLGROUP_GET_FIRMLINKS: u32 = 0x2D;
pub const APFS_UC_SEL_VOLUME_LIST_UNLOCK_RECORD_UUIDS: u32 = 0x37;
pub const APFS_UC_SEL_VOLUME_GET_SIDP_STATE: u32 = 0x38;
pub const APFS_UC_SEL_EXTENDED_SPACE_INFO_VOLUME: u32 = 0x41;
pub const APFS_UC_SEL_VOLUME_NEEDS_CRYPTO_MIGRATION: u32 = 0x44;
pub const APFS_UC_SEL_VOLUME_GET_PURGEABLE_SPACE: u32 = 0x47;

pub const APFS_SPACE_INFO_STRUCT_BYTES: usize = 0x978;
pub const APFS_VOL_SPACE_INFO_STRUCT_BYTES: usize = 0x10;
pub const APFS_CRYPTO_PROGRESS_STRUCT_BYTES: usize = 0x20;
pub const APFS_FIRMLINKS_STRUCT_BYTES: usize = 0x408;
pub const APFS_ROLE_VALUE_SYSTEM: u16 = 0x0001;
pub const APFS_ROLE_VALUE_DATA: u16 = 0x0040;

const fn apfs_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    }
}

static APPLE_APFS_USER_CLIENT_METHODS: &[MethodSpec] = &[
    apfs_method(APFS_UC_SEL_CONTAINER_RESIZE_PROGRESS),
    apfs_method(APFS_UC_SEL_CONTAINER_GET_SPACE_INFO),
    apfs_method(APFS_UC_SEL_VOLUME_GET_SPACE_INFO),
    apfs_method(APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER),
    apfs_method(APFS_UC_SEL_VOLUME_ROLE),
    apfs_method(APFS_UC_SEL_CONTAINER_EFI_GET_VERSION),
    apfs_method(APFS_UC_SEL_VOLUME_QUERY_CRYPTO_PROGRESS),
    apfs_method(APFS_UC_SEL_VOLUME_GET_VEK_STATE),
    apfs_method(APFS_UC_SEL_CONTAINER_GET_DEFRAG),
    apfs_method(APFS_UC_SEL_VOLUME_GET_DEFRAG),
    apfs_method(APFS_UC_SEL_CONTAINER_GET_MINIMAL_SIZE),
    apfs_method(APFS_UC_SEL_VOLGROUP_GET_VOLUMES),
    apfs_method(APFS_UC_SEL_VOLGROUP_GET_FIRMLINKS),
    apfs_method(APFS_UC_SEL_VOLUME_LIST_UNLOCK_RECORD_UUIDS),
    apfs_method(APFS_UC_SEL_VOLUME_GET_SIDP_STATE),
    apfs_method(APFS_UC_SEL_EXTENDED_SPACE_INFO_VOLUME),
    apfs_method(APFS_UC_SEL_VOLUME_NEEDS_CRYPTO_MIGRATION),
    apfs_method(APFS_UC_SEL_VOLUME_GET_PURGEABLE_SPACE),
];

fn encode_xml_body(v: &OsValue, out: &mut String) {
    match v {
        OsValue::Bool(true) => out.push_str("<true/>"),
        OsValue::Bool(false) => out.push_str("<false/>"),
        OsValue::Number { value, .. } => out.push_str(&format!("<integer>{value}</integer>")),
        OsValue::Str(s) | OsValue::Symbol(s) => out.push_str(&format!("<string>{s}</string>")),
        OsValue::Data(b) => {
            out.push_str("<data>");
            out.push_str(&encode_base64(b));
            out.push_str("</data>");
        }
        OsValue::Array(items) | OsValue::Set(items) => {
            out.push_str("<array>");
            for it in items {
                encode_xml_body(it, out);
            }
            out.push_str("</array>");
        }
        OsValue::Dict(map) => {
            out.push_str("<dict>");
            for (k, val) in map {
                out.push_str(&format!("<key>{k}</key>"));
                encode_xml_body(val, out);
            }
            out.push_str("</dict>");
        }
    }
}

/// `AppleAPFSContainer` IOKit service providing `IOServiceOpen` (`AppleAPFSUserClient`).
pub struct AppleApfsContainerService {
    container_bsd: &'static str,
    volume_bsd: &'static str,
    volume_uuid: &'static str,
    role_value: u16,
    total_bytes: u64,
    used_bytes: u64,
}

impl AppleApfsContainerService {
    pub fn new_boot_system(
        total_bytes: u64,
        container_bsd: &'static str,
        volume_bsd: &'static str,
        volume_uuid: &'static str,
    ) -> Arc<Self> {
        let bs = APFS_CONTAINER_BLOCK_SIZE as u64;
        let total_blocks = total_bytes / bs;
        let used_blocks = ((total_blocks * 17) / 20).max(1.min(total_blocks));
        let used_bytes = (used_blocks * bs).min(total_bytes);
        Arc::new(Self {
            container_bsd,
            volume_bsd,
            volume_uuid,
            role_value: APFS_ROLE_VALUE_SYSTEM,
            total_bytes,
            used_bytes,
        })
    }

    pub fn new_data_volume(
        total_bytes: u64,
        container_bsd: &'static str,
        volume_bsd: &'static str,
        volume_uuid: &'static str,
    ) -> Arc<Self> {
        let bs = APFS_CONTAINER_BLOCK_SIZE as u64;
        let total_blocks = total_bytes / bs;
        let used_blocks = (total_blocks / 16).max(64).min(total_blocks / 2).max(1.min(total_blocks));
        let used_bytes = (used_blocks * bs).min(total_bytes);
        Arc::new(Self {
            container_bsd,
            volume_bsd,
            volume_uuid,
            role_value: APFS_ROLE_VALUE_DATA,
            total_bytes,
            used_bytes,
        })
    }
}

impl ServiceInstance for AppleApfsContainerService {
    fn class_name(&self) -> &'static str { "AppleAPFSContainer" }
    fn superclasses(&self) -> &'static [&'static str] { SUPERS_IOSTORAGE }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(AppleApfsUserClient {
            container_bsd: self.container_bsd,
            volume_bsd: self.volume_bsd,
            volume_uuid: self.volume_uuid,
            role_value: self.role_value,
            total_bytes: self.total_bytes,
            used_bytes: self.used_bytes,
        }))
    }
}

/// Active `io_connect_t` `AppleAPFSUserClient` serving `APFS.framework` (`2811.160.7`),
/// `DiskManagement.framework` (`DMAPFS`), and `/usr/libexec/storagekitd`.
pub struct AppleApfsUserClient {
    container_bsd: &'static str,
    volume_bsd: &'static str,
    volume_uuid: &'static str,
    role_value: u16,
    total_bytes: u64,
    used_bytes: u64,
}

impl AppleApfsUserClient {
    #[inline]
    pub fn free_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.used_bytes)
    }

    fn parse_vol_fs_index(args: &MethodArgs<'_>) -> Result<u32, KernReturn> {
        let idx = if args.struct_in.len() >= 4 {
            u32::from_le_bytes([args.struct_in[0], args.struct_in[1], args.struct_in[2], args.struct_in[3]])
        } else if !args.scalars_in.is_empty() {
            args.scalars_in[0] as u32
        } else {
            return Err(KernReturn::IoBadArgument);
        };
        if idx != 0 { return Err(KernReturn::IoNotFound); }
        Ok(idx)
    }

    fn validate_optional_vol_fs_index(args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.struct_in.len() >= 4 || !args.scalars_in.is_empty() {
            let _ = Self::parse_vol_fs_index(args)?;
        }
        Ok(())
    }

    fn encode_iocf_xml_nul(val: &OsValue) -> Vec<u8> {
        let mut s = String::from("<plist version=\"1.0\">");
        encode_xml_body(val, &mut s);
        s.push_str("</plist>");
        let mut bytes = s.into_bytes();
        bytes.push(0);
        bytes
    }

    fn build_volume_space_dict(&self) -> PropMap {
        let mut vol = PropMap::new();
        vol.insert("fs_used", OsValue::u64(self.used_bytes));
        vol.insert("fs_reserve", OsValue::u64(0));
        vol.insert("fs_quota", OsValue::u64(0));
        vol.insert("size", OsValue::u64(self.total_bytes));
        vol.insert("used", OsValue::u64(self.used_bytes));
        vol.insert("free", OsValue::u64(self.free_bytes()));
        vol.insert("reserve", OsValue::u64(0));
        vol.insert("quota", OsValue::u64(0));
        vol.insert("UUID", OsValue::string(self.volume_uuid));
        vol
    }

    /// Every top-level value MUST be an `NSDictionary` keyed by BSD disk identifier so `storagekitd`'s
    /// `-[SKDaemonManager _addToExtendedDiskInfoCacheWithDictionary:]` never encounters an `NSNumber`.
    fn build_container_extended_space_xml(&self) -> Vec<u8> {
        let mut cont = PropMap::new();
        cont.insert("size", OsValue::u64(self.total_bytes));
        cont.insert("used", OsValue::u64(self.used_bytes));
        cont.insert("free", OsValue::u64(self.free_bytes()));
        cont.insert("reserve", OsValue::u64(0));
        cont.insert("Max volume count", OsValue::u64(100));
        cont.insert("Number of volumes", OsValue::u64(1));
        let mut top = PropMap::new();
        top.insert(self.container_bsd, cont.into_os_value());
        top.insert(self.volume_bsd, self.build_volume_space_dict().into_os_value());
        Self::encode_iocf_xml_nul(&top.into_os_value())
    }

    fn build_volume_extended_space_xml(&self) -> Vec<u8> {
        let mut top = PropMap::new();
        top.insert(self.volume_bsd, self.build_volume_space_dict().into_os_value());
        Self::encode_iocf_xml_nul(&top.into_os_value())
    }
}

impl UserClient for AppleApfsUserClient {
    fn client_class_name(&self) -> &'static str { "AppleAPFSUserClient" }
    fn method_table(&self) -> &'static [MethodSpec] { APPLE_APFS_USER_CLIENT_METHODS }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            APFS_UC_SEL_CONTAINER_GET_SPACE_INFO => {
                let block_size = APFS_CONTAINER_BLOCK_SIZE as u64;
                let total_blocks = self.total_bytes / block_size;
                let free_blocks = self.free_bytes() / block_size;
                let mut out = vec![0u8; APFS_SPACE_INFO_STRUCT_BYTES];
                out[0x08..0x10].copy_from_slice(&block_size.to_le_bytes());
                out[0x20..0x28].copy_from_slice(&free_blocks.to_le_bytes());
                out[0x28..0x30].copy_from_slice(&total_blocks.to_le_bytes());
                *args.struct_out = out;
                Ok(())
            }
            APFS_UC_SEL_VOLUME_GET_SPACE_INFO => {
                let _ = Self::parse_vol_fs_index(args)?;
                let mut out = Vec::with_capacity(APFS_VOL_SPACE_INFO_STRUCT_BYTES);
                out.extend_from_slice(&self.used_bytes.to_le_bytes());
                out.extend_from_slice(&self.free_bytes().to_le_bytes());
                *args.struct_out = out;
                Ok(())
            }
            APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER => {
                *args.struct_out = self.build_container_extended_space_xml();
                Ok(())
            }
            APFS_UC_SEL_EXTENDED_SPACE_INFO_VOLUME => {
                let _ = Self::parse_vol_fs_index(args)?;
                *args.struct_out = self.build_volume_extended_space_xml();
                Ok(())
            }
            APFS_UC_SEL_VOLUME_ROLE => {
                let _ = Self::parse_vol_fs_index(args)?;
                *args.struct_out = self.role_value.to_le_bytes().to_vec();
                Ok(())
            }
            APFS_UC_SEL_CONTAINER_GET_MINIMAL_SIZE => {
                *args.struct_out = self.used_bytes.to_le_bytes().to_vec();
                Ok(())
            }
            APFS_UC_SEL_VOLGROUP_GET_VOLUMES => {
                *args.struct_out = Self::encode_iocf_xml_nul(&OsValue::Array(Vec::new()));
                Ok(())
            }
            APFS_UC_SEL_VOLGROUP_GET_FIRMLINKS => {
                *args.struct_out = vec![0u8; APFS_FIRMLINKS_STRUCT_BYTES];
                Ok(())
            }
            APFS_UC_SEL_VOLUME_QUERY_CRYPTO_PROGRESS => {
                Self::validate_optional_vol_fs_index(args)?;
                *args.struct_out = vec![0u8; APFS_CRYPTO_PROGRESS_STRUCT_BYTES];
                Ok(())
            }
            APFS_UC_SEL_CONTAINER_RESIZE_PROGRESS | APFS_UC_SEL_CONTAINER_GET_DEFRAG => {
                *args.struct_out = 0u32.to_le_bytes().to_vec();
                Ok(())
            }
            APFS_UC_SEL_VOLUME_GET_DEFRAG => {
                Self::validate_optional_vol_fs_index(args)?;
                *args.struct_out = 0u32.to_le_bytes().to_vec();
                Ok(())
            }
            APFS_UC_SEL_VOLUME_GET_VEK_STATE => {
                Self::validate_optional_vol_fs_index(args)?;
                *args.struct_out = vec![0u8; 2];
                Ok(())
            }
            APFS_UC_SEL_CONTAINER_EFI_GET_VERSION => {
                *args.struct_out = 0u64.to_le_bytes().to_vec();
                Ok(())
            }
            APFS_UC_SEL_VOLUME_LIST_UNLOCK_RECORD_UUIDS | APFS_UC_SEL_VOLUME_GET_PURGEABLE_SPACE => {
                Self::validate_optional_vol_fs_index(args)?;
                *args.struct_out = 0u64.to_le_bytes().to_vec();
                Ok(())
            }
            APFS_UC_SEL_VOLUME_GET_SIDP_STATE | APFS_UC_SEL_VOLUME_NEEDS_CRYPTO_MIGRATION => {
                Self::validate_optional_vol_fs_index(args)?;
                *args.struct_out = vec![0u8];
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}
