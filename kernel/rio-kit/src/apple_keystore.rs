#![forbid(unsafe_code)]

//! Apple `AppleKeyStore` (`IOService:/IOResources/AppleKeyStore`) & `AppleKeyStoreUserClient`
//! servicing `MobileKeyBag` (`MKBDeviceGetGracePeriod` / `aks_get_configuration` selector `31` &
//! `aks_set_configuration` selector `30`), required by macOS 26 `LockScreen.appex` and keybag clients.

use alloc::sync::Arc;

use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::{
    CountSpec, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec, TaskCredentials,
    UserClient,
};

pub const APPLE_KEY_STORE_CLASS_NAME: &str = "AppleKeyStore";
pub const APPLE_KEY_STORE_USER_CLIENT_CLASS_NAME: &str = "AppleKeyStoreUserClient";
pub const APPLE_KEY_STORE_BUNDLE_ID: &str = "com.apple.driver.AppleKeyStore";

/// `kAKSSelectorOpen` (`0`), `kAKSSelectorSetConfiguration` (`0x1e` = `30`), &
/// `kAKSSelectorGetConfiguration` (`0x1f` = `31`).
pub const AKS_SELECTOR_OPEN: u32 = 0;
pub const AKS_SELECTOR_SET_CONFIGURATION: u32 = 30;
pub const AKS_SELECTOR_GET_CONFIGURATION: u32 = 31;

/// Exact Apple DER-encoded configuration set returned by `AppleKeyStore` selector `31`
/// (`aks_get_configuration(-3)`):
/// `{ "cf": 1, "cpg": 0, "epp": 604800, "etp": 172800, "gp": 0, "guuid": <16B>, "uuuid": <16B> }`
/// so `MKBDeviceGetGracePeriod(NULL)` decodes `{ GracePeriod = 0; }`.
pub const AKS_DEFAULT_CONFIG_DER: [u8; 108] = [
    0x31, 0x6a, 0x30, 0x07, 0x0c, 0x02, 0x63, 0x66, 0x02, 0x01, 0x01, 0x30, 0x08, 0x0c, 0x03, 0x63,
    0x70, 0x67, 0x02, 0x01, 0x00, 0x30, 0x0a, 0x0c, 0x03, 0x65, 0x70, 0x70, 0x02, 0x03, 0x09, 0x3a,
    0x80, 0x30, 0x0a, 0x0c, 0x03, 0x65, 0x74, 0x70, 0x02, 0x03, 0x02, 0xa3, 0x00, 0x30, 0x07, 0x0c,
    0x02, 0x67, 0x70, 0x02, 0x01, 0x00, 0x30, 0x19, 0x0c, 0x05, 0x67, 0x75, 0x75, 0x69, 0x64, 0x04,
    0x10, 0x14, 0x5e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x30, 0x19, 0x0c, 0x05, 0x75, 0x75, 0x75, 0x69, 0x64, 0x04, 0x10, 0x7c, 0x08, 0x19, 0x2a,
    0x4a, 0xee, 0x41, 0xa4, 0x82, 0x01, 0xd1, 0x18, 0x40, 0x6b, 0xb4, 0x99,
];

static APPLE_KEY_STORE_METHODS: [MethodSpec; 3] = [
    MethodSpec {
        selector: AKS_SELECTOR_OPEN,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: AKS_SELECTOR_SET_CONFIGURATION,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: AKS_SELECTOR_GET_CONFIGURATION,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(0),
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
];

#[derive(Default)]
pub struct AppleKeyStoreService;

impl AppleKeyStoreService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl ServiceInstance for AppleKeyStoreService {
    fn class_name(&self) -> &'static str {
        APPLE_KEY_STORE_CLASS_NAME
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOService", "IORegistryEntry", "OSObject"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(APPLE_KEY_STORE_CLASS_NAME));
        out.insert(
            "IOUserClientClass",
            OsValue::string(APPLE_KEY_STORE_USER_CLIENT_CLASS_NAME),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(AppleKeyStoreUserClient))
    }
}

pub struct AppleKeyStoreUserClient;

impl UserClient for AppleKeyStoreUserClient {
    fn client_class_name(&self) -> &'static str {
        APPLE_KEY_STORE_USER_CLIENT_CLASS_NAME
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &APPLE_KEY_STORE_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            AKS_SELECTOR_OPEN | AKS_SELECTOR_SET_CONFIGURATION => Ok(()),
            AKS_SELECTOR_GET_CONFIGURATION => {
                args.struct_out.clear();
                args.struct_out.extend_from_slice(&AKS_DEFAULT_CONFIG_DER);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Publishes `AppleKeyStore` under `/IOResources` (`IOService:/IOResources/AppleKeyStore`).
pub fn publish_apple_key_store_under_io_resources(
    io_resources_entry: &Arc<RegistryEntry>,
) -> Arc<RegistryEntry> {
    if let Some(existing) = io_resources_entry
        .children()
        .into_iter()
        .find(|c| c.class_name() == APPLE_KEY_STORE_CLASS_NAME)
    {
        return existing;
    }
    io_resources_entry.publish_named_child(
        APPLE_KEY_STORE_CLASS_NAME,
        APPLE_KEY_STORE_BUNDLE_ID,
        AppleKeyStoreService::new() as Arc<dyn ServiceInstance>,
    )
}
