#![forbid(unsafe_code)]

//! `IoRegistry` root graph and `/IOResources` + `IOPMrootDomain` singleton wiring for `rio-kit`.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rxnu_hal::sync::IrqSpinLock;
use rxnu_osserialize::{OsValue, PropMap};

use super::{
    iopm_root_domain, matching, IoPlatformExpertService, IoPmRootDomainService,
    IoResourcesService, RegistryEntry, RegistryIterator, ServiceInstance,
};

pub struct IoRegistry {
    root: Arc<RegistryEntry>,
    resources: Arc<IrqSpinLock<BTreeSet<String>>>,
    io_resources_svc: Arc<IoResourcesService>,
    io_resources_entry: Arc<RegistryEntry>,
    platform_expert_entry: Arc<RegistryEntry>,
    pm_root_domain_svc: Arc<IoPmRootDomainService>,
    pm_root_domain_entry: Arc<RegistryEntry>,
}

impl IoRegistry {
    fn build_inner() -> Self {
        let mut root_props = PropMap::new();
        root_props.insert(
            "IOPlatformSerialNumber",
            OsValue::string(iopm_root_domain::DEFAULT_PLATFORM_SERIAL),
        );
        root_props.insert(
            "serial-number",
            OsValue::Data(iopm_root_domain::default_platform_serial_data()),
        );
        root_props.insert(
            "IOPlatformUUID",
            OsValue::string(iopm_root_domain::DEFAULT_PLATFORM_UUID),
        );
        let root = RegistryEntry::new("Root", "IORegistryEntry", root_props);
        let resources = Arc::new(IrqSpinLock::new(BTreeSet::new()));
        let io_resources_svc = IoResourcesService::new(Arc::clone(&resources));
        let io_resources_entry = root.publish_named_child(
            "IOResources",
            "com.apple.kernel.iokit",
            Arc::clone(&io_resources_svc) as Arc<dyn ServiceInstance>,
        );
        let _ = crate::apple_keystore::publish_apple_key_store_under_io_resources(
            &io_resources_entry,
        );
        let platform_expert_svc = IoPlatformExpertService::new();
        let platform_expert_entry = root.publish_named_child(
            "AppleACPIPlatformExpert",
            "com.apple.driver.AppleACPIPlatform",
            platform_expert_svc as Arc<dyn ServiceInstance>,
        );
        let pm_root_domain_svc = IoPmRootDomainService::new();
        let pm_root_domain_entry = platform_expert_entry.publish_named_child(
            "IOPMrootDomain",
            "com.apple.kernel.iokit",
            Arc::clone(&pm_root_domain_svc) as Arc<dyn ServiceInstance>,
        );
        pm_root_domain_svc.bind_entry(&pm_root_domain_entry);
        iopm_root_domain::seed_platform_devicetree_nodes(&platform_expert_entry);
        let _ = platform_expert_entry.publish_named_child(
            "AppleSMC",
            "com.apple.driver.AppleSMC",
            crate::AppleSmcService::new() as Arc<dyn ServiceInstance>,
        );
        Self {
            root,
            resources,
            io_resources_svc,
            io_resources_entry,
            platform_expert_entry,
            pm_root_domain_svc,
            pm_root_domain_entry,
        }
    }

    pub fn new() -> Arc<Self> {
        let arc = Arc::new(Self::build_inner());
        arc.io_resources_svc.bind_registry(&arc);
        arc
    }

    #[inline]
    pub fn root(&self) -> &Arc<RegistryEntry> {
        &self.root
    }

    /// Returns the singleton `/IOResources` child `RegistryEntry` under `Root`.
    #[inline]
    pub fn io_resources_entry(&self) -> &Arc<RegistryEntry> {
        &self.io_resources_entry
    }

    /// Returns the singleton `AppleACPIPlatformExpert` (`IOPlatformExpertDevice`) `RegistryEntry` under `Root`.
    #[inline]
    pub fn platform_expert_entry(&self) -> &Arc<RegistryEntry> {
        &self.platform_expert_entry
    }

    /// Returns the singleton `IOPMrootDomain` `RegistryEntry` under `IOPlatformExpertDevice`.
    #[inline]
    pub fn pm_root_domain_entry(&self) -> &Arc<RegistryEntry> {
        &self.pm_root_domain_entry
    }

    /// Returns the singleton `IoPmRootDomainService` backing `IOPMrootDomain`.
    #[inline]
    pub fn pm_root_domain_service(&self) -> &Arc<IoPmRootDomainService> {
        &self.pm_root_domain_svc
    }

    /// Publishes an IOKit global boolean resource flag (e.g. `"WindowServer"` -> `true`)
    /// and mirrors it onto the `/IOResources` `RegistryEntry`.
    pub fn publish_resource(&self, name: &str) {
        self.publish_resource_value(name, OsValue::Bool(true));
    }

    /// Publishes a key-value resource onto `/IOResources` (`IOService::publishResource(key, value)`).
    pub fn publish_resource_value(&self, key: &str, val: OsValue) {
        self.io_resources_svc.set_resource(key, val);
    }

    /// Queries a resource value from `/IOResources`.
    pub fn resource_property(&self, key: &str) -> Option<OsValue> {
        self.io_resources_svc.get_resource(key)
    }

    /// Returns `true` if `name` has been published on `/IOResources`.
    pub fn has_resource(&self, name: &str) -> bool {
        self.resources.lock().contains(name)
    }

    pub fn find_matching_services(&self, matching_dict: &OsValue) -> Arc<RegistryIterator> {
        let mut matches = Vec::new();
        matching::collect_matches_dfs(&self.root, matching_dict, &mut matches);
        RegistryIterator::new(matches)
    }
}

impl Default for IoRegistry {
    fn default() -> Self {
        Self::build_inner()
    }
}


