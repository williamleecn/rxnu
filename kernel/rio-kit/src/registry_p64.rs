#![forbid(unsafe_code)]

//! `IoRegistry` root graph and `/IOResources` + `IOPMrootDomain` singleton wiring for `rio-kit`.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::kmsg::{InFlightPortRight, QueuedKmsg, TranslatedKmsgExt};
use rxnu_mach::wire::{
    mach_msgh_bits, K_OS_NOTIFICATION_MESSAGE_ID, MACH_MSG_TYPE_MOVE_SEND,
};
use rxnu_mach::{AuditToken, IpcPort, MachMessage, PortName};
use rxnu_osserialize::{OsValue, PropMap};

use super::{
    iopm_root_domain, matching, wake_mach_port, IoPlatformExpertService, IoPmRootDomainService,
    IoResourcesService, RegistryEntry, RegistryIterator, ServiceInstance,
};

const K_IO_SERVICE_PUBLISH_NOTIFICATION_TYPE: u32 = 100;
const K_IO_SERVICE_MATCHED_NOTIFICATION_TYPE: u32 = 101;
const K_IO_SERVICE_TERMINATED_NOTIFICATION_TYPE: u32 = 102;

struct MatchingNotificationSub {
    is_terminate: bool,
    msg_type: u32,
    matching_dict: OsValue,
    wake_port: Arc<IpcPort>,
    iter_port: Arc<IpcPort>,
    iter_port_name: PortName,
    reference64: [u64; 8],
    iter: Arc<RegistryIterator>,
}

pub struct IoRegistry {
    root: Arc<RegistryEntry>,
    resources: Arc<IrqRwLock<BTreeSet<String>>>,
    io_resources_svc: Arc<IoResourcesService>,
    io_resources_entry: Arc<RegistryEntry>,
    platform_expert_entry: Arc<RegistryEntry>,
    pm_root_domain_svc: Arc<IoPmRootDomainService>,
    pm_root_domain_entry: Arc<RegistryEntry>,
    matching_subs: IrqRwLock<Vec<MatchingNotificationSub>>,
    active_matching_sub_count: AtomicUsize,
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
        let resources = Arc::new(IrqRwLock::new(BTreeSet::new()));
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
            matching_subs: IrqRwLock::new(Vec::new()),
            active_matching_sub_count: AtomicUsize::new(0),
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
        self.resources.read().contains(name)
    }

    pub fn find_matching_services(&self, matching_dict: &OsValue) -> Arc<RegistryIterator> {
        let mut matches = Vec::new();
        matching::collect_matches_dfs(&self.root, matching_dict, &mut matches);
        RegistryIterator::new(matches)
    }

    /// Registers a live `IOServiceAddMatchingNotification` subscription (`MIG 2868/2870/2884`).
    #[allow(clippy::too_many_arguments)]
    pub fn register_matching_notification(
        &self,
        notif_type: &str,
        matching_dict: OsValue,
        wake_port: Arc<IpcPort>,
        iter_port: Arc<IpcPort>,
        iter_port_name: PortName,
        reference64: [u64; 8],
        iter: Arc<RegistryIterator>,
    ) {
        let is_terminate = notif_type.contains("Terminate");
        let msg_type = if is_terminate {
            K_IO_SERVICE_TERMINATED_NOTIFICATION_TYPE
        } else if notif_type.contains("Publish") {
            K_IO_SERVICE_PUBLISH_NOTIFICATION_TYPE
        } else {
            K_IO_SERVICE_MATCHED_NOTIFICATION_TYPE
        };
        let mut subs = self.matching_subs.write();
        subs.retain(|s| s.wake_port.is_active());
        if subs.len() >= 256 {
            subs.remove(0);
        }
        subs.push(MatchingNotificationSub {
            is_terminate,
            msg_type,
            matching_dict,
            wake_port,
            iter_port,
            iter_port_name,
            reference64,
            iter,
        });
        self.active_matching_sub_count
            .store(subs.len(), Ordering::Release);
    }

    fn dispatch_matching_notifications(&self, entry: &Arc<RegistryEntry>, is_terminate: bool) {
        if self.active_matching_sub_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut needs_prune = false;
        let mut to_ping: Vec<(Arc<IpcPort>, Arc<IpcPort>, PortName, u32, [u64; 8])> = Vec::new();
        {
            let subs = self.matching_subs.read();
            for sub in subs.iter() {
                if !sub.wake_port.is_active() {
                    needs_prune = true;
                    continue;
                }
                if sub.is_terminate != is_terminate {
                    continue;
                }
                if !matching::entry_matches_dict(entry, &sub.matching_dict) {
                    continue;
                }
                if sub.iter.push_live(Arc::clone(entry)) {
                    to_ping.push((
                        Arc::clone(&sub.wake_port),
                        Arc::clone(&sub.iter_port),
                        sub.iter_port_name,
                        sub.msg_type,
                        sub.reference64,
                    ));
                }
            }
        }
        if needs_prune {
            let mut subs = self.matching_subs.write();
            subs.retain(|s| s.wake_port.is_active());
            self.active_matching_sub_count
                .store(subs.len(), Ordering::Release);
        }
        for (wake_port, iter_port, iter_port_name, msg_type, reference64) in to_ping {
            // XNU `OSNotificationHeader64`: size(4) + type(4) + reference[8](64) = 72 bytes.
            let mut payload = Vec::with_capacity(72);
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&msg_type.to_le_bytes());
            for r in &reference64 {
                payload.extend_from_slice(&r.to_le_bytes());
            }
            let reply_right = InFlightPortRight::new_make_send(iter_port);
            let _ = wake_port.enqueue_kmsg(QueuedKmsg {
                msg: MachMessage {
                    msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND),
                    msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
                    remote_port: PortName::NULL,
                    local_port: iter_port_name,
                    payload,
                },
                ext: Some(TranslatedKmsgExt {
                    dest_hold: None,
                    reply_right: Some(reply_right),
                    sender_audit: AuditToken::KERNEL,
                    complex_descriptors: None,
                }),
            });
            wake_mach_port(&wake_port);
        }
    }

    /// Delivers live `IOServiceMatched` / `IOServicePublish` notifications for a newly published entry.
    pub fn notify_service_matched(&self, entry: &Arc<RegistryEntry>) {
        self.dispatch_matching_notifications(entry, false);
    }

    /// Delivers live `IOServiceTerminate` notifications for a departing entry.
    pub fn notify_service_terminated(&self, entry: &Arc<RegistryEntry>) {
        self.dispatch_matching_notifications(entry, true);
    }
}

impl Default for IoRegistry {
    fn default() -> Self {
        Self::build_inner()
    }
}


