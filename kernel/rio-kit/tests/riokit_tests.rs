#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use rio_kit::*;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

struct MockIntelFb;
impl ServiceInstance for MockIntelFb {
    fn class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOFramebuffer", "IOGraphicsDevice", "IOService"]
    }
}

struct MockDisplayConnect;
impl ServiceInstance for MockDisplayConnect {
    fn class_name(&self) -> &'static str {
        "IODisplayConnect"
    }
}

struct MockAppleDisplay;
impl ServiceInstance for MockAppleDisplay {
    fn class_name(&self) -> &'static str {
        "AppleDisplay"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IODisplay", "IOService"]
    }
}

struct MockIntelAccel;
impl ServiceInstance for MockIntelAccel {
    fn class_name(&self) -> &'static str {
        "IntelAccelerator"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOGraphicsAccelerator2", "IOAccelerator2", "IOAccelerator", "IOService"]
    }
}

struct MockHidDriver;
impl ServiceInstance for MockHidDriver {
    fn class_name(&self) -> &'static str {
        "RXNUHidKeyboardDriver"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOHIDEventService", "IOService"]
    }
}

struct MockWcUserClient;
impl UserClient for MockWcUserClient {
    fn client_class_name(&self) -> &'static str {
        "MockWcUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }
    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Ok(())
    }
    fn client_memory_for_type(
        &self,
        _memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        Ok(SharedMemGrant {
            phys_frames: vec![0x8000_0000, 0x8000_1000],
            writable: true,
        })
    }
    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteCombining, 128, 4096)
    }
}

#[test]
fn test_ioregistry_pci_matching() {
    let reg = IoRegistry::new();
    let mut p = PropMap::new();
    p.insert("vendor-id", OsValue::u32(0x8086));
    p.insert("device-id", OsValue::u32(0x2922));
    p.insert("IOName", OsValue::string("pci8086,2922"));
    let child = RegistryEntry::new("pci8086,2922@1f,2", "IOPCIDevice", p);
    RegistryEntry::attach_child(reg.root(), child);

    let m = decode_auto(
        b"<dict><key>IOProviderClass</key><string>IOPCIDevice</string><key>IOPCIMatch</key><string>0x29228086</string></dict>",
    )
    .unwrap();
    let it = reg.find_matching_services(&m);
    assert_eq!(it.len(), 1);
    assert_eq!(it.next().unwrap().name(), "pci8086,2922@1f,2");
}

#[test]
fn test_io_resources_singleton_mirroring_and_console_users_set_properties() {
    let reg = IoRegistry::new();

    // `/IOResources` exists on init under `Root` with `IOBSD = true` & `IOCatalogue = true`
    let mut match_res = PropMap::new();
    match_res.insert("IOProviderClass", OsValue::string("IOResources"));
    let it = reg.find_matching_services(&match_res.into_os_value());
    assert_eq!(it.len(), 1);
    let res_entry = it.next().unwrap();
    assert_eq!(res_entry.entry_id(), reg.io_resources_entry().entry_id());
    assert_eq!(res_entry.class_name(), "IOResources");
    assert!(res_entry.conforms_to("IOResources") && res_entry.conforms_to("IOService"));
    assert_eq!(res_entry.parent().unwrap().entry_id(), reg.root().entry_id());

    let init_props = res_entry.snapshot_properties();
    assert_eq!(init_props.get("IOClass").and_then(OsValue::as_str), Some("IOResources"));
    assert_eq!(init_props.get("IOBSD"), Some(&OsValue::Bool(true)));
    assert_eq!(init_props.get("IOCatalogue"), Some(&OsValue::Bool(true)));
    assert!(reg.has_resource("IOBSD") && reg.has_resource("IOCatalogue"));

    // `publish_resource` & `publish_resource_value` mirror into `/IOResources` properties
    assert!(!reg.has_resource("WindowServer"));
    reg.publish_resource("WindowServer");
    assert!(reg.has_resource("WindowServer"));
    assert_eq!(
        res_entry.lookup_service_property("WindowServer"),
        Some(OsValue::Bool(true))
    );

    reg.publish_resource_value("boot-uuid", OsValue::string("RXNU-RECOVERY-UUID"));
    assert_eq!(
        res_entry.lookup_service_property("boot-uuid"),
        Some(OsValue::string("RXNU-RECOVERY-UUID"))
    );

    // `WindowServer` / `loginwindow` sets `"IOConsoleUsers"` via `IORegistryEntrySetCFProperties`
    let console_user = OsValue::Dict(vec![
        ("kCGSSessionUserNameKey".to_string(), OsValue::string("root")),
        ("kCGSSessionOnConsoleKey".to_string(), OsValue::Bool(true)),
    ]);
    let set_dict = OsValue::Dict(vec![(
        "IOConsoleUsers".to_string(),
        OsValue::Array(vec![console_user.clone()]),
    )]);
    res_entry
        .set_properties(&TaskCredentials::KERNEL_SELF, &set_dict)
        .expect("set IOConsoleUsers on IOResources");
    assert!(reg.has_resource("IOConsoleUsers"));
    assert_eq!(
        res_entry.lookup_service_property("IOConsoleUsers"),
        Some(OsValue::Array(vec![console_user]))
    );
}

#[test]
fn test_class_inheritance_conforms_to_subtree_and_resources() {
    let reg = IoRegistry::new();
    assert!(!reg.has_resource("WindowServer"));
    reg.publish_resource("WindowServer");
    assert!(reg.has_resource("WindowServer"));

    let mut pci_props = PropMap::new();
    pci_props.insert("vendor-id", OsValue::u32(0x8086));
    pci_props.insert("device-id", OsValue::u32(0x5912));
    let igpu = RegistryEntry::new("IGPU@2", "IOPCIDevice", pci_props);
    RegistryEntry::attach_child(reg.root(), Arc::clone(&igpu));

    // Attach multi-child subtree: IOPCIDevice -> AppleIntelFramebuffer@0 -> IODisplayConnect -> AppleDisplay
    // and IOPCIDevice -> IntelAccelerator
    let fb = igpu.publish_named_child(
        "AppleIntelFramebuffer@0",
        "com.apple.driver.AppleIntelKBLGraphicsFramebuffer",
        Arc::new(MockIntelFb),
    );
    fb.set_property("IOFBDependentIndex", OsValue::u32(0));
    let conn = fb.publish_child(Arc::new(MockDisplayConnect));
    let disp = conn.publish_child(Arc::new(MockAppleDisplay));
    let accel = igpu.publish_child(Arc::new(MockIntelAccel));
    let hid = reg.root().publish_child(Arc::new(MockHidDriver));

    assert_eq!(fb.superclass_name(), "IOFramebuffer");
    assert!(fb.conforms_to("AppleIntelFramebuffer"));
    assert!(fb.conforms_to("IOFramebuffer"));
    assert!(fb.conforms_to("IOGraphicsDevice"));
    assert!(fb.conforms_to("IOService"));
    assert!(!fb.conforms_to("IOAccelerator"));
    assert_eq!(fb.parent().unwrap().entry_id(), igpu.entry_id());
    assert_eq!(
        fb.snapshot_properties().get("IOFBDependentIndex"),
        Some(&OsValue::u32(0))
    );

    assert_eq!(disp.superclass_name(), "IODisplay");
    assert!(disp.conforms_to("IODisplay"));
    assert_eq!(disp.parent().unwrap().entry_id(), conn.entry_id());

    assert_eq!(accel.superclass_name(), "IOGraphicsAccelerator2");
    assert!(accel.conforms_to("IOGraphicsAccelerator2"));
    assert!(accel.conforms_to("IOAccelerator2"));
    assert!(accel.conforms_to("IOAccelerator"));

    assert!(hid.conforms_to("IOHIDEventService"));
    assert_eq!(hid.superclass_name(), "IOHIDEventService");

    // Verify `entry_matches_dict` uses `conforms_to` for superclass matching!
    for (target_cls, expected_name) in [
        ("IOFramebuffer", "AppleIntelFramebuffer@0"),
        ("IODisplay", "AppleDisplay"),
        ("IOGraphicsAccelerator2", "IntelAccelerator"),
        ("IOAccelerator", "IntelAccelerator"),
        ("IOHIDEventService", "RXNUHidKeyboardDriver"),
    ] {
        let mut dict = PropMap::new();
        dict.insert("IOProviderClass", OsValue::sym(target_cls));
        let it = reg.find_matching_services(&dict.into_os_value());
        let found = it.next().expect("matching service must be found");
        assert_eq!(found.name(), expected_name);
    }

    // Verify `SharedMemDescriptor` & `client_memory_attrs`
    let uc = MockWcUserClient;
    let desc = uc.client_memory_descriptor(0, 0).unwrap();
    assert_eq!(desc.cache_mode, MemCacheMode::WriteCombining);
    assert_eq!(desc.byte_offset, 128);
    assert_eq!(desc.byte_len, 4096);
    assert_eq!(desc.phys_frames, vec![0x8000_0000, 0x8000_1000]);

    let uc_desc = SharedMemDescriptor::new_uc(vec![0x9000_0000], true, 0, 4096);
    assert_eq!(uc_desc.cache_mode, MemCacheMode::Uncacheable);
    let wb_desc = SharedMemDescriptor::new_wb(vec![0x1000], false, 0, 4096);
    assert_eq!(wb_desc.cache_mode, MemCacheMode::WriteBack);
}

#[test]
fn test_iopm_root_domain_always_registered_uid_88_and_selectors_0_to_32() {
    let reg = IoRegistry::new();

    // Match by IOProviderClass = "IOPMrootDomain"
    let mut by_cls = PropMap::new();
    by_cls.insert("IOProviderClass", OsValue::string("IOPMrootDomain"));
    let it_cls = reg.find_matching_services(&by_cls.into_os_value());
    assert_eq!(it_cls.len(), 1);
    let pm_entry = it_cls.next().unwrap();
    assert_eq!(pm_entry.entry_id(), reg.pm_root_domain_entry().entry_id());
    assert!(pm_entry.conforms_to("IOPMrootDomain") && pm_entry.conforms_to("IOService"));

    // Parent must be IOPlatformExpertDevice under Root
    let pe_entry = pm_entry.parent().expect("parent IOPlatformExpertDevice");
    assert_eq!(pe_entry.entry_id(), reg.platform_expert_entry().entry_id());
    assert!(pe_entry.conforms_to("IOPlatformExpertDevice"));
    assert_eq!(pe_entry.parent().unwrap().entry_id(), reg.root().entry_id());

    // Match by IONameMatch = "IOPMrootDomain"
    let mut by_name = PropMap::new();
    by_name.insert("IONameMatch", OsValue::string("IOPMrootDomain"));
    assert_eq!(reg.find_matching_services(&by_name.into_os_value()).len(), 1);

    let pm_svc = pm_entry.service_instance().unwrap();
    let uid88 = TaskCredentials {
        pid: 110,
        uid: 88,
        is_root: false,
    };
    let uid0 = TaskCredentials {
        pid: 45,
        uid: 0,
        is_root: true,
    };

    // Open succeeds for any connect_type and any UID (0, 88, 501)
    for &ctype in &[0u32, 1, 3, 99] {
        let uc88 = pm_svc.new_user_client(&uid88, ctype, None).unwrap();
        assert_eq!(uc88.client_class_name(), "RootDomainUserClient");
        assert!(builtin_superclasses(uc88.client_class_name()).contains(&"IOUserClient"));
        let grant = uc88.client_memory_for_type(0, 0).unwrap();
        assert_eq!(grant.phys_frames.len(), 1);
        assert!(grant.writable);
    }

    let uc = pm_svc.new_user_client(&uid0, 0, None).unwrap();
    let call_pm = |sel: u32, sc_in: &[u64]| -> Vec<u64> {
        let mut sc_out = Vec::new();
        let mut st_out = Vec::new();
        let mut args = MethodArgs {
            scalars_in: sc_in,
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        dispatch_sync_checked(uc.as_ref(), sel, &mut args).unwrap();
        sc_out
    };

    assert_eq!(call_pm(K_PM_SET_AGGRESSIVENESS, &[2, 15]), vec![0]);
    assert_eq!(call_pm(K_PM_GET_AGGRESSIVENESS, &[2]), vec![15]);
    assert!(call_pm(K_PM_ALLOW_POWER_CHANGE, &[0x7788]).is_empty());
    assert!(call_pm(K_PM_CANCEL_POWER_CHANGE, &[0x7789]).is_empty());
    assert!(call_pm(K_PM_ACTIVITY_TICKLE, &[]).is_empty());
    assert_eq!(call_pm(K_PM_GET_SYSTEM_SLEEP_TYPE, &[]), vec![1]);
    assert_eq!(reg.pm_root_domain_service().last_power_change_ref(), 0x7789);
    for sel in 0..=32 {
        let _ = call_pm(sel, &[1, 2]);
    }
}

#[test]
fn test_registry_entry_canonical_service_port_coalescing_in_ipc_space() {
    use rxnu_mach::IpcSpace;

    let reg = IoRegistry::new();
    let fb = reg.root().publish_named_child(
        "AppleGOPFramebuffer@0",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::new(MockIntelFb),
    );
    let mut ipc = IpcSpace::new(32);
    let p1 = ipc.insert_send_right(fb.into_service_port()).unwrap();
    let p2 = ipc.insert_send_right(fb.into_service_port()).unwrap();
    let p3 = ipc.insert_send_right(fb.into_service_port()).unwrap();
    assert_eq!(p1, p2, "same RegistryEntry must coalesce to identical Mach PortName");
    assert_eq!(p2, p3);
}

#[test]
fn test_wave11_iostorage_apfs_conforms_to_and_semantic_property_matching() {
    let reg = IoRegistry::new();

    for scheme_cls in [
        "IOGUIDPartitionScheme",
        "IOApplePartitionScheme",
        "IOFDiskPartitionScheme",
        "AppleGUIDPartitionScheme",
    ] {
        let scheme = RegistryEntry::new(scheme_cls, scheme_cls, PropMap::new());
        assert_eq!(scheme.superclass_name(), "IOPartitionScheme");
        assert!(scheme.conforms_to("IOPartitionScheme"));
        assert!(scheme.conforms_to("IOStorage"));
        assert!(scheme.conforms_to("IOService"));
        assert!(!scheme.conforms_to("IOMedia"));
    }

    for storage_cls in [
        "AppleAPFSContainerScheme",
        "AppleAPFSContainer",
        "AppleVirtIOBlockStorage",
    ] {
        let st = RegistryEntry::new(storage_cls, storage_cls, PropMap::new());
        assert_eq!(st.superclass_name(), "IOStorage");
        assert!(st.conforms_to("IOStorage"));
        assert!(!st.conforms_to("IOMedia"));
    }

    for media_cls in [
        "AppleAPFSMedia",
        "AppleAPFSVolume",
        "AppleAPFSSnapshot",
        "IOCDMedia",
        "IODVDMedia",
        "IOBDMedia",
    ] {
        let m = RegistryEntry::new(media_cls, media_cls, PropMap::new());
        assert_eq!(m.superclass_name(), "IOMedia");
        assert!(m.conforms_to("IOMedia"));
        assert!(m.conforms_to("IOStorage"));
        assert!(m.conforms_to("IOService"));
    }

    let mut proto = PropMap::new();
    proto.insert("Physical Interconnect", OsValue::string("Virtual Interface"));
    proto.insert("Physical Interconnect Location", OsValue::string("Internal"));

    let mut vol_props = PropMap::new();
    vol_props.insert("BSD Name", OsValue::string("disk3s1"));
    vol_props.insert("BSD Unit", OsValue::u64(3));
    vol_props.insert("BSD Minor", OsValue::u64(49));
    vol_props.insert("Leaf", OsValue::Bool(true));
    vol_props.insert(
        "Content Hint",
        OsValue::string("41504653-0000-11AA-AA11-00306543ECAC"),
    );
    vol_props.insert("Protocol Characteristics", proto.into_os_value());

    let apfs_vol = RegistryEntry::new("Macintosh HD - Data@1", "AppleAPFSVolume", vol_props);
    let vol_id = apfs_vol.entry_id();
    RegistryEntry::attach_child(reg.root(), Arc::clone(&apfs_vol));

    // 1. Top-level `IOBSDNameMatching` with `Symbol` vs stored `Str`, and width-agnostic `u32` vs `u64`
    let bsd_match = OsValue::Dict(vec![
        ("IOProviderClass".to_string(), OsValue::sym("IOMedia")),
        ("BSD Name".to_string(), OsValue::sym("disk3s1")),
    ]);
    assert_eq!(reg.find_matching_services(&bsd_match).len(), 1);

    let id_match_u32_or_u64 = OsValue::Dict(vec![(
        "IORegistryEntryID".to_string(),
        OsValue::Number {
            value: vol_id,
            bit_width: 32,
        },
    )]);
    assert_eq!(reg.find_matching_services(&id_match_u32_or_u64).len(), 1);

    // 2. `IOPropertyMatch` with width-agnostic `u32` (`BSD Unit`) + recursive subset `Dict` (`Protocol Characteristics`)
    let subset_match = OsValue::Dict(vec![
        ("IOProviderClass".to_string(), OsValue::string("IOStorage")),
        (
            "IOPropertyMatch".to_string(),
            OsValue::Dict(vec![
                ("BSD Unit".to_string(), OsValue::u32(3)),
                (
                    "Protocol Characteristics".to_string(),
                    OsValue::Dict(vec![(
                        "Physical Interconnect".to_string(),
                        OsValue::sym("Virtual Interface"),
                    )]),
                ),
            ]),
        ),
    ]);
    assert_eq!(reg.find_matching_services(&subset_match).len(), 1);

    // 3. `IOPropertyMatch` as an `Array` of `Dict`s (logical OR across personality clauses)
    let array_or_match = OsValue::Dict(vec![
        ("IOProviderClass".to_string(), OsValue::sym("IOMedia")),
        (
            "IOPropertyMatch".to_string(),
            OsValue::Array(vec![
                OsValue::Dict(vec![("Content Hint".to_string(), OsValue::string("Apple_HFS"))]),
                OsValue::Dict(vec![
                    (
                        "Content Hint".to_string(),
                        OsValue::sym("41504653-0000-11AA-AA11-00306543ECAC"),
                    ),
                    ("Leaf".to_string(), OsValue::Bool(true)),
                    ("BSD Minor".to_string(), OsValue::u32(49)),
                ]),
            ]),
        ),
    ]);
    let it = reg.find_matching_services(&array_or_match);
    assert_eq!(it.len(), 1);
    assert_eq!(it.next().unwrap().entry_id(), vol_id);
}
