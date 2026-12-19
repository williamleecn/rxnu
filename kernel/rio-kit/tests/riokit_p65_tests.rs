#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use rio_kit::*;
use rxnu_osserialize::{OsValue, PropMap};

extern crate alloc;

struct MockIntelFb;

impl ServiceInstance for MockIntelFb {
    fn class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOFramebuffer", "IOGraphicsDevice", "IOService"]
    }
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
