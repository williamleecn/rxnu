#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rio_kit::*;
use rxnu_hal::sync::IrqRwLock;
use std::sync::Mutex;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{encode_base64, OsValue, PropMap};

static HOOK_CAPTURED: IrqRwLock<Option<(u64, u32, String, Vec<u8>, bool, bool)>> =
    IrqRwLock::new(None);
static TEST_SERIAL_LOCK: Mutex<()> = Mutex::new(());

fn build_create_drive64_payload(sig: u32, xml: &str) -> Vec<u8> {
    let xml_bytes = xml.as_bytes();
    let mut buf = vec![0u8; 256 + xml_bytes.len()];
    buf[0..4].copy_from_slice(&sig.to_le_bytes());
    buf[4..8].copy_from_slice(&0u32.to_le_bytes());
    buf[8..16].copy_from_slice(&0x0000_0001_0040_0000u64.to_le_bytes());
    buf[16..24].copy_from_slice(&(xml_bytes.len() as u64).to_le_bytes());
    buf[256..].copy_from_slice(xml_bytes);
    buf
}

fn find_descendant_by_class(node: &Arc<RegistryEntry>, cls: &str) -> Option<Arc<RegistryEntry>> {
    if node.class_name() == cls {
        return Some(Arc::clone(node));
    }
    for ch in node.children() {
        if let Some(found) = find_descendant_by_class(&ch, cls) {
            return Some(found);
        }
    }
    None
}

#[test]
fn test_phase57_ioresources_load_trigger_and_publish_io_hdix_controller() {
    let reg = IoRegistry::new();

    // Initially `IOHDIXController` is not yet published under `/IOResources`.
    let match_hdix = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::string("IOHDIXController"),
    )]);
    assert_eq!(reg.find_matching_services(&match_hdix).len(), 0);

    // Setting `"com.apple.AppleDiskImageController.load"` on `/IOResources` succeeds and auto-publishes `IOHDIXController`.
    let load_props = OsValue::Dict(vec![(
        "com.apple.AppleDiskImageController.load".to_string(),
        OsValue::Bool(true),
    )]);
    reg.io_resources_entry()
        .set_properties(&TaskCredentials::KERNEL_SELF, &load_props)
        .expect("IOResources must accept com.apple.AppleDiskImageController.load");
    assert!(reg.has_resource("com.apple.AppleDiskImageController.load"));

    let it = reg.find_matching_services(&match_hdix);
    assert_eq!(it.len(), 1);
    let hdix = it.next().unwrap();
    assert_eq!(hdix.class_name(), "IOHDIXController");
    assert_eq!(hdix.parent().unwrap().entry_id(), reg.io_resources_entry().entry_id());

    let props = hdix.snapshot_properties();
    assert_eq!(
        props.get("CFBundleIdentifier"),
        Some(&OsValue::string("com.apple.driver.DiskImages"))
    );
    assert_eq!(
        props.get("IOUserClientClass"),
        Some(&OsValue::string("IOHDIXControllerUserClient"))
    );

    // Explicit `publish_io_hdix_controller` is idempotent and returns the same singleton entry.
    let same = publish_io_hdix_controller(&reg);
    assert_eq!(same.entry_id(), hdix.entry_id());
}

#[test]
fn test_phase57_hdix_user_client_create_drive64_default_subtree_and_no_content_key() {
    let _serial = TEST_SERIAL_LOCK.lock();
    clear_hdix_attach_hook();

    let reg = IoRegistry::new();
    let hdix = publish_io_hdix_controller(&reg);
    let svc = hdix.service_instance().unwrap();

    // Non-zero `connect_type` must fail cleanly with `IoBadArgument`.
    assert_eq!(
        svc.new_user_client(&TaskCredentials::KERNEL_SELF, 1, None).err(),
        Some(KernReturn::IoBadArgument)
    );

    let uc = svc.new_user_client(&TaskCredentials::KERNEL_SELF, 0, None).unwrap();
    assert_eq!(uc.client_class_name(), "IOHDIXControllerUserClient");

    let b64_path = encode_base64(b"ram://65536");
    let xml = alloc::format!(
        "<dict><key>image-path</key><data>{}</data><key>hdik-unique-identifier</key><string>uid-65536-test</string></dict>",
        b64_path
    );
    let payload = build_create_drive64_payload(0xBEEF_FEED, &xml);

    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    {
        let mut args = MethodArgs {
            scalars_in: &[],
            struct_in: &payload,
            scalars_out: &mut scalars_out,
            struct_out: &mut struct_out,
        };
        dispatch_sync_checked(uc.as_ref(), 0, &mut args).expect("createDrive64 must succeed");
    }
    assert!(scalars_out.is_empty());
    assert_eq!(struct_out.len(), 4);
    let drive_id = u32::from_le_bytes([struct_out[0], struct_out[1], struct_out[2], struct_out[3]]);
    assert!(drive_id >= 4);

    // Verify full 5-node hierarchy: KDIURL -> IOHDIXHDDriveInKernel -> IOHDIXHDDriveNub -> IOBlockStorageDriver -> IOMedia
    let kdi_url = find_descendant_by_class(&hdix, "KDIURL").expect("KDIURL child");
    assert_eq!(
        kdi_url.lookup_service_property("hdik-unique-identifier"),
        Some(OsValue::string("uid-65536-test"))
    );
    assert_eq!(
        kdi_url.lookup_service_property("image-path"),
        Some(OsValue::Data(b"ram://65536".to_vec()))
    );

    let drive = find_descendant_by_class(&kdi_url, "IOHDIXHDDriveInKernel").expect("IOHDIXHDDriveInKernel");
    assert!(drive.conforms_to("IOHDIXHDDrive") && drive.conforms_to("IOService"));

    let nub = find_descendant_by_class(&drive, "IOHDIXHDDriveNub").expect("IOHDIXHDDriveNub");
    assert!(nub.conforms_to("IOBlockStorageDevice"));
    let proto = nub.lookup_service_property("Protocol Characteristics").expect("Protocol Characteristics");
    assert_eq!(proto.dict_get("Physical Interconnect"), Some(&OsValue::string("Virtual Interface")));
    assert_eq!(proto.dict_get("Physical Interconnect Location"), Some(&OsValue::string("RAM")));
    let dev_ch = nub.lookup_service_property("Device Characteristics").expect("Device Characteristics");
    assert_eq!(dev_ch.dict_get("Vendor Name"), Some(&OsValue::string("Apple")));
    assert_eq!(dev_ch.dict_get("Product Name"), Some(&OsValue::string("Disk Image")));
    assert_eq!(dev_ch.dict_get("Medium Type"), Some(&OsValue::string("Solid State")));
    assert_eq!(dev_ch.dict_get("Logical Block Size").and_then(OsValue::as_u64), Some(512));
    assert_eq!(dev_ch.dict_get("Physical Block Size").and_then(OsValue::as_u64), Some(512));

    let blk_drv = find_descendant_by_class(&nub, "IOBlockStorageDriver").expect("IOBlockStorageDriver");
    assert!(blk_drv.conforms_to("IOStorage"));

    let media = find_descendant_by_class(&blk_drv, "IOMedia").expect("IOMedia");
    assert!(media.conforms_to("IOMedia") && media.conforms_to("IOStorage"));
    let mp = media.snapshot_properties();
    assert_eq!(mp.get("BSD Name"), Some(&OsValue::string(&alloc::format!("disk{}", drive_id))));
    assert_eq!(mp.get("BSD Major"), Some(&OsValue::u64(1)));
    assert_eq!(mp.get("BSD Minor"), Some(&OsValue::u64((drive_id as u64) * 16)));
    assert_eq!(mp.get("BSD Unit"), Some(&OsValue::u64(drive_id as u64)));
    assert_eq!(mp.get("Base"), Some(&OsValue::u64(0)));
    assert_eq!(mp.get("Size"), Some(&OsValue::u64(65_536 * 512)));
    assert_eq!(mp.get("Preferred Block Size"), Some(&OsValue::u64(512)));
    assert_eq!(mp.get("Whole"), Some(&OsValue::Bool(true)));
    assert_eq!(mp.get("Leaf"), Some(&OsValue::Bool(true)));
    assert_eq!(mp.get("Writable"), Some(&OsValue::Bool(true)));
    assert_eq!(mp.get("Removable"), Some(&OsValue::Bool(true)));
    assert_eq!(mp.get("Ejectable"), Some(&OsValue::Bool(true)));
    assert_eq!(mp.get("Open"), Some(&OsValue::Bool(true)));
    assert_eq!(mp.get("Content"), Some(&OsValue::string("")), "IOMedia must export empty Content string for Darwin 25 hdik content-hint");
}

#[test]
fn test_phase57_hdix_pluggable_hook_url_variants_and_bounds_validation() {
    let _serial = TEST_SERIAL_LOCK.lock();

    fn test_hook(req: HdixRamDiskRequest) -> Result<u32, KernReturn> {
        *HOOK_CAPTURED.write() = Some((
            req.sectors_512,
            req.block_size,
            req.unique_id.clone(),
            req.image_path_bytes.clone(),
            req.autodiskmount,
            req.system_image,
        ));
        Ok(77)
    }

    register_hdix_attach_hook(test_hook);

    let reg = IoRegistry::new();
    let hdix = publish_io_hdix_controller(&reg);
    let uc = hdix
        .service_instance()
        .unwrap()
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();

    for (url, expected_sectors) in [("ram:/4096", 4096u64), ("ramdisk://524288", 524_288u64)] {
        let xml = alloc::format!(
            "<dict><key>image-path</key><string>{}</string><key>hdik-unique-identifier</key><string>hook-id</string><key>autodiskmount</key><false/><key>system-image</key><true/><key>blocksize</key><integer>4096</integer></dict>",
            url
        );
        let payload = build_create_drive64_payload(0xBEEF_FEED, &xml);
        let mut sc_out = Vec::new();
        let mut st_out = Vec::new();
        let mut args = MethodArgs {
            scalars_in: &[],
            struct_in: &payload,
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        dispatch_sync_checked(uc.as_ref(), 0, &mut args).unwrap();
        assert_eq!(st_out, 77u32.to_le_bytes());

        let cap = HOOK_CAPTURED.write().take().expect("hook must be invoked");
        assert_eq!(cap.0, expected_sectors);
        assert_eq!(cap.1, 4096);
        assert_eq!(cap.2, "hook-id");
        assert_eq!(cap.3, url.as_bytes());
        assert!(!cap.4);
        assert!(cap.5);
    }

    // Explicit `attach_hdix_iomedia_subtree` helper test
    let attached = attach_hdix_iomedia_subtree(
        &hdix,
        &reg,
        77,
        9,
        4096 * 512,
        4096,
        "hook-id",
        b"ram:/4096",
        false,
        true,
    );
    assert_eq!(attached.lookup_service_property("BSD Name"), Some(OsValue::string("disk9")));
    assert_eq!(attached.lookup_service_property("Preferred Block Size"), Some(OsValue::u64(4096)));
    assert_eq!(attached.lookup_service_property("Content"), Some(OsValue::string("")));

    // Reject bad signature, 0 sectors, and > 524_288 sectors (> 256 MiB)
    for bad_payload in [
        build_create_drive64_payload(0xDEAD_BEEF, "<dict><key>image-path</key><string>ram://1024</string></dict>"),
        build_create_drive64_payload(0xBEEF_FEED, "<dict><key>image-path</key><string>ram://0</string></dict>"),
        build_create_drive64_payload(0xBEEF_FEED, "<dict><key>image-path</key><string>ram://524289</string></dict>"),
    ] {
        let mut sc_out = Vec::new();
        let mut st_out = Vec::new();
        let mut args = MethodArgs {
            scalars_in: &[],
            struct_in: &bad_payload,
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        };
        assert_eq!(
            dispatch_sync_checked(uc.as_ref(), 0, &mut args),
            Err(KernReturn::IoBadArgument)
        );
    }

    clear_hdix_attach_hook();
}

#[test]
fn test_phase57_iopm_root_domain_supported_features_and_nvram_lowercase_bootorder() {
    let reg = IoRegistry::new();
    let pm = reg.pm_root_domain_entry();
    let pm_props = pm.snapshot_user_properties();

    assert_eq!(pm_props.get("Hibernate Mode"), Some(&OsValue::u64(0)));
    let sup = pm_props
        .get("Supported Features")
        .expect("IOPMrootDomain must export Supported Features for pmset -g");
    for feat in [
        "System Sleep",
        "Display Sleep",
        "Disk Sleep",
        "Wake On LAN",
        "Hibernate Mode",
        "Restarts Automatically",
    ] {
        assert_eq!(
            sup.dict_get(feat),
            Some(&OsValue::u64(1)),
            "missing Supported Features entry '{}'",
            feat
        );
    }

    // Lowercase `8be4df61-93ca-11d2-aa0d-00e098032b8c:BootOrder` resolves on seeded `IODeviceTree:/options`
    let seeded_opt = lookup_devicetree_options_entry(reg.root()).expect("seeded options@0");
    assert_eq!(
        normalize_dt_nvram_key("8be4df61-93ca-11d2-aa0d-00e098032b8c:BootOrder"),
        "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder"
    );
    assert_eq!(
        seeded_opt.lookup_service_property("8be4df61-93ca-11d2-aa0d-00e098032b8c:BootOrder"),
        Some(OsValue::Data(vec![0x80, 0x00]))
    );
    assert_eq!(
        seeded_opt.get_property("8be4df61-93ca-11d2-aa0d-00e098032b8c:BootCurrent"),
        Some(OsValue::Data(vec![0x80, 0x00]))
    );

    // Also verify static-property `IODTNVRAM` `/options` node without custom `get_single_property` normalizes GUID case!
    let mut custom_nv_props = PropMap::new();
    custom_nv_props.insert(
        "8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootOrder",
        OsValue::Data(vec![0x81, 0x00]),
    );
    let custom_opt = RegistryEntry::new("options", "IODTNVRAM", custom_nv_props);
    assert_eq!(
        custom_opt.lookup_service_property("8be4df61-93ca-11d2-aa0d-00e098032b8c:BootOrder"),
        Some(OsValue::Data(vec![0x81, 0x00]))
    );
}

#[test]
fn test_apple_key_store_under_io_resources_and_aks_get_configuration() {
    let reg = IoRegistry::new();
    let io_res = reg.io_resources_entry();
    let aks = io_res
        .children()
        .into_iter()
        .find(|c| c.class_name() == APPLE_KEY_STORE_CLASS_NAME)
        .expect("AppleKeyStore must be published under /IOResources");
    assert!(aks.conforms_to("AppleKeyStore") && aks.conforms_to("IOService"));
    let uc = aks
        .service_instance()
        .unwrap()
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    assert_eq!(uc.client_class_name(), APPLE_KEY_STORE_USER_CLIENT_CLASS_NAME);
    let mut scalars_out = Vec::new();
    let mut struct_out = Vec::new();
    let mut open_args = MethodArgs {
        scalars_in: &[],
        struct_in: &[],
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    uc.call_sync(AKS_SELECTOR_OPEN, &mut open_args).unwrap();
    let mut args = MethodArgs {
        scalars_in: &[0xffff_fffdu64],
        struct_in: &[],
        scalars_out: &mut scalars_out,
        struct_out: &mut struct_out,
    };
    uc.call_sync(AKS_SELECTOR_GET_CONFIGURATION, &mut args).unwrap();
    assert_eq!(struct_out.as_slice(), &AKS_DEFAULT_CONFIG_DER);
}
