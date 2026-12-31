#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use rio_kit::*;
use rxnu_osserialize::{OsValue, PropMap};

struct MockDtNvram;
impl ServiceInstance for MockDtNvram {
    fn class_name(&self) -> &'static str {
        "IODTNVRAM"
    }
}

#[test]
fn test_wave13_iodtnvram_conforms_to_ionvramcontroller_and_matching() {
    let reg = IoRegistry::new();
    let nvram_node = reg.root().publish_named_child(
        "options",
        "com.apple.driver.AppleEFINVRAM",
        Arc::new(MockDtNvram),
    );

    assert_eq!(nvram_node.superclass_name(), "IONVRAMController");
    assert!(nvram_node.conforms_to("IODTNVRAM"));
    assert!(nvram_node.conforms_to("IONVRAMController"));
    assert!(nvram_node.conforms_to("IOService"));
    assert!(nvram_node.conforms_to("IORegistryEntry"));
    assert!(nvram_node.conforms_to("OSObject"));

    let ctrl_entry = RegistryEntry::new("AppleEFINVRAM", "IONVRAMController", PropMap::new());
    assert_eq!(ctrl_entry.superclass_name(), "IOService");
    assert!(ctrl_entry.conforms_to("IONVRAMController"));
    assert!(ctrl_entry.conforms_to("IOService"));

    let match_ctrl = OsValue::Dict(vec![(
        "IOProviderClass".to_string(),
        OsValue::sym("IONVRAMController"),
    )]);
    let it = reg.find_matching_services(&match_ctrl);
    assert_eq!(it.len(), 1);
    assert_eq!(it.next().unwrap().entry_id(), nvram_node.entry_id());
}

#[test]
fn test_wave13_platform_expert_and_seeded_iodevicetree_nodes() {
    let reg = IoRegistry::new();
    let pe = reg.platform_expert_entry();
    let pe_props = pe.snapshot_properties();

    assert_eq!(
        pe_props.get("compatible"),
        Some(&OsValue::Data(b"MacBookPro16,1\0MacPro7,1\0".to_vec()))
    );
    assert_eq!(
        pe_props.get("target-type"),
        Some(&OsValue::Data(b"Mac\0".to_vec()))
    );
    assert_eq!(
        pe_props.get("product-name"),
        Some(&OsValue::Data(b"MacBook Pro\0".to_vec()))
    );
    assert_eq!(
        pe_props.get("system-type"),
        Some(&OsValue::Data(vec![0x02]))
    );
    assert_eq!(
        pe_props.get("model"),
        Some(&OsValue::Data(b"MacBookPro16,1\0".to_vec()))
    );
    assert_eq!(
        pe_props.get("board-id"),
        Some(&OsValue::Data(b"Mac-E1008331FDC96864\0".to_vec()))
    );
    assert_eq!(
        pe_props.get("IOPlatformSerialNumber"),
        Some(&OsValue::string("C02RXNU0P7QM"))
    );
    let Some(OsValue::Data(sn_bytes)) = pe_props.get("serial-number") else {
        panic!("expected 43-byte OSData serial-number property");
    };
    assert_eq!(sn_bytes.len(), 43);
    assert_eq!(&sn_bytes[0..4], b"P7QM");
    assert_eq!(&sn_bytes[13..25], b"C02RXNU0P7QM");

    let children = pe.children();
    let find_child = |name: &str| {
        children
            .iter()
            .find(|c| c.name() == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing IODeviceTree child '{}'", name))
    };

    // 1. `/efi` & `/efi/platform` (12-byte UTF-16LE "Apple\0", non-T2 clean mode without apple-coprocessor-version)
    let efi = find_child("efi");
    assert_eq!(efi.class_name(), "IORegistryEntry");
    assert!(!efi.conforms_to("IOService"));
    let efi_props = efi.snapshot_properties();
    assert_eq!(
        efi_props.get("firmware-vendor"),
        Some(&OsValue::Data(b"A\x00p\x00p\x00l\x00e\x00\x00\x00".to_vec()))
    );
    assert_eq!(
        efi_props.get("firmware-abi"),
        Some(&OsValue::Data(b"EFI64\0".to_vec()))
    );
    assert_eq!(
        efi_props.get("firmware-revision"),
        Some(&OsValue::Data(0x0001_0000u32.to_le_bytes().to_vec()))
    );

    let efi_plat = efi
        .children()
        .into_iter()
        .find(|c| c.name() == "platform")
        .expect("missing IODeviceTree:/efi/platform");
    let plat_props = efi_plat.snapshot_properties();
    assert_eq!(
        plat_props.get("FSBFrequency"),
        Some(&OsValue::Data(100_000_000u64.to_le_bytes().to_vec()))
    );
    assert_eq!(
        plat_props.get("InitialTSC"),
        Some(&OsValue::Data(0u64.to_le_bytes().to_vec()))
    );
    assert_eq!(
        plat_props.get("DevicePathsSupported"),
        Some(&OsValue::Data(1u32.to_le_bytes().to_vec()))
    );
    assert!(
        plat_props.get("apple-coprocessor-version").is_none(),
        "apple-coprocessor-version must be omitted for non-T2 Intel Mac mode"
    );

    // 2. `/rom@0` (`OsValue::u64(0xFDDF_F576)` CFNumber for Time Machine System Restore.app `-unsignedLongLongValue`)
    let rom = find_child("rom@0");
    assert_eq!(rom.class_name(), "IORegistryEntry");
    let rom_props = rom.snapshot_properties();
    assert_eq!(
        rom_props.get("firmware-features"),
        Some(&OsValue::u64(0xFDDF_F576))
    );
    assert_eq!(
        rom_props.get("firmware-features-mask"),
        Some(&OsValue::u64(0xFFFF_FFF3))
    );
    assert_eq!(
        rom_props.get("rom-version"),
        Some(&OsValue::Data(b"1554.80.3.0.0\0".to_vec()))
    );

    // 3. `/chosen` & children `/chosen/asmb`, `/chosen/memory-map`
    let chosen = find_child("chosen");
    let chosen_props = chosen.snapshot_properties();
    assert_eq!(
        chosen_props.get("boot-args"),
        Some(&OsValue::Data(b"dyld_flags=0x00000008\0".to_vec()))
    );
    assert_eq!(
        chosen_props.get("boot-uuid"),
        Some(&OsValue::Data(
            b"52584E55-1502-4000-8000-001122334455\0".to_vec()
        ))
    );
    assert_eq!(
        chosen_props.get("random-seed"),
        Some(&OsValue::Data(vec![
            0x52, 0x58, 0x4E, 0x55, 0x15, 0x02, 0x24, 0xC1
        ]))
    );
    assert_eq!(
        chosen_props.get("machine-signature"),
        Some(&OsValue::Data(0u32.to_le_bytes().to_vec()))
    );
    let chosen_children = chosen.children();
    assert!(chosen_children.iter().any(|c| c.name() == "asmb"));
    assert!(chosen_children.iter().any(|c| c.name() == "memory-map"));

    // 4. `/filesystems`
    let fs_node = find_child("filesystems");
    assert_eq!(fs_node.class_name(), "IORegistryEntry");

    // 5. `/cpus/CP00@0` (`AppleSystemInfo::CopyCPUKind` reads 2-byte `cpu-type`)
    let cpus_node = find_child("cpus");
    let cpu0 = cpus_node
        .children()
        .into_iter()
        .find(|c| c.name() == "CP00@0")
        .expect("missing IODeviceTree:/cpus/CP00@0");
    let cpu0_props = cpu0.snapshot_properties();
    let Some(OsValue::Data(cpu_type)) = cpu0_props.get("cpu-type") else {
        panic!("expected 2-byte OSData cpu-type on IODeviceTree:/cpus/CP00@0");
    };
    assert_eq!(cpu_type.len(), 2);
    assert!(cpu_type.as_slice() == [0x02, 0x0F] || cpu_type.as_slice() == [0x01, 0x05]);

    // 6. `IOService:/` root mirrors `IOPlatformSerialNumber` (`ASI_CopyIOPlatformSerialNumberString`)
    let root_props = reg.root().snapshot_properties();
    assert_eq!(
        root_props.get("IOPlatformSerialNumber"),
        Some(&OsValue::string("C02RXNU0P7QM"))
    );
    assert_eq!(
        root_props.get("IOPlatformUUID"),
        Some(&OsValue::string("00000000-0000-1000-8000-52584E553031"))
    );
}
