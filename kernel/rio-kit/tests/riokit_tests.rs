#![forbid(unsafe_code)]

use rio_kit::*;
use rxnu_osserialize::{OsValue, PropMap};

use rxnu_osserialize::decode_auto;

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
