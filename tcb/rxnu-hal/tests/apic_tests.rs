use rxnu_hal::apic::*;

#[test]
fn test_parse_acpi_madt_dual_core() {
    let mut raw = [0u8; 72];
    raw[0..4].copy_from_slice(b"APIC");
    raw[4..8].copy_from_slice(&72u32.to_le_bytes());
    raw[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    // Entry 0: CPU 0 (8B) at +44
    raw[44] = 0;
    raw[45] = 8;
    raw[46] = 0;
    raw[47] = 0;
    raw[48..52].copy_from_slice(&1u32.to_le_bytes());
    // Entry 1: CPU 1 (8B) at +52
    raw[52] = 0;
    raw[53] = 8;
    raw[54] = 1;
    raw[55] = 1;
    raw[56..60].copy_from_slice(&1u32.to_le_bytes());
    // Entry 2: IOAPIC (12B) at +60
    raw[60] = 1;
    raw[61] = 12;
    raw[62] = 2;
    raw[64..68].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());

    let parsed = parse_madt_bytes(&raw).expect("parse MADT");
    assert_eq!(parsed.local_apic_phys, 0xFEE0_0000);
    assert_eq!(parsed.cpus.len(), 2);
    assert_eq!(parsed.cpus[1].apic_id, 1);
    assert_eq!(parsed.ioapics.len(), 1);
    assert_eq!(parsed.ioapics[0].phys_addr, 0xFEC0_0000);
}
