use rxnu_hal::iommu::*;

#[test]
fn test_parse_acpi_dmar_drhd() {
    let mut tbl = [0u8; 64];
    tbl[0..4].copy_from_slice(b"DMAR");
    tbl[4..8].copy_from_slice(&64u32.to_le_bytes());
    tbl[36] = 38; // HAW = 39-bit (38 + 1)
    tbl[37] = 0x01;
    // DRHD structure at offset 48 (type=0, len=16, flags=1, seg=0, reg_base=0xFED9_0000)
    tbl[48..50].copy_from_slice(&0u16.to_le_bytes());
    tbl[50..52].copy_from_slice(&16u16.to_le_bytes());
    tbl[52] = 1;
    tbl[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());

    let parsed = parse_dmar_bytes(&tbl).expect("parse valid DMAR");
    assert_eq!(parsed.host_addr_width, 38);
    assert_eq!(parsed.drhd_units.len(), 1);
    assert_eq!(parsed.drhd_units[0].register_base_phys, 0xFED9_0000);
}
