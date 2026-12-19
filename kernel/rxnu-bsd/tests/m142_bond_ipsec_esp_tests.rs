//! Stage M142 (`v27.2.0`, Phase XXIX) — External Host Integration Tests for Darwin `if_bond`
//! (`bond0..bond3` IEEE `802.3ad` LACP Link Aggregator), `PF_KEY` (`AF_KEY = 29` `PF_KEY_V2`
//! `SADB` Security Association Database), `IPsec ESP` (`IPPROTO_ESP = 50` RFC 4303 64-bit Sliding
//! Anti-Replay Window & AEAD Frame Validator), `/dev/ipsec` `ioctl` Wire Codecs, and
//! `sysctl [1, 223]`.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::bond_ipsec_esp::*;
use rxnu_bsd::errno::Errno;

const NON_ROOT_EUID: u32 = 501;

#[test]
fn test_m142_01_bond_ipsec_esp_constants_and_ioctl_codes() {
    assert_eq!(DEV_IPSEC_PATH, "/dev/ipsec");
    assert_eq!(KERN_BOND_IPSEC_ESP_SUMMARY_OID, 223);
    assert_eq!((AF_KEY_DARWIN, PF_KEY_DARWIN), (29, 29));
    assert_eq!(PF_KEY_V2, 2);
    assert_eq!((IPPROTO_ESP_DARWIN, IPPROTO_ESP), (50, 50));

    assert_eq!((SADB_ADD, SADB_DELETE, SADB_GET), (3, 4, 5));
    assert_eq!((SADB_AALG_SHA256HMAC, SADB_EALG_AES_GCM16), (5, 20));

    assert_eq!(MAX_BOND_UNITS, 4);
    assert_eq!((BOND_MODE_LACP, BOND_MODE_STATIC), (1, 2));
    assert_eq!((ESP_MIN_VALID_SPI, ESP_ANTI_REPLAY_WINDOW_BITS), (256, 64));

    assert_eq!(
        (BOND_OP_CREATE_LACP, BOND_OP_ADD_PORT, BOND_OP_HASH_SELECT, BOND_OP_DESTROY),
        (1, 2, 3, 4)
    );
    assert_eq!((SADB_WIRE_OP_ADD, SADB_WIRE_OP_DELETE), (1, 2));
    assert_eq!(
        (BOND_LACP_CFG_WIRE_LEN, IPSEC_SADB_WIRE_LEN, IPSEC_ESP_SEQ_WIRE_LEN),
        (16, 24, 16)
    );
    assert_eq!(IPSEC_IOC_BOND_CFG, 0xC010_5301);
    assert_eq!(IPSEC_IOC_SADB_SA, 0xC018_5302);
    assert_eq!(IPSEC_IOC_ESP_VERIFY_SEQ, 0xC010_5303);
}

#[test]
fn test_m142_02_bond_lacp_16b_ipsec_sadb_24b_and_esp_seq_16b_wire_codecs() {
    assert_eq!((BondLacpCfgWire::SIZE, core::mem::size_of::<BondLacpCfgWire>()), (16, 16));
    assert_eq!((IpsecSadbWire::SIZE, core::mem::size_of::<IpsecSadbWire>()), (24, 24));
    assert_eq!(IpsecEspSeqWire::SIZE, 16);

    let bond = BondLacpCfgWire::new(2, BOND_OP_HASH_SELECT, 0xDEAD_BEEF, 7);
    let bond_raw = bond.encode();
    assert_eq!(bond_raw.len(), 16);
    assert_eq!(BondLacpCfgWire::decode(&bond_raw), Some(bond));
    assert_eq!(
        BondLacpCfgWire::decode(&BondLacpCfgWire::default().encode()),
        Some(BondLacpCfgWire::default())
    );
    assert_eq!(BondLacpCfgWire::decode(&bond_raw[..15]), None);
    assert_eq!(BondLacpCfgWire::decode(&[]), None);

    let sadb = IpsecSadbWire::new(
        SADB_WIRE_OP_ADD,
        0x1001,
        [10, 20, 30, 40],
        SADB_EALG_AES_GCM16,
        SADB_AALG_SHA256HMAC,
        64,
        0x1122_3344_5566_7788,
    );
    let sadb_raw = sadb.encode();
    assert_eq!(sadb_raw.len(), 24);
    assert_eq!(IpsecSadbWire::decode(&sadb_raw), Some(sadb));
    assert_eq!(
        IpsecSadbWire::decode(&IpsecSadbWire::default().encode()),
        Some(IpsecSadbWire::default())
    );
    assert_eq!(IpsecSadbWire::decode(&sadb_raw[..23]), None);
    assert_eq!(IpsecSadbWire::decode(&[]), None);

    let seq = IpsecEspSeqWire::new(0x2002, 0x0102_0304_0506_0708, 1_400);
    let seq_raw = seq.encode();
    assert_eq!(seq_raw.len(), 16);
    assert_eq!(&seq_raw[0..4], &0x2002u32.to_le_bytes());
    assert_eq!(&seq_raw[4..12], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(&seq_raw[12..16], &1_400u32.to_le_bytes());
    assert_eq!(IpsecEspSeqWire::decode(&seq_raw), Some(seq));
    assert_eq!(
        IpsecEspSeqWire::decode(&IpsecEspSeqWire::default().encode()),
        Some(IpsecEspSeqWire::default())
    );
    assert_eq!(IpsecEspSeqWire::decode(&seq_raw[..15]), None);
    assert_eq!(IpsecEspSeqWire::decode(&[]), None);
}

#[test]
fn test_m142_03_create_and_destroy_bond_lacp_root_gate_eperm_and_unit_bounds() {
    let sub = BondIpsecEspSubsystem::new();

    assert_eq!(
        sub.create_bond_lacp_raw(NON_ROOT_EUID, 0, BOND_MODE_LACP),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.create_bond_lacp_raw(0, MAX_BOND_UNITS, BOND_MODE_LACP),
        Err(Errno::Einval)
    );
    assert_eq!(sub.create_bond_lacp_raw(0, 0, 0), Err(Errno::Einval));
    assert_eq!(sub.create_bond_lacp_raw(0, 0, 3), Err(Errno::Einval));
    assert_eq!(sub.active_bonds_count(), 0);

    assert_eq!(sub.create_bond_lacp_raw(0, 0, BOND_MODE_LACP), Ok(()));
    assert_eq!(sub.create_bond_lacp_raw(0, 0, BOND_MODE_LACP), Err(Errno::Eexist));
    assert_eq!(sub.create_bond_lacp_raw(0, 3, BOND_MODE_STATIC), Ok(()));
    assert_eq!(sub.active_bonds_count(), 2);

    assert_eq!(sub.destroy_bond_raw(NON_ROOT_EUID, 0), Err(Errno::Eperm));
    assert_eq!(sub.destroy_bond_raw(0, MAX_BOND_UNITS), Err(Errno::Einval));
    assert_eq!(sub.destroy_bond_raw(0, 1), Err(Errno::Enoent));
    assert_eq!(sub.destroy_bond_raw(0, 0), Ok(()));
    assert_eq!(sub.destroy_bond_raw(0, 0), Err(Errno::Enoent));
    assert_eq!(sub.active_bonds_count(), 1);
}

#[test]
fn test_m142_04_bond_add_distributing_port_and_flow_hash_egress_distribution() {
    let sub = BondIpsecEspSubsystem::new();

    assert_eq!(sub.bond_add_distributing_port_raw(MAX_BOND_UNITS, 1), Err(Errno::Einval));
    assert_eq!(sub.bond_add_distributing_port_raw(0, 1), Err(Errno::Enoent));
    assert_eq!(sub.bond_select_egress_port_raw(MAX_BOND_UNITS, 0), Err(Errno::Einval));
    assert_eq!(sub.bond_select_egress_port_raw(0, 0), Err(Errno::Enoent));

    sub.create_bond_lacp_raw(0, 0, BOND_MODE_LACP).unwrap();
    assert_eq!(sub.bond_add_distributing_port_raw(0, 0), Err(Errno::Einval));
    assert_eq!(sub.bond_select_egress_port_raw(0, 0), Err(Errno::Enoent));

    assert_eq!(sub.bond_add_distributing_port_raw(0, 10), Ok(1));
    assert_eq!(sub.bond_add_distributing_port_raw(0, 20), Ok(2));
    assert_eq!(sub.bond_add_distributing_port_raw(0, 30), Ok(3));
    assert_eq!(sub.bond_add_distributing_port_raw(0, 20), Ok(3));

    for (flow_hash, expected_port) in [(0, 10), (1, 20), (2, 30), (3, 10), (4, 20), (5, 30)] {
        assert_eq!(sub.bond_select_egress_port_raw(0, flow_hash), Ok(expected_port));
    }
    assert_eq!(sub.lacp_tx_selections_count(), 6);
}

#[test]
fn test_m142_05_sadb_add_and_delete_esp_sa_root_gate_and_validation() {
    let sub = BondIpsecEspSubsystem::new();
    let dst = [192, 168, 50, 2];

    assert_eq!(
        sub.sadb_add_esp_sa_raw(NON_ROOT_EUID, 0x100, dst, SADB_EALG_AES_GCM16, 0xAA),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.sadb_add_esp_sa_raw(0, 0, dst, SADB_EALG_AES_GCM16, 0xAA),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.sadb_add_esp_sa_raw(0, 255, dst, SADB_EALG_AES_GCM16, 0xAA),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.sadb_add_esp_sa_raw(0, 256, [0; 4], SADB_EALG_AES_GCM16, 0xAA),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.sadb_add_esp_sa_raw(0, 256, dst, SADB_EALG_AES_GCM16, 0),
        Err(Errno::Einval)
    );

    assert_eq!(
        sub.sadb_add_esp_sa_raw(0, 256, dst, SADB_EALG_AES_GCM16, 0xCAFE_1234),
        Ok(())
    );
    assert_eq!(
        sub.sadb_add_esp_sa_raw(0, 256, dst, SADB_EALG_AES_GCM16, 0xCAFE_1234),
        Err(Errno::Eexist)
    );
    assert_eq!((sub.active_esp_sas_count(), sub.sadb_sas_added_count()), (1, 1));

    assert_eq!(sub.sadb_delete_sa_raw(NON_ROOT_EUID, 256), Err(Errno::Eperm));
    assert_eq!(sub.sadb_delete_sa_raw(0, 999), Err(Errno::Enoent));
    assert_eq!(sub.sadb_delete_sa_raw(0, 256), Ok(()));
    assert_eq!(sub.sadb_delete_sa_raw(0, 256), Err(Errno::Enoent));
    assert_eq!((sub.active_esp_sas_count(), sub.sadb_sas_added_count()), (0, 1));
}
