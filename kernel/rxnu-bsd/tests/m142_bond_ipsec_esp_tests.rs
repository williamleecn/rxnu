//! Stage M142 (`v27.2.0`, Phase XXIX) — External Host Integration Tests for Darwin `if_bond`
//! (`bond0..bond3` IEEE `802.3ad` LACP Link Aggregator), `PF_KEY` (`AF_KEY = 29` `PF_KEY_V2`
//! `SADB` Security Association Database), `IPsec ESP` (`IPPROTO_ESP = 50` RFC 4303 64-bit Sliding
//! Anti-Replay Window & AEAD Frame Validator), `/dev/ipsec` `ioctl` Wire Codecs, and
//! `sysctl [1, 223]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::bond_ipsec_esp::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn write_user_slice(proc: &BsdProcess, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).unwrap();
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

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

#[test]
fn test_m142_06_esp_rfc4303_64bit_sliding_anti_replay_window_in_order_ooo_dup_and_stale() {
    let sub = BondIpsecEspSubsystem::new();
    let spi = 0x1420u32;

    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 1, 128), Err(Errno::Enoent));

    sub.sadb_add_esp_sa_raw(0, spi, [10, 0, 0, 1], SADB_EALG_AES_GCM16, 0xBEEF_9999)
        .unwrap();
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 0, 128), Err(Errno::Einval));

    // In-order packet progression (`1, 2, 3`) and immediate duplicate rejection (`2`).
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 1, 100), Ok(()));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 2, 100), Ok(()));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 3, 100), Ok(()));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 2, 100), Err(Errno::Eacces));
    assert_eq!(sub.esp_replay_drops_count(), 1);

    // Advance `max_seq` to `100` (shifts window cleanly past initial `1..=3` bitmap).
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 100, 200), Ok(()));

    // Out-of-order arrivals within the 64-packet window (`[37..=100]`, `diff = 0..=63`).
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 37, 50), Ok(()));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 68, 50), Ok(()));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 99, 50), Ok(()));

    // Duplicates within the 64-packet window must be rejected with `Eacces`.
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 100, 50), Err(Errno::Eacces));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 68, 50), Err(Errno::Eacces));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 37, 50), Err(Errno::Eacces));
    assert_eq!(sub.esp_replay_drops_count(), 4);

    // Stale packets older than the 64-packet window (`< max_seq - 64` and `== max_seq - 64`) -> `Eacces`.
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 36, 50), Err(Errno::Eacces));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 35, 50), Err(Errno::Eacces));
    assert_eq!(sub.esp_check_and_advance_replay_raw(spi, 1, 50), Err(Errno::Eacces));
    assert_eq!(
        (
            sub.esp_packets_verified_count(),
            sub.esp_replay_drops_count(),
            sub.esp_verified_bytes_count(),
        ),
        (7, 7, 650)
    );
}

#[test]
fn test_m142_07_ioctl_dev_ipsec_bond_cfg_sadb_sa_and_esp_verify_seq() {
    let sub = BondIpsecEspSubsystem::default();
    let vfs = RamFs::new(false);
    let user_proc = BsdProcess::spawn_new(14270, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let root_proc = BsdProcess::spawn_new(14271, 0, Arc::clone(&vfs), false);

    let user_va = map_user_rw(&user_proc, 0x5300_0000, 4096);
    let root_va = map_user_rw(&root_proc, 0x5300_0000, 4096);

    for cmd in [IPSEC_IOC_BOND_CFG, IPSEC_IOC_SADB_SA, IPSEC_IOC_ESP_VERIFY_SEQ] {
        assert_eq!(sub.ioctl_dev_ipsec(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_ipsec(0xDEAD_BEEF, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, 0xDEAD_0000, &root_proc), Err(Errno::Efault));

    // Non-root `Eperm` rejection on bond creation and SADB addition.
    write_user_slice(
        &user_proc,
        user_va,
        &BondLacpCfgWire::new(1, BOND_OP_CREATE_LACP, BOND_MODE_LACP, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, user_va, &user_proc), Err(Errno::Eperm));

    write_user_slice(
        &user_proc,
        user_va + 0x40,
        &IpsecSadbWire::new(
            SADB_WIRE_OP_ADD,
            0x2200,
            [10, 9, 0, 2],
            SADB_EALG_AES_GCM16,
            SADB_AALG_SHA256HMAC,
            64,
            0x7788,
        )
        .encode(),
    );
    assert_eq!(
        sub.ioctl_dev_ipsec(IPSEC_IOC_SADB_SA, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );

    // Root LACP bond lifecycle + egress hash selection.
    write_user_slice(
        &root_proc,
        root_va,
        &BondLacpCfgWire::new(1, BOND_OP_CREATE_LACP, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, root_va, &root_proc), Ok(0));

    for (port, expected_cnt) in [(11u32, 1u32), (22u32, 2u32)] {
        write_user_slice(
            &root_proc,
            root_va,
            &BondLacpCfgWire::new(1, BOND_OP_ADD_PORT, port, 0).encode(),
        );
        assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, root_va, &root_proc), Ok(0));
        let out = BondLacpCfgWire::decode(&read_user_vec(&root_proc, root_va, 16)).unwrap();
        assert_eq!(out.out_selected_port, expected_cnt);
    }

    write_user_slice(
        &root_proc,
        root_va,
        &BondLacpCfgWire::new(1, BOND_OP_HASH_SELECT, 1, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, root_va, &root_proc), Ok(0));
    assert_eq!(
        BondLacpCfgWire::decode(&read_user_vec(&root_proc, root_va, 16))
            .unwrap()
            .out_selected_port,
        22
    );

    write_user_slice(&root_proc, root_va, &BondLacpCfgWire::new(1, 99, 0, 0).encode());
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, root_va, &root_proc), Err(Errno::Einval));

    // Root SADB add + ESP sequence verification + duplicate drop + SADB delete + bond destroy.
    let sadb_va = root_va + 0x40;
    write_user_slice(
        &root_proc,
        sadb_va,
        &IpsecSadbWire::new(99, 0x2200, [10, 9, 0, 2], 0, 0, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_SADB_SA, sadb_va, &root_proc), Err(Errno::Einval));

    write_user_slice(
        &root_proc,
        sadb_va,
        &IpsecSadbWire::new(
            SADB_WIRE_OP_ADD,
            0x2200,
            [10, 9, 0, 2],
            SADB_EALG_AES_GCM16,
            SADB_AALG_SHA256HMAC,
            64,
            0x7788,
        )
        .encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_SADB_SA, sadb_va, &root_proc), Ok(0));

    let user_esp_va = user_va + 0x80;
    write_user_slice(&user_proc, user_esp_va, &IpsecEspSeqWire::new(0x2200, 10, 512).encode());
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_ESP_VERIFY_SEQ, user_esp_va, &user_proc), Ok(0));
    assert_eq!(
        sub.ioctl_dev_ipsec(IPSEC_IOC_ESP_VERIFY_SEQ, user_esp_va, &user_proc),
        Err(Errno::Eacces)
    );

    write_user_slice(
        &root_proc,
        sadb_va,
        &IpsecSadbWire::new(SADB_WIRE_OP_DELETE, 0x2200, [0; 4], 0, 0, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_SADB_SA, sadb_va, &root_proc), Ok(0));

    write_user_slice(
        &root_proc,
        root_va,
        &BondLacpCfgWire::new(1, BOND_OP_DESTROY, 0, 0).encode(),
    );
    assert_eq!(sub.ioctl_dev_ipsec(IPSEC_IOC_BOND_CFG, root_va, &root_proc), Ok(0));
    assert_eq!((sub.active_bonds_count(), sub.active_esp_sas_count()), (0, 0));
}

#[test]
fn test_m142_08_on_process_exit_preserves_system_global_bonds_and_sadb_sas() {
    let sub = BondIpsecEspSubsystem::new();
    sub.create_bond_lacp_raw(0, 2, BOND_MODE_LACP).unwrap();
    sub.bond_add_distributing_port_raw(2, 5).unwrap();
    sub.sadb_add_esp_sa_raw(0, 0x3300, [172, 16, 1, 1], SADB_EALG_AES_GCM16, 0x99)
        .unwrap();

    sub.on_process_exit(14280);

    assert_eq!((sub.active_bonds_count(), sub.active_esp_sas_count()), (1, 1));
    assert_eq!(sub.bond_select_egress_port_raw(2, 0), Ok(5));
    assert_eq!(sub.esp_check_and_advance_replay_raw(0x3300, 1, 256), Ok(()));
}

#[test]
fn test_m142_09_format_summary_and_telemetry_summary_exact_output() {
    let sub = BondIpsecEspSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "active_bonds=0 active_sas=0 lacp_selects=0 sas_added=0 esp_verified=0 esp_replay_drops=0 esp_bytes=0"
    );

    sub.create_bond_lacp_raw(0, 0, BOND_MODE_LACP).unwrap();
    sub.bond_add_distributing_port_raw(0, 1).unwrap();
    sub.bond_add_distributing_port_raw(0, 2).unwrap();
    assert_eq!(sub.bond_select_egress_port_raw(0, 3), Ok(2));

    sub.sadb_add_esp_sa_raw(0, 0x4400, [10, 88, 0, 1], SADB_EALG_AES_GCM16, 0xABCD)
        .unwrap();
    sub.esp_check_and_advance_replay_raw(0x4400, 5, 1_024).unwrap();
    assert_eq!(
        sub.esp_check_and_advance_replay_raw(0x4400, 5, 1_024),
        Err(Errno::Eacces)
    );

    let expected =
        "active_bonds=1 active_sas=1 lacp_selects=1 sas_added=1 esp_verified=1 esp_replay_drops=1 esp_bytes=1024";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
