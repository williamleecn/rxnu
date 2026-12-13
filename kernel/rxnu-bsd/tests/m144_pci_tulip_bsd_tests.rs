//! Stage M144 (`v27.4.0`, Phase XXIX) — External Host Integration Tests for BSD
//! `/dev/tulip0` (`PciTulipSubsystem`), DECchip `21143` `tulip` `100MbE` (`100 Mb/s`) Fast
//! Ethernet NIC (`1011:0019`, Intel VT-d Domain `29`, `IOVA = 0x4600_0000`) Presence Attach,
//! `TulipInfoWire` (24B) & `TulipTxProbeWire` (8B) Codecs, IEEE 802.3 Frame Bounds
//! (`14..=1518`), Status Snapshot Reads, `/dev/tulip0` `ioctl`s, Even-Parity `SeqLock`
//! Telemetry, and `sysctl [1, 225]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_tulip::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m144_01_pci_tulip_constants() {
    assert_eq!(DEV_TULIP0_PATH, "/dev/tulip0");
    assert_eq!(KERN_PCI_TULIP_SUMMARY_OID, 225);
    assert_eq!(CTL_KERN_PCI_TULIP_SUMMARY, 225);
    assert_eq!(TULIP_VTD_DOMAIN_ID, 29);
    assert_eq!(TULIP_DMA_IOVA_BASE, 0x4600_0000);
    assert_eq!((TULIP_VENDOR_ID, TULIP_DEVICE_ID), (0x1011, 0x0019));
    assert_eq!(TULIP_SPEED_100M_MBPS, 100);
    assert_eq!((TULIP_IOC_GET_INFO, TULIP_IOC_TX_PROBE), (0x4018_5401, 0xC008_5402));
    assert_eq!((TULIP_INFO_WIRE_LEN, TULIP_TX_PROBE_WIRE_LEN), (24, 8));
    assert_eq!(
        (
            TULIP_ETH_MIN_FRAME_LEN,
            TULIP_ETH_MAX_FRAME_LEN,
            TULIP_DEFAULT_PROBE_FRAME_LEN,
        ),
        (14, 1518, 64)
    );
    assert_eq!(TULIP_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x10, 0x11, 0x19]);
    assert_eq!(TULIP_DEFAULT_CSR5_STATUS, 0x0066_0000);
}

#[test]
fn test_m144_02_tulip_info_24b_and_tx_probe_8b_wire_codecs() {
    assert_eq!((TulipInfoWire::SIZE, TULIP_INFO_WIRE_LEN), (24, 24));
    assert_eq!((TulipTxProbeWire::SIZE, TULIP_TX_PROBE_WIRE_LEN), (8, 8));

    let mac = [0x52, 0x54, 0x00, 0x10, 0x11, 0x01];
    let info = TulipInfoWire::new(0x1011, 0x0019, 29, 1, 100, 0x0066_0000, mac, 1);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 24);
    assert_eq!(TulipInfoWire::decode(&info_bytes), Some(info));
    assert_eq!(
        TulipInfoWire::decode(&TulipInfoWire::zeroed().encode()),
        Some(TulipInfoWire::default())
    );
    assert_eq!(TulipInfoWire::decode(&info_bytes[..23]), None);
    assert_eq!(TulipInfoWire::decode(&[]), None);

    let probe = TulipTxProbeWire::new(64, 5);
    let probe_bytes = probe.encode();
    assert_eq!(probe_bytes.len(), 8);
    assert_eq!(TulipTxProbeWire::decode(&probe_bytes), Some(probe));

    let req = TulipTxProbeWire::new_req(256);
    assert_eq!((req.frame_len, req.out_tx_pkts), (256, 0));
    assert_eq!(TulipTxProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(
        TulipTxProbeWire::decode(&TulipTxProbeWire::zeroed().encode()),
        Some(TulipTxProbeWire::default())
    );
    assert_eq!(TulipTxProbeWire::decode(&probe_bytes[..7]), None);
    assert_eq!(TulipTxProbeWire::decode(&[]), None);

    let mut buf = [0u8; TULIP_ETH_MAX_FRAME_LEN];
    assert!(fill_tulip_probe_frame(mac, 13, &mut buf).is_none());
    assert!(fill_tulip_probe_frame(mac, 1519, &mut buf).is_none());
    let f64 = fill_tulip_probe_frame(mac, 64, &mut buf).unwrap();
    assert_eq!(
        (f64.len(), &f64[0..6], &f64[6..12], &f64[12..14]),
        (64, &[0xFF; 6][..], &mac[..], &[0x88, 0xB5][..])
    );
    assert_eq!(&f64[14..42], b"DEC21143-TULIP-100M-TX-PROBE");
}

#[test]
fn test_m144_03_attach_pci_presence_and_query_nic_info_raw() {
    let sub = PciTulipSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, TULIP_VTD_DOMAIN_ID);

    let hw_mac = [0x52, 0x54, 0x00, 0x10, 0x11, 0x29];
    sub.attach_pci_presence(true, 0x0066_0000, hw_mac, true, 100, 29);
    assert!(sub.hw_attached());

    let info = sub.query_nic_info_raw();
    assert_eq!(
        (
            info.vendor_id,
            info.device_id,
            info.vtd_domain,
            info.hw_online,
            info.speed_mbps,
            info.csr5_status,
            info.mac,
            info.link_up,
        ),
        (0x1011, 0x0019, 29, 1, 100, 0x0066_0000, hw_mac, 1)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Zero arguments fall back to canonical DECchip `21143` `100MbE` & VT-d Domain `29` defaults.
    sub.attach_pci_presence(false, 0, [0u8; 6], true, 0, 0);
    let fallback = sub.query_nic_info_raw();
    assert_eq!(
        (
            fallback.hw_online,
            fallback.vtd_domain,
            fallback.speed_mbps,
            fallback.csr5_status,
            fallback.mac,
        ),
        (
            0,
            TULIP_VTD_DOMAIN_ID,
            TULIP_SPEED_100M_MBPS,
            TULIP_DEFAULT_CSR5_STATUS,
            TULIP_DEFAULT_MAC,
        )
    );
}

#[test]
fn test_m144_04_transmit_eth_frame_raw_ieee8023_bounds_and_einval_rejection() {
    let sub = PciTulipSubsystem::new();
    sub.attach_pci_presence(
        true,
        TULIP_DEFAULT_CSR5_STATUS,
        TULIP_DEFAULT_MAC,
        true,
        100,
        29,
    );
    let seq_before = sub.telemetry_sequence();

    // Runt (`< 14` bytes) and oversized (`> 1518` bytes) frames fail with `Einval` without mutating SeqLock.
    assert_eq!(sub.transmit_eth_frame_raw(&[]), Err(Errno::Einval));
    assert_eq!(sub.transmit_eth_frame_raw(&[0xAA; 13]), Err(Errno::Einval));
    assert_eq!(sub.transmit_eth_frame_raw(&[0xBB; 1519]), Err(Errno::Einval));
    assert_eq!(sub.write_at(0, &[0xCC; 2048]), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(
        (sub.telemetry_snapshot().tx_probes, sub.telemetry_snapshot().tx_bytes),
        (0, 0)
    );

    // Exact boundary sizes `14B`, `64B`, and `1518B` succeed and accumulate `tx_probes` & `tx_bytes`.
    assert_eq!(sub.transmit_eth_frame_raw(&[0x11; 14]), Ok(14));
    assert_eq!(sub.transmit_eth_frame_raw(&[0x22; 64]), Ok(64));
    assert_eq!(sub.write_at(0, &[0x33; 1518]), Ok(1518));

    let snap = sub.telemetry_snapshot();
    assert_eq!((snap.tx_probes, snap.tx_bytes), (3, 14 + 64 + 1518));
}

#[test]
fn test_m144_05_read_status_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciTulipSubsystem::new();
    let mac = [0x52, 0x54, 0x00, 0x10, 0x11, 0x29];
    sub.attach_pci_presence(true, TULIP_DEFAULT_CSR5_STATUS, mac, true, 100, 29);

    let expected = sub.format_status_snapshot();
    assert!(expected.starts_with(
        "DecTulip21143 1011:0019 hw_pci=1 vtd_domain=29 iova=0x46000000 speed_mbps=100 link_up=1 mac=52:54:00:10:11:29"
    ));
    assert_eq!(sub.poll_readiness(), (expected.len(), true));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 29];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 13];
    assert_eq!(sub.read_at(0, &mut head), Ok(13));
    assert_eq!(&head, b"DecTulip21143");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 64, &mut head), Ok(0));
}

#[test]
fn test_m144_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciTulipSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    let mac = [0x52, 0x54, 0x00, 0x10, 0x11, 0x19];
    sub.attach_pci_presence(true, TULIP_DEFAULT_CSR5_STATUS, mac, true, 100, 29);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let info = sub.query_nic_info_raw();
    assert_eq!(
        (info.vendor_id, info.device_id, info.speed_mbps),
        (0x1011, 0x0019, 100)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.transmit_eth_frame_raw(&[0x5A; 64]), Ok(64));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=29 speed_mbps=100 link_up=1 mac=52:54:00:10:11:19 info_queries=1 tx_probes=1 tx_bytes=64 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m144_07_ioctl_dev_tulip0_get_info_and_tx_probe() {
    let sub = PciTulipSubsystem::new();
    let mac = [0x52, 0x54, 0x00, 0x10, 0x11, 0x01];
    sub.attach_pci_presence(true, 0x0066_0000, mac, true, 100, 29);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(14407, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5400_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [TULIP_IOC_GET_INFO, TULIP_IOC_TX_PROBE] {
        assert_eq!(sub.ioctl_dev_tulip0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_tulip0(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_tulip0(TULIP_IOC_GET_INFO, va, &proc), Ok(0));
    let info_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va, TULIP_INFO_WIRE_LEN).unwrap()
    };
    let info_out = TulipInfoWire::decode(&info_raw).unwrap();
    assert_eq!(
        (
            info_out.vendor_id,
            info_out.device_id,
            info_out.vtd_domain,
            info_out.hw_online,
            info_out.speed_mbps,
            info_out.csr5_status,
            info_out.mac,
            info_out.link_up,
        ),
        (0x1011, 0x0019, 29, 1, 100, 0x0066_0000, mac, 1)
    );

    let probe_req = TulipTxProbeWire::new_req(64);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &probe_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tulip0(TULIP_IOC_TX_PROBE, va + 0x40, &proc), Ok(0));
    let probe_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x40, TULIP_TX_PROBE_WIRE_LEN).unwrap()
    };
    assert_eq!(
        TulipTxProbeWire::decode(&probe_raw),
        Some(TulipTxProbeWire::new(64, 1))
    );

    let probe_max = TulipTxProbeWire::new_req(1518);
    proc.task.vm.lock().write_user_bytes(va + 0x60, &probe_max.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_tulip(TULIP_IOC_TX_PROBE, va + 0x60, &proc), Ok(0));
    let probe_max_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x60, TULIP_TX_PROBE_WIRE_LEN).unwrap()
    };
    assert_eq!(
        TulipTxProbeWire::decode(&probe_max_raw),
        Some(TulipTxProbeWire::new(1518, 2))
    );

    for bad_len in [0u32, 13, 1519, 9000] {
        let bad_req = TulipTxProbeWire::new_req(bad_len);
        proc.task.vm.lock().write_user_bytes(va + 0x80, &bad_req.encode()).unwrap();
        assert_eq!(
            sub.ioctl_dev_tulip0(TULIP_IOC_TX_PROBE, va + 0x80, &proc),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.telemetry_snapshot().tx_bytes, 64 + 1518);
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}
