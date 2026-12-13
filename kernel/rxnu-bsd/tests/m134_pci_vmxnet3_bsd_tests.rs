//! Stage M134 (`v25.4.0`, Phase XXVII) — External Host Integration Tests for BSD `/dev/vmxnet0`
//! (`PciVmxnet3Subsystem`), VMware `vmxnet3` Paravirtual `10GbE` (`10_000 Mb/s`) Ethernet NIC
//! (`15ad:07b0`, Intel VT-d Domain `27`, `IOVA = 0x4400_0000`) Presence Attach,
//! `Vmxnet3InfoWire` (24B) & `Vmxnet3TxProbeWire` (8B) Codecs, IEEE 802.3 Frame Bounds (`14..=1518`),
//! Status Snapshot Reads, `/dev/vmxnet0` `ioctl`s, Even-Parity `SeqLock` Telemetry, and `sysctl [1, 215]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_vmxnet3::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m134_01_pci_vmxnet3_constants() {
    assert_eq!(DEV_VMXNET0_PATH, "/dev/vmxnet0");
    assert_eq!(KERN_PCI_VMXNET3_SUMMARY_OID, 215);
    assert_eq!(CTL_KERN_PCI_VMXNET3_SUMMARY, 215);
    assert_eq!(VMXNET3_VTD_DOMAIN_ID, 27);
    assert_eq!(VMXNET3_DMA_IOVA_BASE, 0x4400_0000);
    assert_eq!((VMXNET3_VENDOR_ID, VMXNET3_DEVICE_ID), (0x15AD, 0x07B0));
    assert_eq!(VMXNET3_SPEED_10GBE_MBPS, 10_000);
    assert_eq!((VMXNET3_IOC_GET_INFO, VMXNET3_IOC_TX_PROBE), (0x4018_5601, 0xC008_5602));
    assert_eq!((VMXNET3_INFO_WIRE_LEN, VMXNET3_TX_PROBE_WIRE_LEN), (24, 8));
    assert_eq!(
        (VMXNET3_ETH_MIN_FRAME_LEN, VMXNET3_ETH_MAX_FRAME_LEN, VMXNET3_DEFAULT_PROBE_FRAME_LEN),
        (14, 1518, 64)
    );
    assert_eq!(VMXNET3_DEFAULT_MAC, [0x52, 0x54, 0x00, 0x15, 0xAD, 0x07]);
}

#[test]
fn test_m134_02_vmxnet3_info_24b_and_tx_probe_8b_wire_codecs() {
    assert_eq!((Vmxnet3InfoWire::SIZE, VMXNET3_INFO_WIRE_LEN), (24, 24));
    assert_eq!((Vmxnet3TxProbeWire::SIZE, VMXNET3_TX_PROBE_WIRE_LEN), (8, 8));

    let mac = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x01];
    let info = Vmxnet3InfoWire::new(0x15AD, 0x07B0, 27, 1, 10_000, 0x0001_0001, mac, 1);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 24);
    assert_eq!(Vmxnet3InfoWire::decode(&info_bytes), Some(info));
    assert_eq!(
        Vmxnet3InfoWire::decode(&Vmxnet3InfoWire::zeroed().encode()),
        Some(Vmxnet3InfoWire::default())
    );
    assert_eq!(Vmxnet3InfoWire::decode(&info_bytes[..23]), None);
    assert_eq!(Vmxnet3InfoWire::decode(&[]), None);

    let probe = Vmxnet3TxProbeWire::new(64, 9);
    let probe_bytes = probe.encode();
    assert_eq!(probe_bytes.len(), 8);
    assert_eq!(Vmxnet3TxProbeWire::decode(&probe_bytes), Some(probe));

    let req = Vmxnet3TxProbeWire::new_req(128);
    assert_eq!((req.frame_len, req.out_tx_pkts), (128, 0));
    assert_eq!(Vmxnet3TxProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(
        Vmxnet3TxProbeWire::decode(&Vmxnet3TxProbeWire::zeroed().encode()),
        Some(Vmxnet3TxProbeWire::default())
    );
    assert_eq!(Vmxnet3TxProbeWire::decode(&probe_bytes[..7]), None);
    assert_eq!(Vmxnet3TxProbeWire::decode(&[]), None);

    let mut buf = [0u8; VMXNET3_ETH_MAX_FRAME_LEN];
    assert!(fill_vmxnet3_probe_frame(mac, 13, &mut buf).is_none());
    assert!(fill_vmxnet3_probe_frame(mac, 1519, &mut buf).is_none());
    let f64 = fill_vmxnet3_probe_frame(mac, 64, &mut buf).unwrap();
    assert_eq!((f64.len(), &f64[0..6], &f64[6..12], &f64[12..14]), (64, &[0xFF; 6][..], &mac[..], &[0x88, 0xB5][..]));
}

#[test]
fn test_m134_03_attach_pci_presence_and_query_nic_info_raw() {
    let sub = PciVmxnet3Subsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, VMXNET3_VTD_DOMAIN_ID);

    let hw_mac = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x01];
    sub.attach_pci_presence(true, 0x0001_0001, hw_mac, true, 10_000, 27);
    assert!(sub.hw_attached());

    let info = sub.query_nic_info_raw();
    assert_eq!(
        (
            info.vendor_id,
            info.device_id,
            info.vtd_domain,
            info.hw_online,
            info.speed_mbps,
            info.ver_mask,
            info.mac,
            info.link_up,
        ),
        (0x15AD, 0x07B0, 27, 1, 10_000, 0x0001_0001, hw_mac, 1)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Zero arguments fall back to canonical `vmxnet3` `10GbE` & VT-d Domain `27` defaults.
    sub.attach_pci_presence(false, 0, [0u8; 6], true, 0, 0);
    let fallback = sub.query_nic_info_raw();
    assert_eq!(
        (fallback.hw_online, fallback.vtd_domain, fallback.speed_mbps, fallback.ver_mask, fallback.mac),
        (0, VMXNET3_VTD_DOMAIN_ID, VMXNET3_SPEED_10GBE_MBPS, VMXNET3_DEFAULT_VER_MASK, VMXNET3_DEFAULT_MAC)
    );
}

#[test]
fn test_m134_04_transmit_eth_frame_raw_ieee8023_bounds_and_einval_rejection() {
    let sub = PciVmxnet3Subsystem::new();
    sub.attach_pci_presence(true, 1, VMXNET3_DEFAULT_MAC, true, 10_000, 27);
    let seq_before = sub.telemetry_sequence();

    // Runt (`< 14` bytes) and oversized (`> 1518` bytes) frames fail with `Einval` without mutating SeqLock.
    assert_eq!(sub.transmit_eth_frame_raw(&[]), Err(Errno::Einval));
    assert_eq!(sub.transmit_eth_frame_raw(&[0xAA; 13]), Err(Errno::Einval));
    assert_eq!(sub.transmit_eth_frame_raw(&[0xBB; 1519]), Err(Errno::Einval));
    assert_eq!(sub.write_at(0, &[0xCC; 2048]), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!((sub.telemetry_snapshot().tx_probes, sub.telemetry_snapshot().tx_bytes), (0, 0));

    // Exact boundary sizes `14B`, `64B`, and `1518B` succeed and accumulate `tx_probes` & `tx_bytes`.
    assert_eq!(sub.transmit_eth_frame_raw(&[0x11; 14]), Ok(14));
    assert_eq!(sub.transmit_eth_frame_raw(&[0x22; 64]), Ok(64));
    assert_eq!(sub.write_at(0, &[0x33; 1518]), Ok(1518));

    let snap = sub.telemetry_snapshot();
    assert_eq!((snap.tx_probes, snap.tx_bytes), (3, 14 + 64 + 1518));
}

#[test]
fn test_m134_05_read_status_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciVmxnet3Subsystem::new();
    let mac = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x27];
    sub.attach_pci_presence(true, 1, mac, true, 10_000, 27);

    let expected = sub.format_status_snapshot();
    assert!(expected.starts_with(
        "VMwareVmxnet3 15ad:07b0 hw_pci=1 vtd_domain=27 iova=0x44000000 speed_mbps=10000 link_up=1 mac=52:54:00:15:ad:27"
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
    assert_eq!(&head, b"VMwareVmxnet3");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 64, &mut head), Ok(0));
}

#[test]
fn test_m134_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciVmxnet3Subsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    let mac = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x07];
    sub.attach_pci_presence(true, 1, mac, true, 10_000, 27);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let info = sub.query_nic_info_raw();
    assert_eq!((info.vendor_id, info.device_id, info.speed_mbps), (0x15AD, 0x07B0, 10_000));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.transmit_eth_frame_raw(&[0x5A; 64]), Ok(64));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=27 speed_mbps=10000 link_up=1 mac=52:54:00:15:ad:07 info_queries=1 tx_probes=1 tx_bytes=64 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m134_07_ioctl_dev_vmxnet0_get_info_and_tx_probe() {
    let sub = PciVmxnet3Subsystem::new();
    let mac = [0x52, 0x54, 0x00, 0x15, 0xAD, 0x01];
    sub.attach_pci_presence(true, 0x0000_0001, mac, true, 10_000, 27);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(13407, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5200_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [VMXNET3_IOC_GET_INFO, VMXNET3_IOC_TX_PROBE] {
        assert_eq!(sub.ioctl_dev_vmxnet0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_vmxnet0(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_vmxnet0(VMXNET3_IOC_GET_INFO, va, &proc), Ok(0));
    let info_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va, VMXNET3_INFO_WIRE_LEN).unwrap()
    };
    let info_out = Vmxnet3InfoWire::decode(&info_raw).unwrap();
    assert_eq!(
        (info_out.vendor_id, info_out.device_id, info_out.vtd_domain, info_out.hw_online, info_out.speed_mbps, info_out.mac, info_out.link_up),
        (0x15AD, 0x07B0, 27, 1, 10_000, mac, 1)
    );

    let probe_req = Vmxnet3TxProbeWire::new_req(64);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &probe_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmxnet0(VMXNET3_IOC_TX_PROBE, va + 0x40, &proc), Ok(0));
    let probe_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x40, VMXNET3_TX_PROBE_WIRE_LEN).unwrap()
    };
    assert_eq!(Vmxnet3TxProbeWire::decode(&probe_raw), Some(Vmxnet3TxProbeWire::new(64, 1)));

    let probe_max = Vmxnet3TxProbeWire::new_req(1518);
    proc.task.vm.lock().write_user_bytes(va + 0x60, &probe_max.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_vmxnet0(VMXNET3_IOC_TX_PROBE, va + 0x60, &proc), Ok(0));
    let probe_max_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x60, VMXNET3_TX_PROBE_WIRE_LEN).unwrap()
    };
    assert_eq!(Vmxnet3TxProbeWire::decode(&probe_max_raw), Some(Vmxnet3TxProbeWire::new(1518, 2)));

    for bad_len in [0u32, 13, 1519, 9000] {
        let bad_req = Vmxnet3TxProbeWire::new_req(bad_len);
        proc.task.vm.lock().write_user_bytes(va + 0x80, &bad_req.encode()).unwrap();
        assert_eq!(sub.ioctl_dev_vmxnet0(VMXNET3_IOC_TX_PROBE, va + 0x80, &proc), Err(Errno::Einval));
    }
    assert_eq!(sub.telemetry_snapshot().tx_bytes, 64 + 1518);
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}
