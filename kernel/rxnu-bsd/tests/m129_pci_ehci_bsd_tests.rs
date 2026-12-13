//! Stage M129 (`v24.4.0`, Phase XXVI) — External Host Integration Tests for BSD `/dev/ehci0`
//! (`PciEhciSubsystem`), Intel ICH9 USB 2.0 High-Speed (`480 Mb/s`) EHCI (`8086:293a`, Intel VT-d
//! Domain `26`, `IOVA = 0x4300_0000`) Presence Attach, `EhciHcInfoWire` (16B),
//! `EhciPortStatusWire` (8B), & `EhciDevDescWire` (24B) Codecs, 6-Port Root-Hub `PORTSC` & 18B
//! USB 2.0 High-Speed Device Descriptor Queries, Topology Snapshot Reads, `/dev/ehci0` `ioctl`s,
//! Lock-Free `SeqLock` Even-Parity Telemetry, and `sysctl [1, 210]` Summary Formatting.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_ehci::{
    EhciDevDescWire, EhciHcInfoWire, EhciPortStatusWire, PciEhciSubsystem,
    CTL_KERN_PCI_EHCI_USB2_SUMMARY, DEV_EHCI0_PATH, EHCI_DEFAULT_NUM_PORTS,
    EHCI_DEV_DESC_WIRE_LEN, EHCI_DMA_IOVA_BASE, EHCI_FALLBACK_USB2_DEV_DESC,
    EHCI_HC_INFO_WIRE_LEN, EHCI_ICH9_DEVICE_ID, EHCI_INTEL_VENDOR_ID, EHCI_IOC_GET_DEV_DESC,
    EHCI_IOC_GET_HC_INFO, EHCI_IOC_PORT_STATUS, EHCI_PORTSC_POWERED,
    EHCI_PORTSC_POWERED_ENABLED_CONNECTED, EHCI_PORT_STATUS_WIRE_LEN, EHCI_QTD_STATUS_OK,
    EHCI_SPEC_VERSION_1_0, EHCI_USB2_DEV_DESC_LEN, EHCI_USB_APPLE_HS_PID, EHCI_USB_APPLE_VID,
    EHCI_USB_BCD_2_0, EHCI_USB_DT_DEVICE, EHCI_USB_EP0_MAX_PACKET_HS, EHCI_VTD_DOMAIN_ID,
    KERN_PCI_EHCI_USB2_SUMMARY_OID,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m129_01_pci_ehci_constants() {
    assert_eq!(DEV_EHCI0_PATH, "/dev/ehci0");
    assert_eq!(KERN_PCI_EHCI_USB2_SUMMARY_OID, 210);
    assert_eq!(CTL_KERN_PCI_EHCI_USB2_SUMMARY, 210);
    assert_eq!(EHCI_VTD_DOMAIN_ID, 26);
    assert_eq!(EHCI_DMA_IOVA_BASE, 0x4300_0000);
    assert_eq!((EHCI_INTEL_VENDOR_ID, EHCI_ICH9_DEVICE_ID), (0x8086, 0x293A));
    assert_eq!(EHCI_SPEC_VERSION_1_0, 0x0100);
    assert_eq!(EHCI_USB2_DEV_DESC_LEN, 18);
    assert_eq!(EHCI_IOC_GET_HC_INFO, 0x4010_4501);
    assert_eq!(EHCI_IOC_PORT_STATUS, 0xC008_4502);
    assert_eq!(EHCI_IOC_GET_DEV_DESC, 0xC018_4503);
    assert_eq!(
        (EHCI_HC_INFO_WIRE_LEN, EHCI_PORT_STATUS_WIRE_LEN, EHCI_DEV_DESC_WIRE_LEN),
        (16, 8, 24)
    );
    assert_eq!(
        (
            EHCI_USB_DT_DEVICE,
            EHCI_USB_BCD_2_0,
            EHCI_USB_EP0_MAX_PACKET_HS,
            EHCI_USB_APPLE_VID,
            EHCI_USB_APPLE_HS_PID,
        ),
        (1, 0x0200, 64, 0x05AC, 0x8006)
    );
}

#[test]
fn test_m129_02_ehci_hc_info_16b_port_status_8b_and_dev_desc_24b_wire_codecs() {
    assert_eq!((EhciHcInfoWire::SIZE, EHCI_HC_INFO_WIRE_LEN), (16, 16));
    assert_eq!((EhciPortStatusWire::SIZE, EHCI_PORT_STATUS_WIRE_LEN), (8, 8));
    assert_eq!((EhciDevDescWire::SIZE, EHCI_DEV_DESC_WIRE_LEN), (24, 24));

    let hc = EhciHcInfoWire::new(0x8086, 0x293A, 26, 1, 0x0100, 6, 0x01, 0x1A2B);
    let hc_bytes = hc.encode();
    assert_eq!(hc_bytes.len(), 16);
    assert_eq!(EhciHcInfoWire::decode(&hc_bytes), Some(hc));
    assert_eq!(
        EhciHcInfoWire::decode(&EhciHcInfoWire::zeroed().encode()),
        Some(EhciHcInfoWire::default())
    );
    assert_eq!(EhciHcInfoWire::decode(&hc_bytes[..15]), None);
    assert_eq!(EhciHcInfoWire::decode(&[]), None);

    let port = EhciPortStatusWire::new(0, EHCI_PORTSC_POWERED_ENABLED_CONNECTED);
    let port_bytes = port.encode();
    assert_eq!(port_bytes.len(), 8);
    assert_eq!(EhciPortStatusWire::decode(&port_bytes), Some(port));
    let port_req = EhciPortStatusWire::new_req(5);
    assert_eq!((port_req.port_index, port_req.status), (5, 0));
    assert_eq!(EhciPortStatusWire::decode(&port_req.encode()), Some(port_req));
    assert_eq!(
        EhciPortStatusWire::decode(&EhciPortStatusWire::zeroed().encode()),
        Some(EhciPortStatusWire::default())
    );
    assert_eq!(EhciPortStatusWire::decode(&port_bytes[..7]), None);
    assert_eq!(EhciPortStatusWire::decode(&[]), None);

    let dd = EhciDevDescWire::new(0, EHCI_QTD_STATUS_OK, EHCI_FALLBACK_USB2_DEV_DESC);
    let dd_bytes = dd.encode();
    assert_eq!(dd_bytes.len(), 24);
    assert_eq!(EhciDevDescWire::decode(&dd_bytes), Some(dd));
    let dd_req = EhciDevDescWire::new_req(3);
    assert_eq!((dd_req.port_index, dd_req.status, dd_req.desc), (3, 0, [0u8; 18]));
    assert_eq!(EhciDevDescWire::decode(&dd_req.encode()), Some(dd_req));
    assert_eq!(
        EhciDevDescWire::decode(&EhciDevDescWire::zeroed().encode()),
        Some(EhciDevDescWire::default())
    );
    assert_eq!(EhciDevDescWire::decode(&dd_bytes[..23]), None);
    assert_eq!(EhciDevDescWire::decode(&[]), None);
}

#[test]
fn test_m129_03_attach_pci_presence_and_query_hc_info_raw() {
    let sub = PciEhciSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, EHCI_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 0x0100, 6, 0x01, 26);
    assert!(sub.hw_attached());

    let hc1 = sub.query_hc_info_raw();
    assert_eq!(
        (
            hc1.vendor_id,
            hc1.device_id,
            hc1.vtd_domain,
            hc1.hw_online,
            hc1.hci_version,
            hc1.num_ports,
            hc1.connected_mask,
            hc1.uframe_index,
        ),
        (0x8086, 0x293A, 26, 1, 0x0100, 6, 0x01, 1)
    );
    let hc2 = sub.query_hc_info_raw();
    assert_eq!(hc2.uframe_index, 2);

    // Zero `hci_version`, `num_ports`, and `vtd_domain` fall back to canonical ICH9 EHCI defaults.
    sub.attach_pci_presence(false, 0, 0, 0x01, 0);
    let snap = sub.telemetry_snapshot();
    assert!(!snap.hw_pci);
    assert_eq!(
        (snap.hci_version, snap.num_ports, snap.vtd_domain),
        (EHCI_SPEC_VERSION_1_0, EHCI_DEFAULT_NUM_PORTS, EHCI_VTD_DOMAIN_ID)
    );
}

#[test]
fn test_m129_04_query_port_status_raw_and_get_usb2_device_descriptor_raw() {
    let sub = PciEhciSubsystem::new();
    sub.attach_pci_presence(true, 0x0100, 6, 0x01, 26);

    assert_eq!(sub.query_port_status_raw(0), Ok(EHCI_PORTSC_POWERED_ENABLED_CONNECTED));
    for port in 1..6u8 {
        assert_eq!(sub.query_port_status_raw(port), Ok(EHCI_PORTSC_POWERED));
    }

    let probes_before = sub.telemetry_snapshot().port_probes;
    assert_eq!(probes_before, 6);
    for bad_port in [6u8, 7, 15, u8::MAX] {
        assert_eq!(sub.query_port_status_raw(bad_port), Err(Errno::Einval));
    }
    assert_eq!(sub.telemetry_snapshot().port_probes, probes_before);

    let desc = sub.get_device_descriptor_raw(0).unwrap();
    assert_eq!(desc.len(), EHCI_USB2_DEV_DESC_LEN);
    assert!(desc[0] == 18 && desc[1] == 1 && desc[2] == 0x00 && desc[3] == 0x02);
    assert_eq!(u16::from_le_bytes([desc[2], desc[3]]), EHCI_USB_BCD_2_0);
    assert_eq!(desc[7], EHCI_USB_EP0_MAX_PACKET_HS);
    assert_eq!(u16::from_le_bytes([desc[8], desc[9]]), EHCI_USB_APPLE_VID);
    assert_eq!(u16::from_le_bytes([desc[10], desc[11]]), EHCI_USB_APPLE_HS_PID);

    let xfers_before = sub.telemetry_snapshot().async_desc_xfers;
    assert_eq!(xfers_before, 1);
    for bad_port in [6u8, 12, u8::MAX] {
        assert_eq!(sub.get_device_descriptor_raw(bad_port), Err(Errno::Einval));
    }
    assert_eq!(sub.telemetry_snapshot().async_desc_xfers, xfers_before);
}

#[test]
fn test_m129_05_read_topology_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciEhciSubsystem::new();
    sub.attach_pci_presence(true, 0x0100, 6, 0x01, 26);

    let expected_topo = sub.format_topology_snapshot();
    assert!(expected_topo.starts_with(
        "AppleUSBEHCI 8086:293a hw_pci=1 vtd_domain=26 iova=0x43000000 hci_ver=0x0100 ports=6 connected_mask=0x1"
    ));
    assert_eq!(sub.poll_readiness(), (expected_topo.len(), false));
    assert_eq!(sub.read_topology_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 31];
    loop {
        let n = sub.read_topology_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected_topo);

    let mut head = [0u8; 12];
    assert_eq!(sub.read_at(0, &mut head), Ok(12));
    assert_eq!(&head, b"AppleUSBEHCI");
    assert_eq!(sub.read_topology_bytes(expected_topo.len(), &mut head), Ok(0));
    assert_eq!(sub.read_topology_bytes(expected_topo.len() + 64, &mut head), Ok(0));
}

#[test]
fn test_m129_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciEhciSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, 0x0100, 6, 0x01, 26);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let hc = sub.query_hc_info_raw();
    assert_eq!((hc.vendor_id, hc.device_id), (0x8086, 0x293A));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.query_port_status_raw(0), Ok(EHCI_PORTSC_POWERED_ENABLED_CONNECTED));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2), (0, 2));

    let desc = sub.get_device_descriptor_raw(0).unwrap();
    assert_eq!((desc[0], desc[1], desc[2], desc[3]), (18, 1, 0x00, 0x02));
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));

    let snap = sub.telemetry_snapshot();
    assert!(snap.hw_pci);
    assert_eq!(
        (
            snap.vtd_domain,
            snap.hci_version,
            snap.num_ports,
            snap.connected_mask,
            snap.uframe_queries,
            snap.port_probes,
            snap.async_desc_xfers,
        ),
        (26, 0x0100, 6, 0x01, 1, 1, 1)
    );

    let expected =
        "hw_pci=1 vtd_domain=26 hci_ver=0x0100 ports=6 connected_mask=0x1 uframe_queries=1 port_probes=1 async_desc_xfers=1 seqlock_seq=8";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m129_07_ioctl_dev_ehci0_hc_info_port_status_and_usb2_dev_desc() {
    let sub = PciEhciSubsystem::new();
    sub.attach_pci_presence(true, 0x0100, 6, 0x01, 26);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12910, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4F00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [EHCI_IOC_GET_HC_INFO, EHCI_IOC_PORT_STATUS, EHCI_IOC_GET_DEV_DESC] {
        assert_eq!(sub.ioctl_dev_ehci0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_ehci0(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_ehci0(EHCI_IOC_GET_HC_INFO, va, &proc), Ok(0));
    let hc_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va, EHCI_HC_INFO_WIRE_LEN).unwrap()
    };
    let hc_out = EhciHcInfoWire::decode(&hc_raw).unwrap();
    assert_eq!(
        (
            hc_out.vendor_id,
            hc_out.device_id,
            hc_out.vtd_domain,
            hc_out.hw_online,
            hc_out.hci_version,
            hc_out.num_ports,
        ),
        (0x8086, 0x293A, 26, 1, 0x0100, 6)
    );

    let port_req = EhciPortStatusWire::new_req(0);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &port_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ehci0(EHCI_IOC_PORT_STATUS, va + 0x40, &proc), Ok(0));
    let port_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x40, EHCI_PORT_STATUS_WIRE_LEN).unwrap()
    };
    assert_eq!(
        EhciPortStatusWire::decode(&port_raw),
        Some(EhciPortStatusWire::new(0, EHCI_PORTSC_POWERED_ENABLED_CONNECTED))
    );

    let bad_port = EhciPortStatusWire::new_req(6);
    proc.task.vm.lock().write_user_bytes(va + 0x60, &bad_port.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ehci0(EHCI_IOC_PORT_STATUS, va + 0x60, &proc), Err(Errno::Einval));

    let desc_req = EhciDevDescWire::new_req(0);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &desc_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ehci0(EHCI_IOC_GET_DEV_DESC, va + 0x80, &proc), Ok(0));
    let desc_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x80, EHCI_DEV_DESC_WIRE_LEN).unwrap()
    };
    let desc_out = EhciDevDescWire::decode(&desc_raw).unwrap();
    assert_eq!(desc_out.status, EHCI_QTD_STATUS_OK);
    assert_eq!((desc_out.desc[0], desc_out.desc[1], desc_out.desc[2], desc_out.desc[3]), (18, 1, 0x00, 0x02));

    let bad_desc = EhciDevDescWire::new_req(9);
    proc.task.vm.lock().write_user_bytes(va + 0xC0, &bad_desc.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ehci0(EHCI_IOC_GET_DEV_DESC, va + 0xC0, &proc), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}
