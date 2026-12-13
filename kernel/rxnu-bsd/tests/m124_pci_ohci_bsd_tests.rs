//! Stage M124 (`v23.4.0`, Phase XXV) — External Host Integration Tests for BSD `/dev/ohci0`
//! (`PciOhciSubsystem`), Apple KeyLargo / Intrepid USB 1.1 OHCI (`106b:003f`, Intel VT-d
//! Domain `25`, `IOVA = 0x4200_0000`) Presence Attach, `OhciHcInfoWire` (16B),
//! `OhciPortStatusWire` (8B), & `OhciDevDescWire` (24B) Codecs, Root-Hub Port Status & 18B
//! USB 1.1 Device Descriptor Queries, Topology Snapshot Reads, `/dev/ohci0` `ioctl`s, Lock-Free
//! `SeqLock` Even-Parity Telemetry, and `sysctl [1, 205]` Summary Formatting.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_ohci::{
    OhciDevDescWire, OhciHcInfoWire, OhciPortStatusWire, PciOhciSubsystem, DEV_OHCI0_PATH,
    KERN_PCI_OHCI_USB_SUMMARY_OID, OHCI_APPLE_DEVICE_ID, OHCI_APPLE_VENDOR_ID, OHCI_CC_NOERROR,
    OHCI_DEFAULT_NUM_PORTS, OHCI_DEV_DESC_WIRE_LEN, OHCI_DMA_IOVA_BASE,
    OHCI_FALLBACK_APPLE_DEV_DESC, OHCI_HC_INFO_WIRE_LEN, OHCI_IOC_GET_DEV_DESC,
    OHCI_IOC_GET_HC_INFO, OHCI_IOC_PORT_STATUS, OHCI_PORT_STATUS_WIRE_LEN, OHCI_REV_1_0,
    OHCI_RH_PORT_POWERED, OHCI_RH_PORT_POWERED_CONNECTED, OHCI_USB_APPLE_PID, OHCI_USB_APPLE_VID,
    OHCI_USB_BCD_1_1, OHCI_USB_DEV_DESC_LEN, OHCI_USB_DT_DEVICE, OHCI_VTD_DOMAIN_ID,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m124_01_pci_ohci_constants() {
    assert_eq!(DEV_OHCI0_PATH, "/dev/ohci0");
    assert_eq!(KERN_PCI_OHCI_USB_SUMMARY_OID, 205);
    assert_eq!(OHCI_VTD_DOMAIN_ID, 25);
    assert_eq!(OHCI_DMA_IOVA_BASE, 0x4200_0000);
    assert_eq!((OHCI_APPLE_VENDOR_ID, OHCI_APPLE_DEVICE_ID), (0x106B, 0x003F));
    assert_eq!(OHCI_REV_1_0, 0x10);
    assert_eq!(OHCI_USB_DEV_DESC_LEN, 18);
    assert_eq!(OHCI_IOC_GET_HC_INFO, 0x4010_4F01);
    assert_eq!(OHCI_IOC_PORT_STATUS, 0xC008_4F02);
    assert_eq!(OHCI_IOC_GET_DEV_DESC, 0xC018_4F03);
    assert_eq!(
        (OHCI_HC_INFO_WIRE_LEN, OHCI_PORT_STATUS_WIRE_LEN, OHCI_DEV_DESC_WIRE_LEN),
        (16, 8, 24)
    );
    assert_eq!(
        (OHCI_USB_DT_DEVICE, OHCI_USB_BCD_1_1, OHCI_USB_APPLE_VID, OHCI_USB_APPLE_PID),
        (1, 0x0110, 0x05AC, 0x8005)
    );
}

#[test]
fn test_m124_02_ohci_hc_info_16b_port_status_8b_and_dev_desc_24b_wire_codecs() {
    assert_eq!((OhciHcInfoWire::SIZE, OHCI_HC_INFO_WIRE_LEN), (16, 16));
    assert_eq!((OhciPortStatusWire::SIZE, OHCI_PORT_STATUS_WIRE_LEN), (8, 8));
    assert_eq!((OhciDevDescWire::SIZE, OHCI_DEV_DESC_WIRE_LEN), (24, 24));

    let hc = OhciHcInfoWire::new(0x106B, 0x003F, 25, 1, 0x10, 3, 0x01, 0x1234);
    let hc_bytes = hc.encode();
    assert_eq!(hc_bytes.len(), 16);
    assert_eq!(OhciHcInfoWire::decode(&hc_bytes), Some(hc));
    assert_eq!(
        OhciHcInfoWire::decode(&OhciHcInfoWire::zeroed().encode()),
        Some(OhciHcInfoWire::default())
    );
    assert_eq!(OhciHcInfoWire::decode(&hc_bytes[..15]), None);
    assert_eq!(OhciHcInfoWire::decode(&[]), None);

    let port = OhciPortStatusWire::new(0, OHCI_RH_PORT_POWERED_CONNECTED);
    let port_bytes = port.encode();
    assert_eq!(port_bytes.len(), 8);
    assert_eq!(OhciPortStatusWire::decode(&port_bytes), Some(port));
    let port_req = OhciPortStatusWire::new_req(2);
    assert_eq!((port_req.port_index, port_req.status), (2, 0));
    assert_eq!(OhciPortStatusWire::decode(&port_req.encode()), Some(port_req));
    assert_eq!(OhciPortStatusWire::decode(&port_bytes[..7]), None);
    assert_eq!(OhciPortStatusWire::decode(&[]), None);

    let dd = OhciDevDescWire::new(0, OHCI_CC_NOERROR, OHCI_FALLBACK_APPLE_DEV_DESC);
    let dd_bytes = dd.encode();
    assert_eq!(dd_bytes.len(), 24);
    assert_eq!(OhciDevDescWire::decode(&dd_bytes), Some(dd));
    let dd_req = OhciDevDescWire::new_req(1);
    assert_eq!((dd_req.port_index, dd_req.status, dd_req.desc), (1, 0, [0u8; 18]));
    assert_eq!(OhciDevDescWire::decode(&dd_req.encode()), Some(dd_req));
    assert_eq!(OhciDevDescWire::decode(&dd_bytes[..23]), None);
    assert_eq!(OhciDevDescWire::decode(&[]), None);
}

#[test]
fn test_m124_03_attach_pci_presence_and_query_hc_info_raw() {
    let sub = PciOhciSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, OHCI_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 0x10, 3, 0x01, 25);
    assert!(sub.hw_attached());

    let hc1 = sub.query_hc_info_raw();
    assert_eq!(
        (
            hc1.vendor_id,
            hc1.device_id,
            hc1.vtd_domain,
            hc1.hw_online,
            hc1.revision,
            hc1.num_ports,
            hc1.connected_mask,
            hc1.frame_number,
        ),
        (0x106B, 0x003F, 25, 1, 0x10, 3, 0x01, 1)
    );
    let hc2 = sub.query_hc_info_raw();
    assert_eq!(hc2.frame_number, 2);

    // Zero `revision`, `num_ports`, and `vtd_domain` fall back to canonical OHCI defaults.
    sub.attach_pci_presence(false, 0, 0, 0x01, 0);
    let snap = sub.telemetry_snapshot();
    assert!(!snap.hw_pci);
    assert_eq!(
        (snap.revision, snap.num_ports, snap.vtd_domain),
        (OHCI_REV_1_0, OHCI_DEFAULT_NUM_PORTS, OHCI_VTD_DOMAIN_ID)
    );
}

#[test]
fn test_m124_04_query_port_status_raw_and_get_device_descriptor_raw() {
    let sub = PciOhciSubsystem::new();
    sub.attach_pci_presence(true, 0x10, 3, 0x01, 25);

    assert_eq!(sub.query_port_status_raw(0), Ok(OHCI_RH_PORT_POWERED_CONNECTED));
    assert_eq!(sub.query_port_status_raw(1), Ok(OHCI_RH_PORT_POWERED));
    assert_eq!(sub.query_port_status_raw(2), Ok(OHCI_RH_PORT_POWERED));

    let probes_before = sub.telemetry_snapshot().port_probes;
    assert_eq!(probes_before, 3);
    for bad_port in [3u8, 4, 15, u8::MAX] {
        assert_eq!(sub.query_port_status_raw(bad_port), Err(Errno::Einval));
    }
    assert_eq!(sub.telemetry_snapshot().port_probes, probes_before);

    let desc = sub.get_device_descriptor_raw(0).unwrap();
    assert_eq!(desc.len(), OHCI_USB_DEV_DESC_LEN);
    assert_eq!((desc[0], desc[1]), (18, 1));
    assert_eq!(u16::from_le_bytes([desc[2], desc[3]]), OHCI_USB_BCD_1_1);
    assert_eq!(u16::from_le_bytes([desc[8], desc[9]]), OHCI_USB_APPLE_VID);
    assert_eq!(u16::from_le_bytes([desc[10], desc[11]]), OHCI_USB_APPLE_PID);

    let xfers_before = sub.telemetry_snapshot().desc_xfers;
    assert_eq!(xfers_before, 1);
    for bad_port in [3u8, 8, u8::MAX] {
        assert_eq!(sub.get_device_descriptor_raw(bad_port), Err(Errno::Einval));
    }
    assert_eq!(sub.telemetry_snapshot().desc_xfers, xfers_before);
}

#[test]
fn test_m124_05_read_topology_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciOhciSubsystem::new();
    sub.attach_pci_presence(true, 0x10, 3, 0x01, 25);

    let expected_topo = sub.format_topology_snapshot();
    assert!(expected_topo.starts_with(
        "AppleUSBOHCI 106b:003f hw_pci=1 vtd_domain=25 iova=0x42000000 rev=0x10 ports=3 connected_mask=0x1"
    ));
    assert_eq!(sub.poll_readiness(), (expected_topo.len(), false));
    assert_eq!(sub.read_topology_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 29];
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
    assert_eq!(&head, b"AppleUSBOHCI");
    assert_eq!(sub.read_topology_bytes(expected_topo.len(), &mut head), Ok(0));
    assert_eq!(sub.read_topology_bytes(expected_topo.len() + 64, &mut head), Ok(0));
}

#[test]
fn test_m124_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciOhciSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, 0x10, 3, 0x01, 25);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let hc = sub.query_hc_info_raw();
    assert_eq!((hc.vendor_id, hc.device_id), (0x106B, 0x003F));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.query_port_status_raw(0), Ok(OHCI_RH_PORT_POWERED_CONNECTED));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2), (0, 2));

    let desc = sub.get_device_descriptor_raw(0).unwrap();
    assert_eq!((desc[0], desc[1]), (18, 1));
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));

    let snap = sub.telemetry_snapshot();
    assert!(snap.hw_pci);
    assert_eq!(
        (
            snap.vtd_domain,
            snap.revision,
            snap.num_ports,
            snap.connected_mask,
            snap.frame_queries,
            snap.port_probes,
            snap.desc_xfers,
        ),
        (25, 0x10, 3, 0x01, 1, 1, 1)
    );

    let expected =
        "hw_pci=1 vtd_domain=25 rev=0x10 ports=3 connected_mask=0x1 frame_queries=1 port_probes=1 desc_xfers=1 seqlock_seq=8";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m124_07_ioctl_dev_ohci0_hc_info_port_status_and_dev_desc() {
    let sub = PciOhciSubsystem::new();
    sub.attach_pci_presence(true, 0x10, 3, 0x01, 25);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12410, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [OHCI_IOC_GET_HC_INFO, OHCI_IOC_PORT_STATUS, OHCI_IOC_GET_DEV_DESC] {
        assert_eq!(sub.ioctl_dev_ohci0(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_ohci0(0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));

    assert_eq!(sub.ioctl_dev_ohci0(OHCI_IOC_GET_HC_INFO, va, &proc), Ok(0));
    let hc_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va, OHCI_HC_INFO_WIRE_LEN).unwrap()
    };
    let hc_out = OhciHcInfoWire::decode(&hc_raw).unwrap();
    assert_eq!(
        (hc_out.vendor_id, hc_out.device_id, hc_out.vtd_domain, hc_out.hw_online, hc_out.num_ports),
        (0x106B, 0x003F, 25, 1, 3)
    );

    let port_req = OhciPortStatusWire::new_req(0);
    proc.task.vm.lock().write_user_bytes(va + 0x40, &port_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ohci0(OHCI_IOC_PORT_STATUS, va + 0x40, &proc), Ok(0));
    let port_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x40, OHCI_PORT_STATUS_WIRE_LEN).unwrap()
    };
    assert_eq!(
        OhciPortStatusWire::decode(&port_raw),
        Some(OhciPortStatusWire::new(0, OHCI_RH_PORT_POWERED_CONNECTED))
    );

    let bad_port = OhciPortStatusWire::new_req(3);
    proc.task.vm.lock().write_user_bytes(va + 0x60, &bad_port.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ohci0(OHCI_IOC_PORT_STATUS, va + 0x60, &proc), Err(Errno::Einval));

    let desc_req = OhciDevDescWire::new_req(0);
    proc.task.vm.lock().write_user_bytes(va + 0x80, &desc_req.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ohci0(OHCI_IOC_GET_DEV_DESC, va + 0x80, &proc), Ok(0));
    let desc_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x80, OHCI_DEV_DESC_WIRE_LEN).unwrap()
    };
    let desc_out = OhciDevDescWire::decode(&desc_raw).unwrap();
    assert_eq!(desc_out.status, OHCI_CC_NOERROR);
    assert_eq!((desc_out.desc[0], desc_out.desc[1]), (18, 1));

    let bad_desc = OhciDevDescWire::new_req(9);
    proc.task.vm.lock().write_user_bytes(va + 0xC0, &bad_desc.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_ohci0(OHCI_IOC_GET_DEV_DESC, va + 0xC0, &proc), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}
