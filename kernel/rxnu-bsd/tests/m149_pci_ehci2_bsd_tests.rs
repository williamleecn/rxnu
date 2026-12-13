//! Stage M149 (`v28.4.0`, Phase XXX) — External Host Integration Tests for BSD `/dev/ehci1`
//! (`PciEhci2Subsystem`), Intel ICH9 Secondary USB 2.0 High-Speed (`480 Mb/s`) EHCI Controller
//! `ich9-usb-ehci2` (`8086:293c`, Intel VT-d Domain `30`, `IOVA = 0x4700_0000`) Presence Attach,
//! `Ehci2InfoWire` (20B) & `Ehci2PeriodicPollWire` (8B) Codecs, `1024`-Slot Periodic Frame List
//! Bounds (`1..=1024`), Topology Snapshot Reads, `/dev/ehci1` `ioctl`s, Even-Parity `SeqLock`
//! Telemetry, and `sysctl [1, 230]`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_ehci2::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m149_01_pci_ehci2_constants() {
    assert_eq!(DEV_EHCI1_PATH, "/dev/ehci1");
    assert_eq!(KERN_PCI_EHCI2_USB2_SUMMARY_OID, 230);
    assert_eq!(CTL_KERN_PCI_EHCI2_USB2_SUMMARY, 230);
    assert_eq!(EHCI2_VTD_DOMAIN_ID, 30);
    assert_eq!(EHCI2_DMA_IOVA_BASE, 0x4700_0000);
    assert_eq!((EHCI2_VENDOR_ID, EHCI2_DEVICE_ID), (0x8086, 0x293C));
    assert_eq!(
        (
            EHCI2_DEFAULT_HCI_VERSION,
            EHCI2_DEFAULT_PORTS,
            EHCI2_DEFAULT_CONNECTED_MASK,
            EHCI2_PERIODIC_SLOTS,
        ),
        (0x0100, 6, 0x0000_0001, 1024)
    );
    assert_eq!(
        (EHCI2_INFO_WIRE_LEN, EHCI2_PERIODIC_POLL_WIRE_LEN),
        (20, 8)
    );
    assert_eq!(
        (EHCI2_IOC_GET_INFO, EHCI2_IOC_POLL_PERIODIC),
        (0x4014_4501, 0xC008_4502)
    );
}

#[test]
fn test_m149_02_ehci2_info_20b_and_periodic_poll_8b_wire_codecs() {
    assert_eq!((Ehci2InfoWire::SIZE, EHCI2_INFO_WIRE_LEN), (20, 20));
    assert_eq!(
        (Ehci2PeriodicPollWire::SIZE, EHCI2_PERIODIC_POLL_WIRE_LEN),
        (8, 8)
    );

    let info = Ehci2InfoWire::new(0x8086, 0x293C, 30, 0x0100, 6, 1, 0x03, 1024);
    let info_bytes = info.encode();
    assert_eq!(info_bytes.len(), 20);
    assert_eq!(Ehci2InfoWire::decode(&info_bytes), Some(info));
    assert_eq!(
        Ehci2InfoWire::decode(&Ehci2InfoWire::zeroed().encode()),
        Some(Ehci2InfoWire::default())
    );
    assert_eq!(Ehci2InfoWire::decode(&info_bytes[..19]), None);
    assert_eq!(Ehci2InfoWire::decode(&[]), None);

    let poll = Ehci2PeriodicPollWire::new(256, 0x03);
    let poll_bytes = poll.encode();
    assert_eq!(poll_bytes.len(), 8);
    assert_eq!(Ehci2PeriodicPollWire::decode(&poll_bytes), Some(poll));

    let req = Ehci2PeriodicPollWire::new_req(1024);
    assert_eq!((req.requested_frames, req.out_connected_mask), (1024, 0));
    assert_eq!(Ehci2PeriodicPollWire::decode(&req.encode()), Some(req));
    assert_eq!(
        Ehci2PeriodicPollWire::decode(&Ehci2PeriodicPollWire::zeroed().encode()),
        Some(Ehci2PeriodicPollWire::default())
    );
    assert_eq!(Ehci2PeriodicPollWire::decode(&poll_bytes[..7]), None);
    assert_eq!(Ehci2PeriodicPollWire::decode(&[]), None);
}

#[test]
fn test_m149_03_attach_pci_presence_and_query_controller_info_raw() {
    let sub = PciEhci2Subsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);
    assert_eq!(sub.telemetry_snapshot().vtd_domain, EHCI2_VTD_DOMAIN_ID);

    sub.attach_pci_presence(true, 0x0100, 6, 0x03, 30);
    assert!(sub.hw_attached());

    let info = sub.query_controller_info_raw();
    assert_eq!(
        (
            info.vendor_id,
            info.device_id,
            info.vtd_domain,
            info.hci_version,
            info.num_ports,
            info.hw_online,
            info.connected_mask,
            info.periodic_frames,
        ),
        (0x8086, 0x293C, 30, 0x0100, 6, 1, 0x03, 1024)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    // Zero capability fields fall back to canonical ICH9 `0x0100`, `6` ports, & VT-d Domain `30`.
    sub.attach_pci_presence(false, 0, 0, EHCI2_DEFAULT_CONNECTED_MASK, 0);
    let fallback = sub.query_controller_info_raw();
    assert_eq!(
        (
            fallback.hw_online,
            fallback.vtd_domain,
            fallback.hci_version,
            fallback.num_ports,
            fallback.connected_mask,
            fallback.periodic_frames,
        ),
        (
            0,
            EHCI2_VTD_DOMAIN_ID,
            EHCI2_DEFAULT_HCI_VERSION,
            EHCI2_DEFAULT_PORTS,
            EHCI2_DEFAULT_CONNECTED_MASK,
            EHCI2_PERIODIC_SLOTS,
        )
    );
}

#[test]
fn test_m149_04_poll_periodic_hid_raw_1_to_1024_bounds_and_einval_rejection() {
    let sub = PciEhci2Subsystem::new();
    sub.attach_pci_presence(true, EHCI2_DEFAULT_HCI_VERSION, 6, 0x03, 30);
    let seq_before = sub.telemetry_sequence();

    // Out-of-bounds `0` and `> 1024` frame counts fail with `Einval` without mutating `SeqLock`.
    assert_eq!(sub.poll_periodic_hid_raw(0), Err(Errno::Einval));
    assert_eq!(sub.poll_periodic_hid_raw(1025), Err(Errno::Einval));
    assert_eq!(sub.poll_periodic_hid_raw(u32::MAX), Err(Errno::Einval));
    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().periodic_polls, 0);

    // Exact boundary slot counts `1`, `128`, and `1024` succeed and increment `periodic_polls`.
    assert_eq!(sub.poll_periodic_hid_raw(1), Ok(0x03));
    assert_eq!(sub.poll_periodic_hid_raw(128), Ok(0x03));
    assert_eq!(sub.poll_periodic_hid_raw(EHCI2_PERIODIC_SLOTS), Ok(0x03));
    assert_eq!(sub.telemetry_snapshot().periodic_polls, 3);
}

#[test]
fn test_m149_05_read_topology_bytes_chunked_offsets_and_poll_readiness() {
    let sub = PciEhci2Subsystem::new();
    sub.attach_pci_presence(true, EHCI2_DEFAULT_HCI_VERSION, 6, 0x03, 30);

    let expected = sub.format_topology_snapshot();
    assert!(expected.starts_with(
        "AppleUSBEHCI2 8086:293c hw_pci=1 vtd_domain=30 iova=0x47000000 hci=0x0100 ports=6 connected=0x3 periodic_frames=1024"
    ));
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_topology_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 23];
    loop {
        let n = sub.read_topology_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 13];
    assert_eq!(sub.read_at(0, &mut head), Ok(13));
    assert_eq!(&head, b"AppleUSBEHCI2");
    assert_eq!(sub.read_topology_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(
        sub.read_topology_bytes(expected.len() + 64, &mut head),
        Ok(0)
    );
}

#[test]
fn test_m149_06_seqlock_even_parity_telemetry_and_format_summary() {
    let sub = PciEhci2Subsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);

    sub.attach_pci_presence(true, EHCI2_DEFAULT_HCI_VERSION, 6, 0x03, 30);
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let info = sub.query_controller_info_raw();
    assert_eq!(
        (info.vendor_id, info.device_id, info.periodic_frames),
        (0x8086, 0x293C, 1024)
    );
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    assert_eq!(sub.poll_periodic_hid_raw(64), Ok(0x03));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=30 hci=0x0100 ports=6 connected=0x3 info_queries=1 periodic_polls=1 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m149_07_ioctl_dev_ehci1_get_info_and_poll_periodic() {
    let sub = PciEhci2Subsystem::new();
    sub.attach_pci_presence(true, 0x0100, 6, 0x03, 30);

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(14907, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5C00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [EHCI2_IOC_GET_INFO, EHCI2_IOC_POLL_PERIODIC] {
        assert_eq!(sub.ioctl_dev_ehci1(cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(
        sub.ioctl_dev_ehci1(0xDEAD_BEEF, va, &proc),
        Err(Errno::Enotty)
    );

    assert_eq!(sub.ioctl_dev_ehci1(EHCI2_IOC_GET_INFO, va, &proc), Ok(0));
    let info_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va, EHCI2_INFO_WIRE_LEN).unwrap()
    };
    let info_out = Ehci2InfoWire::decode(&info_raw).unwrap();
    assert_eq!(
        (
            info_out.vendor_id,
            info_out.device_id,
            info_out.vtd_domain,
            info_out.hci_version,
            info_out.num_ports,
            info_out.hw_online,
            info_out.connected_mask,
            info_out.periodic_frames,
        ),
        (0x8086, 0x293C, 30, 0x0100, 6, 1, 0x03, 1024)
    );

    let poll_min = Ehci2PeriodicPollWire::new_req(1);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x40, &poll_min.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_ehci1(EHCI2_IOC_POLL_PERIODIC, va + 0x40, &proc),
        Ok(0)
    );
    let poll_min_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x40, EHCI2_PERIODIC_POLL_WIRE_LEN)
            .unwrap()
    };
    assert_eq!(
        Ehci2PeriodicPollWire::decode(&poll_min_raw),
        Some(Ehci2PeriodicPollWire::new(1, 0x03))
    );

    let poll_max = Ehci2PeriodicPollWire::new_req(EHCI2_PERIODIC_SLOTS);
    proc.task
        .vm
        .lock()
        .write_user_bytes(va + 0x60, &poll_max.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_ehci2(EHCI2_IOC_POLL_PERIODIC, va + 0x60, &proc),
        Ok(0)
    );
    let poll_max_raw = {
        let mut vm = proc.task.vm.lock();
        vm.read_user_bytes(va + 0x60, EHCI2_PERIODIC_POLL_WIRE_LEN)
            .unwrap()
    };
    assert_eq!(
        Ehci2PeriodicPollWire::decode(&poll_max_raw),
        Some(Ehci2PeriodicPollWire::new(1024, 0x03))
    );

    for bad_frames in [0u32, 1025, 4096] {
        let bad_req = Ehci2PeriodicPollWire::new_req(bad_frames);
        proc.task
            .vm
            .lock()
            .write_user_bytes(va + 0x80, &bad_req.encode())
            .unwrap();
        assert_eq!(
            sub.ioctl_dev_ehci1(EHCI2_IOC_POLL_PERIODIC, va + 0x80, &proc),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.telemetry_snapshot().periodic_polls, 2);
    assert_eq!(sub.telemetry_sequence() % 2, 0);
}

#[test]
fn test_m149_08_telemetry_snapshot_initial_defaults_and_hotplug_mask_update() {
    let snap_init = PciEhci2BsdTelemetrySnapshot::default();
    assert_eq!(snap_init, PciEhci2BsdTelemetrySnapshot::initial());
    assert_eq!(
        snap_init.format_sysctl_summary(false, 0),
        "hw_pci=0 vtd_domain=30 hci=0x0100 ports=6 connected=0x1 info_queries=0 periodic_polls=0 seqlock_seq=0"
    );

    let sub = PciEhci2Subsystem::default();
    sub.attach_pci_presence(true, 0x0100, 6, 0x15, 30);
    assert_eq!(sub.poll_periodic_hid_raw(512), Ok(0x15));
    assert_eq!(sub.telemetry_snapshot().connected_mask, 0x15);
}
