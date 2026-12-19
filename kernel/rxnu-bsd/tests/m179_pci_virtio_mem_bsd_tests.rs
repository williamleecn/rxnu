#![forbid(unsafe_code)]

//! Stage M179 (`v34.4.0`, Phase XXXVI) — External Host Integration Tests (Part 1: `01..06`) for
//! BSD `/dev/vmem0` (`PciVirtioMemSubsystem`), VirtIO 1.2 §5.15 Hotplug Memory Expander
//! (`1af4:1058`), `40B` / `32B` Wire Codecs, Deterministic 32-Bit Block-Bitmap Fallback, & Guards.

use std::sync::Mutex;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_virtio_mem::*;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m179_01_pci_virtio_mem_constants_and_wire_codecs() {
    assert_eq!(DEV_VMEM0_PATH, "/dev/vmem0");
    assert_eq!(KERN_PCI_VIRTIO_MEM_SUMMARY_OID, 260);
    assert_eq!(CTL_KERN_PCI_VIRTIO_MEM_SUMMARY, 260);
    assert_eq!((VMEM_BSD_VENDOR_ID, VMEM_BSD_DEVICE_ID), (0x1AF4, 0x1058));
    assert_eq!((VMEM_VTD_DOMAIN_ID, VMEM_SECONDARY_BUS_DEFAULT), (36, 3));
    assert_eq!(
        (
            VMEM_REGION_BASE_PA_DEFAULT,
            VMEM_REGION_SIZE_BYTES_DEFAULT,
            VMEM_BLOCK_SIZE_BYTES_DEFAULT,
            VMEM_REQUESTED_BYTES_DEFAULT,
            VMEM_DMA_IOVA_BASE_DEFAULT,
        ),
        (0x0000_0001_0000_0000, 0x0400_0000, 0x0020_0000, 0x0100_0000, 0x4D00_0000)
    );
    assert_eq!(
        (VIRTIO_MEM_REQ_PLUG, VIRTIO_MEM_REQ_UNPLUG, VIRTIO_MEM_REQ_UNPLUG_ALL, VIRTIO_MEM_REQ_STATE),
        (0, 1, 2, 3)
    );
    assert_eq!(
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_PLUGGED, VIRTIO_MEM_STATE_UNPLUGGED, VIRTIO_MEM_STATE_MIXED),
        (0, 0, 1, 2)
    );
    assert_eq!((VMEM_INFO_WIRE_LEN, VMEM_PLUG_PROBE_WIRE_LEN), (40, 32));
    assert_eq!((VMEM_IOC_GET_INFO, VMEM_IOC_PLUG_PROBE), (0x4028_4D01, 0xC020_4D02));

    let info = VirtioMemInfoWire::new(
        0x1AF4, 0x1058, 36, 3, 1, 0x0000_0001_0000_0000, 0x0400_0000, 0x0020_0000, 8, 0x4D00_0000,
    );
    let info_raw = info.encode();
    assert_eq!(info_raw.len(), 40);
    assert_eq!(&info_raw[0..2], &0x1AF4u16.to_le_bytes());
    assert_eq!(&info_raw[2..4], &0x1058u16.to_le_bytes());
    assert_eq!(&info_raw[4..6], &36u16.to_le_bytes());
    assert_eq!((info_raw[6], info_raw[7]), (3, 1));
    assert_eq!(&info_raw[8..16], &0x0000_0001_0000_0000u64.to_le_bytes());
    assert_eq!(&info_raw[16..24], &0x0400_0000u64.to_le_bytes());
    assert_eq!(&info_raw[24..28], &0x0020_0000u32.to_le_bytes());
    assert_eq!(&info_raw[28..32], &8u32.to_le_bytes());
    assert_eq!(&info_raw[32..40], &0x4D00_0000u64.to_le_bytes());
    assert_eq!(VirtioMemInfoWire::decode(&info_raw), Some(info));
    assert_eq!(
        VirtioMemInfoWire::decode(&VirtioMemInfoWire::zeroed().encode()),
        Some(VirtioMemInfoWire::default())
    );
    assert_eq!(VirtioMemInfoWire::decode(&info_raw[..39]), None);
    assert_eq!(VirtioMemInfoWire::decode(&[]), None);

    let probe = VirtioMemPlugProbeWire::new(
        VIRTIO_MEM_REQ_PLUG, 2, 4, VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_PLUGGED, 0x0040_0000, 0x0100_0000,
    );
    let probe_raw = probe.encode();
    assert_eq!(probe_raw.len(), 32);
    assert_eq!(&probe_raw[0..2], &0u16.to_le_bytes());
    assert_eq!(&probe_raw[2..4], &2u16.to_le_bytes());
    assert_eq!(&probe_raw[4..8], &4u32.to_le_bytes());
    assert_eq!(&probe_raw[8..12], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[12..16], &0u32.to_le_bytes());
    assert_eq!(&probe_raw[16..24], &0x0040_0000u64.to_le_bytes());
    assert_eq!(&probe_raw[24..32], &0x0100_0000u64.to_le_bytes());
    assert_eq!(VirtioMemPlugProbeWire::decode(&probe_raw), Some(probe));

    let req = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_STATE, 4, 2);
    assert_eq!(
        (req.req_type, req.nb_blocks, req.block_offset_idx, req.out_resp_type, req.out_state),
        (3, 4, 2, 0, 0)
    );
    assert_eq!((req.out_plugged_bytes, req.out_requested_bytes), (0, 0));
    assert_eq!(VirtioMemPlugProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(VirtioMemPlugProbeWire::decode(&probe_raw[..31]), None);
    assert_eq!(VirtioMemPlugProbeWire::decode(&[]), None);
}

#[test]
fn test_m179_02_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_mem_hw_hooks(None, None);

    let sub = PciVirtioMemSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    let mut short_buf = [0u8; 39];
    assert_eq!(sub.ioctl(100, 501, VMEM_IOC_GET_INFO, &mut short_buf), Err(Errno::Einval));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().info_queries), (0, 0));

    let mut info_buf = [0u8; VMEM_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(100, 501, VMEM_IOC_GET_INFO, &mut info_buf), Ok(VMEM_INFO_WIRE_LEN));
    assert_eq!(
        VirtioMemInfoWire::decode(&info_buf).unwrap(),
        VirtioMemInfoWire::new(
            0x1AF4, 0x1058, 36, 3, 0, 0x0000_0001_0000_0000, 0x0400_0000, 0x0020_0000, 0, 0x4D00_0000,
        )
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    sub.attach_pci_presence(true, 4, 0x0000_0002_0000_0000, 0x0800_0000, 0x0040_0000, 12, 0x4D10_0000, 36);
    assert!(sub.hw_attached());
    assert_eq!(sub.ioctl(1, 0, VMEM_IOC_GET_INFO, &mut info_buf), Ok(VMEM_INFO_WIRE_LEN));
    assert_eq!(
        VirtioMemInfoWire::decode(&info_buf).unwrap(),
        VirtioMemInfoWire::new(
            0x1AF4, 0x1058, 36, 4, 1, 0x0000_0002_0000_0000, 0x0800_0000, 0x0040_0000, 12, 0x4D10_0000,
        )
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    sub.attach_pci_presence(false, 0, 0, 0, 0, 0, 0, 0);
    assert_eq!(
        sub.query_controller_info_raw(),
        VirtioMemInfoWire::new(
            0x1AF4, 0x1058, 36, 3, 0, 0x0000_0001_0000_0000, 0x0400_0000, 0x0020_0000, 0, 0x4D00_0000,
        )
    );
}

#[test]
fn test_m179_03_plug_unplug_state_unplug_all_deterministic_bitmap_fallback() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_mem_hw_hooks(None, None);

    let sub = PciVirtioMemSubsystem::new();
    sub.attach_pci_presence(
        true, 3, VMEM_REGION_BASE_PA_DEFAULT, VMEM_REGION_SIZE_BYTES_DEFAULT,
        VMEM_BLOCK_SIZE_BYTES_DEFAULT, 0, VMEM_DMA_IOVA_BASE_DEFAULT, VMEM_VTD_DOMAIN_ID,
    );

    let mut state0 = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_STATE, 32, 0).encode();
    assert_eq!(sub.ioctl(10, 0, VMEM_IOC_PLUG_PROBE, &mut state0), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    assert_eq!(
        VirtioMemPlugProbeWire::decode(&state0).unwrap(),
        VirtioMemPlugProbeWire::new(
            VIRTIO_MEM_REQ_STATE, 32, 0, VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_UNPLUGGED, 0, 0x0100_0000,
        )
    );

    let mut plug1 = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_PLUG, 2, 0).encode();
    assert_eq!(sub.ioctl(11, 0, VMEM_IOC_PLUG_PROBE, &mut plug1), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    assert_eq!(
        VirtioMemPlugProbeWire::decode(&plug1).unwrap(),
        VirtioMemPlugProbeWire::new(
            VIRTIO_MEM_REQ_PLUG, 2, 0, VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_PLUGGED, 0x0040_0000, 0x0100_0000,
        )
    );
    assert_eq!((sub.plugged_bitmap(), sub.telemetry_snapshot().plugged_mb), (0b0011, 4));

    let mut state_mix = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_STATE, 4, 0).encode();
    assert_eq!(sub.ioctl(12, 0, VMEM_IOC_PLUG_PROBE, &mut state_mix), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let mix_out = VirtioMemPlugProbeWire::decode(&state_mix).unwrap();
    assert_eq!(
        (mix_out.out_resp_type, mix_out.out_state, mix_out.out_plugged_bytes),
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_MIXED, 0x0040_0000)
    );

    let mut plug2 = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_PLUG, 2, 4).encode();
    assert_eq!(sub.ioctl(13, 0, VMEM_IOC_PLUG_PROBE, &mut plug2), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    assert_eq!((sub.plugged_bitmap(), sub.telemetry_snapshot().plugged_mb), (0b0011_0011, 8));

    let mut unplug1 = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_UNPLUG, 1, 0).encode();
    assert_eq!(sub.ioctl(14, 0, VMEM_IOC_PLUG_PROBE, &mut unplug1), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let unplug_out = VirtioMemPlugProbeWire::decode(&unplug1).unwrap();
    assert_eq!(
        (unplug_out.out_resp_type, unplug_out.out_state, unplug_out.out_plugged_bytes),
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_UNPLUGGED, 0x0060_0000)
    );
    assert_eq!(sub.telemetry_snapshot().plugged_mb, 6);

    let mut unplug_all = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_UNPLUG_ALL, 0, 0).encode();
    assert_eq!(sub.ioctl(15, 0, VMEM_IOC_PLUG_PROBE, &mut unplug_all), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let ua_out = VirtioMemPlugProbeWire::decode(&unplug_all).unwrap();
    assert_eq!(
        (ua_out.out_resp_type, ua_out.out_state, ua_out.out_plugged_bytes),
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_UNPLUGGED, 0)
    );
    assert_eq!((sub.plugged_bitmap(), sub.telemetry_snapshot().plugged_mb), (0, 0));
    assert_eq!(sub.telemetry_snapshot().plug_probes, 6);
}

#[test]
fn test_m179_04_plug_quota_cap_16mb_and_idempotent_plug_unplug() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_mem_hw_hooks(None, None);

    let sub = PciVirtioMemSubsystem::new();

    let mut plug8 = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_PLUG, 8, 24).encode();
    assert_eq!(sub.ioctl(21, 0, VMEM_IOC_PLUG_PROBE, &mut plug8), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let p8 = VirtioMemPlugProbeWire::decode(&plug8).unwrap();
    assert_eq!(
        (p8.out_resp_type, p8.out_state, p8.out_plugged_bytes),
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_PLUGGED, 0x0100_0000)
    );
    assert_eq!((sub.plugged_bitmap(), sub.telemetry_snapshot().plugged_mb), (0xFF00_0000, 16));

    let mut replug = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_PLUG, 2, 24).encode();
    assert_eq!(sub.ioctl(22, 0, VMEM_IOC_PLUG_PROBE, &mut replug), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let rp_out = VirtioMemPlugProbeWire::decode(&replug).unwrap();
    assert_eq!(
        (rp_out.out_resp_type, rp_out.out_state, rp_out.out_plugged_bytes),
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_PLUGGED, 0x0100_0000)
    );

    let mut over = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_PLUG, 1, 0).encode();
    assert_eq!(sub.ioctl(23, 0, VMEM_IOC_PLUG_PROBE, &mut over), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let over_out = VirtioMemPlugProbeWire::decode(&over).unwrap();
    assert_eq!(
        (over_out.out_resp_type, over_out.out_state, over_out.out_plugged_bytes),
        (VIRTIO_MEM_RESP_NACK, VIRTIO_MEM_STATE_UNPLUGGED, 0x0100_0000)
    );
    assert_eq!((sub.plugged_bitmap(), sub.telemetry_snapshot().plugged_mb), (0xFF00_0000, 16));

    let mut idle_unplug = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_UNPLUG, 2, 0).encode();
    assert_eq!(sub.ioctl(24, 0, VMEM_IOC_PLUG_PROBE, &mut idle_unplug), Ok(VMEM_PLUG_PROBE_WIRE_LEN));
    let iu_out = VirtioMemPlugProbeWire::decode(&idle_unplug).unwrap();
    assert_eq!(
        (iu_out.out_resp_type, iu_out.out_state, iu_out.out_plugged_bytes),
        (VIRTIO_MEM_RESP_ACK, VIRTIO_MEM_STATE_UNPLUGGED, 0x0100_0000)
    );
}

#[test]
fn test_m179_05_plug_probe_unprivileged_eperm_guard() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_mem_hw_hooks(None, None);

    let sub = PciVirtioMemSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    let mut req_buf = VirtioMemPlugProbeWire::new_req(VIRTIO_MEM_REQ_PLUG, 1, 0).encode();
    assert_eq!(sub.ioctl(500, 501, VMEM_IOC_PLUG_PROBE, &mut req_buf), Err(Errno::Eperm));
    assert_eq!(sub.submit_plug_probe_raw(500, 1000, VIRTIO_MEM_REQ_STATE, 1, 0), Err(Errno::Eperm));
    assert_eq!(sub.ioctl_for_proc(None, VMEM_IOC_PLUG_PROBE, &mut req_buf), Err(Errno::Eperm));

    assert_eq!(sub.telemetry_sequence(), seq_before);
    assert_eq!(sub.telemetry_snapshot().plug_probes, 0);
}

#[test]
fn test_m179_06_plug_probe_invalid_req_type_range_and_unknown_cmd_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_mem_hw_hooks(None, None);

    let sub = PciVirtioMemSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    for bad_req in [4u16, 7u16, u16::MAX] {
        let mut buf = VirtioMemPlugProbeWire::new_req(bad_req, 1, 0).encode();
        assert_eq!(sub.ioctl(1, 0, VMEM_IOC_PLUG_PROBE, &mut buf), Err(Errno::Einval));
    }

    for req_t in [VIRTIO_MEM_REQ_PLUG, VIRTIO_MEM_REQ_UNPLUG, VIRTIO_MEM_REQ_STATE] {
        for bad_nb in [0u16, 33u16, u16::MAX] {
            let mut buf = VirtioMemPlugProbeWire::new_req(req_t, bad_nb, 0).encode();
            assert_eq!(sub.ioctl(1, 0, VMEM_IOC_PLUG_PROBE, &mut buf), Err(Errno::Einval));
        }
    }

    for (req_t, nb, off) in [
        (VIRTIO_MEM_REQ_PLUG, 1u16, 32u32),
        (VIRTIO_MEM_REQ_PLUG, 2u16, 31u32),
        (VIRTIO_MEM_REQ_STATE, 16u16, 17u32),
        (VIRTIO_MEM_REQ_UNPLUG_ALL, 0u16, 32u32),
        (VIRTIO_MEM_REQ_UNPLUG, 1u16, u32::MAX),
    ] {
        let mut buf = VirtioMemPlugProbeWire::new_req(req_t, nb, off).encode();
        assert_eq!(sub.ioctl(1, 0, VMEM_IOC_PLUG_PROBE, &mut buf), Err(Errno::Einval));
    }

    let mut tiny = [0u8; 31];
    assert_eq!(sub.ioctl(1, 0, VMEM_IOC_PLUG_PROBE, &mut tiny), Err(Errno::Einval));
    let mut full = [0u8; 40];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().plug_probes), (seq_before, 0));
}
