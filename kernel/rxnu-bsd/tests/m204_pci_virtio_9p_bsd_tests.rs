//! Stage M204 (`v39.4.0`, Phase XLI) — External Host Integration Tests for BSD `/dev/v9p0`
//! (`PciVirtio9pSubsystem`), VirtIO 1.2 Plan 9 `9P2000.L` IPC Transport (`virtio-9p-pci`,
//! `1af4:1049`, Secondary PCIe Bus `08:00.0` behind `00:1e.7` `pcie-root-port` `rp8`, Intel VT-d
//! Domain `41`, `IOVA = 0x5200_0000`), `Virtio9pInfoWire` (`48B`) & `Virtio9pRpcProbeWire` (`32B`)
//! Codecs, Deterministic `TVERSION_PROBE` (`op = 1`) & `TATTACH_CLUNK_PROBE` (`op = 2`) Fallback,
//! `Eperm` + `perm_denials` & `Einval` Guards, Hardware Hook Bridge, Status Snapshot Reads,
//! `/dev/v9p0` `ioctl`s, Monotonic `SeqLock` Telemetry, and `sysctl [1, 285]`.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::pci_virtio_9p::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

static GLOBAL_HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_m204_01_pci_virtio_9p_constants_and_info_wire_codec() {
    assert_eq!(DEV_V9P0_PATH, "/dev/v9p0");
    assert_eq!(KERN_PCI_VIRTIO_9P_SUMMARY_OID, 285);
    assert_eq!(CTL_KERN_PCI_VIRTIO_9P_SUMMARY, 285);
    assert_eq!(KERN_PCI_VIRTIO_9P_SUMMARY_NAME, "kern.pci_virtio_9p_summary");
    assert_eq!((VIRTIO_9P_VENDOR_ID, VIRTIO_9P_DEVICE_ID), (0x1af4, 0x1049));
    assert_eq!((VTD_VIRTIO_9P_DOMAIN_ID, VIRTIO_9P_DEFAULT_BUS), (41, 8));
    assert_eq!(VIRTIO_9P_DMA_IOVA_BASE, 0x5200_0000);
    assert_eq!(VIRTIO_9P_DEFAULT_MSIZE, 8_192);
    assert_eq!(VIRTIO_9P_DEFAULT_TAG, b"rxnu_ipc_tag00");
    assert_eq!(&VIRTIO_9P_DEFAULT_MOUNT_TAG_16B[..14], VIRTIO_9P_DEFAULT_TAG);
    assert_eq!(&VIRTIO_9P_DEFAULT_MOUNT_TAG_16B[14..16], &[0, 0]);
    assert_eq!((V9P_INFO_WIRE_LEN, V9P_RPC_PROBE_WIRE_LEN), (48, 32));
    assert_eq!((V9P_IOC_GET_INFO, V9P_IOC_RPC_PROBE), (0x4030_3901, 0xC020_3902));

    let info = Virtio9pInfoWire::new(
        0x1af4,
        0x1049,
        41,
        8,
        1,
        8_192,
        14,
        VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        16_384,
        0x5200_0000,
    );
    let raw = info.encode();
    assert_eq!(raw.len(), 48);
    assert_eq!(&raw[0..2], &0x1af4u16.to_le_bytes());
    assert_eq!(&raw[2..4], &0x1049u16.to_le_bytes());
    assert_eq!(&raw[4..6], &41u16.to_le_bytes());
    assert_eq!((raw[6], raw[7]), (8, 1));
    assert_eq!(&raw[8..12], &8_192u32.to_le_bytes());
    assert_eq!(&raw[12..16], &14u32.to_le_bytes());
    assert_eq!(&raw[16..32], b"rxnu_ipc_tag00\0\0");
    assert_eq!(&raw[32..40], &16_384u64.to_le_bytes());
    assert_eq!(&raw[40..48], &0x5200_0000u64.to_le_bytes());
    assert_eq!(Virtio9pInfoWire::decode(&raw), Some(info));
    assert_eq!(
        Virtio9pInfoWire::decode(&Virtio9pInfoWire::zeroed().encode()),
        Some(Virtio9pInfoWire::default())
    );
    assert_eq!(Virtio9pInfoWire::decode(&raw[..47]), None);
    assert_eq!(Virtio9pInfoWire::decode(&[]), None);
}

#[test]
fn test_m204_02_rpc_probe_wire_codec_and_tag_sanitizer() {
    let cookie = 0x5258_4E55_3950_0001u64;
    let digest = 0x1AF4_1049_CAFE_BABEu64;
    let probe = Virtio9pRpcProbeWire::new(V9P_OP_TVERSION_PROBE, 8_192, cookie, 8_192, 3, digest);
    let raw = probe.encode();
    assert_eq!(raw.len(), 32);
    assert_eq!(&raw[0..4], &1u32.to_le_bytes());
    assert_eq!(&raw[4..8], &8_192u32.to_le_bytes());
    assert_eq!(&raw[8..16], &cookie.to_le_bytes());
    assert_eq!(&raw[16..20], &8_192u32.to_le_bytes());
    assert_eq!(&raw[20..24], &3u32.to_le_bytes());
    assert_eq!(&raw[24..32], &digest.to_le_bytes());
    assert_eq!(Virtio9pRpcProbeWire::decode(&raw), Some(probe));

    let req = Virtio9pRpcProbeWire::new_req(V9P_OP_TATTACH_CLUNK_PROBE, 16_384, 0xABCD_EF01);
    assert_eq!(
        (req.op, req.requested_msize, req.probe_cookie, req.out_negotiated_msize, req.out_completed_rpcs, req.out_reply_digest64),
        (2, 16_384, 0xABCD_EF01, 0, 0, 0)
    );
    assert_eq!(Virtio9pRpcProbeWire::decode(&req.encode()), Some(req));
    assert_eq!(Virtio9pRpcProbeWire::decode(&raw[..31]), None);

    assert_eq!(
        sanitize_virtio_9p_mount_tag([0u8; 16], 0),
        (VIRTIO_9P_DEFAULT_MOUNT_TAG_16B, 14)
    );
    let custom = *b"ipc_bus8_tag\0\0\0\0";
    assert_eq!(sanitize_virtio_9p_mount_tag(custom, 16), (custom, 12));
}

#[test]
fn test_m204_03_get_info_ioctl_and_attach_pci_presence() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    assert!(!sub.hw_attached());
    assert_eq!(sub.telemetry_sequence(), 0);

    let mut short_buf = [0u8; 47];
    assert_eq!(sub.ioctl(100, 501, V9P_IOC_GET_INFO, &mut short_buf), Err(Errno::Einval));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().info_queries), (0, 0));

    let mut info_buf = [0u8; V9P_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(100, 501, V9P_IOC_GET_INFO, &mut info_buf), Ok(V9P_INFO_WIRE_LEN));
    assert_eq!(
        Virtio9pInfoWire::decode(&info_buf).unwrap(),
        Virtio9pInfoWire::new(
            0x1af4,
            0x1049,
            41,
            8,
            0,
            8_192,
            14,
            VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
            16_384,
            0x5200_0000,
        )
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 1);

    let custom_tag = *b"rxnu_ipc_bus08\0\0";
    sub.attach_pci_presence(true, 8, custom_tag, 14, 16_384, 32_768, 0x5210_0000, 41);
    assert!(sub.hw_attached());
    assert_eq!(sub.ioctl(1, 0, V9P_IOC_GET_INFO, &mut info_buf), Ok(V9P_INFO_WIRE_LEN));
    assert_eq!(
        Virtio9pInfoWire::decode(&info_buf).unwrap(),
        Virtio9pInfoWire::new(0x1af4, 0x1049, 41, 8, 1, 16_384, 14, custom_tag, 32_768, 0x5210_0000)
    );
    assert_eq!(sub.telemetry_snapshot().info_queries, 2);

    sub.attach_pci_presence(false, 0, [0u8; 16], 0, 0, 0, 0, 0);
    assert_eq!(
        sub.query_controller_info_raw(),
        Virtio9pInfoWire::new(
            0x1af4,
            0x1049,
            41,
            8,
            0,
            8_192,
            14,
            VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
            16_384,
            0x5200_0000,
        )
    );
}

#[test]
fn test_m204_04_rpc_probe_tversion_and_tattach_clunk_deterministic_fallback() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    sub.attach_pci_presence(
        true,
        VIRTIO_9P_DEFAULT_BUS,
        VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        VIRTIO_9P_DEFAULT_TAG_LEN,
        VIRTIO_9P_DEFAULT_MSIZE,
        VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT,
        VIRTIO_9P_DMA_IOVA_BASE,
        VTD_VIRTIO_9P_DOMAIN_ID,
    );
    assert_eq!(sub.completed_rpcs(), 0);

    let cookie1 = 0x5258_4E55_3950_0001u64;
    let mut p1 = Virtio9pRpcProbeWire::new_req(V9P_OP_TVERSION_PROBE, 8_192, cookie1).encode();
    assert_eq!(sub.ioctl(10, 0, V9P_IOC_RPC_PROBE, &mut p1), Ok(V9P_RPC_PROBE_WIRE_LEN));
    let r1 = Virtio9pRpcProbeWire::decode(&p1).unwrap();
    assert_eq!((r1.out_negotiated_msize, r1.out_completed_rpcs), (8_192, 1));
    assert_ne!(r1.out_reply_digest64, 0);

    let cookie2 = 0x5258_4E55_3950_0002u64;
    let mut p2 =
        Virtio9pRpcProbeWire::new_req(V9P_OP_TATTACH_CLUNK_PROBE, 8_192, cookie2).encode();
    assert_eq!(sub.ioctl(11, 0, V9P_IOC_RPC_PROBE, &mut p2), Ok(V9P_RPC_PROBE_WIRE_LEN));
    let r2 = Virtio9pRpcProbeWire::decode(&p2).unwrap();
    assert_eq!((r2.out_negotiated_msize, r2.out_completed_rpcs), (8_192, 3));
    assert_ne!(r2.out_reply_digest64, 0);
    assert_ne!(r1.out_reply_digest64, r2.out_reply_digest64);

    assert_eq!(sub.completed_rpcs(), 3);
    assert_eq!(sub.telemetry_snapshot().rpc_probes, 2);
    assert_eq!(
        sub.last_probe_record(),
        (11, 2, 8_192, cookie2, 8_192, 3, r2.out_reply_digest64)
    );
}

#[test]
fn test_m204_05_rpc_probe_msize_boundary_negotiation() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    let (neg_min, rpcs_min, dig_min) = sub
        .submit_rpc_probe_raw(20, 0, V9P_OP_TVERSION_PROBE, VIRTIO_9P_MIN_MSIZE, 0x1111)
        .unwrap();
    assert_eq!((neg_min, rpcs_min), (4_096, 1));
    assert_ne!(dig_min, 0);

    let (neg_max, rpcs_max, dig_max) = sub
        .submit_rpc_probe_raw(21, 0, V9P_OP_TVERSION_PROBE, VIRTIO_9P_MAX_MSIZE, 0x2222)
        .unwrap();
    assert_eq!((neg_max, rpcs_max), (8_192, 2));
    assert_ne!(dig_max, 0);
}

#[test]
fn test_m204_06_rpc_probe_unprivileged_eperm_and_perm_denials_telemetry() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    assert_eq!(sub.perm_denials(), 0);

    let mut req_buf = Virtio9pRpcProbeWire::new_req(V9P_OP_TVERSION_PROBE, 8_192, 0xABCD).encode();
    assert_eq!(sub.ioctl(500, 501, V9P_IOC_RPC_PROBE, &mut req_buf), Err(Errno::Eperm));
    assert_eq!(sub.perm_denials(), 1);

    assert_eq!(
        sub.submit_rpc_probe_raw(500, 1000, V9P_OP_TATTACH_CLUNK_PROBE, 8_192, 0xABCD),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials_count(), 2);

    assert_eq!(sub.ioctl_for_proc(None, V9P_IOC_RPC_PROBE, &mut req_buf), Err(Errno::Eperm));
    assert_eq!(sub.perm_denials(), 3);
    assert_eq!(sub.telemetry_snapshot().rpc_probes, 0);
    assert_eq!(sub.completed_rpcs(), 0);
}

#[test]
fn test_m204_07_rpc_probe_invalid_opcode_and_msize_einval_guards() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    let seq_before = sub.telemetry_sequence();

    for bad_op in [0u32, 3u32, 99u32, u32::MAX] {
        let mut buf = Virtio9pRpcProbeWire::new_req(bad_op, 8_192, 0x1234).encode();
        assert_eq!(sub.ioctl(1, 0, V9P_IOC_RPC_PROBE, &mut buf), Err(Errno::Einval));
    }
    for bad_msize in [0u32, 64u32, 4_095u32, 65_537u32, 1_048_576u32, u32::MAX] {
        for op in [V9P_OP_TVERSION_PROBE, V9P_OP_TATTACH_CLUNK_PROBE] {
            let mut buf = Virtio9pRpcProbeWire::new_req(op, bad_msize, 0x1234).encode();
            assert_eq!(sub.ioctl(1, 0, V9P_IOC_RPC_PROBE, &mut buf), Err(Errno::Einval));
        }
    }

    let mut tiny = [0u8; 31];
    assert_eq!(sub.ioctl(1, 0, V9P_IOC_RPC_PROBE, &mut tiny), Err(Errno::Einval));
    let mut full = [0u8; 48];
    assert_eq!(sub.ioctl(1, 0, 0xDEAD_BEEF, &mut full), Err(Errno::Enotty));
    assert_eq!((sub.telemetry_sequence(), sub.telemetry_snapshot().rpc_probes), (seq_before, 0));
}

#[test]
fn test_m204_08_custom_hardware_hook_bridge_and_global_reset() {
    fn mock_v9p_hw_info() -> Option<(u8, [u8; 16], u8, u32, u64, u64)> {
        Some((8, *b"rxnu_ipc_tag00\0\0", 14, 16_384, 16_384, 0x5200_0000))
    }

    fn mock_v9p_hw_probe(op: u32, requested_msize: u32, cookie: u64) -> Option<(u32, u32, u64)> {
        let neg = requested_msize.min(16_384);
        match op {
            V9P_OP_TVERSION_PROBE => Some((neg, 11, 0x3950_0001_0000_0000 ^ cookie)),
            V9P_OP_TATTACH_CLUNK_PROBE => Some((neg, 13, 0x3950_0002_0000_0000 ^ cookie)),
            _ => None,
        }
    }

    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(Some(mock_v9p_hw_info), Some(mock_v9p_hw_probe));
    assert!(has_hw_pci_virtio_9p());

    GLOBAL_PCI_VIRTIO_9P.reset_for_test();
    assert!(GLOBAL_PCI_VIRTIO_9P.hw_attached());

    let mut info_buf = [0u8; V9P_INFO_WIRE_LEN];
    assert_eq!(
        GLOBAL_PCI_VIRTIO_9P.ioctl(1, 0, V9P_IOC_GET_INFO, &mut info_buf),
        Ok(V9P_INFO_WIRE_LEN)
    );
    assert_eq!(
        Virtio9pInfoWire::decode(&info_buf).unwrap(),
        Virtio9pInfoWire::new(
            0x1af4,
            0x1049,
            41,
            8,
            1,
            16_384,
            14,
            *b"rxnu_ipc_tag00\0\0",
            16_384,
            0x5200_0000,
        )
    );

    let mut probe_buf =
        Virtio9pRpcProbeWire::new_req(V9P_OP_TATTACH_CLUNK_PROBE, 16_384, 0x0000_0000_CAFE_0041)
            .encode();
    assert_eq!(
        GLOBAL_PCI_VIRTIO_9P.ioctl(204, 0, V9P_IOC_RPC_PROBE, &mut probe_buf),
        Ok(V9P_RPC_PROBE_WIRE_LEN)
    );
    let res = Virtio9pRpcProbeWire::decode(&probe_buf).unwrap();
    assert_eq!(
        (res.out_negotiated_msize, res.out_completed_rpcs, res.out_reply_digest64),
        (16_384, 13, 0x3950_0002_CAFE_0041)
    );
    assert_eq!(GLOBAL_PCI_VIRTIO_9P.completed_rpcs(), 13);

    register_pci_virtio_9p_hw_hooks(None, None);
    assert!(!has_hw_pci_virtio_9p());
    GLOBAL_PCI_VIRTIO_9P.reset_for_test();
    assert!(!GLOBAL_PCI_VIRTIO_9P.hw_attached());
    assert_eq!(GLOBAL_PCI_VIRTIO_9P.telemetry_snapshot().info_queries, 0);
    assert_eq!(GLOBAL_PCI_VIRTIO_9P.telemetry_snapshot().rpc_probes, 0);
    assert_eq!(GLOBAL_PCI_VIRTIO_9P.completed_rpcs(), 0);
}

#[test]
fn test_m204_09_format_status_chunked_reads_and_poll_readiness() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    sub.attach_pci_presence(
        true,
        VIRTIO_9P_DEFAULT_BUS,
        VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        VIRTIO_9P_DEFAULT_TAG_LEN,
        VIRTIO_9P_DEFAULT_MSIZE,
        VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT,
        VIRTIO_9P_DMA_IOVA_BASE,
        VTD_VIRTIO_9P_DOMAIN_ID,
    );

    let expected = sub.format_status();
    assert_eq!(expected, sub.format_status_snapshot());
    assert_eq!(
        expected,
        "V9P0 1af4:1049 hw_pci=1 vtd_domain=41 pci_bus=8 iova=0x52000000 bar4_len=16384 msize=8192 tag=rxnu_ipc_tag00 info_queries=0 rpc_probes=0 perm_denials=0\n"
    );
    assert_eq!(sub.poll_readiness(), (expected.len(), false));
    assert_eq!(sub.read_status_bytes(0, &mut []), Ok(0));

    let mut collected = Vec::new();
    let mut offset = 0usize;
    let mut chunk = [0u8; 13];
    loop {
        let n = sub.read_status_bytes(offset, &mut chunk).unwrap();
        if n == 0 {
            break;
        }
        collected.extend_from_slice(&chunk[..n]);
        offset += n;
    }
    assert_eq!(String::from_utf8(collected).unwrap(), expected);

    let mut head = [0u8; 4];
    assert_eq!(sub.read_at(0, &mut head), Ok(4));
    assert_eq!(&head, b"V9P0");
    assert_eq!(sub.read_status_bytes(expected.len(), &mut head), Ok(0));
    assert_eq!(sub.read_status_bytes(expected.len() + 32, &mut head), Ok(0));
}

#[test]
fn test_m204_10_seqlock_monotonic_sequence_and_format_sysctl_summary() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::new();
    let seq0 = sub.telemetry_sequence();
    assert_eq!(seq0, 0);
    assert_eq!(
        sub.format_summary(),
        "hw_pci=0 vtd_domain=41 pci_bus=8 msize=8192 info_queries=0 rpc_probes=0 seqlock_seq=0"
    );

    sub.attach_pci_presence(
        true,
        VIRTIO_9P_DEFAULT_BUS,
        VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        VIRTIO_9P_DEFAULT_TAG_LEN,
        VIRTIO_9P_DEFAULT_MSIZE,
        VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT,
        VIRTIO_9P_DMA_IOVA_BASE,
        VTD_VIRTIO_9P_DOMAIN_ID,
    );
    let seq1 = sub.telemetry_sequence();
    assert_eq!((seq1 % 2, seq1 - seq0), (0, 2));

    let mut info_buf = [0u8; V9P_INFO_WIRE_LEN];
    assert_eq!(sub.ioctl(1, 0, V9P_IOC_GET_INFO, &mut info_buf), Ok(V9P_INFO_WIRE_LEN));
    let seq2 = sub.telemetry_sequence();
    assert_eq!((seq2 % 2, seq2 - seq1), (0, 2));

    let mut probe_buf =
        Virtio9pRpcProbeWire::new_req(V9P_OP_TVERSION_PROBE, 8_192, 0x1357_9BDF_2468_ACE0)
            .encode();
    assert_eq!(sub.ioctl(1, 0, V9P_IOC_RPC_PROBE, &mut probe_buf), Ok(V9P_RPC_PROBE_WIRE_LEN));
    let seq3 = sub.telemetry_sequence();
    assert_eq!((seq3 % 2, seq3 - seq2, seq3), (0, 2, 6));

    let expected =
        "hw_pci=1 vtd_domain=41 pci_bus=8 msize=8192 info_queries=1 rpc_probes=1 seqlock_seq=6";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.format_sysctl_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.reset_for_test();
    let seq4 = sub.telemetry_sequence();
    assert_eq!((seq4 % 2, seq4 - seq3, seq4), (0, 2, 8));
    assert_eq!(
        sub.format_summary(),
        "hw_pci=0 vtd_domain=41 pci_bus=8 msize=8192 info_queries=0 rpc_probes=0 seqlock_seq=8"
    );
}

#[test]
fn test_m204_11_bsd_process_va_ioctl_dev_v9p0_and_efault_eperm() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = PciVirtio9pSubsystem::default();
    sub.attach_pci_presence(
        true,
        VIRTIO_9P_DEFAULT_BUS,
        VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        VIRTIO_9P_DEFAULT_TAG_LEN,
        VIRTIO_9P_DEFAULT_MSIZE,
        VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT,
        VIRTIO_9P_DMA_IOVA_BASE,
        VTD_VIRTIO_9P_DOMAIN_ID,
    );

    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(20401, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(20402, 501, Arc::clone(&vfs), false);

    let mut probe_buf =
        Virtio9pRpcProbeWire::new_req(V9P_OP_TVERSION_PROBE, 8_192, 0x0102_0304_0506_0708)
            .encode();
    assert_eq!(
        sub.ioctl_for_proc(Some(&user_proc), V9P_IOC_RPC_PROBE, &mut probe_buf),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials(), 1);
    assert_eq!(
        sub.ioctl_for_proc(Some(&root_proc), V9P_IOC_RPC_PROBE, &mut probe_buf),
        Ok(V9P_RPC_PROBE_WIRE_LEN)
    );
    assert_ne!(Virtio9pRpcProbeWire::decode(&probe_buf).unwrap().out_reply_digest64, 0);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F50_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5F50_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    for cmd in [V9P_IOC_GET_INFO, V9P_IOC_RPC_PROBE] {
        assert_eq!(sub.ioctl_dev_v9p0(cmd, 0, &root_proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_v9p0(0xCAFE_BABE, root_va, &root_proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_v9p0(V9P_IOC_GET_INFO, root_va, &root_proc), Ok(0));

    let raw_info = root_proc.task.vm.lock().read_user_bytes(root_va, V9P_INFO_WIRE_LEN).unwrap();
    assert_eq!(
        Virtio9pInfoWire::decode(&raw_info).unwrap(),
        Virtio9pInfoWire::new(
            0x1af4,
            0x1049,
            41,
            8,
            1,
            8_192,
            14,
            VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
            16_384,
            0x5200_0000,
        )
    );

    let req = Virtio9pRpcProbeWire::new_req(V9P_OP_TATTACH_CLUNK_PROBE, 8_192, 0xCAFE_F00D).encode();
    user_proc.task.vm.lock().write_user_bytes(user_va + 0x40, &req).unwrap();
    assert_eq!(
        sub.ioctl_dev_v9p0(V9P_IOC_RPC_PROBE, user_va + 0x40, &user_proc),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.perm_denials(), 2);

    root_proc.task.vm.lock().write_user_bytes(root_va + 0x40, &req).unwrap();
    assert_eq!(sub.ioctl_dev_v9p(V9P_IOC_RPC_PROBE, root_va + 0x40, &root_proc), Ok(0));
    let raw_probe = root_proc
        .task
        .vm
        .lock()
        .read_user_bytes(root_va + 0x40, V9P_RPC_PROBE_WIRE_LEN)
        .unwrap();
    let decoded = Virtio9pRpcProbeWire::decode(&raw_probe).unwrap();
    assert_eq!((decoded.out_negotiated_msize, decoded.out_completed_rpcs), (8_192, 3));
    assert_ne!(decoded.out_reply_digest64, 0);

    let req2 = Virtio9pRpcProbeWire::new_req(V9P_OP_TVERSION_PROBE, 4_096, 0x8877_6655).encode();
    root_proc.task.vm.lock().write_user_bytes(root_va + 0x80, &req2).unwrap();
    assert_eq!(sub.ioctl_dev_virtio_9p(V9P_IOC_RPC_PROBE, root_va + 0x80, &root_proc), Ok(0));
}

#[test]
fn test_m204_12_concurrent_multithreaded_seqlock_telemetry_stress() {
    let _guard = GLOBAL_HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_pci_virtio_9p_hw_hooks(None, None);

    let sub = Arc::new(PciVirtio9pSubsystem::new());
    sub.attach_pci_presence(
        true,
        VIRTIO_9P_DEFAULT_BUS,
        VIRTIO_9P_DEFAULT_MOUNT_TAG_16B,
        VIRTIO_9P_DEFAULT_TAG_LEN,
        VIRTIO_9P_DEFAULT_MSIZE,
        VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT,
        VIRTIO_9P_DMA_IOVA_BASE,
        VTD_VIRTIO_9P_DOMAIN_ID,
    );

    let mut handles = Vec::new();
    for tid in 0..4u32 {
        let sub_cloned = Arc::clone(&sub);
        handles.push(thread::spawn(move || {
            for step in 0..16u32 {
                let _ = sub_cloned.query_device_info_raw();
                let op = if step % 2 == 0 {
                    V9P_OP_TVERSION_PROBE
                } else {
                    V9P_OP_TATTACH_CLUNK_PROBE
                };
                let cookie = (u64::from(tid) << 32) | u64::from(step);
                sub_cloned
                    .submit_rpc_probe_raw(20400 + tid, 0, op, 8_192, cookie)
                    .unwrap();
                let snap = sub_cloned.telemetry_snapshot();
                assert_eq!(
                    (snap.vtd_domain, snap.pci_bus, snap.negotiated_msize),
                    (41, 8, 8_192)
                );
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(sub.telemetry_sequence() % 2, 0);
    let final_snap = sub.telemetry_snapshot();
    assert_eq!((final_snap.info_queries, final_snap.rpc_probes), (64, 64));
    assert_eq!(sub.completed_rpcs(), 96);
}
