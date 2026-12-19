//! Stage M127 (`v24.2.0`, Phase XXVI) — External Host Integration Tests for Darwin `BPF`
//! (`/dev/bpf0..bpf3`, `BpfFilterSubsystem`), Single-Pass DAG Classic BPF Bytecode Verifier &
//! Execution VM (`<= 512` insns), `BpfInsnWire` (8B) / `BpfStatWire` (8B) / `BpfHdrWire` (20B
//! `BPF_WORDALIGN`) / `BpfProgramWire` (16B) Codecs, Store/Hold Double-Buffer Capture Ring,
//! `BIOC*` `ioctl` Control Plane, Process-Exit Slot Reclamation, and `sysctl [1, 208]` Summary.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 2).

use std::sync::Arc;
use rxnu_bsd::bpf_filter::*;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_mach::vm::VmProt;

fn map_user_rw(proc: &BsdProcess, hint: u64, size: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(hint, false, true, size, 0, VmProt::RW)
        .unwrap()
}

fn read_user_vec(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    let mut vm = proc.task.vm.lock();
    vm.read_user_bytes(va, len).unwrap()
}

fn eth_ipv4_filter(snaplen: u32) -> [BpfInsnWire; 4] {
    [
        BpfInsnWire::stmt(BPF_LD_H_ABS, 12),
        BpfInsnWire::jump(BPF_JMP_JEQ_K, 0x0800, 0, 1),
        BpfInsnWire::stmt(BPF_RET_K, snaplen),
        BpfInsnWire::stmt(BPF_RET_K, 0),
    ]
}

fn build_eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x16, 0x3E, 0x11, 0x22, 0x33]);
    pkt.extend_from_slice(&[0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC]);
    pkt.extend_from_slice(&ethertype.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn test_m127_06_install_filter_tap_packets_wordalign_20b_hdr_and_slot_stats() {
    let sub = BpfFilterSubsystem::new();
    sub.open_slot_for_pid_raw(0, 12760, 0).unwrap();
    assert_eq!(sub.bind_interface_raw(0, "en0"), Ok(DLT_EN10MB));
    sub.install_filter_raw(0, &eth_ipv4_filter(65_535)).unwrap();

    let mut drain = [0u8; 128];
    assert_eq!(sub.read_captured_bytes(0, &mut drain), Err(Errno::Eagain));

    // 14B Ethernet II (`0x0800`) + 21B payload = 35B -> `20 + 35 = 55B` -> `BPF_WORDALIGN` `56B`.
    let ipv4_pkt = build_eth_frame(0x0800, b"RXNU_BPF_IPV4_21BYTES");
    let arp_pkt = build_eth_frame(0x0806, &[0x11u8; 28]);
    assert_eq!(ipv4_pkt.len(), 35);

    assert_eq!(sub.inject_or_tap_packet_raw(0, &ipv4_pkt), Ok(35));
    assert_eq!(sub.inject_or_tap_packet_raw(0, &arp_pkt), Ok(42));
    assert_eq!(sub.slot_stats_raw(0), Ok(BpfStatWire::new(2, 1)));
    assert_eq!(sub.poll_readiness(0), (56, true));

    let n = sub.read_captured_bytes(0, &mut drain).unwrap();
    assert_eq!(n, 56);
    let hdr = BpfHdrWire::decode(&drain[..BPF_HDR_WIRE_LEN]).unwrap();
    assert_eq!((hdr.bh_hdrlen, hdr.bh_caplen, hdr.bh_datalen, hdr.bh_pad), (20, 35, 35, 0));
    assert_eq!(&drain[BPF_HDR_WIRE_LEN..BPF_HDR_WIRE_LEN + 35], ipv4_pkt.as_slice());
    assert_eq!(drain[55], 0);
    assert_eq!(sub.read_captured_bytes(0, &mut drain), Err(Errno::Eagain));
}

#[test]
fn test_m127_07_snaplen_truncation_and_store_hold_double_buffer_rotation() {
    let sub = BpfFilterSubsystem::new();
    sub.open_slot_for_pid_raw(0, 12770, 1).unwrap();
    assert_eq!(sub.bind_interface_raw(1, "en0"), Ok(DLT_EN10MB));
    // Truncate matched IPv4 frames to `snaplen = 18` (`20 + 18 = 38 -> 40B` aligned record).
    sub.install_filter_raw(1, &eth_ipv4_filter(18)).unwrap();

    let p1 = build_eth_frame(0x0800, &[0xA1u8; 20]);
    let p2 = build_eth_frame(0x0800, &[0xB2u8; 20]);
    sub.inject_or_tap_packet_raw(1, &p1).unwrap();

    // Partial 20B read rotates `p1` (`40B`) into `hold_buf` and leaves `20B` pending in `hold_buf`.
    let mut half = [0u8; 20];
    assert_eq!(sub.read_captured_bytes(1, &mut half), Ok(20));
    let h1 = BpfHdrWire::decode(&half).unwrap();
    assert_eq!((h1.bh_caplen, h1.bh_datalen), (18, 34));

    // Tapping `p2` while `hold_buf` is non-empty writes into `store_buf` without clobbering `hold_buf`.
    sub.inject_or_tap_packet_raw(1, &p2).unwrap();
    assert_eq!(sub.read_captured_bytes(1, &mut half), Ok(20));
    assert_eq!(&half[..18], &p1[..18]);

    // Next read rotates `store_buf -> hold_buf` and delivers `p2` (`40B`).
    let mut rec2 = [0u8; 64];
    assert_eq!(sub.read_captured_bytes(1, &mut rec2), Ok(40));
    let h2 = BpfHdrWire::decode(&rec2[..20]).unwrap();
    assert_eq!((h2.bh_caplen, h2.bh_datalen), (18, 34));
    assert_eq!(&rec2[20..38], &p2[..18]);
}

#[test]
fn test_m127_08_ioctl_dev_bpf_biocsetif_biocsetf_biocimmediate_and_biocgstats() {
    let sub = BpfFilterSubsystem::new();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12780, 0, Arc::clone(&vfs), false);
    let va = map_user_rw(&proc, 0x4B00_0000, 4096);

    assert_eq!(sub.ioctl_dev_bpf(MAX_BPF_SLOTS, BIOCGBLEN_CMD, va, &proc), Err(Errno::Enxio));
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCGBLEN_CMD, va, &proc), Err(Errno::Ebadf));

    sub.open_slot_for_pid_raw(0, proc.pid, 0).unwrap();
    for cmd in [
        BIOCGBLEN_CMD,
        BIOCSBLEN_CMD,
        BIOCSETF_CMD,
        BIOCGDLT_CMD,
        BIOCGETIF_CMD,
        BIOCSETIF_CMD,
        BIOCGSTATS_CMD,
        BIOCIMMEDIATE_CMD,
        BIOCSFILDROP_CMD,
    ] {
        assert_eq!(sub.ioctl_dev_bpf(0, cmd, 0, &proc), Err(Errno::Efault));
    }
    assert_eq!(sub.ioctl_dev_bpf(0, 0xDEAD_BEEF, va, &proc), Err(Errno::Enotty));
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCPROMISC_CMD, 0, &proc), Err(Errno::Einval));

    // `BIOCSBLEN` clamps `16 -> BPF_MIN_BUFLEN (64)` and `BIOCGBLEN` reads back the active size.
    proc.task.vm.lock().write_user_bytes(va, &16u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCSBLEN_CMD, va, &proc), Ok(0));
    let blen_bytes = read_user_vec(&proc, va, 4);
    assert_eq!(u32::from_le_bytes([blen_bytes[0], blen_bytes[1], blen_bytes[2], blen_bytes[3]]), 64);

    proc.task.vm.lock().write_user_bytes(va, &4096u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCSBLEN_CMD, va, &proc), Ok(0));
    proc.task.vm.lock().write_user_bytes(va, &0u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCGBLEN_CMD, va, &proc), Ok(0));
    let gblen = read_user_vec(&proc, va, 4);
    assert_eq!(u32::from_le_bytes([gblen[0], gblen[1], gblen[2], gblen[3]]), 4096);

    // `BIOCSETIF` (`"en0"`), `BIOCGETIF`, `BIOCGDLT`, `BIOCPROMISC`, `BIOCIMMEDIATE`, `BIOCSFILDROP`.
    let ifreq_va = va + 0x40;
    let mut ifreq = [0u8; BPF_IFREQ_WIRE_LEN];
    ifreq[..3].copy_from_slice(b"en0");
    proc.task.vm.lock().write_user_bytes(ifreq_va, &ifreq).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCSETIF_CMD, ifreq_va, &proc), Ok(0));
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCPROMISC_CMD, 0, &proc), Ok(0));

    let getif_va = va + 0x80;
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCGETIF_CMD, getif_va, &proc), Ok(0));
    assert_eq!(&read_user_vec(&proc, getif_va, BPF_IFREQ_WIRE_LEN)[..4], b"en0\0");

    assert_eq!(sub.ioctl_dev_bpf(0, BIOCGDLT_CMD, va, &proc), Ok(0));
    let dlt_raw = read_user_vec(&proc, va, 4);
    assert_eq!(u32::from_le_bytes([dlt_raw[0], dlt_raw[1], dlt_raw[2], dlt_raw[3]]), DLT_EN10MB);

    proc.task.vm.lock().write_user_bytes(va, &1u32.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCIMMEDIATE_CMD, va, &proc), Ok(0));
    proc.task.vm.lock().write_user_bytes(va, &BPF_FILDROP_CAPTURE.to_le_bytes()).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCSFILDROP_CMD, va, &proc), Ok(0));

    // `BIOCSETF`: copy 4-insn IPv4 filter + 16B `BpfProgramWire` into user VM.
    let insns_va = va + 0x100;
    let prog_va = va + 0x200;
    let filt = eth_ipv4_filter(65_535);
    let mut raw_insns = Vec::with_capacity(4 * BPF_INSN_WIRE_LEN);
    for insn in &filt {
        raw_insns.extend_from_slice(&insn.encode());
    }
    proc.task.vm.lock().write_user_bytes(insns_va, &raw_insns).unwrap();
    let prog_wire = BpfProgramWire::new(4, insns_va);
    proc.task.vm.lock().write_user_bytes(prog_va, &prog_wire.encode()).unwrap();
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCSETF_CMD, prog_va, &proc), Ok(0));

    sub.inject_or_tap_packet_raw(0, &build_eth_frame(0x0800, &[0x45; 20])).unwrap();
    sub.inject_or_tap_packet_raw(0, &build_eth_frame(0x0806, &[0x00; 28])).unwrap();

    let stats_va = va + 0x240;
    assert_eq!(sub.ioctl_dev_bpf(0, BIOCGSTATS_CMD, stats_va, &proc), Ok(0));
    let stats = BpfStatWire::decode(&read_user_vec(&proc, stats_va, BPF_STAT_WIRE_LEN)).unwrap();
    assert_eq!(stats, BpfStatWire::new(2, 1));
}

#[test]
fn test_m127_09_on_process_exit_reclamation_and_format_summary() {
    let sub = BpfFilterSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "open_slots=0 filters_installed=0 pkts_seen=0 pkts_matched=0 pkts_filtered=0 captured_bytes=0"
    );

    let (pid_exit, pid_keep) = (12790u32, 12791u32);
    sub.open_slot_for_pid_raw(0, pid_exit, 0).unwrap();
    sub.open_slot_for_pid_raw(0, pid_exit, 1).unwrap();
    sub.open_slot_for_pid_raw(0, pid_keep, 2).unwrap();
    assert_eq!(sub.open_slots_count(), 3);

    sub.bind_interface_raw(2, "en0").unwrap();
    sub.install_filter_raw(2, &eth_ipv4_filter(65_535)).unwrap();
    sub.inject_or_tap_packet_raw(2, &build_eth_frame(0x0800, &[0x45; 20])).unwrap();
    sub.inject_or_tap_packet_raw(2, &build_eth_frame(0x0806, &[0x00; 28])).unwrap();

    sub.on_process_exit(pid_exit);

    assert!(!sub.is_slot_open(0));
    assert!(!sub.is_slot_open(1));
    assert!(sub.is_slot_open(2));
    assert_eq!(sub.open_slots_count(), 1);
    assert_eq!(sub.packets_dropped_count(), 1);

    let expected =
        "open_slots=1 filters_installed=1 pkts_seen=2 pkts_matched=1 pkts_filtered=1 captured_bytes=34";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}
