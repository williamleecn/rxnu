//! Stage M127 (`v24.2.0`, Phase XXVI) — External Host Integration Tests for Darwin `BPF`
//! (`/dev/bpf0..bpf3`, `BpfFilterSubsystem`), Single-Pass DAG Classic BPF Bytecode Verifier &
//! Execution VM (`<= 512` insns), `BpfInsnWire` (8B) / `BpfStatWire` (8B) / `BpfHdrWire` (20B
//! `BPF_WORDALIGN`) / `BpfProgramWire` (16B) Codecs, Store/Hold Double-Buffer Capture Ring,
//! `BIOC*` `ioctl` Control Plane, Process-Exit Slot Reclamation, and `sysctl [1, 208]` Summary.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::bpf_filter::*;
use rxnu_bsd::errno::Errno;

const NON_ROOT_EUID: u32 = 501;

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
fn test_m127_01_bpf_filter_constants_and_slot_paths() {
    assert_eq!(DEV_BPF0_PATH, "/dev/bpf0");
    assert_eq!(DEV_BPF1_PATH, "/dev/bpf1");
    assert_eq!(DEV_BPF2_PATH, "/dev/bpf2");
    assert_eq!(DEV_BPF3_PATH, "/dev/bpf3");
    assert_eq!(MAX_BPF_SLOTS, 4);
    assert_eq!(KERN_BPF_CAPTURE_SUMMARY_OID, 208);
    assert_eq!(BPF_MAXINSNS, 512);
    assert_eq!((DLT_NULL, DLT_EN10MB, DLT_RAW), (0, 1, 12));

    assert_eq!(BIOCGBLEN_CMD, 0x4004_4266);
    assert_eq!(BIOCSBLEN_CMD, 0xC004_4266);
    assert_eq!(BIOCSETF_CMD, 0x8010_4267);
    assert_eq!(BIOCPROMISC_CMD, 0x2000_4269);
    assert_eq!(BIOCGDLT_CMD, 0x4004_426A);
    assert_eq!(BIOCGETIF_CMD, 0x4020_426B);
    assert_eq!(BIOCSETIF_CMD, 0x8020_426C);
    assert_eq!(BIOCGSTATS_CMD, 0x4008_426F);
    assert_eq!(BIOCIMMEDIATE_CMD, 0x8004_4270);
    assert_eq!(BIOCSFILDROP_CMD, 0x8004_4251);

    assert_eq!((BPF_HDR_RAW_LEN, BPF_HDR_WIRE_LEN), (18, 20));
    assert_eq!((BPF_INSN_WIRE_LEN, BPF_STAT_WIRE_LEN, BPF_PROGRAM_WIRE_LEN), (8, 8, 16));
    assert_eq!((bpf_wordalign(18), bpf_wordalign(20), bpf_wordalign(55)), (20, 20, 56));
    for idx in 0..MAX_BPF_SLOTS {
        assert_eq!(parse_dev_bpf_slot(DEV_BPF_PATHS[idx]), Some(idx));
    }
    assert_eq!(parse_dev_bpf_slot("/dev/bpf4"), None);
}

#[test]
fn test_m127_02_bpf_insn_8b_stat_8b_hdr_20b_and_program_16b_codecs() {
    assert_eq!((BpfInsnWire::SIZE, core::mem::size_of::<BpfInsnWire>()), (8, 8));
    assert_eq!((BpfStatWire::SIZE, core::mem::size_of::<BpfStatWire>()), (8, 8));
    assert_eq!((BpfHdrWire::SIZE, BpfHdrWire::RAW_SIZE), (20, 18));
    assert_eq!((BpfProgramWire::SIZE, core::mem::size_of::<BpfProgramWire>()), (16, 16));

    let jmp = BpfInsnWire::jump(BPF_JMP_JEQ_K, 0x0800, 2, 5);
    let jmp_raw = jmp.encode();
    assert_eq!(jmp_raw.len(), 8);
    assert_eq!(BpfInsnWire::decode(&jmp_raw), Some(jmp));
    assert_eq!(BpfInsnWire::decode(&jmp_raw[..7]), None);
    assert_eq!(BpfInsnWire::decode(&[]), None);

    let stat = BpfStatWire::new(1024, 17);
    let stat_raw = stat.encode();
    assert_eq!(stat_raw.len(), 8);
    assert_eq!(BpfStatWire::decode(&stat_raw), Some(stat));
    assert_eq!(BpfStatWire::decode(&stat_raw[..7]), None);
    assert_eq!(BpfStatWire::decode(&[]), None);

    let hdr = BpfHdrWire::new(100, 250, 34, 60);
    assert_eq!((hdr.bh_hdrlen, hdr.bh_pad), (20, 0));
    let hdr_raw = hdr.encode();
    assert_eq!(hdr_raw.len(), 20);
    assert_eq!(BpfHdrWire::decode(&hdr_raw), Some(hdr));
    assert_eq!(BpfHdrWire::decode(&hdr_raw[..18]), Some(hdr));
    assert_eq!(BpfHdrWire::decode(&hdr_raw[..17]), None);

    let prog = BpfProgramWire::new(4, 0x4B00_1000);
    let prog_raw = prog.encode();
    assert_eq!(prog_raw.len(), 16);
    assert_eq!(BpfProgramWire::decode(&prog_raw), Some(prog));
    assert_eq!(BpfProgramWire::decode(&prog_raw[..15]), None);
}

#[test]
fn test_m127_03_validate_bpf_program_raw_dag_verifier_accepts_and_rejects() {
    let valid_v4 = eth_ipv4_filter(65_535);
    assert_eq!(validate_bpf_program_raw(&valid_v4), Ok(()));

    let mut max_prog = vec![BpfInsnWire::stmt(BPF_LD_W_LEN, 0); BPF_MAXINSNS];
    max_prog[BPF_MAXINSNS - 1] = BpfInsnWire::stmt(BPF_RET_A, 0);
    assert_eq!(validate_bpf_program_raw(&max_prog), Ok(()));

    // Empty and > 512 instruction programs fail with `Errno::Einval`.
    assert_eq!(validate_bpf_program_raw(&[]), Err(Errno::Einval));
    let mut too_long = vec![BpfInsnWire::stmt(BPF_LD_W_LEN, 0); BPF_MAXINSNS + 1];
    too_long[BPF_MAXINSNS] = BpfInsnWire::stmt(BPF_RET_K, 64);
    assert_eq!(validate_bpf_program_raw(&too_long), Err(Errno::Einval));

    // Out-of-bounds forward jumps (`BPF_JMP_JA` and conditional `jt`/`jf`) are rejected.
    let oob_ja = [
        BpfInsnWire::stmt(BPF_JMP_JA, 1),
        BpfInsnWire::stmt(BPF_RET_K, 64),
    ];
    assert_eq!(validate_bpf_program_raw(&oob_ja), Err(Errno::Einval));

    let oob_jeq_jt = [
        BpfInsnWire::jump(BPF_JMP_JEQ_K, 0x0800, 2, 0),
        BpfInsnWire::stmt(BPF_RET_K, 64),
        BpfInsnWire::stmt(BPF_RET_K, 0),
    ];
    assert_eq!(validate_bpf_program_raw(&oob_jeq_jt), Err(Errno::Einval));

    let oob_jgt_jf = [
        BpfInsnWire::jump(BPF_JMP_JGT_K, 60, 0, 2),
        BpfInsnWire::stmt(BPF_RET_K, 64),
        BpfInsnWire::stmt(BPF_RET_K, 0),
    ];
    assert_eq!(validate_bpf_program_raw(&oob_jgt_jf), Err(Errno::Einval));

    // `BPF_ALU_DIV_K` by zero, unknown opcodes, and missing final `BPF_RET_*` are rejected.
    let div_zero = [
        BpfInsnWire::stmt(BPF_LD_W_LEN, 0),
        BpfInsnWire::stmt(BPF_ALU_DIV_K, 0),
        BpfInsnWire::stmt(BPF_RET_A, 0),
    ];
    assert_eq!(validate_bpf_program_raw(&div_zero), Err(Errno::Einval));

    let div_nonzero = [
        BpfInsnWire::stmt(BPF_LD_W_LEN, 0),
        BpfInsnWire::stmt(BPF_ALU_DIV_K, 2),
        BpfInsnWire::stmt(BPF_RET_A, 0),
    ];
    assert_eq!(validate_bpf_program_raw(&div_nonzero), Ok(()));

    let bad_opcode = [BpfInsnWire::stmt(0xFFFF, 0), BpfInsnWire::stmt(BPF_RET_K, 0)];
    assert_eq!(validate_bpf_program_raw(&bad_opcode), Err(Errno::Einval));

    let no_final_ret = [
        BpfInsnWire::stmt(BPF_RET_K, 64),
        BpfInsnWire::stmt(BPF_ALU_ADD_K, 1),
    ];
    assert_eq!(validate_bpf_program_raw(&no_final_ret), Err(Errno::Einval));
}

#[test]
fn test_m127_04_eval_bpf_program_raw_ipv4_vs_arp_alu_and_oob_short_circuit() {
    let filt = eth_ipv4_filter(128);
    let ipv4_pkt = build_eth_frame(0x0800, &[0x45u8; 20]);
    let arp_pkt = build_eth_frame(0x0806, &[0x00u8; 28]);

    assert_eq!(eval_bpf_program_raw(&filt, &ipv4_pkt), 128);
    assert_eq!(eval_bpf_program_raw(&filt, &arp_pkt), 0);
    // Short packet (< 14B) safely returns `0` on out-of-bounds `BPF_LD_H_ABS`.
    assert_eq!(eval_bpf_program_raw(&filt, &[0xAA; 8]), 0);
    assert_eq!(eval_bpf_program_raw(&[], &ipv4_pkt), 0);

    // Exercise `BPF_LD_B_ABS`, `BPF_ALU_AND_K`, `BPF_ALU_RSH_K`, `BPF_ALU_ADD_K`, `BPF_JMP_JSET_K`, `BPF_RET_A`.
    let ihl_prog = [
        BpfInsnWire::stmt(BPF_LD_B_ABS, 14),
        BpfInsnWire::jump(BPF_JMP_JSET_K, 0x40, 0, 4),
        BpfInsnWire::stmt(BPF_ALU_AND_K, 0x0F),
        BpfInsnWire::stmt(BPF_ALU_ADD_K, 3),
        BpfInsnWire::stmt(BPF_ALU_RSH_K, 1),
        BpfInsnWire::stmt(BPF_RET_A, 0),
        BpfInsnWire::stmt(BPF_RET_K, 0),
    ];
    assert_eq!(validate_bpf_program_raw(&ihl_prog), Ok(()));
    assert_eq!(eval_bpf_program_raw(&ihl_prog, &ipv4_pkt), 4);
}

#[test]
fn test_m127_05_open_slot_root_gate_duplicate_ebusy_and_bind_interface_dlt() {
    let sub = BpfFilterSubsystem::new();

    assert_eq!(sub.open_slot_for_pid_raw(NON_ROOT_EUID, 12750, 0), Err(Errno::Eperm));
    assert_eq!(sub.open_slot_for_pid_raw(0, 12750, MAX_BPF_SLOTS), Err(Errno::Enxio));
    assert_eq!(sub.bind_interface_raw(0, "en0"), Err(Errno::Ebadf));

    assert_eq!(sub.open_slot_for_pid_raw(0, 12750, 0), Ok(()));
    assert!(sub.is_slot_open(0));
    assert_eq!(sub.open_slot_for_pid_raw(0, 12751, 0), Err(Errno::Ebusy));

    assert_eq!(sub.bind_interface_raw(0, "en0"), Ok(DLT_EN10MB));
    assert_eq!(sub.bind_interface_raw(0, "en1"), Ok(DLT_EN10MB));
    assert_eq!(sub.bind_interface_raw(0, "lo0"), Ok(DLT_NULL));
    assert_eq!(sub.bind_interface_raw(0, "utun0"), Ok(DLT_NULL));
    assert_eq!(sub.bind_interface_raw(0, "utun7"), Ok(DLT_NULL));
    assert_eq!(sub.bind_interface_raw(0, "eth99"), Err(Errno::Enxio));

    sub.close_slot_raw(0);
    assert!(!sub.is_slot_open(0));
    assert_eq!(sub.open_slot_for_pid_raw(0, 12751, 0), Ok(()));
}
