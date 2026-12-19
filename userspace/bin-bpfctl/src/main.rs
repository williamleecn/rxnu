#![no_std]
#![no_main]

//! `/usr/bin/bpfctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M127 (`v24.2.0`) Darwin `BPF` (`/dev/bpf0`), Safe Single-Pass DAG Bytecode
//! Verifier & Execution VM, Store/Hold Double-Buffer Capture Ring, `BIOCSETIF` / `BIOCIMMEDIATE` /
//! `BIOCSETF` / `BIOCGSTATS`, and `sysctl [1, 208]` (`kern.bpf_capture_summary`):
//! 1. Opens `/dev/bpf0` (`O_RDWR = 2`).
//! 2. Binds `"en0\0"` via `BIOCSETIF` (`0x8020_426C`), verifies `BIOCGDLT` (`0x4004_426A`) == `DLT_EN10MB` (`1`),
//!    and sets `BIOCIMMEDIATE = 1` (`0x8004_4270`).
//! 3. Installs a 4-instruction classic BPF filter matching Ethernet IPv4
//!    (`EtherType [12..14] == 0x0800 -> RET 65535 else RET 0`) via `BIOCSETF` (`0x8010_4267`).
//! 4. Injects a 34-byte IPv4 Ethernet frame (`0x0800` -> matched!) and a 42-byte ARP frame
//!    (`0x0806` -> filtered out!) via `#4 write(fd, ...)`.
//! 5. Reads the captured BPF record via `#3 read(fd, ...)` verifying `bh_hdrlen == 20 && bh_caplen == 34`.
//! 6. Queries `BIOCGSTATS` (`0x4008_426F`), closes `fd`, queries `sysctl [1, 208]`, prints:
//!    `bpfctl: dev=/dev/bpf0 if=en0 dlt=EN10MB matched=1/2 cap=34B <summary> status=OK\n` and exits `0`.


use core::arch::global_asm;

mod wire_sys_p64;
use wire_sys_p64::*;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call bpfctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn bpfctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/bpf0` (`O_RDWR = 2`)
    let Ok((fd, _)) = bsd_syscall6(SYS_OPEN, DEV_BPF0_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0)
    else {
        write_all(2, b"bpfctl: open(/dev/bpf0, O_RDWR) failed\n");
        return 1;
    };

    // 2. Bind `"en0\0"` via `BIOCSETIF` (`0x8020_426C`) & verify `BIOCGDLT` == `DLT_EN10MB` (`1`)
    let mut ifreq = [0u8; BPF_IFREQ_WIRE_LEN];
    ifreq[..IFNAME_EN0_CSTR.len()].copy_from_slice(IFNAME_EN0_CSTR);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        BIOCSETIF_CMD,
        ifreq.as_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bpfctl: ioctl(BIOCSETIF, en0) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    let mut dlt: u32 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        BIOCGDLT_CMD,
        (&mut dlt as *mut u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || dlt != DLT_EN10MB
    {
        write_all(2, b"bpfctl: ioctl(BIOCGDLT) expected DLT_EN10MB\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 3. Enable `BIOCIMMEDIATE = 1` (`0x8004_4270`)
    let imm_one: u32 = 1;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        BIOCIMMEDIATE_CMD,
        (&imm_one as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bpfctl: ioctl(BIOCIMMEDIATE) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 4. Install 4-instruction classic BPF filter matching Ethernet IPv4 (`EtherType == 0x0800`)
    let filter_insns: [BpfInsnWire; 4] = [
        BpfInsnWire {
            code: BPF_LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 12,
        },
        BpfInsnWire {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: 0x0800,
        },
        BpfInsnWire {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: 65535,
        },
        BpfInsnWire {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let prog = BpfProgramWire {
        bf_len: 4,
        pad: 0,
        bf_insns_va: filter_insns.as_ptr() as u64,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        BIOCSETF_CMD,
        (&prog as *const BpfProgramWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bpfctl: ioctl(BIOCSETF) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    // 5. Inject 34-byte Ethernet IPv4 frame (`0x0800` -> matched!) and 42-byte ARP frame (`0x0806` -> filtered!)
    let ipv4_frame = build_eth_ipv4_34b_frame();
    let Ok((nw_ip, _)) = bsd_syscall6(
        SYS_WRITE,
        fd,
        ipv4_frame.as_ptr() as u64,
        ETH_IPV4_FRAME_LEN as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"bpfctl: write(34B IPv4 frame) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    };
    if nw_ip as usize != ETH_IPV4_FRAME_LEN {
        write_all(2, b"bpfctl: short write on 34B IPv4 frame\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    }

    let arp_frame = build_eth_arp_42b_frame();
    let Ok((nw_arp, _)) = bsd_syscall6(
        SYS_WRITE,
        fd,
        arp_frame.as_ptr() as u64,
        ETH_ARP_FRAME_LEN as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"bpfctl: write(42B ARP frame) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 8;
    };
    if nw_arp as usize != ETH_ARP_FRAME_LEN {
        write_all(2, b"bpfctl: short write on 42B ARP frame\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 9;
    }

    // 6. Read captured BPF record verifying `bh_hdrlen == 20 && bh_caplen == 34`
    let mut rx_buf = [0u8; 256];
    let Ok((nread, _)) = bsd_syscall6(
        SYS_READ,
        fd,
        rx_buf.as_mut_ptr() as u64,
        rx_buf.len() as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"bpfctl: read(/dev/bpf0) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 10;
    };
    if (nread as usize) < BPF_HDR_WIRE_LEN + ETH_IPV4_FRAME_LEN {
        write_all(2, b"bpfctl: captured BPF record shorter than 54B\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 11;
    }
    let bh_caplen = u32::from_le_bytes([rx_buf[8], rx_buf[9], rx_buf[10], rx_buf[11]]);
    let bh_datalen = u32::from_le_bytes([rx_buf[12], rx_buf[13], rx_buf[14], rx_buf[15]]);
    let bh_hdrlen = u16::from_le_bytes([rx_buf[16], rx_buf[17]]);
    if bh_hdrlen as usize != BPF_HDR_WIRE_LEN
        || bh_caplen as usize != ETH_IPV4_FRAME_LEN
        || bh_datalen as usize != ETH_IPV4_FRAME_LEN
        || &rx_buf[BPF_HDR_WIRE_LEN..BPF_HDR_WIRE_LEN + ETH_IPV4_FRAME_LEN]
            != ipv4_frame.as_slice()
    {
        write_all(2, b"bpfctl: BPF header or captured 34B IPv4 payload mismatch\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 12;
    }

    // 7. Query `BIOCGSTATS` (`0x4008_426F`)
    let mut stats = BpfStatWire {
        bs_recv: 0,
        bs_drop: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        BIOCGSTATS_CMD,
        (&mut stats as *mut BpfStatWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || stats.bs_recv != 2
        || stats.bs_drop != 1
    {
        write_all(2, b"bpfctl: ioctl(BIOCGSTATS) unexpected bs_recv/bs_drop\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 13;
    }

    // 8. Close `fd`
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"bpfctl: close(fd) failed\n");
        return 14;
    }

    // 9. Query `sysctl [1, 208]` (`kern.bpf_capture_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_BPF_CAPTURE_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bpfctl: sysctl [1, 208] failed\n");
        return 15;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"filters_installed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pkts_seen=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"pkts_matched=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pkts_filtered=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"captured_bytes=").unwrap_or(0) < (ETH_IPV4_FRAME_LEN as u64)
    {
        write_all(2, b"bpfctl: unexpected bpf_capture_summary telemetry\n");
        return 16;
    }

    let matched_on_slot = stats.bs_recv.saturating_sub(stats.bs_drop);
    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"bpfctl: dev=/dev/bpf0 if=en0 dlt=EN10MB matched=");
    append_u64(&mut out, &mut pos, matched_on_slot as u64);
    append_bytes(&mut out, &mut pos, b"/");
    append_u64(&mut out, &mut pos, stats.bs_recv as u64);
    append_bytes(&mut out, &mut pos, b" cap=");
    append_u64(&mut out, &mut pos, bh_caplen as u64);
    append_bytes(&mut out, &mut pos, b"B ");
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}
