#![no_std]
#![no_main]

//! `/usr/bin/bondipsecctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M142 (`v27.2.0`) Darwin `if_bond` (`bond0..bond3` IEEE `802.3ad` LACP
//! Link Aggregator), `PF_KEY` (`AF_KEY = 29` `PF_KEY_V2` `SADB`), `IPsec ESP` (`IPPROTO_ESP = 50`
//! RFC 4303 64-bit Sliding Anti-Replay Window), `/dev/ipsec`, and `sysctl [1, 223]`
//! (`kern.bond_ipsec_esp_summary`):
//! 1. Opens `/dev/ipsec` (`O_RDWR = 2`).
//! 2. Creates `bond0` LACP (`op = 1`), adds distributing ports `1` & `2` (`op = 2`), and verifies
//!    deterministic hash distribution across both ports (`op = 3`).
//! 3. Installs an `IPPROTO_ESP` (`50`) Security Association (`spi = 0x1001`) via `IPSEC_IOC_SADB_SA`.
//! 4. Verifies `seq_no = 1` (`128B`) succeeds and duplicate replay `seq_no = 1` is rejected with
//!    `EACCES` (`13`) via `IPSEC_IOC_ESP_VERIFY_SEQ`.
//! 5. Deletes SA (`spi = 0x1001`) & destroys `bond0`, closes `fd`, queries `sysctl [1, 223]`,
//!    prints `bondipsecctl: bond0_lacp=OK esp_sadb=OK replay_drop=EACCES <summary> status=OK\n`,
//!    and exits `0`.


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
    "call bondipsecctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn bondipsecctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/ipsec` (`O_RDWR = 2`)
    let Ok(fd) = bsd_syscall6(SYS_OPEN, DEV_IPSEC_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) else {
        write_all(2, b"bondipsecctl: open(/dev/ipsec, O_RDWR) failed\n");
        return 1;
    };

    // 2. Create `bond0` in IEEE `802.3ad` LACP mode (`BOND_MODE_LACP = 1`)
    let mut bond_create = BondLacpCfgWire {
        bond_unit: 0,
        op: BOND_OP_CREATE_LACP,
        port_or_flow_hash: BOND_MODE_LACP,
        out_selected_port: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_BOND_CFG,
        (&mut bond_create as *mut BondLacpCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bondipsecctl: ioctl(BOND_OP_CREATE_LACP) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Add distributing ports `1` and `2` onto `bond0`
    let mut add_p1 = BondLacpCfgWire {
        bond_unit: 0,
        op: BOND_OP_ADD_PORT,
        port_or_flow_hash: 1,
        out_selected_port: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_BOND_CFG,
        (&mut add_p1 as *mut BondLacpCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || add_p1.out_selected_port != 1
    {
        write_all(2, b"bondipsecctl: ioctl(BOND_OP_ADD_PORT, port=1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    let mut add_p2 = BondLacpCfgWire {
        bond_unit: 0,
        op: BOND_OP_ADD_PORT,
        port_or_flow_hash: 2,
        out_selected_port: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_BOND_CFG,
        (&mut add_p2 as *mut BondLacpCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || add_p2.out_selected_port != 2
    {
        write_all(2, b"bondipsecctl: ioctl(BOND_OP_ADD_PORT, port=2) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 4. Verify deterministic flow-hash distribution across ports `1` and `2`
    let mut sel_h0 = BondLacpCfgWire {
        bond_unit: 0,
        op: BOND_OP_HASH_SELECT,
        port_or_flow_hash: 0,
        out_selected_port: 0,
    };
    let mut sel_h1 = BondLacpCfgWire {
        bond_unit: 0,
        op: BOND_OP_HASH_SELECT,
        port_or_flow_hash: 1,
        out_selected_port: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_BOND_CFG,
        (&mut sel_h0 as *mut BondLacpCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_IOCTL,
            fd,
            IPSEC_IOC_BOND_CFG,
            (&mut sel_h1 as *mut BondLacpCfgWire) as u64,
            0,
            0,
            0,
        )
        .is_err()
        || sel_h0.out_selected_port != 1
        || sel_h1.out_selected_port != 2
    {
        write_all(2, b"bondipsecctl: ioctl(BOND_OP_HASH_SELECT) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    // 5. Install `IPPROTO_ESP` (`50`) Security Association (`spi = 0x1001`) into SADB
    let mut sa_add = IpsecSadbWire {
        op: SADB_WIRE_OP_ADD,
        spi_be: TEST_ESP_SPI,
        dst_ipv4: [10, 0, 29, 2],
        ealg: SADB_EALG_AES_GCM16,
        aalg: SADB_AALG_SHA256HMAC,
        replay_win: 64,
        key_tag: TEST_ESP_KEY_TAG,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_SADB_SA,
        (&mut sa_add as *mut IpsecSadbWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bondipsecctl: ioctl(IPSEC_IOC_SADB_SA, add) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    // 6. Verify `seq_no = 1` (`128B`) succeeds, and duplicate replay `seq_no = 1` fails with `EACCES`
    let mut esp_seq1 = encode_esp_seq_wire(TEST_ESP_SPI, 1, TEST_ESP_PAYLOAD_BYTES);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_ESP_VERIFY_SEQ,
        esp_seq1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bondipsecctl: ioctl(IPSEC_IOC_ESP_VERIFY_SEQ, seq=1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    }

    let mut esp_replay1 = encode_esp_seq_wire(TEST_ESP_SPI, 1, TEST_ESP_PAYLOAD_BYTES);
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_ESP_VERIFY_SEQ,
        esp_replay1.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Err(errno) if errno == ERRNO_EACCES => {}
        _ => {
            write_all(
                2,
                b"bondipsecctl: duplicate seq=1 replay did not return EACCES\n",
            );
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            return 8;
        }
    }

    // 7. Delete ESP SA (`spi = 0x1001`) & destroy `bond0`, then close `fd`
    let mut sa_del = IpsecSadbWire {
        op: SADB_WIRE_OP_DELETE,
        spi_be: TEST_ESP_SPI,
        dst_ipv4: [0; 4],
        ealg: 0,
        aalg: 0,
        replay_win: 0,
        key_tag: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_SADB_SA,
        (&mut sa_del as *mut IpsecSadbWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bondipsecctl: ioctl(IPSEC_IOC_SADB_SA, delete) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 9;
    }

    let mut bond_destroy = BondLacpCfgWire {
        bond_unit: 0,
        op: BOND_OP_DESTROY,
        port_or_flow_hash: 0,
        out_selected_port: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IPSEC_IOC_BOND_CFG,
        (&mut bond_destroy as *mut BondLacpCfgWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"bondipsecctl: ioctl(BOND_OP_DESTROY) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 10;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"bondipsecctl: close(fd) failed\n");
        return 11;
    }

    // 8. Query `sysctl [1, 223]` (`kern.bond_ipsec_esp_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_BOND_IPSEC_ESP_SUMMARY_OID];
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
        write_all(2, b"bondipsecctl: sysctl [1, 223] failed\n");
        return 12;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"active_bonds=").is_none()
        || parse_kv_u64(summary, b"active_sas=").is_none()
        || parse_kv_u64(summary, b"lacp_selects=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"sas_added=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"esp_verified=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"esp_replay_drops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"esp_bytes=").unwrap_or(0) < TEST_ESP_PAYLOAD_BYTES as u64
    {
        write_all(2, b"bondipsecctl: unexpected bond_ipsec_esp_summary telemetry\n");
        return 13;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"bondipsecctl: bond0_lacp=OK esp_sadb=OK replay_drop=EACCES ",
    );
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}
