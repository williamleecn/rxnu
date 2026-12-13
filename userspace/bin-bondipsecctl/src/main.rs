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

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EACCES: u64 = 13;

const BOND_MODE_LACP: u32 = 1;
const BOND_OP_CREATE_LACP: u32 = 1;
const BOND_OP_ADD_PORT: u32 = 2;
const BOND_OP_HASH_SELECT: u32 = 3;
const BOND_OP_DESTROY: u32 = 4;

const SADB_WIRE_OP_ADD: u32 = 1;
const SADB_WIRE_OP_DELETE: u32 = 2;
const SADB_AALG_SHA256HMAC: u8 = 5;
const SADB_EALG_AES_GCM16: u8 = 20;

const IPSEC_IOC_BOND_CFG: u64 = 0xC010_5301;
const IPSEC_IOC_SADB_SA: u64 = 0xC018_5302;
const IPSEC_IOC_ESP_VERIFY_SEQ: u64 = 0xC010_5303;

const TEST_ESP_SPI: u32 = 0x1001;
const TEST_ESP_PAYLOAD_BYTES: u32 = 128;
const TEST_ESP_KEY_TAG: u64 = 0xAEAD_2702_8023_0050;

const CTL_KERN: i32 = 1;
const KERN_BOND_IPSEC_ESP_SUMMARY_OID: i32 = 223;

const DEV_IPSEC_CSTR: &[u8] = b"/dev/ipsec\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct BondLacpCfgWire {
    bond_unit: u32,
    op: u32,
    port_or_flow_hash: u32,
    out_selected_port: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IpsecSadbWire {
    op: u32,
    spi_be: u32,
    dst_ipv4: [u8; 4],
    ealg: u8,
    aalg: u8,
    replay_win: u16,
    key_tag: u64,
}

fn encode_esp_seq_wire(spi_be: u32, seq_no: u64, payload_bytes: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&spi_be.to_le_bytes());
    out[4..12].copy_from_slice(&seq_no.to_le_bytes());
    out[12..16].copy_from_slice(&payload_bytes.to_le_bytes());
    out
}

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

#[inline(always)]
unsafe fn bsd_syscall6(
    nr: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (nr as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0usize;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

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

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
