#![no_std]
#![no_main]

//! `/usr/bin/vcryptoctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M94 (`v17.4.0`) PCIe VirtIO 1.0/1.2 Modern Cryptographic Accelerator
//! (`virtio-crypto-pci` `1af4:1054`, VT-d Domain `19`), BSD `/dev/vcrypto0`, and `sysctl [1, 175]`
//! (`kern.virtio_crypto_summary`):
//! 1. Opens `/dev/vcrypto0` (`O_RDWR`) and queries `VCRYPTO_IOC_GET_INFO` (`0x4018_4B01`, 24 bytes)
//!    verifying `vtd_domain == 19`.
//! 2. Executes FIPS 180-4 `SHA-256("abc")` via `VCRYPTO_IOC_EXEC_OP` (`0xC248_4B04`, 584 bytes)
//!    verifying `out_len == 32` and `digest[..4] == [0xba, 0x78, 0x16, 0xbf]`.
//! 3. Creates an `AES-256-CTR` session (`algo = 9`, `key_len = 32`) via `VCRYPTO_IOC_CREATE_SESSION`
//!    (`0xC030_4B02`, 48 bytes), encrypts `b"RXNU-M94-VIRTIO-CRYPTO-VERIFIED!"` (`32` bytes),
//!    verifies `ciphertext != plaintext`, decrypts the ciphertext back with the same session & IV
//!    verifying 100% plaintext match, and destroys the session via `VCRYPTO_IOC_DESTROY_SESSION`
//!    (`0x8008_4B03`, 8 bytes).
//! 4. Closes `/dev/vcrypto0`, queries `sysctl [1, 175]`, and prints:
//!    `vcryptoctl: dev=/dev/vcrypto0 sha256=OK ctr_roundtrip=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const VCRYPTO_IOC_GET_INFO: u64 = 0x4018_4B01;
const VCRYPTO_IOC_CREATE_SESSION: u64 = 0xC030_4B02;
const VCRYPTO_IOC_DESTROY_SESSION: u64 = 0x8008_4B03;
const VCRYPTO_IOC_EXEC_OP: u64 = 0xC248_4B04;

const VCRYPTO_ALGO_SHA256: u32 = 4;
const VCRYPTO_ALGO_AES_256_CTR: u32 = 9;

const VCRYPTO_OP_ENCRYPT: u32 = 0;
const VCRYPTO_OP_DECRYPT: u32 = 1;
const VCRYPTO_OP_DIGEST: u32 = 2;

const KERN_VIRTIO_CRYPTO_SUMMARY_OID: i32 = 175;
const EXPECTED_VTD_DOMAIN: u32 = 19;

const SHA256_ABC_PREFIX4: [u8; 4] = [0xba, 0x78, 0x16, 0xbf];
const TEST_PLAINTEXT: &[u8; 32] = b"RXNU-M94-VIRTIO-CRYPTO-VERIFIED!";
const TEST_KEY: [u8; 32] = [
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
];
const TEST_IV: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct VcryptoInfoWire {
    hw_online: u32,
    vtd_domain: u32,
    services_mask: u32,
    max_dataqueues: u32,
    active_sessions: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VcryptoSessionWire {
    algo: u32,
    key_len: u32,
    key: [u8; 32],
    out_session_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VcryptoExecOpWire {
    session_id: u64,
    op: u32,
    algo: u32,
    data_len: u32,
    out_len: u32,
    iv: [u8; 16],
    digest: [u8; 32],
    input: [u8; 256],
    output: [u8; 256],
}

impl VcryptoExecOpWire {
    const fn zeroed() -> Self {
        Self {
            session_id: 0,
            op: 0,
            algo: 0,
            data_len: 0,
            out_len: 0,
            iv: [0u8; 16],
            digest: [0u8; 32],
            input: [0u8; 256],
            output: [0u8; 256],
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vcryptoctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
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
        Ok((rax, rdx))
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
    let mut i = 0;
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
pub unsafe extern "C" fn vcryptoctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vcrypto0` (`O_RDWR`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/vcrypto0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vcryptoctl: open /dev/vcrypto0 failed\n");
            return 1;
        }
    };

    // 2. Query `VCRYPTO_IOC_GET_INFO` (24 bytes) verifying `vtd_domain == 19`.
    let mut info = VcryptoInfoWire {
        hw_online: 0,
        vtd_domain: 0,
        services_mask: 0,
        max_dataqueues: 0,
        active_sessions: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCRYPTO_IOC_GET_INFO,
        (&mut info as *mut VcryptoInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: VCRYPTO_IOC_GET_INFO failed\n");
        return 2;
    }
    if info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.hw_online > 1
        || info.max_dataqueues == u32::MAX
        || info.services_mask == u32::MAX
        || info.active_sessions == u64::MAX
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: VCRYPTO_IOC_GET_INFO unexpected vtd_domain\n");
        return 3;
    }

    // 3. Execute FIPS 180-4 `SHA-256("abc")` via `VCRYPTO_IOC_EXEC_OP` (584 bytes).
    let mut sha_req = VcryptoExecOpWire::zeroed();
    sha_req.session_id = 0;
    sha_req.op = VCRYPTO_OP_DIGEST;
    sha_req.algo = VCRYPTO_ALGO_SHA256;
    sha_req.data_len = 3;
    sha_req.input[..3].copy_from_slice(b"abc");
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCRYPTO_IOC_EXEC_OP,
        (&mut sha_req as *mut VcryptoExecOpWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || sha_req.out_len != 32
        || sha_req.digest[..4] != SHA256_ABC_PREFIX4
        || sha_req.algo != VCRYPTO_ALGO_SHA256
        || sha_req.data_len != 3
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: SHA-256('abc') verification failed\n");
        return 4;
    }

    // 4. Create `AES-256-CTR` session (`algo = 9`, `key_len = 32`).
    let mut sess = VcryptoSessionWire {
        algo: VCRYPTO_ALGO_AES_256_CTR,
        key_len: 32,
        key: TEST_KEY,
        out_session_id: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCRYPTO_IOC_CREATE_SESSION,
        (&mut sess as *mut VcryptoSessionWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || sess.out_session_id == 0
        || sess.algo != VCRYPTO_ALGO_AES_256_CTR
        || sess.key_len != 32
        || sess.key[0] != TEST_KEY[0]
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: VCRYPTO_IOC_CREATE_SESSION failed\n");
        return 5;
    }
    let sid = sess.out_session_id;

    // 5. Encrypt `b"RXNU-M94-VIRTIO-CRYPTO-VERIFIED!"` (32 bytes) and verify `ciphertext != plaintext`.
    let mut enc_req = VcryptoExecOpWire::zeroed();
    enc_req.session_id = sid;
    enc_req.op = VCRYPTO_OP_ENCRYPT;
    enc_req.algo = VCRYPTO_ALGO_AES_256_CTR;
    enc_req.data_len = 32;
    enc_req.iv = TEST_IV;
    enc_req.input[..32].copy_from_slice(TEST_PLAINTEXT);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCRYPTO_IOC_EXEC_OP,
        (&mut enc_req as *mut VcryptoExecOpWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || enc_req.out_len != 32
        || enc_req.session_id != sid
        || enc_req.op != VCRYPTO_OP_ENCRYPT
        || enc_req.iv[0] != TEST_IV[0]
        || enc_req.input[0] != TEST_PLAINTEXT[0]
        || &enc_req.output[..32] == TEST_PLAINTEXT
    {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            VCRYPTO_IOC_DESTROY_SESSION,
            (&sid as *const u64) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: AES-256-CTR encrypt failed\n");
        return 6;
    }

    // 6. Decrypt ciphertext with same session & IV and verify 100% plaintext match.
    let mut dec_req = VcryptoExecOpWire::zeroed();
    dec_req.session_id = sid;
    dec_req.op = VCRYPTO_OP_DECRYPT;
    dec_req.algo = VCRYPTO_ALGO_AES_256_CTR;
    dec_req.data_len = 32;
    dec_req.iv = TEST_IV;
    dec_req.input[..32].copy_from_slice(&enc_req.output[..32]);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCRYPTO_IOC_EXEC_OP,
        (&mut dec_req as *mut VcryptoExecOpWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || dec_req.out_len != 32
        || &dec_req.output[..32] != TEST_PLAINTEXT
    {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            VCRYPTO_IOC_DESTROY_SESSION,
            (&sid as *const u64) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: AES-256-CTR decrypt roundtrip mismatch\n");
        return 7;
    }

    // 7. Destroy the session via `VCRYPTO_IOC_DESTROY_SESSION` (8 bytes).
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCRYPTO_IOC_DESTROY_SESSION,
        (&sid as *const u64) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vcryptoctl: VCRYPTO_IOC_DESTROY_SESSION failed\n");
        return 8;
    }

    // 8. Close `/dev/vcrypto0` and query `sysctl [1, 175]` (`kern.virtio_crypto_summary`).
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);

    let mib: [i32; 2] = [1, KERN_VIRTIO_CRYPTO_SUMMARY_OID];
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
        write_all(2, b"vcryptoctl: sysctl [1, 175] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"vtd_domain=") != Some(19)
        || parse_kv_u64(summary, b"cipher_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"hash_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"bytes_processed=").unwrap_or(0) < 67
        || parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0) < 2
    {
        write_all(2, b"vcryptoctl: unexpected virtio_crypto_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vcryptoctl: dev=/dev/vcrypto0 sha256=OK ctr_roundtrip=OK ",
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
