#![no_std]
#![no_main]

//! `/usr/bin/machattrctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach `ipc_voucher` Content-Addressed Attribute Recipe Composer, Multi-Key Deduplication
//! & `IMPORTANCE` / `ATM` / `PTHPRIORITY` / `USER_DATA` Attribute Redemption (`/dev/machvoucher`)
//! Verification Utility (Stage M181, `v35.1.0`):
//! 1. Opens `/dev/machvoucher` (`O_RDWR = 2`).
//! 2. Calls `MVCH_IOC_CREATE_RECIPE` (`0xC030_5601`, `op = 1` `COMPOSE`, `key_mask = 0x1B`,
//!    `importance_boost = 4`, `pth_qos = 33`, `atm_aid = 0xA181_2026`,
//!    `user_data_tag = 0xCAFE_0181`), verifying `out_voucher_id >= 1` and `out_dedup_hit == 0`.
//! 3. Calls `MVCH_IOC_CREATE_RECIPE` (`op = 1` `COMPOSE`) a second time with the identical tuple,
//!    verifying `out_voucher_id` matches the first voucher ID and `out_dedup_hit == 1`.
//! 4. Calls `MVCH_IOC_EXTRACT_ATTR` (`0xC028_5602`, `attr_key = 0` `REDEEM_ALL`), verifying
//!    `out_effective_qos == 37`, `out_ref_count == 2`, and `out_atm_aid == 0xA181_2026`.
//! 5. Releases both references (`op = 2` `RELEASE` twice), queries
//!    `sysctlbyname("kern.mach_voucher_recipe_summary")`, closes `fd`, prints:
//!    `machattrctl: recipe_dedup=OK attr_redeem=OK <sysctl_summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID: i32 = 262;
const SYSCTL_MACH_VOUCHER_RECIPE_SUMMARY: &[u8] = b"kern.mach_voucher_recipe_summary";

const DEV_MACHVOUCHER_CSTR: &[u8] = b"/dev/machvoucher\0";

const MVCH_IOC_CREATE_RECIPE: u64 = 0xC030_5601;
const MVCH_IOC_EXTRACT_ATTR: u64 = 0xC028_5602;

const MVCH_CREATE_RECIPE_WIRE_LEN: usize = 48;
const MVCH_EXTRACT_ATTR_WIRE_LEN: usize = 40;

const MVCH_OP_COMPOSE: u32 = 1;
const MVCH_OP_RELEASE: u32 = 2;

const MVCH_KEY_MASK_COMPOSE: u32 = 0x1B;
const MVCH_ATTR_KEY_REDEEM_ALL: u32 = 0;

const TEST_IMPORTANCE_BOOST: u32 = 4;
const TEST_PTH_QOS: u32 = 33;
const TEST_ATM_AID: u64 = 0xA181_2026;
const TEST_USER_DATA_TAG: u64 = 0xCAFE_0181;

const EXPECTED_EFFECTIVE_QOS: u32 = 37;
const EXPECTED_DEDUP_REF_COUNT: u32 = 2;

fn encode_create_recipe_wire(
    op: u32,
    key_mask: u32,
    importance_boost: u32,
    e_pid: u32,
    pth_qos: u32,
    voucher_id_in: u32,
    atm_aid: u64,
    user_data_tag: u64,
) -> [u8; MVCH_CREATE_RECIPE_WIRE_LEN] {
    let mut out = [0u8; MVCH_CREATE_RECIPE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&key_mask.to_le_bytes());
    out[8..12].copy_from_slice(&importance_boost.to_le_bytes());
    out[12..16].copy_from_slice(&e_pid.to_le_bytes());
    out[16..20].copy_from_slice(&pth_qos.to_le_bytes());
    out[20..24].copy_from_slice(&voucher_id_in.to_le_bytes());
    out[24..32].copy_from_slice(&atm_aid.to_le_bytes());
    out[32..40].copy_from_slice(&user_data_tag.to_le_bytes());
    out
}

fn decode_create_out_voucher_id(raw: &[u8; MVCH_CREATE_RECIPE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn decode_create_out_dedup_hit(raw: &[u8; MVCH_CREATE_RECIPE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

fn encode_extract_attr_wire(voucher_id: u32, attr_key: u32) -> [u8; MVCH_EXTRACT_ATTR_WIRE_LEN] {
    let mut out = [0u8; MVCH_EXTRACT_ATTR_WIRE_LEN];
    out[0..4].copy_from_slice(&voucher_id.to_le_bytes());
    out[4..8].copy_from_slice(&attr_key.to_le_bytes());
    out
}

fn decode_extract_out_effective_qos(raw: &[u8; MVCH_EXTRACT_ATTR_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

fn decode_extract_out_ref_count(raw: &[u8; MVCH_EXTRACT_ATTR_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

fn decode_extract_out_atm_aid(raw: &[u8; MVCH_EXTRACT_ATTR_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machattrctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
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

fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

fn ioctl_buf(fd: u64, req: u64, buf: &mut [u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) }
}

fn sysctlbyname_summary(name: &[u8], fallback_oid: i32, out_buf: &mut [u8]) -> Result<usize, u64> {
    let mut out_len: usize = out_buf.len();
    if unsafe {
        bsd_syscall6(
            SYS_SYSCTLBYNAME,
            name.as_ptr() as u64,
            name.len() as u64,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )
    }
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [CTL_KERN, fallback_oid];
    out_len = out_buf.len();
    unsafe {
        bsd_syscall6(
            SYS_SYSCTL,
            mib.as_ptr() as u64,
            2,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )?;
    }
    Ok(out_len)
}

fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

#[no_mangle]
pub unsafe extern "C" fn machattrctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machvoucher (O_RDWR = 2).
    let fd = match open_dev(DEV_MACHVOUCHER_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"machattrctl: open /dev/machvoucher failed\n");
            return 1;
        }
    };

    // 2.1 First COMPOSE (op = 1, key_mask = 0x1B, boost = 4, pth_qos = 33, aid = 0xA181_2026, tag = 0xCAFE_0181).
    let mut compose1 = encode_create_recipe_wire(
        MVCH_OP_COMPOSE,
        MVCH_KEY_MASK_COMPOSE,
        TEST_IMPORTANCE_BOOST,
        0,
        TEST_PTH_QOS,
        0,
        TEST_ATM_AID,
        TEST_USER_DATA_TAG,
    );
    if ioctl_buf(fd, MVCH_IOC_CREATE_RECIPE, &mut compose1).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"machattrctl: first MVCH_IOC_CREATE_RECIPE compose failed\n");
        return 2;
    }
    let vid = decode_create_out_voucher_id(&compose1);
    if vid < 1 || decode_create_out_dedup_hit(&compose1) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machattrctl: unexpected first voucher_id or dedup_hit\n");
        return 3;
    }

    // 2.2 Second COMPOSE with identical tuple -> deduplicated voucher_id and out_dedup_hit == 1.
    let mut compose2 = encode_create_recipe_wire(
        MVCH_OP_COMPOSE,
        MVCH_KEY_MASK_COMPOSE,
        TEST_IMPORTANCE_BOOST,
        0,
        TEST_PTH_QOS,
        0,
        TEST_ATM_AID,
        TEST_USER_DATA_TAG,
    );
    if ioctl_buf(fd, MVCH_IOC_CREATE_RECIPE, &mut compose2).is_err()
        || decode_create_out_voucher_id(&compose2) != vid
        || decode_create_out_dedup_hit(&compose2) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"machattrctl: content-addressed deduplication check failed\n");
        return 4;
    }

    // 3. Extract/redeem attributes (attr_key = 0 REDEEM_ALL): qos == 37, ref_count == 2, atm_aid == 0xA181_2026.
    let mut extract = encode_extract_attr_wire(vid, MVCH_ATTR_KEY_REDEEM_ALL);
    if ioctl_buf(fd, MVCH_IOC_EXTRACT_ATTR, &mut extract).is_err()
        || decode_extract_out_effective_qos(&extract) != EXPECTED_EFFECTIVE_QOS
        || decode_extract_out_ref_count(&extract) != EXPECTED_DEDUP_REF_COUNT
        || decode_extract_out_atm_aid(&extract) != TEST_ATM_AID
    {
        let _ = close_fd(fd);
        write_str(2, b"machattrctl: MVCH_IOC_EXTRACT_ATTR redemption check failed\n");
        return 5;
    }

    // 4. Release both voucher references (op = 2 RELEASE twice with voucher_id_in = vid).
    let mut rel1 = encode_create_recipe_wire(MVCH_OP_RELEASE, 0, 0, 0, 0, vid, 0, 0);
    if ioctl_buf(fd, MVCH_IOC_CREATE_RECIPE, &mut rel1).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"machattrctl: first voucher RELEASE failed\n");
        return 6;
    }
    let mut rel2 = encode_create_recipe_wire(MVCH_OP_RELEASE, 0, 0, 0, 0, vid, 0, 0);
    if ioctl_buf(fd, MVCH_IOC_CREATE_RECIPE, &mut rel2).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"machattrctl: second voucher RELEASE failed\n");
        return 7;
    }

    // 5. Read sysctlbyname("kern.mach_voucher_recipe_summary"), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_MACH_VOUCHER_RECIPE_SUMMARY,
        KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"machattrctl: sysctlbyname kern.mach_voucher_recipe_summary failed\n",
            );
            return 8;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"machattrctl: close /dev/machvoucher failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"machattrctl: empty mach_voucher_recipe_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machattrctl: recipe_dedup=OK attr_redeem=OK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_str(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit_now(99)
}
