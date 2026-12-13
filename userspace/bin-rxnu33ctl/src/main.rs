#![no_std]
#![no_main]

//! `/usr/bin/rxnu33ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v33.0.0` Major Architecture GA (`170` Milestones & `34` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M170):
//! 1. Opens `/dev/sbxext` (`O_RDWR = 2`), queries own `pid = getpid()` (fallback `200` if `0`).
//! 2. Exercises `SBXEXT_IOC_ISSUE_CONSUME` (`0xC028_5801`, `40` bytes):
//!    - Issues a `PID_BOUND | ONE_SHOT` (`flags = 0x3`) `SBX_EXT_CLASS_MACH_BOOTSTRAP = 1`
//!      token bound to `target_pid = pid` with `resource_hash = 0x5258_4E55_0000_0033` (`op = 1`),
//!      verifying `token_id >= 1` and `hmac_tag != 0`.
//!    - Attempts to consume with tampered `hmac_tag ^ 1` (`op = 2`), verifying `Err(EPERM)` (`1`).
//!    - Consumes with valid `(token_id, hmac_tag)` (`op = 2`), verifying `out_consumed_ok == 1`,
//!      then revokes lease (`op = 3`).
//! 3. Exercises `SBXEXT_IOC_MACF_EVAL` (`0xC018_5802`, `24` bytes):
//!    - Evaluates 4-policy unanimous allow (`active = 0x0F`, `allow = 0x0F`, `veto = 0`,
//!      `hook_op_id = 1`), verifying `out_unanimous_allow == 1`.
//!    - Evaluates 4-policy with `MACF_POL_ENDPOINT_SEC = 1 << 2` veto (`active = 0x0F`,
//!      `allow = 0x0B`, `veto = 0x04`, `hook_op_id = 2`), verifying `Err(EPERM)` (`1`).
//! 4. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 251]` (`kern.sbx_ext_v33_summary`), verifies `milestones=170`,
//!    `vtd_domains=34`, `xnu_bsd_syscalls=455/455`, closes `fd`, prints:
//!    `rxnu33ctl: release=v33.0.0 milestones=170 sbx_hmac=OK macf_veto=EPERM smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_GETPID: u32 = 20;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EPERM: u64 = 1;

const SBXEXT_IOC_ISSUE_CONSUME: u64 = 0xC028_5801;
const SBXEXT_IOC_MACF_EVAL: u64 = 0xC018_5802;

const SBXEXT_ISSUE_CONSUME_WIRE_LEN: usize = 40;
const SBXEXT_MACF_EVAL_WIRE_LEN: usize = 24;

const SBX_OP_ISSUE: u32 = 1;
const SBX_OP_CONSUME: u32 = 2;
const SBX_OP_REVOKE: u32 = 3;

const SBX_EXT_CLASS_MACH_BOOTSTRAP: u8 = 1;
const SBX_FLAGS_PID_BOUND_ONE_SHOT: u32 = 0x3;
const SBX_RESOURCE_HASH_V33: u64 = 0x5258_4E55_0000_0033;

const MACF_ALL_FOUR_POLICIES_MASK: u32 = 0x0F;
const MACF_POL_ENDPOINT_SEC: u32 = 1 << 2;
const MACF_ALLOW_EXCEPT_ENDPOINT_SEC: u32 = 0x0B;

const FALLBACK_TARGET_PID: u32 = 200;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_SBX_EXT_V33_SUMMARY_OID: i32 = 251;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 170;
const EXPECTED_VTD_DOMAINS: u64 = 34;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_SBXEXT_CSTR: &[u8] = b"/dev/sbxext\0";

fn encode_sbxext_issue_consume_wire(
    op: u32,
    ext_class: u8,
    target_pid: u32,
    flags: u32,
    resource_hash_or_token_id: u64,
    hmac_tag: u64,
) -> [u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN] {
    let mut out = [0u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4] = ext_class;
    out[8..12].copy_from_slice(&target_pid.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&resource_hash_or_token_id.to_le_bytes());
    out[24..32].copy_from_slice(&hmac_tag.to_le_bytes());
    out
}

fn decode_sbx_token_id(raw: &[u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

fn decode_sbx_hmac_tag(raw: &[u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_sbx_consumed_ok(raw: &[u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn encode_macf_eval_wire(
    active_policies_mask: u32,
    allow_votes_mask: u32,
    explicit_veto_mask: u32,
    hook_op_id: u32,
) -> [u8; SBXEXT_MACF_EVAL_WIRE_LEN] {
    let mut out = [0u8; SBXEXT_MACF_EVAL_WIRE_LEN];
    out[0..4].copy_from_slice(&active_policies_mask.to_le_bytes());
    out[4..8].copy_from_slice(&allow_votes_mask.to_le_bytes());
    out[8..12].copy_from_slice(&explicit_veto_mask.to_le_bytes());
    out[12..16].copy_from_slice(&hook_op_id.to_le_bytes());
    out
}

fn decode_macf_unanimous_allow(raw: &[u8; SBXEXT_MACF_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu33ctl_entry",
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let end = haystack.len() - needle.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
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
pub unsafe extern "C" fn rxnu33ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/sbxext (O_RDWR = 2) and query own pid = getpid() (fallback 200 if 0).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_SBXEXT_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu33ctl: open /dev/sbxext failed\n");
            return 1;
        }
    };

    let pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok(p) if p > 0 => p as u32,
        _ => FALLBACK_TARGET_PID,
    };

    // 2.1 Issue PID_BOUND | ONE_SHOT (0x3) SBX_EXT_CLASS_MACH_BOOTSTRAP (1) token (op = 1).
    let mut issue_wire = encode_sbxext_issue_consume_wire(
        SBX_OP_ISSUE,
        SBX_EXT_CLASS_MACH_BOOTSTRAP,
        pid,
        SBX_FLAGS_PID_BOUND_ONE_SHOT,
        SBX_RESOURCE_HASH_V33,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SBXEXT_IOC_ISSUE_CONSUME,
        issue_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu33ctl: SBXEXT_IOC_ISSUE_CONSUME issue failed\n");
        return 2;
    }
    let token_id = decode_sbx_token_id(&issue_wire);
    let hmac_tag = decode_sbx_hmac_tag(&issue_wire);
    if token_id < 1 || hmac_tag == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu33ctl: invalid issued token_id or hmac_tag\n");
        return 3;
    }

    // 2.2 Attempt to consume with tampered hmac_tag ^ 1 (op = 2), verifying Err(EPERM) (1).
    let mut tampered_wire = encode_sbxext_issue_consume_wire(
        SBX_OP_CONSUME,
        SBX_EXT_CLASS_MACH_BOOTSTRAP,
        pid,
        SBX_FLAGS_PID_BOUND_ONE_SHOT,
        token_id,
        hmac_tag ^ 1,
    );
    let tampered_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        SBXEXT_IOC_ISSUE_CONSUME,
        tampered_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if tampered_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu33ctl: tampered HMAC consume did not fail with EPERM\n",
        );
        return 4;
    }

    // 2.3 Consume with valid (token_id, hmac_tag) (op = 2), verify out_consumed_ok == 1,
    //     then revoke lease (op = 3).
    let mut consume_wire = encode_sbxext_issue_consume_wire(
        SBX_OP_CONSUME,
        SBX_EXT_CLASS_MACH_BOOTSTRAP,
        pid,
        SBX_FLAGS_PID_BOUND_ONE_SHOT,
        token_id,
        hmac_tag,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SBXEXT_IOC_ISSUE_CONSUME,
        consume_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_sbx_consumed_ok(&consume_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu33ctl: valid HMAC consume verification failed\n");
        return 5;
    }

    let mut revoke_wire = encode_sbxext_issue_consume_wire(
        SBX_OP_REVOKE,
        SBX_EXT_CLASS_MACH_BOOTSTRAP,
        pid,
        SBX_FLAGS_PID_BOUND_ONE_SHOT,
        token_id,
        hmac_tag,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SBXEXT_IOC_ISSUE_CONSUME,
        revoke_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu33ctl: SBX_OP_REVOKE failed\n");
        return 6;
    }

    // 3.4 Evaluate 4-policy unanimous allow (active = 0x0F, allow = 0x0F, veto = 0, hook_op_id = 1).
    let mut macf_allow_wire = encode_macf_eval_wire(
        MACF_ALL_FOUR_POLICIES_MASK,
        MACF_ALL_FOUR_POLICIES_MASK,
        0,
        1,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SBXEXT_IOC_MACF_EVAL,
        macf_allow_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_macf_unanimous_allow(&macf_allow_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu33ctl: SBXEXT_IOC_MACF_EVAL unanimous allow failed\n",
        );
        return 7;
    }

    // 3.5 Evaluate 4-policy with MACF_POL_ENDPOINT_SEC (1 << 2) veto, verifying Err(EPERM) (1).
    let mut macf_veto_wire = encode_macf_eval_wire(
        MACF_ALL_FOUR_POLICIES_MASK,
        MACF_ALLOW_EXCEPT_ENDPOINT_SEC,
        MACF_POL_ENDPOINT_SEC,
        2,
    );
    let macf_veto_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        SBXEXT_IOC_MACF_EVAL,
        macf_veto_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if macf_veto_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu33ctl: SBXEXT_IOC_MACF_EVAL veto did not fail with EPERM\n",
        );
        return 8;
    }

    // 4. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu33ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 9;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu33ctl: Commpage v14 version/active_cpus mismatch\n");
        return 10;
    }

    // 5. Query sysctl [1, 251] (kern.sbx_ext_v33_summary), verify metrics, and close fd.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_SBX_EXT_V33_SUMMARY_OID];
    let mut sum_buf = [0u8; 512];
    let mut sum_len: usize = sum_buf.len();
    let sysctl_res = bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if sysctl_res.is_err() || close_res.is_err() {
        write_all(
            2,
            b"rxnu33ctl: sysctl kern.sbx_ext_v33_summary [1, 251] or close failed\n",
        );
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    let syscalls_ok = contains_subslice(summary, b"xnu_bsd_syscalls=455/455")
        || (parse_kv_u64(summary, b"xnu_bsd_syscalls=") == Some(EXPECTED_XNU_BSD_SYSCALLS)
            && !contains_subslice(summary, b"xnu_bsd_syscalls=455/"));
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || !syscalls_ok
    {
        write_all(
            2,
            b"rxnu33ctl: unexpected sbx_ext_v33_summary telemetry: ",
        );
        write_all(2, summary);
        write_all(2, b"\n");
        return 12;
    }

    let mut out_line = [0u8; 640];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu33ctl: release=v33.0.0 milestones=170 sbx_hmac=OK macf_veto=EPERM smp_cpus=4 ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
