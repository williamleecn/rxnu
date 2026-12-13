#![no_std]
#![no_main]

//! `/usr/bin/rxnu37ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v37.0.0` Major Architecture GA (`190` Milestones & `38` Intel VT-d IOMMU Domains across
//! Full 5-Root-Port 6-Bus Topology) Verification Utility (Stage M190):
//! 1. Queries `hw.activecpu` (`>= 1`, `smp_cpus`), `kern.version` (must contain `"RXNU v37.0.0"`),
//!    and verifies all 4 earlier Phase XXXVIII `sysctl` OIDs exist and return non-empty summaries:
//!    `kern.mach_sync_ipc_link_summary`, `kern.net_tcp_rack_tlp_summary`,
//!    `kern.iokit_iomem_pool_summary`, and `kern.pci_i82559c_summary`.
//! 2. Opens `/dev/thstatepac` (`O_RDWR = 2`) and exercises `TSPAC_IOC_SEAL_FRAME` (`0xC030_5401`,
//!    `48` bytes) and `TSPAC_IOC_AUTH_RESTORE` (`0xC028_5402`, `40` bytes):
//!    - Attempts `IOPL = 3` privilege escalation (`user_rflags = 0x3202`, `ctx_flavor = 1`,
//!      `tid = 1`, `user_rip = 0x0000_0001_0000_0400`, `user_rsp = 0x0000_7FFF_FF00_0000`),
//!      verifying `Err(EPERM)`.
//!    - Seals valid `SIGRETURN_UC (1)` frame (`tid = 1`, `user_rip = 0x0000_0001_0000_0400`,
//!      `user_rsp = 0x0000_7FFF_FF00_0000`, `user_rflags = 0x0202`), verifying
//!      `frame_handle != 0` and `pac_tag != 0`.
//!    - Attempts SROP RIP pivot (`verify_rip = 0x0000_0001_0000_DEAD` with valid `pac_tag`),
//!      verifying `Err(EPERM)`.
//!    - Authenticates valid restore (`verify_rip = 0x0000_0001_0000_0400`,
//!      `verify_rsp = 0x0000_7FFF_FF00_0000`, `verify_pac_tag = pac_tag`), verifying
//!      `ioctl == 0` and `out_restored_ok == 1`.
//!    - Attempts replay of the consumed one-shot `SIGRETURN_UC` frame, verifying `Err(EPERM)`.
//! 3. Queries `sysctlbyname("kern.pac_thread_state_v37_summary")` (`[1, 271]` fallback), closes
//!    `fd`, prints:
//!    `rxnu37ctl: release=v37.0.0 milestones=190 thstate_pac=OK srop_guard=EPERM smp_cpus=<N> <sysctl_summary> status=OK\n`
//!    and exits `0`.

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
const ERRNO_EPERM: u64 = 1;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const KERN_VERSION_OID: i32 = 4;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID: i32 = 267;
const KERN_NET_TCP_RACK_TLP_SUMMARY_OID: i32 = 268;
const KERN_IOKIT_IOMEM_POOL_SUMMARY_OID: i32 = 269;
const KERN_PCI_I82559C_SUMMARY_OID: i32 = 270;
const KERN_PAC_THREAD_STATE_V37_SUMMARY_OID: i32 = 271;

const TSPAC_IOC_SEAL_FRAME: u64 = 0xC030_5401;
const TSPAC_IOC_AUTH_RESTORE: u64 = 0xC028_5402;

const TSPAC_SEAL_FRAME_WIRE_LEN: usize = 48;
const TSPAC_AUTH_RESTORE_WIRE_LEN: usize = 40;

const CTX_FLAVOR_SIGRETURN_UC: u32 = 1;
const PROBE_TID: u32 = 1;
const PROBE_VALID_USER_RIP: u64 = 0x0000_0001_0000_0400;
const PROBE_PIVOT_USER_RIP: u64 = 0x0000_0001_0000_DEAD;
const PROBE_VALID_USER_RSP: u64 = 0x0000_7FFF_FF00_0000;
const PROBE_IOPL3_USER_RFLAGS: u64 = 0x3202;
const PROBE_VALID_USER_RFLAGS: u64 = 0x0202;

const EXPECTED_MILESTONES: u64 = 190;
const EXPECTED_VTD_DOMAINS: u64 = 38;

const DEV_THSTATEPAC_CSTR: &[u8] = b"/dev/thstatepac\0";

fn encode_tspac_seal_frame_wire(
    ctx_flavor: u32,
    tid: u32,
    user_rip: u64,
    user_rsp: u64,
    user_rflags: u64,
) -> [u8; TSPAC_SEAL_FRAME_WIRE_LEN] {
    let mut out = [0u8; TSPAC_SEAL_FRAME_WIRE_LEN];
    out[0..4].copy_from_slice(&ctx_flavor.to_le_bytes());
    out[4..8].copy_from_slice(&tid.to_le_bytes());
    out[8..16].copy_from_slice(&user_rip.to_le_bytes());
    out[16..24].copy_from_slice(&user_rsp.to_le_bytes());
    out[24..32].copy_from_slice(&user_rflags.to_le_bytes());
    out
}

fn decode_seal_out_frame_handle(raw: &[u8; TSPAC_SEAL_FRAME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

fn decode_seal_out_pac_tag(raw: &[u8; TSPAC_SEAL_FRAME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ])
}

fn encode_tspac_auth_restore_wire(
    frame_handle: u64,
    verify_rip: u64,
    verify_rsp: u64,
    verify_pac_tag: u64,
) -> [u8; TSPAC_AUTH_RESTORE_WIRE_LEN] {
    let mut out = [0u8; TSPAC_AUTH_RESTORE_WIRE_LEN];
    out[0..8].copy_from_slice(&frame_handle.to_le_bytes());
    out[8..16].copy_from_slice(&verify_rip.to_le_bytes());
    out[16..24].copy_from_slice(&verify_rsp.to_le_bytes());
    out[24..32].copy_from_slice(&verify_pac_tag.to_le_bytes());
    out
}

fn decode_auth_out_restored_ok(raw: &[u8; TSPAC_AUTH_RESTORE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_auth_out_srop_traps(raw: &[u8; TSPAC_AUTH_RESTORE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu37ctl_entry",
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

fn append_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        append_bytes(buf, pos, &tmp[n..n + 1]);
    }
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

unsafe fn sysctlbyname_or_mib_bytes(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
    out: &mut [u8],
) -> Result<usize, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut out_len: usize = out.len();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    out_len = out.len();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(out_len)
}

unsafe fn sysctlbyname_or_mib_i32(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
) -> Result<i32, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut val: i32 = 0;
    let mut val_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        (&mut val as *mut i32) as u64,
        (&mut val_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(val);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    val_len = core::mem::size_of::<i32>();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        (&mut val as *mut i32) as u64,
        (&mut val_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(val)
}

unsafe fn verify_nonempty_kern_oid(name_cstr: &[u8], fallback_oid: i32) -> Result<(), i32> {
    let mut buf = [0u8; 768];
    let len = match sysctlbyname_or_mib_bytes(name_cstr, CTL_KERN, fallback_oid, &mut buf) {
        Ok(len) => len,
        Err(_) => {
            write_all(2, b"rxnu37ctl: Phase XXXVIII sysctlbyname failed: ");
            write_all(2, &name_cstr[..name_cstr.len() - 1]);
            write_all(2, b"\n");
            return Err(4);
        }
    };
    if trim_cstr_summary(&buf, len).is_empty() {
        write_all(2, b"rxnu37ctl: empty Phase XXXVIII sysctl summary: ");
        write_all(2, &name_cstr[..name_cstr.len() - 1]);
        write_all(2, b"\n");
        return Err(5);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn rxnu37ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Query `hw.activecpu` (`>= 1`, `smp_cpus`).
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu37ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Query `kern.version` (must contain `"RXNU v37.0.0"`).
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu37ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v37.0.0") {
        write_all(2, b"rxnu37ctl: kern.version missing RXNU v37.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 1.3 Verify all 4 earlier Phase XXXVIII `sysctl` OIDs exist and return non-empty summaries.
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.mach_sync_ipc_link_summary\0",
        KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.net_tcp_rack_tlp_summary\0",
        KERN_NET_TCP_RACK_TLP_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.iokit_iomem_pool_summary\0",
        KERN_IOKIT_IOMEM_POOL_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.pci_i82559c_summary\0",
        KERN_PCI_I82559C_SUMMARY_OID,
    ) {
        return code;
    }

    // 2. Open `/dev/thstatepac` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_THSTATEPAC_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu37ctl: open /dev/thstatepac failed\n");
            return 6;
        }
    };

    // 2.1 Attempt `IOPL = 3` privilege escalation in `user_rflags = 0x3202` (`ctx_flavor = 1`,
    //     `tid = 1`, `user_rip = 0x0000_0001_0000_0400`, `user_rsp = 0x0000_7FFF_FF00_0000`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut iopl_wire = encode_tspac_seal_frame_wire(
        CTX_FLAVOR_SIGRETURN_UC,
        PROBE_TID,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        PROBE_IOPL3_USER_RFLAGS,
    );
    let iopl_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_SEAL_FRAME,
        iopl_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if iopl_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: IOPL=3 privilege escalation seal did not fail with EPERM\n",
        );
        return 7;
    }

    // 2.2 Seal valid `SIGRETURN_UC (1)` frame (`tid = 1`, `user_rip = 0x0000_0001_0000_0400`,
    //     `user_rsp = 0x0000_7FFF_FF00_0000`, `user_rflags = 0x0202`):
    //     save `frame_handle` & `pac_tag` (verify both `!= 0`).
    let mut seal_wire = encode_tspac_seal_frame_wire(
        CTX_FLAVOR_SIGRETURN_UC,
        PROBE_TID,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        PROBE_VALID_USER_RFLAGS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_SEAL_FRAME,
        seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu37ctl: valid TSPAC_IOC_SEAL_FRAME failed\n");
        return 8;
    }
    let frame_handle = decode_seal_out_frame_handle(&seal_wire);
    let pac_tag = decode_seal_out_pac_tag(&seal_wire);
    if frame_handle == 0 || pac_tag == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: invalid TSPAC_IOC_SEAL_FRAME frame_handle or pac_tag\n",
        );
        return 9;
    }

    // 2.3 Attempt SROP RIP pivot (`verify_rip = 0x0000_0001_0000_DEAD` with valid `pac_tag`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut pivot_wire = encode_tspac_auth_restore_wire(
        frame_handle,
        PROBE_PIVOT_USER_RIP,
        PROBE_VALID_USER_RSP,
        pac_tag,
    );
    let pivot_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_AUTH_RESTORE,
        pivot_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if pivot_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: SROP RIP pivot probe did not fail with EPERM\n",
        );
        return 10;
    }

    // 2.4 Authenticate valid restore (`verify_rip = 0x0000_0001_0000_0400`,
    //     `verify_rsp = 0x0000_7FFF_FF00_0000`, `verify_pac_tag = pac_tag`):
    //     verify `ioctl == 0` and `out_restored_ok == 1`.
    let mut valid_restore_wire = encode_tspac_auth_restore_wire(
        frame_handle,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        pac_tag,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_AUTH_RESTORE,
        valid_restore_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_auth_out_restored_ok(&valid_restore_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu37ctl: valid TSPAC_IOC_AUTH_RESTORE failed\n");
        return 11;
    }
    let _ = decode_auth_out_srop_traps(&valid_restore_wire);

    // 2.5 Attempt replay of the consumed one-shot `SIGRETURN_UC` frame:
    //     verify `ioctl < 0` (`EPERM`).
    let mut replay_wire = encode_tspac_auth_restore_wire(
        frame_handle,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        pac_tag,
    );
    let replay_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_AUTH_RESTORE,
        replay_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if replay_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: consumed SIGRETURN_UC replay did not fail with EPERM\n",
        );
        return 12;
    }

    // 3. Read `sysctlbyname("kern.pac_thread_state_v37_summary")` (`[1, 271]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.pac_thread_state_v37_summary\0",
        CTL_KERN,
        KERN_PAC_THREAD_STATE_V37_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu37ctl: sysctlbyname kern.pac_thread_state_v37_summary or close failed\n",
            );
            return 13;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu37ctl: empty pac_thread_state_v37_summary telemetry\n",
        );
        return 14;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != EXPECTED_MILESTONES {
            write_all(2, b"rxnu37ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 15;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != EXPECTED_VTD_DOMAINS {
            write_all(2, b"rxnu37ctl: unexpected vtd_domains in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 16;
        }
    }

    let mut out_line = [0u8; 1536];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu37ctl: release=v37.0.0 milestones=190 thstate_pac=OK srop_guard=EPERM smp_cpus=",
    );
    append_u64_dec(&mut out_line, &mut pos, smp_cpus);
    append_bytes(&mut out_line, &mut pos, b" ");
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
