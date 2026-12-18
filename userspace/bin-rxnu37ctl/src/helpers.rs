//! Low-level Darwin `x86_64` BSD syscall & `sysctlbyname` wrappers, `/dev/thstatepac`
//! wire codecs, and telemetry parsers for `bin-rxnu37ctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EPERM: u64 = 1;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const KERN_VERSION_OID: i32 = 4;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;
pub(crate) const KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID: i32 = 267;
pub(crate) const KERN_NET_TCP_RACK_TLP_SUMMARY_OID: i32 = 268;
pub(crate) const KERN_IOKIT_IOMEM_POOL_SUMMARY_OID: i32 = 269;
pub(crate) const KERN_PCI_I82559C_SUMMARY_OID: i32 = 270;
pub(crate) const KERN_PAC_THREAD_STATE_V37_SUMMARY_OID: i32 = 271;

pub(crate) const TSPAC_IOC_SEAL_FRAME: u64 = 0xC030_5401;
pub(crate) const TSPAC_IOC_AUTH_RESTORE: u64 = 0xC028_5402;

const TSPAC_SEAL_FRAME_WIRE_LEN: usize = 48;
const TSPAC_AUTH_RESTORE_WIRE_LEN: usize = 40;

pub(crate) const CTX_FLAVOR_SIGRETURN_UC: u32 = 1;
pub(crate) const PROBE_TID: u32 = 1;
pub(crate) const PROBE_VALID_USER_RIP: u64 = 0x0000_0001_0000_0400;
pub(crate) const PROBE_PIVOT_USER_RIP: u64 = 0x0000_0001_0000_DEAD;
pub(crate) const PROBE_VALID_USER_RSP: u64 = 0x0000_7FFF_FF00_0000;
pub(crate) const PROBE_IOPL3_USER_RFLAGS: u64 = 0x3202;
pub(crate) const PROBE_VALID_USER_RFLAGS: u64 = 0x0202;

pub(crate) const EXPECTED_MILESTONES: u64 = 190;
pub(crate) const EXPECTED_VTD_DOMAINS: u64 = 38;

pub(crate) const DEV_THSTATEPAC_CSTR: &[u8] = b"/dev/thstatepac\0";

pub(crate) fn encode_tspac_seal_frame_wire(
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

pub(crate) fn decode_seal_out_frame_handle(raw: &[u8; TSPAC_SEAL_FRAME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

pub(crate) fn decode_seal_out_pac_tag(raw: &[u8; TSPAC_SEAL_FRAME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ])
}

pub(crate) fn encode_tspac_auth_restore_wire(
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

pub(crate) fn decode_auth_out_restored_ok(raw: &[u8; TSPAC_AUTH_RESTORE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

pub(crate) fn decode_auth_out_srop_traps(raw: &[u8; TSPAC_AUTH_RESTORE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn append_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64) {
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

pub(crate) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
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

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

pub(crate) unsafe fn sysctlbyname_or_mib_bytes(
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

pub(crate) unsafe fn sysctlbyname_or_mib_i32(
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

pub(crate) unsafe fn verify_nonempty_kern_oid(name_cstr: &[u8], fallback_oid: i32) -> Result<(), i32> {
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
