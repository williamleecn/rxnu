//! Constants, wire codec helpers, and low-level Darwin `x86_64` BSD syscall wrappers
//! extracted from `bin-clpcctl/src/main.rs`.

use core::arch::asm;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;
const CTL_KERN: i32 = 1;

pub(crate) const KERN_IOKIT_CLPC_PERF_SUMMARY_OID: i32 = 264;
pub(crate) const SYSCTL_IOKIT_CLPC_PERF_SUMMARY: &[u8] = b"kern.iokit_clpc_perf_summary";

pub(crate) const DEV_CLPC0_CSTR: &[u8] = b"/dev/clpc0\0";

pub(crate) const CLPC_IOC_PERF_CONTROL: u64 = 0xC030_4301;
pub(crate) const CLPC_IOC_READ_CLUSTER: u64 = 0x4028_4302;

pub(crate) const CLPC_PERF_CONTROL_WIRE_LEN: usize = 48;
pub(crate) const CLPC_READ_CLUSTER_WIRE_LEN: usize = 40;

pub(crate) const CLPC_OP_VOTE_WORKLOAD: u32 = 1;
pub(crate) const CLPC_OP_SET_TDP_ENVELOPE: u32 = 2;
pub(crate) const CLPC_OP_RELEASE_VOTE: u32 = 3;

pub(crate) const WORKLOAD_BACKGROUND_SPILL: u32 = 1;
pub(crate) const WORKLOAD_REALTIME_MEDIA: u32 = 3;

pub(crate) const CLUSTER_E: u32 = 1;
pub(crate) const CLUSTER_P: u32 = 2;

pub(crate) const PSTATE_E_1200_MHZ: u32 = 2;
pub(crate) const PSTATE_P_CLAMP_MAX: u32 = 3;
pub(crate) const PSTATE_P_3800_MHZ: u32 = 6;

pub(crate) const FREQ_P_CLAMP_MAX_MHZ: u32 = 1_800;
pub(crate) const FREQ_P_3800_MHZ: u32 = 3_800;

pub(crate) const THERMAL_NOMINAL: u32 = 0;
pub(crate) const THERMAL_SERIOUS: u32 = 2;

pub(crate) const TDP_SERIOUS_MW: u32 = 15_000;
pub(crate) const TDP_NOMINAL_MW: u32 = 28_000;

pub(crate) fn encode_perf_control_wire(
    op: u32,
    workload_class: u32,
    requested_pstate: u32,
    thermal_level: u32,
    tdp_budget_mw: u32,
    vote_id_in: u32,
) -> [u8; CLPC_PERF_CONTROL_WIRE_LEN] {
    let mut out = [0u8; CLPC_PERF_CONTROL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&workload_class.to_le_bytes());
    out[8..12].copy_from_slice(&requested_pstate.to_le_bytes());
    out[12..16].copy_from_slice(&thermal_level.to_le_bytes());
    out[16..20].copy_from_slice(&tdp_budget_mw.to_le_bytes());
    out[20..24].copy_from_slice(&vote_id_in.to_le_bytes());
    out
}

pub(crate) fn decode_perf_out_vote_id(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(crate) fn decode_perf_out_recommended_cluster(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

pub(crate) fn decode_perf_out_effective_pstate(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

pub(crate) fn decode_perf_out_effective_freq_mhz(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

pub(crate) fn decode_perf_out_thermal_clamps(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

pub(crate) fn decode_perf_out_ecluster_spills(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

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

pub(crate) fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

pub(crate) fn ioctl_buf(fd: u64, req: u64, buf: &mut [u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) }
}

pub(crate) fn sysctlbyname_summary(
    name: &[u8],
    fallback_oid: i32,
    out_buf: &mut [u8],
) -> Result<usize, u64> {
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

pub(crate) fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

pub(crate) fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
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
