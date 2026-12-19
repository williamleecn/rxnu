//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_KEVENT_ID: u32 = 375;

pub(super) const EVFILT_USER_DARWIN: i16 = -10;
pub(super) const EV_ADD_FLAG: u16 = 0x0001;
pub(super) const EV_ENABLE_FLAG: u16 = 0x0004;
pub(super) const EV_CLEAR_FLAG: u16 = 0x0020;

pub(super) const NOTE_TRIGGER: u32 = 0x0100_0000;
pub(super) const NOTE_FFCOPY: u32 = 0xC000_0000;
pub(super) const NOTE_FFLAGSMASK: u32 = 0x00FF_FFFF;

pub(super) const WORKLOOP_KQ_ID: u64 = 0x2500_0130;
pub(super) const USER_KNOTE_IDENT: u64 = 0x2500;
pub(super) const USER_KNOTE_UDATA: u64 = 0x130;
pub(super) const USER_TRIGGER_PAYLOAD: u32 = 0x5A5;
pub(super) const KEVENT_ID_WIRE_LEN: usize = 64;

pub(super) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(super) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(super) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(super) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const CTL_HW: i32 = 6;
pub(super) const HW_ACTIVECPU_OID: i32 = 25;
pub(super) const KERN_KQUEUE_GCD_V25_SUMMARY_OID: i32 = 211;

pub(super) const EXPECTED_SMP_CPUS: i32 = 4;
pub(super) const EXPECTED_MILESTONES: u64 = 130;
pub(super) const EXPECTED_VTD_DOMAINS: u64 = 26;
pub(super) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

#[derive(Copy, Clone)]
pub(super) struct KeventIdQosWire {
    pub(super) ident: u64,
    pub(super) filter: i16,
    pub(super) flags: u16,
    pub(super) qos: i32,
    pub(super) udata: u64,
    pub(super) fflags: u32,
    pub(super) xflags: u32,
    pub(super) data: i64,
    pub(super) ext: [u64; 4],
}

impl KeventIdQosWire {
    pub(super) const fn zeroed() -> Self {
        Self {
            ident: 0,
            filter: 0,
            flags: 0,
            qos: 0,
            udata: 0,
            fflags: 0,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        }
    }

    pub(super) fn encode(&self) -> [u8; KEVENT_ID_WIRE_LEN] {
        let mut out = [0u8; KEVENT_ID_WIRE_LEN];
        out[0..8].copy_from_slice(&self.ident.to_le_bytes());
        out[8..10].copy_from_slice(&self.filter.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.qos.to_le_bytes());
        out[16..24].copy_from_slice(&self.udata.to_le_bytes());
        out[24..28].copy_from_slice(&self.fflags.to_le_bytes());
        out[28..32].copy_from_slice(&self.xflags.to_le_bytes());
        out[32..40].copy_from_slice(&self.data.to_le_bytes());
        out[40..48].copy_from_slice(&self.ext[0].to_le_bytes());
        out[48..56].copy_from_slice(&self.ext[1].to_le_bytes());
        out[56..64].copy_from_slice(&self.ext[2].to_le_bytes());
        out
    }

    pub(super) fn decode(bytes: &[u8; KEVENT_ID_WIRE_LEN]) -> Self {
        Self {
            ident: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            filter: i16::from_le_bytes([bytes[8], bytes[9]]),
            flags: u16::from_le_bytes([bytes[10], bytes[11]]),
            qos: i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            udata: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            fflags: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            xflags: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            data: i64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
            ext: [
                u64::from_le_bytes([
                    bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46],
                    bytes[47],
                ]),
                u64::from_le_bytes([
                    bytes[48], bytes[49], bytes[50], bytes[51], bytes[52], bytes[53], bytes[54],
                    bytes[55],
                ]),
                u64::from_le_bytes([
                    bytes[56], bytes[57], bytes[58], bytes[59], bytes[60], bytes[61], bytes[62],
                    bytes[63],
                ]),
                0,
            ],
        }
    }
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu25ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
pub(super) unsafe fn bsd_syscall6(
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

#[inline(always)]
pub(super) unsafe fn bsd_kevent_id(
    kq_id: u64,
    changelist_ptr: u64,
    nchanges: i32,
    eventlist_ptr: u64,
    nevents: i32,
    data_out_ptr: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (SYS_KEVENT_ID as u64);
    let cf: u8;
    asm!(
        "sub rsp, 24",
        "mov qword ptr [rsp], 0",
        "mov qword ptr [rsp + 8], 0",
        "mov qword ptr [rsp + 16], 0",
        "syscall",
        "setc {cf}",
        "add rsp, 24",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") kq_id,
        in("rsi") changelist_ptr,
        inout("rdx") (nchanges as i64 as u64) => _,
        in("r10") eventlist_ptr,
        in("r8") (nevents as i64 as u64),
        in("r9") data_out_ptr,
        out("rcx") _,
        out("r11") _,
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

