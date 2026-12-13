#![no_std]
#![no_main]

//! `/usr/bin/rxnu25ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v25.0.0` Quarter-Bicentennial Milestone GA (`130` Milestones & `26` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M130):
//! 1. Registers an `EVFILT_USER (-10)` knote (`ident = 0x2500`, `EV_ADD | EV_ENABLE | EV_CLEAR`,
//!    `udata = 0x130`) on workloop `kq_id = 0x2500_0130` via BSD `#375 kevent_id`.
//! 2. Triggers the knote with `NOTE_TRIGGER | NOTE_FFCOPY | 0x5A5` and polls 1 ready 64-byte
//!    `KeventIdQosWire` in a single `#375 kevent_id` call, verifying
//!    `nready == 1 && out.udata == 0x130 && (out.fflags & 0x00FF_FFFF) == 0x5A5`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 211]` (`kern.kqueue_gcd_v25_summary`), prints:
//!    `rxnu25ctl: release=v25.0.0 milestones=130 kevent_id=OK evfilt_user=0x5a5 smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_KEVENT_ID: u32 = 375;

const EVFILT_USER_DARWIN: i16 = -10;
const EV_ADD_FLAG: u16 = 0x0001;
const EV_ENABLE_FLAG: u16 = 0x0004;
const EV_CLEAR_FLAG: u16 = 0x0020;

const NOTE_TRIGGER: u32 = 0x0100_0000;
const NOTE_FFCOPY: u32 = 0xC000_0000;
const NOTE_FFLAGSMASK: u32 = 0x00FF_FFFF;

const WORKLOOP_KQ_ID: u64 = 0x2500_0130;
const USER_KNOTE_IDENT: u64 = 0x2500;
const USER_KNOTE_UDATA: u64 = 0x130;
const USER_TRIGGER_PAYLOAD: u32 = 0x5A5;
const KEVENT_ID_WIRE_LEN: usize = 64;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_KQUEUE_GCD_V25_SUMMARY_OID: i32 = 211;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 130;
const EXPECTED_VTD_DOMAINS: u64 = 26;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

#[derive(Copy, Clone)]
struct KeventIdQosWire {
    ident: u64,
    filter: i16,
    flags: u16,
    qos: i32,
    udata: u64,
    fflags: u32,
    xflags: u32,
    data: i64,
    ext: [u64; 4],
}

impl KeventIdQosWire {
    const fn zeroed() -> Self {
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

    fn encode(&self) -> [u8; KEVENT_ID_WIRE_LEN] {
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

    fn decode(bytes: &[u8; KEVENT_ID_WIRE_LEN]) -> Self {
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

#[inline(always)]
unsafe fn bsd_kevent_id(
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
pub unsafe extern "C" fn rxnu25ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Register EVFILT_USER (-10) knote (ident = 0x2500, EV_ADD | EV_ENABLE | EV_CLEAR,
    //    udata = 0x130) on workloop kq_id = 0x2500_0130 via BSD #375 kevent_id.
    let mut reg_ev = KeventIdQosWire::zeroed();
    reg_ev.ident = USER_KNOTE_IDENT;
    reg_ev.filter = EVFILT_USER_DARWIN;
    reg_ev.flags = EV_ADD_FLAG | EV_ENABLE_FLAG | EV_CLEAR_FLAG;
    reg_ev.udata = USER_KNOTE_UDATA;
    let reg_wire = reg_ev.encode();

    if bsd_kevent_id(WORKLOOP_KQ_ID, reg_wire.as_ptr() as u64, 1, 0, 0, 0) != Ok(0) {
        write_all(2, b"rxnu25ctl: kevent_id EVFILT_USER registration failed\n");
        return 1;
    }

    // 2. Trigger EVFILT_USER with NOTE_TRIGGER | NOTE_FFCOPY | 0x5A5 and poll 1 ready 64-byte
    //    KeventIdQosWire in a single #375 kevent_id call.
    let mut trig_ev = KeventIdQosWire::zeroed();
    trig_ev.ident = USER_KNOTE_IDENT;
    trig_ev.filter = EVFILT_USER_DARWIN;
    trig_ev.fflags = NOTE_TRIGGER | NOTE_FFCOPY | USER_TRIGGER_PAYLOAD;
    let trig_wire = trig_ev.encode();
    let mut out_wire = [0u8; KEVENT_ID_WIRE_LEN];

    let nready = match bsd_kevent_id(
        WORKLOOP_KQ_ID,
        trig_wire.as_ptr() as u64,
        1,
        out_wire.as_mut_ptr() as u64,
        1,
        0,
    ) {
        Ok(n) => n,
        Err(_) => {
            write_all(2, b"rxnu25ctl: kevent_id EVFILT_USER trigger+poll failed\n");
            return 2;
        }
    };
    let out = KeventIdQosWire::decode(&out_wire);
    if nready != 1
        || out.ident != USER_KNOTE_IDENT
        || out.filter != EVFILT_USER_DARWIN
        || out.udata != USER_KNOTE_UDATA
        || (out.fflags & NOTE_FFLAGSMASK) != USER_TRIGGER_PAYLOAD
    {
        write_all(2, b"rxnu25ctl: unexpected EVFILT_USER KeventIdQosWire output\n");
        return 3;
    }

    // 3. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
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
        write_all(2, b"rxnu25ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 4;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu25ctl: Commpage v14 version/active_cpus mismatch\n");
        return 5;
    }

    // 4. Query sysctl [1, 211] (kern.kqueue_gcd_v25_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_KQUEUE_GCD_V25_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"rxnu25ctl: sysctl kern.kqueue_gcd_v25_summary [1, 211] failed\n");
        return 6;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"active_workloops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"kevent_id_calls=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"user_triggers=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu25ctl: unexpected kqueue_gcd_v25_summary telemetry\n");
        return 7;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu25ctl: release=v25.0.0 milestones=130 kevent_id=OK evfilt_user=0x5a5 smp_cpus=4 ",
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
