#![no_std]
#![no_main]

//! `/usr/bin/bankatmctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M133 (`v25.3.0`, Phase XXVII) Darwin `ATM` (`aid_t`
//! Distributed Activity Trace), `Bank` Cross-Process Voucher Importance / Resource Charge Ledger,
//! `MACH_SEND_IMPORTANCE` Adaptive Boost Donation, and `sysctl kern.atm_bank_voucher_summary`
//! (`[1, 214]`):
//! 1. Submits a 24-byte `AtmBankCtlWire` (`ATMBANK_OP_CREATE_ACTIVITY = 1`) via `#202 sysctl`
//!    (`[1, 214]`) allocating a monotonic 64-bit `aid_t` (`>= 0x1000`) with `4` sub-AIDs.
//! 2. Submits `ATMBANK_OP_CREATE_MERCHANT_VOUCHER` (`2`) binding merchant `proximate_pid = 2`
//!    and `persona_id = 501` to the caller's `originator_pid` and newly created `aid_t`.
//! 3. Submits `ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE` (`3`) donating an adaptive importance
//!    boost (`+1`) to merchant daemon PID `2` and charging `250_000` ns CPU directly to the
//!    caller's `originator_pid` `Bank` ledger.
//! 4. Submits `ATMBANK_OP_DROP_BOOST_AND_CLOSE` (`4`) dropping the adaptive importance boost
//!    and closing the `ATM` activity trace.
//! 5. Queries `sysctl [1, 214]`, verifies `atm_created >= 1 && vouchers_created >= 1 &&
//!    boost_donations >= 1 && billed_cpu_ns >= 250000`, prints
//!    `bankatmctl: atm_aid=OK bank_ledger=250000ns boost_donate=OK <summary> status=OK\n`,
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const CTL_KERN: i32 = 1;
const KERN_ATM_BANK_VOUCHER_SUMMARY_OID: i32 = 214;

const ATM_BANK_CTL_WIRE_LEN: usize = 24;
const ATMBANK_OP_CREATE_ACTIVITY: u32 = 1;
const ATMBANK_OP_CREATE_MERCHANT_VOUCHER: u32 = 2;
const ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE: u32 = 3;
const ATMBANK_OP_DROP_BOOST_AND_CLOSE: u32 = 4;

const ATM_INITIAL_AID: u64 = 0x1000;
const DEFAULT_SUB_AID_COUNT: u32 = 4;
const MERCHANT_DAEMON_PID: u32 = 2;
const DEFAULT_PERSONA_ID: u32 = 501;
const DONATED_CPU_CHARGE_NS: u32 = 250_000;

#[repr(C)]
#[derive(Copy, Clone)]
struct AtmBankCtlWireUser {
    op: u32,
    target_id: u32,
    arg0: u32,
    arg1: u32,
    arg2: u32,
    arg3: u32,
}

impl AtmBankCtlWireUser {
    const fn new(
        op: u32,
        target_id: u32,
        arg0: u32,
        arg1: u32,
        arg2: u32,
        arg3: u32,
    ) -> Self {
        Self {
            op,
            target_id,
            arg0,
            arg1,
            arg2,
            arg3,
        }
    }

    fn encode(&self) -> [u8; ATM_BANK_CTL_WIRE_LEN] {
        let mut out = [0u8; ATM_BANK_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.target_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg0.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg1.to_le_bytes());
        out[16..20].copy_from_slice(&self.arg2.to_le_bytes());
        out[20..24].copy_from_slice(&self.arg3.to_le_bytes());
        out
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
    "call bankatmctl_entry",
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

unsafe fn submit_atm_bank_ctl(wire: &AtmBankCtlWireUser) -> Result<(), u64> {
    let mib: [i32; 2] = [CTL_KERN, KERN_ATM_BANK_VOUCHER_SUMMARY_OID];
    let raw = wire.encode();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        0,
        0,
        raw.as_ptr() as u64,
        ATM_BANK_CTL_WIRE_LEN as u64,
    )
    .map(|_| ())
}

unsafe fn query_atm_bank_voucher_summary(buf: &mut [u8; 384]) -> Option<&[u8]> {
    let mib: [i32; 2] = [CTL_KERN, KERN_ATM_BANK_VOUCHER_SUMMARY_OID];
    let mut len: usize = buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return None;
    }
    let mut valid_len = len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    Some(&buf[..valid_len])
}

#[no_mangle]
pub unsafe extern "C" fn bankatmctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let mut pre_buf = [0u8; 384];
    let (next_aid, next_voucher_id) = match query_atm_bank_voucher_summary(&mut pre_buf) {
        Some(s) => {
            let created_atm = parse_kv_u64(s, b"atm_created=").unwrap_or(0);
            let created_vouchers = parse_kv_u64(s, b"vouchers_created=").unwrap_or(0);
            (
                ATM_INITIAL_AID.saturating_add(created_atm),
                (created_vouchers.saturating_add(1)) as u32,
            )
        }
        None => (ATM_INITIAL_AID, 1),
    };

    // 1. Allocate ATM distributed activity trace (`aid_t >= 0x1000`, `sub_aid_count = 4`)
    let create_atm_wire =
        AtmBankCtlWireUser::new(ATMBANK_OP_CREATE_ACTIVITY, 0, DEFAULT_SUB_AID_COUNT, 0, 0, 0);
    if submit_atm_bank_ctl(&create_atm_wire).is_err() {
        write_all(2, b"bankatmctl: ATMBANK_OP_CREATE_ACTIVITY failed\n");
        return 1;
    }

    // 2. Create cross-process Bank merchant voucher (`proximate_pid = 2`, `persona_id = 501`)
    let create_voucher_wire = AtmBankCtlWireUser::new(
        ATMBANK_OP_CREATE_MERCHANT_VOUCHER,
        MERCHANT_DAEMON_PID,
        DEFAULT_PERSONA_ID,
        next_aid as u32,
        (next_aid >> 32) as u32,
        0,
    );
    if submit_atm_bank_ctl(&create_voucher_wire).is_err() {
        write_all(2, b"bankatmctl: ATMBANK_OP_CREATE_MERCHANT_VOUCHER failed\n");
        return 2;
    }

    // 3. Donate MACH_SEND_IMPORTANCE adaptive boost & charge 250_000 ns CPU to originator ledger
    let donate_wire = AtmBankCtlWireUser::new(
        ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE,
        next_voucher_id,
        MERCHANT_DAEMON_PID,
        DONATED_CPU_CHARGE_NS,
        0,
        0,
    );
    if submit_atm_bank_ctl(&donate_wire).is_err() {
        write_all(
            2,
            b"bankatmctl: ATMBANK_OP_DONATE_IMPORTANCE_AND_CHARGE failed\n",
        );
        return 3;
    }

    // 4. Drop adaptive importance boost on merchant daemon & close ATM activity trace
    let drop_close_wire = AtmBankCtlWireUser::new(
        ATMBANK_OP_DROP_BOOST_AND_CLOSE,
        MERCHANT_DAEMON_PID,
        next_aid as u32,
        (next_aid >> 32) as u32,
        0,
        0,
    );
    if submit_atm_bank_ctl(&drop_close_wire).is_err() {
        write_all(2, b"bankatmctl: ATMBANK_OP_DROP_BOOST_AND_CLOSE failed\n");
        return 4;
    }

    // 5. Query sysctl [1, 214] & verify ATM / Bank ledger telemetry counters
    let mut sum_buf = [0u8; 384];
    let Some(summary) = query_atm_bank_voucher_summary(&mut sum_buf) else {
        write_all(2, b"bankatmctl: sysctl [1, 214] query failed\n");
        return 5;
    };

    if parse_kv_u64(summary, b"atm_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"vouchers_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"boost_donations=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"billed_cpu_ns=").unwrap_or(0) < (DONATED_CPU_CHARGE_NS as u64)
    {
        write_all(2, b"bankatmctl: unexpected atm_bank_voucher_summary telemetry\n");
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"bankatmctl: atm_aid=OK bank_ledger=250000ns boost_donate=OK ",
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
