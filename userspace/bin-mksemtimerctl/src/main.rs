#![no_std]
#![no_main]

//! `/usr/bin/mksemtimerctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M136 (`v26.1.0`, Phase XXVIII) Darwin Mach `mk_timer`
//! (`Trap #91..#95` `IKOT_TIMER` Critical/Leeway Deadline Port Delivery), Stateful `semaphore`
//! (`MIG 3418/3419`, `Trap #33..#39`), `lock_set` (`MIG 3426/3427`, `MIG 617000..617005`), and
//! `sysctl kern.mk_timer_sem_summary` (`[1, 217]`):
//! 1. Submits a 24-byte `MkTimerSemCtlWire` (`MKSEM_OP_TIMER_CREATE_ARM_LEEWAY = 1`) via
//!    `#202 sysctl` (`[1, 217]`) creating an `IKOT_TIMER` and arming it with `MK_TIMER_CRITICAL`
//!    and leeway deadline.
//! 2. Submits `MKSEM_OP_TIMER_FIRE_OR_CANCEL` (`2`) canceling/completing the armed timer.
//! 3. Submits `MKSEM_OP_SEM_LIFECYCLE` (`3`) creating a `SYNC_POLICY_FIFO` semaphore and running
//!    signal + trywait (`sem_ops += 2`).
//! 4. Submits `MKSEM_OP_LOCKSET_HANDOFF` (`4`) creating a 4-lock `lock_set` and handing off
//!    lock `0` ownership to `0x1001`.
//! 5. Queries `sysctl [1, 217]`, verifies `timers_armed >= 1 && critical_arms >= 1 &&
//!    sem_ops >= 2 && lock_handoffs >= 1`, prints
//!    `mksemtimerctl: mk_timer_leeway=OK sem_fifo=OK lockset_handoff=OK <summary> status=OK\n`,
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const CTL_KERN: i32 = 1;
const KERN_MK_TIMER_SEM_SUMMARY_OID: i32 = 217;

const MK_TIMER_SEM_CTL_WIRE_LEN: usize = 24;
const MKSEM_OP_TIMER_CREATE_ARM_LEEWAY: u32 = 1;
const MKSEM_OP_TIMER_FIRE_OR_CANCEL: u32 = 2;
const MKSEM_OP_SEM_LIFECYCLE: u32 = 3;
const MKSEM_OP_LOCKSET_HANDOFF: u32 = 4;

const DEFAULT_NOTIFY_PORT: u32 = 0x103;
const MK_TIMER_CRITICAL_FLAG: u32 = 1;
const DEFAULT_LEEWAY_NS: u32 = 50_000;
const DEFAULT_DEADLINE_NS: u64 = 2_500_000;
const SYNC_POLICY_FIFO_USER: u32 = 0;
const DEFAULT_LOCKSET_LOCKS: u32 = 4;
const DEFAULT_HANDOFF_TID: u64 = 0x1001;

#[repr(C)]
#[derive(Copy, Clone)]
struct MkTimerSemCtlWireUser {
    op: u32,
    handle_id: u32,
    arg0: u32,
    arg1: u32,
    deadline_ns: u64,
}

impl MkTimerSemCtlWireUser {
    const fn new(
        op: u32,
        handle_id: u32,
        arg0: u32,
        arg1: u32,
        deadline_ns: u64,
    ) -> Self {
        Self {
            op,
            handle_id,
            arg0,
            arg1,
            deadline_ns,
        }
    }

    fn encode(&self) -> [u8; MK_TIMER_SEM_CTL_WIRE_LEN] {
        let mut out = [0u8; MK_TIMER_SEM_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.handle_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg0.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg1.to_le_bytes());
        out[16..24].copy_from_slice(&self.deadline_ns.to_le_bytes());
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
    "call mksemtimerctl_entry",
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

unsafe fn submit_mk_timer_sem_ctl(wire: &MkTimerSemCtlWireUser) -> Result<(), u64> {
    let mib: [i32; 2] = [CTL_KERN, KERN_MK_TIMER_SEM_SUMMARY_OID];
    let raw = wire.encode();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        0,
        0,
        raw.as_ptr() as u64,
        MK_TIMER_SEM_CTL_WIRE_LEN as u64,
    )
    .map(|_| ())
}

unsafe fn query_mk_timer_sem_summary(buf: &mut [u8; 384]) -> Option<&[u8]> {
    let mib: [i32; 2] = [CTL_KERN, KERN_MK_TIMER_SEM_SUMMARY_OID];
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
pub unsafe extern "C" fn mksemtimerctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create IKOT_TIMER and arm with MK_TIMER_CRITICAL + 50_000 ns leeway
    let create_arm_wire = MkTimerSemCtlWireUser::new(
        MKSEM_OP_TIMER_CREATE_ARM_LEEWAY,
        DEFAULT_NOTIFY_PORT,
        MK_TIMER_CRITICAL_FLAG,
        DEFAULT_LEEWAY_NS,
        DEFAULT_DEADLINE_NS,
    );
    if submit_mk_timer_sem_ctl(&create_arm_wire).is_err() {
        write_all(2, b"mksemtimerctl: MKSEM_OP_TIMER_CREATE_ARM_LEEWAY failed\n");
        return 1;
    }

    // 2. Fire or cancel active mk_timer
    let cancel_wire = MkTimerSemCtlWireUser::new(
        MKSEM_OP_TIMER_FIRE_OR_CANCEL,
        0,
        0,
        0,
        DEFAULT_DEADLINE_NS,
    );
    if submit_mk_timer_sem_ctl(&cancel_wire).is_err() {
        write_all(2, b"mksemtimerctl: MKSEM_OP_TIMER_FIRE_OR_CANCEL failed\n");
        return 2;
    }

    // 3. Stateful Mach semaphore FIFO lifecycle (create + signal + trywait -> sem_ops >= 2)
    let sem_wire = MkTimerSemCtlWireUser::new(
        MKSEM_OP_SEM_LIFECYCLE,
        0,
        SYNC_POLICY_FIFO_USER,
        0,
        0,
    );
    if submit_mk_timer_sem_ctl(&sem_wire).is_err() {
        write_all(2, b"mksemtimerctl: MKSEM_OP_SEM_LIFECYCLE failed\n");
        return 3;
    }

    // 4. Mach lock_set creation (4 locks) + lock 0 ownership handoff to TID 0x1001
    let lockset_wire = MkTimerSemCtlWireUser::new(
        MKSEM_OP_LOCKSET_HANDOFF,
        0,
        DEFAULT_LOCKSET_LOCKS,
        0,
        DEFAULT_HANDOFF_TID,
    );
    if submit_mk_timer_sem_ctl(&lockset_wire).is_err() {
        write_all(2, b"mksemtimerctl: MKSEM_OP_LOCKSET_HANDOFF failed\n");
        return 4;
    }

    // 5. Query sysctl [1, 217] & verify telemetry counters
    let mut sum_buf = [0u8; 384];
    let Some(summary) = query_mk_timer_sem_summary(&mut sum_buf) else {
        write_all(2, b"mksemtimerctl: sysctl [1, 217] query failed\n");
        return 5;
    };

    if parse_kv_u64(summary, b"timers_armed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"critical_arms=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sem_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"lock_handoffs=").unwrap_or(0) < 1
    {
        write_all(2, b"mksemtimerctl: unexpected mk_timer_sem_summary telemetry\n");
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"mksemtimerctl: mk_timer_leeway=OK sem_fifo=OK lockset_handoff=OK ",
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
