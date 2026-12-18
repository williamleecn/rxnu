//! Raw Darwin `x86_64` BSD Syscall Wrappers, `psynch` Constants & Shared SysV SHM Arena.

use core::arch::asm;
use core::sync::atomic::{AtomicU32, AtomicU64};

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_SELECT: u32 = 93;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_SHMAT: u32 = 262;
pub(crate) const SYS_SHMCTL: u32 = 263;
pub(crate) const SYS_SHMDT: u32 = 264;
pub(crate) const SYS_SHMGET: u32 = 265;
pub(crate) const SYS_PSYNCH_RW_YIELDWRLOCK: u32 = 298;
pub(crate) const SYS_PSYNCH_RW_DOWNGRADE: u32 = 299;
pub(crate) const SYS_PSYNCH_RW_UPGRADE: u32 = 300;
pub(crate) const SYS_PSYNCH_MUTEXWAIT: u32 = 301;
pub(crate) const SYS_PSYNCH_MUTEXDROP: u32 = 302;
pub(crate) const SYS_PSYNCH_CVBROAD: u32 = 303;
pub(crate) const SYS_PSYNCH_CVSIGNAL: u32 = 304;
pub(crate) const SYS_PSYNCH_CVWAIT: u32 = 305;
pub(crate) const SYS_PSYNCH_RW_RDLOCK: u32 = 306;
pub(crate) const SYS_PSYNCH_RW_WRLOCK: u32 = 307;
pub(crate) const SYS_PSYNCH_RW_UNLOCK: u32 = 308;
pub(crate) const SYS_THREAD_SELFID: u32 = 372;
pub(crate) const SYS_BSDTHREAD_CTL: u32 = 478;

pub(crate) const IPC_CREAT: u64 = 0o001000;
pub(crate) const IPC_RMID: u64 = 0;

pub(crate) const PTH_RWL_KBIT: u64 = 0x01;
pub(crate) const PTH_RWL_EBIT: u64 = 0x02;
pub(crate) const PTHRW_KERN_PROCESS_SHARED: u64 = 0x10;

pub(crate) const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
pub(crate) const BSDTHREAD_CTL_GET_QOS: u64 = 0x20;
pub(crate) const BSDTHREAD_CTL_QOS_OVERRIDE_START: u64 = 0x40;

pub(crate) const THREAD_QOS_BACKGROUND: u64 = 2;
pub(crate) const THREAD_QOS_UTILITY: u64 = 3;

#[repr(C)]
pub(crate) struct SharedPsynchArena {
    pub(crate) rw_upgrade_word: AtomicU64,
    pub(crate) rw_word: AtomicU64,
    pub(crate) rw_phase: AtomicU32,
    pub(crate) rw_order_idx: AtomicU32,
    pub(crate) rw_order: [AtomicU32; 4],

    pub(crate) mtx_word: AtomicU64,
    pub(crate) mtx_owner_tid: AtomicU64,
    pub(crate) mtx_phase: AtomicU32,
    pub(crate) mtx_boosted_eff: AtomicU32,
    pub(crate) mtx_demoted_eff: AtomicU32,
    pub(crate) mtx_order_idx: AtomicU32,
    pub(crate) mtx_order: [AtomicU32; 4],

    pub(crate) cv_word: AtomicU64,
    pub(crate) cv_phase: AtomicU32,
    pub(crate) cv_order_idx: AtomicU32,
    pub(crate) cv_order: [AtomicU32; 4],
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

#[inline(always)]
pub(crate) unsafe fn bsd_syscall8(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "sub rsp, 32",
        "mov [rsp + 8], {arg6}",
        "mov [rsp + 16], {arg7}",
        "syscall",
        "setc {cf}",
        "add rsp, 32",
        arg6 = in(reg) a6,
        arg7 = in(reg) a7,
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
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

pub(crate) fn sleep_us(usec: i64) {
    let tv: [i64; 2] = [0, usec];
    let _ = unsafe { bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv.as_ptr() as u64, 0) };
}

pub(crate) fn get_packed_eff_prio() -> u32 {
    unsafe {
        bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0)
            .map(|(v, _)| ((v >> 24) & 0xFF) as u32)
            .unwrap_or(0)
    }
}

pub(crate) fn wait_child(pid: u64) -> i32 {
    let mut st: i32 = 0;
    let _ = unsafe { bsd_syscall6(SYS_WAIT4, pid, (&mut st as *mut i32) as u64, 0, 0, 0, 0) };
    (st >> 8) & 0xFF
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut u: u64) {
    if u == 0 {
        buf[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut tmp = [0u8; 24];
    let mut n = 0;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        buf[*pos] = tmp[n];
        *pos += 1;
    }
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
