//! Low-level Darwin `x86_64` BSD syscall & Mach trap wrappers, `ptrace` / `sysctl`
//! helpers, and `MIG 3413..3415` Task Exception Port wire RPCs for `bin-ptractl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_PTRACE: u32 = 26;
const SYS_SYSCTL: u32 = 202;
const SYS_SELECT: u32 = 93;

pub(crate) const MACH_TRAP_PORT_ALLOCATE: u32 = 16;
pub(crate) const MACH_TRAP_PORT_INSERT_RIGHT: u32 = 21;
pub(crate) const MACH_TRAP_REPLY_PORT: u32 = 26;
pub(crate) const MACH_TRAP_TASK_SELF: u32 = 28;
pub(crate) const MACH_TRAP_MACH_MSG: u32 = 31;
pub(crate) const MACH_TRAP_PID_FOR_TASK: u32 = 46;

pub(crate) const MACH_PORT_RIGHT_RECEIVE: u64 = 1;
const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
pub(crate) const MACH_MSG_TYPE_MAKE_SEND: u64 = 20;
const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_SEND_MSG: u64 = 0x0000_0001;
pub(crate) const MACH_RCV_MSG: u64 = 0x0000_0002;
pub(crate) const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;

pub(crate) const PT_READ_D: u64 = 2;
pub(crate) const PT_WRITE_D: u64 = 5;
pub(crate) const PT_KILL: u64 = 8;
pub(crate) const PT_ATTACH: u64 = 10;
pub(crate) const PT_DETACH: u64 = 11;
pub(crate) const PT_ATTACHEXC: u64 = 14;
pub(crate) const PT_DENY_ATTACH: u64 = 31;

pub(crate) const WUNTRACED: u64 = 0x0002;
pub(crate) const P_TRACED: u32 = 0x0000_0800;

pub(crate) const EXC_MASK_SOFTWARE: u32 = 1 << 5;
pub(crate) const EXC_MASK_BREAKPOINT: u32 = 1 << 6;
pub(crate) const EXCEPTION_DEFAULT_MACH_CODES: u32 = 1 | 0x8000_0000;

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
pub(crate) unsafe fn mach_trap7(
    trap: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6_stack: u64,
) -> u64 {
    let mut rax: u64 = 0x0100_0000u64 | (trap as u64);
    asm!(
        "sub rsp, 16",
        "mov [rsp + 8], {a6}",
        "syscall",
        "add rsp, 16",
        a6 = in(reg) a6_stack,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(),
    );
    rax
}

#[inline(always)]
pub(crate) unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

pub(crate) fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

pub(crate) fn write_u32_hex(fd: i32, val: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 10];
    out[0] = b'0';
    out[1] = b'x';
    let mut started = false;
    let mut pos = 2usize;
    for i in 0..8 {
        let nib = ((val >> ((7 - i) * 4)) & 0xF) as usize;
        if nib != 0 || started || i == 7 {
            started = true;
            out[pos] = HEX[nib];
            pos += 1;
        }
    }
    unsafe { bsd_write(fd, &out[..pos]) };
}

pub(crate) unsafe fn sleep_ms(ms: u64) {
    let tv: [u64; 2] = [ms / 1000, (ms % 1000) * 1_000];
    let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv.as_ptr() as u64, 0);
}

pub(crate) unsafe fn query_proc_p_flag(pid: u32) -> u32 {
    let mib: [i32; 4] = [1, 14, 1, pid as i32]; // CTL_KERN, KERN_PROC, KERN_PROC_PID, pid
    let mut kp = [0u8; 648];
    let mut len: u64 = 648;
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        4,
        kp.as_mut_ptr() as u64,
        (&mut len as *mut u64) as u64,
        0,
        0,
    )
    .is_ok()
        && len >= 0x24
    {
        u32::from_le_bytes([kp[0x20], kp[0x21], kp[0x22], kp[0x23]])
    } else {
        0
    }
}

pub(crate) unsafe fn mig_task_set_exception_ports(
    task_port: u32,
    reply_port: u32,
    exc_port: u32,
    mask: u32,
    behavior: u32,
    flavor: u32,
) -> bool {
    let mut buf = [0u8; 64];
    let bits = MACH_MSGH_BITS_COMPLEX
        | (MACH_MSG_TYPE_COPY_SEND as u32)
        | ((MACH_MSG_TYPE_MAKE_SEND_ONCE as u32) << 8);
    buf[0..4].copy_from_slice(&bits.to_le_bytes());
    buf[4..8].copy_from_slice(&60u32.to_le_bytes());
    buf[8..12].copy_from_slice(&task_port.to_le_bytes());
    buf[12..16].copy_from_slice(&reply_port.to_le_bytes());
    buf[20..24].copy_from_slice(&3413i32.to_le_bytes());
    buf[24..28].copy_from_slice(&1u32.to_le_bytes()); // descriptor_count = 1
    buf[28..32].copy_from_slice(&exc_port.to_le_bytes());
    buf[38] = MACH_MSG_TYPE_COPY_SEND;
    buf[39] = 0; // MACH_MSG_PORT_DESCRIPTOR
    buf[43] = 1; // NDR int_rep = little-endian
    buf[48..52].copy_from_slice(&mask.to_le_bytes());
    buf[52..56].copy_from_slice(&behavior.to_le_bytes());
    buf[56..60].copy_from_slice(&flavor.to_le_bytes());

    let kr = mach_trap7(
        MACH_TRAP_MACH_MSG,
        buf.as_mut_ptr() as u64,
        MACH_SEND_MSG | MACH_RCV_MSG,
        60,
        64,
        reply_port as u64,
        0,
        0,
    );
    let ret_code = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
    kr == 0 && ret_code == 0
}

pub(crate) unsafe fn mig_task_get_and_swap_exception_ports(
    task_port: u32,
    reply_port: u32,
    exc_port: u32,
    mask: u32,
) -> bool {
    // 1. `MIG 3414` `task_get_exception_ports`
    let mut rbuf = [0u8; 640];
    let bits = (MACH_MSG_TYPE_COPY_SEND as u32) | ((MACH_MSG_TYPE_MAKE_SEND_ONCE as u32) << 8);
    rbuf[0..4].copy_from_slice(&bits.to_le_bytes());
    rbuf[4..8].copy_from_slice(&36u32.to_le_bytes());
    rbuf[8..12].copy_from_slice(&task_port.to_le_bytes());
    rbuf[12..16].copy_from_slice(&reply_port.to_le_bytes());
    rbuf[20..24].copy_from_slice(&3414i32.to_le_bytes());
    rbuf[27] = 1;
    rbuf[32..36].copy_from_slice(&mask.to_le_bytes());

    let kr = mach_trap7(
        MACH_TRAP_MACH_MSG,
        rbuf.as_mut_ptr() as u64,
        MACH_SEND_MSG | MACH_RCV_MSG,
        36,
        640,
        reply_port as u64,
        0,
        0,
    );
    if kr != 0 {
        return false;
    }
    let rep_id = i32::from_le_bytes([rbuf[20], rbuf[21], rbuf[22], rbuf[23]]);
    let masks_cnt = u32::from_le_bytes([rbuf[420], rbuf[421], rbuf[422], rbuf[423]]);
    if rep_id != 3514 || masks_cnt == 0 {
        return false;
    }

    // 2. `MIG 3415` `task_swap_exception_ports` (re-installing `exc_port` cleanly)
    rbuf.fill(0);
    let sbits = MACH_MSGH_BITS_COMPLEX
        | (MACH_MSG_TYPE_COPY_SEND as u32)
        | ((MACH_MSG_TYPE_MAKE_SEND_ONCE as u32) << 8);
    rbuf[0..4].copy_from_slice(&sbits.to_le_bytes());
    rbuf[4..8].copy_from_slice(&60u32.to_le_bytes());
    rbuf[8..12].copy_from_slice(&task_port.to_le_bytes());
    rbuf[12..16].copy_from_slice(&reply_port.to_le_bytes());
    rbuf[20..24].copy_from_slice(&3415i32.to_le_bytes());
    rbuf[24..28].copy_from_slice(&1u32.to_le_bytes());
    rbuf[28..32].copy_from_slice(&exc_port.to_le_bytes());
    rbuf[38] = MACH_MSG_TYPE_COPY_SEND;
    rbuf[43] = 1;
    rbuf[48..52].copy_from_slice(&mask.to_le_bytes());
    rbuf[52..56].copy_from_slice(&EXCEPTION_DEFAULT_MACH_CODES.to_le_bytes());
    rbuf[56..60].copy_from_slice(&0u32.to_le_bytes());

    let kr2 = mach_trap7(
        MACH_TRAP_MACH_MSG,
        rbuf.as_mut_ptr() as u64,
        MACH_SEND_MSG | MACH_RCV_MSG,
        60,
        640,
        reply_port as u64,
        0,
        0,
    );
    let rep_id2 = i32::from_le_bytes([rbuf[20], rbuf[21], rbuf[22], rbuf[23]]);
    kr2 == 0 && rep_id2 == 3515
}
