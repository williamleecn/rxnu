#![no_std]
#![no_main]

//! `/usr/bin/ptractl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising live Mach Task Exception Ports (`MIG 3413` `task_set_exception_ports`, `MIG 3414`
//! `task_get_exception_ports`, `MIG 3415` `task_swap_exception_ports`, and live `msgh_id = 2405`
//! `mach_exception_raise` complex upcall delivery with `thread`/`task` send rights) + Darwin `#26 ptrace`
//! (`PT_DENY_ATTACH -> EBUSY(16)`, `PT_ATTACHEXC -> P_TRACED(0x800) + wait4(WUNTRACED) 0x117F`,
//! `PT_READ_D` / `PT_WRITE_D` cross-`CR3` memory peek/poke, `PT_DETACH`, and `PT_KILL -> SIGKILL(9)`)
//! (`Stage M57` — `v10.2.0`).

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ptractl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

static mut TRACE_TARGET_WORD: u32 = 0x5054_5243; // "PTRC"

#[no_mangle]
pub extern "C" fn ptractl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    unsafe {
        let task_self = mach_trap7(MACH_TRAP_TASK_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
        let reply_port = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
        let mut exc_port: u32 = 0;
        if mach_trap7(
            MACH_TRAP_PORT_ALLOCATE,
            task_self as u64,
            MACH_PORT_RIGHT_RECEIVE,
            (&mut exc_port as *mut u32) as u64,
            0,
            0,
            0,
            0,
        ) != 0
            || mach_trap7(
                MACH_TRAP_PORT_INSERT_RIGHT,
                task_self as u64,
                exc_port as u64,
                exc_port as u64,
                MACH_MSG_TYPE_MAKE_SEND,
                0,
                0,
                0,
            ) != 0
        {
            bsd_write(2, b"ptractl: mach_port_allocate/insert_right failed\n");
            return 1;
        }

        let mask = EXC_MASK_SOFTWARE | EXC_MASK_BREAKPOINT;
        if !mig_task_set_exception_ports(
            task_self,
            reply_port,
            exc_port,
            mask,
            EXCEPTION_DEFAULT_MACH_CODES,
            0,
        ) || !mig_task_get_and_swap_exception_ports(task_self, reply_port, exc_port, mask)
        {
            bsd_write(2, b"ptractl: MIG 3413..3415 exception port setup failed\n");
            return 2;
        }

        // --- Test 1: Child 1 calls PT_DENY_ATTACH -> parent PT_ATTACH gets EBUSY (16) ---
        let (f1_rax, f1_rdx) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
            Ok(p) => p,
            Err(_) => return 3,
        };
        if f1_rdx == 1 || f1_rax == 0 {
            let _ = bsd_syscall6(SYS_PTRACE, PT_DENY_ATTACH, 0, 0, 0, 0, 0);
            sleep_ms(300);
            let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
            loop {}
        }
        let child1_pid = f1_rax as u32;
        let mut deny_ebusy = 0u64;
        for _ in 0..40 {
            if (query_proc_p_flag(child1_pid) & 0x1000) != 0 {
                break;
            }
            sleep_ms(10);
        }
        if let Err(e) = bsd_syscall6(SYS_PTRACE, PT_ATTACH, child1_pid as u64, 0, 0, 0, 0) {
            deny_ebusy = e;
        }
        let mut w1: i32 = 0;
        let _ = bsd_syscall6(
            SYS_WAIT4,
            child1_pid as u64,
            (&mut w1 as *mut i32) as u64,
            0,
            0,
            0,
            0,
        );
        if deny_ebusy != 16 {
            bsd_write(2, b"ptractl: expected EBUSY=16 after PT_DENY_ATTACH\n");
            return 4;
        }

        // --- Test 2: Child 2 PT_ATTACHEXC + P_TRACED + wait4(WUNTRACED) + Mach 2405 Upcall + PT_READ_D/WRITE_D + PT_DETACH ---
        let target_word_va = core::ptr::addr_of_mut!(TRACE_TARGET_WORD) as u64;
        let (f2_rax, f2_rdx) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
            Ok(p) => p,
            Err(_) => return 5,
        };
        if f2_rdx == 1 || f2_rax == 0 {
            for _ in 0..600 {
                if core::ptr::read_volatile(core::ptr::addr_of!(TRACE_TARGET_WORD)) == 0x4F4B_3537 {
                    let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
                }
                sleep_ms(15);
            }
            let _ = bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0);
            loop {}
        }
        let child2_pid = f2_rax as u32;
        sleep_ms(15);
        if bsd_syscall6(SYS_PTRACE, PT_ATTACHEXC, child2_pid as u64, 0, 0, 0, 0).is_err() {
            bsd_write(2, b"ptractl: PT_ATTACHEXC failed\n");
            return 6;
        }

        let traced_flag = query_proc_p_flag(child2_pid) & P_TRACED;
        let mut stop_wstatus: i32 = 0;
        let wpid = bsd_syscall6(
            SYS_WAIT4,
            child2_pid as u64,
            (&mut stop_wstatus as *mut i32) as u64,
            WUNTRACED,
            0,
            0,
            0,
        )
        .map(|(p, _)| p as u32)
        .unwrap_or(0);

        // Receive live Mach `2405` `mach_exception_raise` complex message from `exc_port`!
        let mut exc_msg = [0u8; 128];
        let rcv_kr = mach_trap7(
            MACH_TRAP_MACH_MSG,
            exc_msg.as_mut_ptr() as u64,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            128,
            exc_port as u64,
            200,
            0,
        );
        let exc_msgh_id = i32::from_le_bytes([exc_msg[20], exc_msg[21], exc_msg[22], exc_msg[23]]);
        let exc_task_port =
            u32::from_le_bytes([exc_msg[40], exc_msg[41], exc_msg[42], exc_msg[43]]);
        let exc_code0 = u64::from_le_bytes([
            exc_msg[68],
            exc_msg[69],
            exc_msg[70],
            exc_msg[71],
            exc_msg[72],
            exc_msg[73],
            exc_msg[74],
            exc_msg[75],
        ]);
        let mut port_pid: i32 = 0;
        let _ = mach_trap7(
            MACH_TRAP_PID_FOR_TASK,
            exc_task_port as u64,
            (&mut port_pid as *mut i32) as u64,
            0,
            0,
            0,
            0,
            0,
        );

        let peek_word = bsd_syscall6(
            SYS_PTRACE,
            PT_READ_D,
            child2_pid as u64,
            target_word_va,
            0,
            0,
            0,
        )
        .map(|(v, _)| v as u32)
        .unwrap_or(0);

        let _ = bsd_syscall6(
            SYS_PTRACE,
            PT_WRITE_D,
            child2_pid as u64,
            target_word_va,
            0x4F4B_3537,
            0,
            0,
        );
        let poke_word = bsd_syscall6(
            SYS_PTRACE,
            PT_READ_D,
            child2_pid as u64,
            target_word_va,
            0,
            0,
            0,
        )
        .map(|(v, _)| v as u32)
        .unwrap_or(0);

        let _ = bsd_syscall6(SYS_PTRACE, PT_DETACH, child2_pid as u64, 1, 0, 0, 0);
        let cleared_flag = query_proc_p_flag(child2_pid) & P_TRACED;
        let mut exit_w2: i32 = -1;
        for _ in 0..20 {
            if bsd_syscall6(
                SYS_WAIT4,
                child2_pid as u64,
                (&mut exit_w2 as *mut i32) as u64,
                0,
                0,
                0,
                0,
            )
            .is_ok()
            {
                break;
            }
            sleep_ms(10);
        }

        // --- Test 3: Child 3 PT_ATTACH + PT_KILL -> SIGKILL (9) ---
        let (f3_rax, f3_rdx) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
            Ok(p) => p,
            Err(_) => return 7,
        };
        if f3_rdx == 1 || f3_rax == 0 {
            sleep_ms(10_000);
            let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
            loop {}
        }
        let child3_pid = f3_rax as u32;
        sleep_ms(15);
        let _ = bsd_syscall6(SYS_PTRACE, PT_ATTACH, child3_pid as u64, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_PTRACE, PT_KILL, child3_pid as u64, 0, 0, 0, 0);
        let mut kill_wstatus: i32 = 0;
        for _ in 0..20 {
            if bsd_syscall6(
                SYS_WAIT4,
                child3_pid as u64,
                (&mut kill_wstatus as *mut i32) as u64,
                0,
                0,
                0,
                0,
            )
            .is_ok()
            {
                break;
            }
            sleep_ms(10);
        }
        let kill_sig = (kill_wstatus & 0x7F) as u32;

        if rcv_kr != 0
            || traced_flag != P_TRACED
            || cleared_flag != 0
            || wpid != child2_pid
            || stop_wstatus != 0x117F
            || exc_msgh_id != 2405
            || exc_code0 != 0x10003
            || (port_pid as u32) != child2_pid
            || peek_word != 0x5054_5243
            || poke_word != 0x4F4B_3537
            || exit_w2 != 0
            || kill_sig != 9
        {
            bsd_write(2, b"ptractl: invariant mismatch\n");
            return 8;
        }

        bsd_write(1, b"ptractl: mig_3413_3415=OK deny_ebusy=");
        write_u64_dec(1, deny_ebusy);
        bsd_write(1, b" p_traced=");
        write_u32_hex(1, traced_flag);
        bsd_write(1, b" stop_wstatus=");
        write_u32_hex(1, stop_wstatus as u32);
        bsd_write(1, b" exc_msgh_id=");
        write_u64_dec(1, exc_msgh_id as u64);
        bsd_write(1, b" exc_code=");
        write_u32_hex(1, exc_code0 as u32);
        bsd_write(1, b" poke_word=");
        write_u32_hex(1, poke_word);
        bsd_write(1, b" pt_kill_sig=");
        write_u64_dec(1, kill_sig as u64);
        bsd_write(1, b" status=OK\n");
    }
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
