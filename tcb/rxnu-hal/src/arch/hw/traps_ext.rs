//! `x86_64` `SYSCALL`/`SYSRETQ` Entry Stub, CVE-2012-0217 Canonical `IRETQ` Fallback,
//! and Per-CPU `%gs` Scratch Switch Buffers (`PerCpuGsScratch`).

use super::super::*;

#[inline]
unsafe fn write_sanitized_switch_iret_buf(raw_next: &SavedRing3Context) {
    let next = raw_next.sanitized_for_ring3();
    switch_cr3(next.cr3_phys);
    set_swapped_user_gs_base(next.user_gs_base);
    hw_xrstor_simd(&next.fxsave, &next.ymm_hi);
    let cpu = current_cpu_slot();
    PER_CPU_GS_SCRATCH[cpu].switch_buf_ptr =
        core::ptr::addr_of!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as u64;
    let buf = core::ptr::addr_of_mut!(PER_CPU_GS_SCRATCH[cpu].switch_iret_buf) as *mut u64;
    buf.add(0).write(next.r15);
    buf.add(1).write(next.r14);
    buf.add(2).write(next.r13);
    buf.add(3).write(next.r12);
    buf.add(4).write(next.rbp);
    buf.add(5).write(next.rbx);
    buf.add(6).write(next.r11);
    buf.add(7).write(next.r10);
    buf.add(8).write(next.r9);
    buf.add(9).write(next.r8);
    buf.add(10).write(next.rdi);
    buf.add(11).write(next.rsi);
    buf.add(12).write(next.rdx);
    buf.add(13).write(next.rcx);
    buf.add(14).write(next.rax);
    buf.add(15).write(next.rip);
    buf.add(16).write(next.cs);
    buf.add(17).write(next.rflags);
    buf.add(18).write(next.rsp);
    buf.add(19).write(next.ss);
}

#[repr(C)]
pub(in super::super) struct RawSyscallOutcome {
    rax_val: i64,
    mode: u64, // 0 = normal sysretq, 1 = exit session, 2 = switch to `__rxnu_switch_iret_buf` via iretq
}

#[inline]
fn finalize_sysret_or_iret_fallback(frame: &mut SyscallFrame, rax_val: i64) -> RawSyscallOutcome {
    // Enforce safe `RFLAGS` even on normal `SYSRETQ` (`R11` -> `RFLAGS`), and if `RCX` (`user_rip`)
    // or `user_rsp` lies in non-canonical / CVE-2012-0217 boundary space, fall back to Ring 3 `IRETQ`
    // so any resulting `#GP` fires safely in Ring 3 instead of Ring 0!
    frame.user_rflags =
        (frame.user_rflags & (crate::arch::USER_RFLAGS_SAFE_MASK | 1)) | crate::arch::USER_RFLAGS_IF_ENABLED;
    if is_safe_sysret_rip_rsp(frame.user_rip, frame.user_rsp) {
        unsafe {
            restore_current_cpu_syscall_fx();
        }
        return RawSyscallOutcome { rax_val, mode: 0 };
    }
    let fallback_ctx = frame.to_saved_ring3_context(
        rax_val as u64,
        active_cr3(),
        unsafe { get_swapped_user_gs_base() },
    );
    unsafe {
        write_sanitized_switch_iret_buf(&fallback_ctx);
    }
    RawSyscallOutcome {
        rax_val: 0,
        mode: 2,
    }
}

pub(in super::super) extern "sysv64" fn rust_syscall_dispatch_bridge(
    frame: &mut SyscallFrame,
) -> RawSyscallOutcome {
    unsafe {
        save_current_cpu_syscall_fx();
    }

    let handler_opt = load_syscall_handler();
    let Some(handler) = handler_opt else {
        frame.user_rflags |= 1;
        return finalize_sysret_or_iret_fallback(frame, 78);
    };
    match handler(frame) {
        SyscallAction::ReturnToUser(val) => {
            frame.user_rflags &= !1u64;
            finalize_sysret_or_iret_fallback(frame, val)
        }
        SyscallAction::ReturnDualToUser(val, rdx_val) => {
            frame.user_rflags &= !1u64;
            frame.arg2_rdx = rdx_val;
            finalize_sysret_or_iret_fallback(frame, val)
        }
        SyscallAction::ReturnBsdError(errno) => {
            frame.user_rflags |= 1u64;
            finalize_sysret_or_iret_fallback(frame, errno as i64)
        }
        SyscallAction::SwitchToRing3Context(next) => {
            unsafe {
                write_sanitized_switch_iret_buf(&next);
            }
            RawSyscallOutcome {
                rax_val: 0,
                mode: 2,
            }
        }
        SyscallAction::ExitRing3Session(code) => RawSyscallOutcome {
            rax_val: code,
            mode: 1,
        },
    }
}

#[unsafe(naked)]
pub(in super::super) unsafe extern "C" fn syscall_entry_stub() {
    naked_asm!(
        "swapgs",
        "mov gs:[8], rsp",
        "mov rsp, gs:[0]",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push rbp",
        "push rbx",
        "push qword ptr gs:[8]",
        "push r11",
        "push rcx",
        "push r9",
        "push r8",
        "push r10",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rax",
        "mov ax, 0x10",
        "mov ds, ax",
        "mov es, ax",
        "mov rdi, rsp",
        "mov rbp, rsp",
        "and rsp, -16",
        "movabs r11, offset {bridge}",
        "call r11",
        "mov rsp, rbp",
        "cmp rdx, 1",
        "je 2f",
        "cmp rdx, 2",
        "je 3f",
        "add rsp, 8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop r10",
        "pop r8",
        "pop r9",
        "pop rcx",
        "pop r11",
        "pop r15",
        "mov gs:[8], r15",
        "pop rbx",
        "pop rbp",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "push rax",
        "mov ax, 0x23",
        "mov ds, ax",
        "mov es, ax",
        "pop rax",
        "mov rsp, gs:[8]",
        "swapgs",
        "sysretq",
        "2:",
        "mov r11, gs:[16]",
        "swapgs",
        "mov rsp, r11",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
        "3:",
        "mov ax, 0x23",
        "mov ds, ax",
        "mov es, ax",
        "mov rsp, gs:[24]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "swapgs",
        "iretq",
        bridge = sym rust_syscall_dispatch_bridge,
    );
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub(in super::super) struct PerCpuGsScratch {
    pub(in super::super) kernel_rsp: u64,
    pub(in super::super) user_rsp: u64,
    pub(in super::super) ring0_saved_rsp: u64,
    pub(in super::super) switch_buf_ptr: u64,
    pub(in super::super) switch_iret_buf: [u64; 20],
}

impl PerCpuGsScratch {
    pub(in super::super) const ZERO: Self = Self {
        kernel_rsp: 0,
        user_rsp: 0,
        ring0_saved_rsp: 0,
        switch_buf_ptr: 0,
        switch_iret_buf: [0; 20],
    };
}

pub(in super::super) static mut PER_CPU_GS_SCRATCH: [PerCpuGsScratch; MAX_SMP_CPUS] =
    [PerCpuGsScratch::ZERO; MAX_SMP_CPUS];
