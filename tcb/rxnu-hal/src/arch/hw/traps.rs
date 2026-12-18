//! `x86_64` IDT Exception/IRQ Common Trampoline & `SYSCALL`/`SYSRETQ` Entry Stub.

use super::*;

#[path = "traps_ext.rs"]
mod traps_ext;
pub(super) use traps_ext::*;

#[inline]
fn capture_ring3_ctx_from_trap_frame(frame: &TrapFrame) -> SavedRing3Context {
    let cur_gs = unsafe { rdmsr(0xC000_0102) };
    let mut cur_fx = FxsaveArea::new_default();
    let mut cur_ymm = AvxYmmHiArea::ZERO;
    unsafe {
        hw_xsave_simd(&mut cur_fx, &mut cur_ymm);
    }
    SavedRing3Context {
        rax: frame.rax,
        rbx: frame.rbx,
        rcx: frame.rcx,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        rbp: frame.rbp,
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.r11,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
        rip: frame.rip,
        cs: frame.cs,
        rflags: frame.rflags,
        rsp: frame.rsp,
        ss: frame.ss,
        cr3_phys: active_cr3(),
        user_gs_base: cur_gs,
        fxsave: cur_fx,
        ymm_hi: cur_ymm,
    }
}

#[inline]
fn apply_sanitized_ring3_ctx_to_trap_frame(frame: &mut TrapFrame, raw_next: &SavedRing3Context) {
    let next = raw_next.sanitized_for_ring3();
    switch_cr3(next.cr3_phys);
    unsafe {
        wrmsr(0xC000_0102, next.user_gs_base);
        hw_xrstor_simd(&next.fxsave, &next.ymm_hi);
    }
    frame.rax = next.rax;
    frame.rbx = next.rbx;
    frame.rcx = next.rcx;
    frame.rdx = next.rdx;
    frame.rsi = next.rsi;
    frame.rdi = next.rdi;
    frame.rbp = next.rbp;
    frame.r8 = next.r8;
    frame.r9 = next.r9;
    frame.r10 = next.r10;
    frame.r11 = next.r11;
    frame.r12 = next.r12;
    frame.r13 = next.r13;
    frame.r14 = next.r14;
    frame.r15 = next.r15;
    frame.rip = next.rip;
    frame.cs = next.cs;
    frame.rflags = next.rflags;
    frame.rsp = next.rsp;
    frame.ss = next.ss;
}

pub(super) extern "sysv64" fn dispatch_exception_or_irq(
    frame: &mut TrapFrame,
) -> IrqDispatchOutcome {
    let vec_u8 = frame.vector as u8;
    match vec_u8 {
        3 => {
            if (frame.cs & 3) == 3 {
                let uexc_opt = *USER_EXCEPTION_HANDLER.lock();
                if let Some(uexc) = uexc_opt {
                    let cur_ctx = capture_ring3_ctx_from_trap_frame(frame);
                    match uexc(vec_u8, frame.error_code, frame.rip, &cur_ctx) {
                        UserExceptionAction::SwitchTo(next) => {
                            apply_sanitized_ring3_ctx_to_trap_frame(frame, &next);
                            return IrqDispatchOutcome {
                                rax_val: 0,
                                exit_loop: 0,
                            };
                        }
                        UserExceptionAction::ExitSession(rc) => {
                            stop_lapic_timer();
                            restore_kernel_cr3();
                            return IrqDispatchOutcome {
                                rax_val: rc,
                                exit_loop: 1,
                            };
                        }
                        UserExceptionAction::Unhandled => {}
                    }
                }
            }
            kprintln!(
                "[rxnu-hal] Live IDT check: caught #BP (int3) at RIP=0x{:x}, resuming cleanly.",
                frame.rip
            );
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        IRQ_VECTOR_LAPIC_TIMER => {
            let _ticks = record_lapic_timer_tick();
            lapic_eoi();
            if (frame.cs & 3) == 3 {
                let hook_opt = *PREEMPT_TIMER_HANDLER.lock();
                if let Some(hook) = hook_opt {
                    let cur_ctx = capture_ring3_ctx_from_trap_frame(frame);
                    match hook(&cur_ctx) {
                        PreemptDecision::ContinueCurrent => {}
                        PreemptDecision::SwitchTo(next) => {
                            apply_sanitized_ring3_ctx_to_trap_frame(frame, &next);
                        }
                        PreemptDecision::FinishSchedulerLoop(rc) => {
                            stop_lapic_timer();
                            restore_kernel_cr3();
                            return IrqDispatchOutcome {
                                rax_val: rc,
                                exit_loop: 1,
                            };
                        }
                    }
                }
            }
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        v if v >= IRQ_VECTOR_PCIE_MSI_BASE && v < IRQ_VECTOR_PCIE_MSI_BASE + 16 => {
            handle_msi_interrupt(v);
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        IRQ_VECTOR_SMP_IPI => {
            handle_smp_ipi_on_ap();
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        IRQ_VECTOR_SMP_WORK_STEAL => {
            handle_smp_work_steal_ipi();
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        IRQ_VECTOR_TLB_SHOOTDOWN => {
            handle_tlb_shootdown_ipi();
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        IRQ_VECTOR_SMP_RING3_WAKE => {
            handle_smp_ring3_wake_ipi();
            IrqDispatchOutcome {
                rax_val: 0,
                exit_loop: 0,
            }
        }
        IRQ_VECTOR_LAPIC_SPURIOUS => IrqDispatchOutcome {
            rax_val: 0,
            exit_loop: 0,
        },
        14 => {
            let cr2: u64;
            unsafe {
                asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
            }
            let pf_hook = *PAGE_FAULT_HANDLER.lock();
            if let Some(handler) = pf_hook {
                if handler(cr2, frame.error_code, active_cr3()) {
                    return IrqDispatchOutcome {
                        rax_val: 0,
                        exit_loop: 0,
                    };
                }
            }
            // User-mode unresolved `#PF` (`CS & 3 == 3`) -> deliver `SIGSEGV` / terminate process instead of kernel panic!
            if (frame.cs & 3) == 3 {
                let uexc_opt = *USER_EXCEPTION_HANDLER.lock();
                if let Some(uexc) = uexc_opt {
                    let cur_ctx = capture_ring3_ctx_from_trap_frame(frame);
                    match uexc(14, frame.error_code, cr2, &cur_ctx) {
                        UserExceptionAction::SwitchTo(next) => {
                            apply_sanitized_ring3_ctx_to_trap_frame(frame, &next);
                            return IrqDispatchOutcome {
                                rax_val: 0,
                                exit_loop: 0,
                            };
                        }
                        UserExceptionAction::ExitSession(rc) => {
                            stop_lapic_timer();
                            restore_kernel_cr3();
                            return IrqDispatchOutcome {
                                rax_val: rc,
                                exit_loop: 1,
                            };
                        }
                        UserExceptionAction::Unhandled => {}
                    }
                }
            }
            kprintln!(
                "[rxnu-hal] FATAL #PF Page Fault CR2=0x{:x}, err=0x{:x}, RIP=0x{:x}, CS=0x{:x}, CR3=0x{:x}",
                cr2,
                frame.error_code,
                frame.rip,
                frame.cs,
                active_cr3()
            );
            halt_or_qemu_exit(QemuExitCode::Failed);
        }
        v => {
            // User-mode CPU faults (`#DE=0`, `#UD=6`, `#NM=7`, `#GP=13`, `#MF=16`, `#XM=19`) -> isolate to user process!
            if (frame.cs & 3) == 3 {
                let uexc_opt = *USER_EXCEPTION_HANDLER.lock();
                if let Some(uexc) = uexc_opt {
                    let cur_ctx = capture_ring3_ctx_from_trap_frame(frame);
                    match uexc(v, frame.error_code, frame.rip, &cur_ctx) {
                        UserExceptionAction::SwitchTo(next) => {
                            apply_sanitized_ring3_ctx_to_trap_frame(frame, &next);
                            return IrqDispatchOutcome {
                                rax_val: 0,
                                exit_loop: 0,
                            };
                        }
                        UserExceptionAction::ExitSession(rc) => {
                            stop_lapic_timer();
                            restore_kernel_cr3();
                            return IrqDispatchOutcome {
                                rax_val: rc,
                                exit_loop: 1,
                            };
                        }
                        UserExceptionAction::Unhandled => {}
                    }
                }
            }
            kprintln!(
                "[rxnu-hal] FATAL Exception Vector {} (err=0x{:x}) at RIP=0x{:x}, CS=0x{:x}, RSP=0x{:x}, RBP=0x{:x}",
                v,
                frame.error_code,
                frame.rip,
                frame.cs,
                frame.rsp,
                frame.rbp
            );
            kprintln!(
                "  GPRs: RAX=0x{:x} RBX=0x{:x} RCX=0x{:x} RDX=0x{:x} RDI=0x{:x} RSI=0x{:x} R12=0x{:x} R13=0x{:x} R14=0x{:x} R15=0x{:x}",
                frame.rax, frame.rbx, frame.rcx, frame.rdx, frame.rdi, frame.rsi, frame.r12, frame.r13, frame.r14, frame.r15
            );
            if (frame.cs & 3) == 3 {
                let mut bp = frame.rbp;
                for depth in 0..10 {
                    if !(0x1_0000_0000..0x7FFF_FFFF_F000).contains(&bp) || (bp & 7) != 0 {
                        break;
                    }
                    let next_bp = unsafe { *(bp as *const u64) };
                    let ret_rip = unsafe { *((bp + 8) as *const u64) };
                    kprintln!("  bt[{}]: rbp=0x{:x} -> ret_rip=0x{:x}", depth, bp, ret_rip);
                    if next_bp <= bp {
                        break;
                    }
                    bp = next_bp;
                }
            }
            halt_or_qemu_exit(QemuExitCode::Failed);
        }
    }
}

macro_rules! define_isr_no_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        pub(super) unsafe extern "C" fn $name() {
            naked_asm!(
                "push 0",
                concat!("push ", stringify!($vec)),
                "jmp {common}",
                common = sym isr_common_trampoline,
            );
        }
    };
}

macro_rules! define_isr_with_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        pub(super) unsafe extern "C" fn $name() {
            naked_asm!(
                concat!("push ", stringify!($vec)),
                "jmp {common}",
                common = sym isr_common_trampoline,
            );
        }
    };
}

/// Unified exception & IRQ trampoline handling BOTH Ring 0 (`CS & 3 == 0`) AND Ring 3 (`CS & 3 == 3`)
/// interrupts cleanly with conditional `swapgs` and full 15-GPR context switching!
#[unsafe(naked)]
pub(super) unsafe extern "C" fn isr_common_trampoline() {
    naked_asm!(
        "test byte ptr [rsp + 24], 3",
        "jz 1f",
        "swapgs",
        "1:",
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov ax, 0x10",
        "mov ds, ax",
        "mov es, ax",
        "mov rdi, rsp",
        "mov rbp, rsp",
        "and rsp, -16",
        "call {dispatch}",
        "mov rsp, rbp",
        "test rdx, rdx",
        "jnz 3f",
        "test byte ptr [rsp + 144], 3",
        "jz 2f",
        "mov dx, 0x23",
        "mov ds, dx",
        "mov es, dx",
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
        "add rsp, 16",
        "iretq",
        "2:",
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
        "add rsp, 16",
        "iretq",
        "3:",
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
        dispatch = sym dispatch_exception_or_irq,
    );
}

define_isr_no_err!(isr_divide_error, 0);
define_isr_no_err!(isr_breakpoint, 3);
define_isr_no_err!(isr_invalid_opcode, 6);
define_isr_no_err!(isr_device_not_available, 7);
define_isr_with_err!(isr_double_fault, 8);
define_isr_with_err!(isr_general_protection, 13);
define_isr_with_err!(isr_page_fault, 14);
define_isr_no_err!(isr_x87_fpu_error, 16);
define_isr_no_err!(isr_simd_fp_exception, 19);
define_isr_no_err!(isr_lapic_timer, 32);
define_isr_no_err!(isr_pcie_msi_30, 48);
define_isr_no_err!(isr_pcie_msi_31, 49);
define_isr_no_err!(isr_pcie_msi_32, 50);
define_isr_no_err!(isr_pcie_msi_33, 51);
define_isr_no_err!(isr_pcie_msi_34, 52);
define_isr_no_err!(isr_pcie_msi_35, 53);
define_isr_no_err!(isr_pcie_msi_36, 54);
define_isr_no_err!(isr_smp_ipi_41, 65);
define_isr_no_err!(isr_smp_work_42, 66);
define_isr_no_err!(isr_tlb_shootdown_43, 67);
define_isr_no_err!(isr_smp_ring3_wake_44, 68);
define_isr_no_err!(isr_lapic_spurious, 255);
