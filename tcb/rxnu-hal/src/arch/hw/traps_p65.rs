use super::*;

#[inline]
fn capture_ring3_ctx_from_trap_frame(frame: &TrapFrame) -> SavedRing3Context {
    let cur_gs = unsafe { get_swapped_user_gs_base() };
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
        set_swapped_user_gs_base(next.user_gs_base);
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

pub(crate) extern "sysv64" fn dispatch_exception_or_irq(
    frame: &mut TrapFrame,
) -> IrqDispatchOutcome {
    let vec_u8 = frame.vector as u8;
    match vec_u8 {
        3 => {
            if (frame.cs & 3) == 3 {
                let uexc_opt = load_user_exception_handler();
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
                let hook_opt = load_preempt_timer_handler();
                if let Some(hook) = hook_opt {
                    let cur_ctx = capture_ring3_ctx_from_trap_frame(frame);
                    match hook(&cur_ctx) {
                        PreemptDecision::ContinueCurrent => {}
                        PreemptDecision::SwitchTo(next) => {
                            apply_sanitized_ring3_ctx_to_trap_frame(frame, &next);
                        }
                        PreemptDecision::FinishSchedulerLoop(rc) => {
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
            let pf_hook = load_page_fault_handler();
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
                let uexc_opt = load_user_exception_handler();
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
                let uexc_opt = load_user_exception_handler();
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
                let cr3 = active_cr3();
                let dm_limit = crate::mm::direct_map_limit();
                let read_user_u64 = |va: u64| -> Option<u64> {
                    let pa = unsafe { crate::mm::raw_translate_in_pml4(cr3, va)? };
                    if pa.checked_add(8)? > dm_limit {
                        return None;
                    }
                    let ptr = crate::mm::phys_to_virt_ptr(pa) as *const u64;
                    Some(unsafe { core::ptr::read_unaligned(ptr) })
                };
                let mut bp = frame.rbp;
                for depth in 0..10 {
                    if !(0x1_0000_0000..0x7FFF_FFFF_F000).contains(&bp) || (bp & 7) != 0 {
                        break;
                    }
                    let Some(next_bp) = read_user_u64(bp) else { break };
                    let Some(ret_rip) = read_user_u64(bp + 8) else { break };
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
