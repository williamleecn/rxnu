#![forbid(unsafe_code)]

//! Authentic Darwin `x86_64` alternate-stack signal frame builder (`ucontext64_t` +
//! `__darwin_mcontext64` + `siginfo_t` + AVX `YMM_Hi128`) and `#184 sigreturn` restorer.

use super::*;
use rxnu_hal::arch::{FxsaveArea, USER_CANONICAL_LIMIT};

impl MacOsCliGoPyParitySubsystem {
    /// Builds an authentic Darwin `x86_64` Ring-3 signal frame (`__darwin_mcontext64` `712B` +
    /// `ucontext64_t` `56B` + `siginfo_t` `104B`), switching `%rsp` to `ss_sp + ss_size` whenever
    /// `(sa_flags & SA_ONSTACK) != 0` and the thread has an active `sigaltstack` not already in use.
    #[allow(clippy::too_many_arguments)]
    pub fn build_signal_delivery_frame(
        &self,
        pid: u32,
        tid: u64,
        signo: u32,
        sa_flags: i32,
        sa_mask: u32,
        prev_blocked_mask: u32,
        handler_rip: u64,
        tramp_rip: u64,
        trapno: u16,
        err_code: u32,
        fault_addr: u64,
        si_code: i32,
        interrupted_ctx: &SavedRing3Context,
    ) -> BsdResult<BuiltDarwinSignalFrame> {
        if signo == 0 || signo > DARWIN_NSIG_MAX || handler_rip <= 1 {
            return Err(Errno::Einval);
        }

        let alt = self.get_thread_sigaltstack(pid, tid);
        let already_on_alt = alt.contains_rsp(interrupted_ctx.rsp);
        let alt_enabled = (alt.ss_flags & SS_DISABLE) == 0 && alt.ss_size >= DARWIN_MINSIGSTKSZ;
        let switch_to_alt = (sa_flags & SA_ONSTACK) != 0 && alt_enabled && !already_on_alt;
        let uc_onstack = i32::from(switch_to_alt || already_on_alt);

        let stack_cursor = if switch_to_alt {
            alt.ss_sp.checked_add(alt.ss_size).ok_or(Errno::Efault)?
        } else {
            interrupted_ctx.rsp.checked_sub(X86_64_RED_ZONE_BYTES).ok_or(Errno::Efault)?
        };

        let mcontext_va =
            stack_cursor.checked_sub(DarwinMContext64::SIZE as u64).ok_or(Errno::Efault)? & !0xFu64;
        let ucontext_va =
            mcontext_va.checked_sub(DarwinUContext64::SIZE as u64).ok_or(Errno::Efault)? & !0xFu64;
        let siginfo_va =
            ucontext_va.checked_sub(DarwinSiginfo64::SIZE as u64).ok_or(Errno::Efault)? & !0xFu64;
        let return_slot_va = siginfo_va.checked_sub(8).ok_or(Errno::Efault)?;

        if switch_to_alt && return_slot_va < alt.ss_sp {
            return Err(Errno::Enomem);
        }

        let mctx = DarwinMContext64 {
            es: DarwinX86ExceptionState64 { trapno, cpu: 0, err: err_code, faultvaddr: fault_addr },
            ss: DarwinX86ThreadState64 {
                rax: interrupted_ctx.rax,
                rbx: interrupted_ctx.rbx,
                rcx: interrupted_ctx.rcx,
                rdx: interrupted_ctx.rdx,
                rdi: interrupted_ctx.rdi,
                rsi: interrupted_ctx.rsi,
                rbp: interrupted_ctx.rbp,
                rsp: interrupted_ctx.rsp,
                r8: interrupted_ctx.r8,
                r9: interrupted_ctx.r9,
                r10: interrupted_ctx.r10,
                r11: interrupted_ctx.r11,
                r12: interrupted_ctx.r12,
                r13: interrupted_ctx.r13,
                r14: interrupted_ctx.r14,
                r15: interrupted_ctx.r15,
                rip: interrupted_ctx.rip,
                rflags: interrupted_ctx.rflags,
                cs: interrupted_ctx.cs,
                fs: 0,
                gs: interrupted_ctx.user_gs_base,
            },
            fpu_reserved: [0u8; 8],
            fxsave64: interrupted_ctx.fxsave.0,
            fpu_reserved1: [0u8; 8],
        };

        let mut uc_stack = alt;
        if uc_onstack != 0 {
            uc_stack.ss_flags = (uc_stack.ss_flags & !SS_DISABLE) | SS_ONSTACK;
        }
        let uctx = DarwinUContext64 {
            uc_onstack,
            uc_sigmask: prev_blocked_mask,
            uc_stack,
            uc_link: 0,
            uc_mcsize: DarwinMContext64::SIZE as u64,
            uc_mcontext: mcontext_va,
        };
        let sinfo = DarwinSiginfo64 {
            si_signo: signo as i32,
            si_code,
            si_pid: pid as i32,
            si_addr: fault_addr,
            ..DarwinSiginfo64::default()
        };

        let auto_self_bit = if (sa_flags & SA_NODEFER) != 0 { 0 } else { sig_bit(signo) };
        let next_blocked_mask =
            (prev_blocked_mask | sa_mask | auto_self_bit) & !UNBLOCKABLE_SIG_MASK;
        let infostyle = if (sa_flags & SA_64REGSET) != 0 { UC_FLAVOR_64 } else { UC_TRAD };

        let entry_ctx = if tramp_rip != 0 {
            let mut ctx = SavedRing3Context::new_entry(
                tramp_rip,
                return_slot_va,
                handler_rip,
                interrupted_ctx.cr3_phys,
            );
            ctx.rsi = infostyle as u64;
            ctx.rdx = signo as u64;
            ctx.rcx = siginfo_va;
            ctx.r8 = ucontext_va;
            ctx.user_gs_base = interrupted_ctx.user_gs_base;
            ctx
        } else {
            let mut ctx = SavedRing3Context::new_entry(
                handler_rip,
                return_slot_va,
                signo as u64,
                interrupted_ctx.cr3_phys,
            );
            ctx.rsi = siginfo_va;
            ctx.rdx = ucontext_va;
            ctx.user_gs_base = interrupted_ctx.user_gs_base;
            ctx
        };

        {
            if switch_to_alt {
                self.altstack_deliveries.fetch_add(1, Ordering::Relaxed);
            }
            let key = (interrupted_ctx.cr3_phys, mcontext_va);
            let mut map = self.ymm_shards[ymm_shard(key.0, key.1)].0.write();
            let mut evicted = false;
            if map.len() >= YMM_HI_PER_SHARD_CAP && !map.contains_key(&key) {
                if let Some(&evict_k) = map.keys().next() {
                    map.remove(&evict_k);
                    evicted = true;
                }
            }
            let prev = map.insert(key, (pid, interrupted_ctx.ymm_hi));
            if prev.is_none() && !evicted {
                self.active_saved_ymm.fetch_add(1, Ordering::AcqRel);
            }
        }

        Ok(BuiltDarwinSignalFrame {
            switched_to_altstack: switch_to_alt,
            infostyle,
            mcontext_va,
            ucontext_va,
            siginfo_va,
            return_slot_va,
            mcontext_bytes: mctx.encode(),
            ucontext_bytes: uctx.encode(),
            siginfo_bytes: sinfo.encode(),
            next_blocked_mask,
            entry_ctx,
        })
    }

    /// Restores `SavedRing3Context` and `prev_blocked_mask` from user-space `DarwinUContext64` +
    /// `DarwinMContext64` during `#184 sigreturn(uctx, infostyle)`, honoring user-mutated `%rip` /
    /// `%rsp` (e.g. Go `doSigPreempt` injecting a call to `runtime.asyncPreempt`) while restoring
    /// the interrupted frame's upper 128-bit `YMM0_H..YMM15_H` AVX registers.
    pub fn restore_from_sigreturn(
        &self,
        ucontext_raw: &[u8],
        mcontext_raw: &[u8],
        cr3_phys: u64,
        user_gs_base: u64,
        infostyle: u32,
    ) -> BsdResult<(SavedRing3Context, u32)> {
        let flavor = infostyle & !(UC_SET_ALT_STACK | UC_RESET_ALT_STACK);
        if flavor != UC_TRAD && flavor != UC_FLAVOR_64 {
            return Err(Errno::Einval);
        }
        let uctx = DarwinUContext64::decode(ucontext_raw).ok_or(Errno::Efault)?;
        if (uctx.uc_mcsize as usize) < DarwinMContext64::SIZE || uctx.uc_mcontext == 0 {
            return Err(Errno::Einval);
        }
        let mctx = DarwinMContext64::decode(mcontext_raw).ok_or(Errno::Efault)?;
        let fxsave = FxsaveArea::from_untrusted_bytes(&mctx.fxsave64);

        let ymm_hi = if self.active_saved_ymm.load(Ordering::Acquire) == 0 {
            AvxYmmHiArea::ZERO
        } else {
            let key = (cr3_phys, uctx.uc_mcontext);
            match self.ymm_shards[ymm_shard(key.0, key.1)].0.write().remove(&key) {
                Some((_, y)) => {
                    self.active_saved_ymm.fetch_sub(1, Ordering::AcqRel);
                    y
                }
                None => AvxYmmHiArea::ZERO,
            }
        };

        let eff_user_gs_base = if user_gs_base == 0 && mctx.ss.gs < USER_CANONICAL_LIMIT {
            mctx.ss.gs
        } else {
            user_gs_base
        };

        let restored = SavedRing3Context {
            rax: mctx.ss.rax,
            rbx: mctx.ss.rbx,
            rcx: mctx.ss.rcx,
            rdx: mctx.ss.rdx,
            rsi: mctx.ss.rsi,
            rdi: mctx.ss.rdi,
            rbp: mctx.ss.rbp,
            r8: mctx.ss.r8,
            r9: mctx.ss.r9,
            r10: mctx.ss.r10,
            r11: mctx.ss.r11,
            r12: mctx.ss.r12,
            r13: mctx.ss.r13,
            r14: mctx.ss.r14,
            r15: mctx.ss.r15,
            rip: mctx.ss.rip,
            cs: USER64_CS_SELECTOR,
            rflags: sanitize_ring3_rflags(mctx.ss.rflags),
            rsp: mctx.ss.rsp,
            ss: USER64_SS_SELECTOR,
            cr3_phys,
            user_gs_base: eff_user_gs_base,
            fxsave,
            ymm_hi,
        }
        .sanitized_for_ring3();

        let restored_mask = uctx.uc_sigmask & !UNBLOCKABLE_SIG_MASK;
        self.sigreturns_restored.fetch_add(1, Ordering::Relaxed);
        Ok((restored, restored_mask))
    }
}
