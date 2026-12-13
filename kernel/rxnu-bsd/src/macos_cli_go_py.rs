#![forbid(unsafe_code)]

//! Wave 1 Track A4 — Darwin 24.2 `x86_64` Runtime Parity Engine for Unmodified Native macOS
//! `go` (`go1.23.x darwin/amd64`) and `python3` (`cpython-3.12 x86_64-apple-darwin`):
//! 1. Per-thread `#53 sigaltstack` (`gsignal` `>= 32 KiB` stack registry, `SS_ONSTACK` / `SS_DISABLE`)
//!    + authentic Darwin `x86_64` `ucontext64_t` (`56B`) / `__darwin_mcontext64` (`712B`) /
//!    `siginfo_t` (`104B`) alternate-stack signal frame builder & `#184 sigreturn` (`UC_TRAD = 1`,
//!    `UC_FLAVOR = 30`) restorer for Go `SIGURG` (`16`) async preemption (`doSigPreempt`) & `sigpanic`
//! 2. Thread-targeted `#328 __pthread_kill(thread_port, sig)` (`1..=32`) per-`(pid, tid)` signal queue
//! 3. `#366 bsdthread_register` 7-argument feature negotiator (`0x4000_00DF`, `_pthread_registration_data`
//!    `tsd_offset` / `mach_thread_self_offset` / `stack_addr_hint`) & `#360 bsdthread_create`
//!    dual-mode (`PTHREAD_START_CUSTOM` + kernel-allocated `[guard][stack][pthread_t]`) planner
//!    initializing `*(pthread + tsd_offset) = pthread` (`%gs:0x00` self pointer)
//! 4. XNU `filt_user` (`EVFILT_USER = -10`) `NOTE_TRIGGER` + `NOTE_FF*` + `EV_CLEAR` state machine
//!    for Go `netpollBreak` (`runtime/netpoll_kqueue.go`) and per-FD `F_SETNOSIGPIPE`/`F_GETNOSIGPIPE`.

pub use crate::macos_cli_go_py_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rxnu_hal::arch::{FxsaveArea, SavedRing3Context};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::signal::{sig_bit, UNBLOCKABLE_SIG_MASK};

/// Global static Darwin `x86_64` Go & CPython runtime parity engine.
pub static GLOBAL_MACOS_CLI_GO_PY_PARITY: MacOsCliGoPyParitySubsystem =
    MacOsCliGoPyParitySubsystem::new();

/// Negotiated per-process `#366 bsdthread_register` configuration & `libpthread` structure offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedPthreadConfig {
    pub threadstart: u64,
    pub wqthread: u64,
    pub pthsize: u32,
    pub tsd_offset: u32,
    pub mach_thread_self_offset: u32,
    pub dispatchqueue_offset: u32,
    pub stack_addr_hint: u64,
    pub feature_bits: u32,
    pub init_data_writeback: Option<[u8; PTHREAD_INIT_DATA_MIN_WIRE_LEN]>,
}

/// Planned Ring-3 memory writes, optional VMA carving, and `_pthread_start` entry registers for `#360 bsdthread_create`.
#[derive(Debug, Clone, Copy)]
pub struct PlannedBsdThreadStart {
    /// `Some((guard_page_va, writable_stack_base_va, writable_bytes))` when kernel allocates stack
    /// (`PTHREAD_START_CUSTOM` unset); `None` when caller provided custom stack + `pthread_t`.
    pub kernel_stack_vma: Option<(u64, u64, u64)>,
    pub pthread_va: u64,
    pub stack_top_va: u64,
    pub stack_size_bytes: u64,
    pub tsd_self_slot_va: u64,
    pub mach_port_slot_va: u64,
    pub kport_name: u32,
    pub entry_ctx: SavedRing3Context,
    pub syscall_return_va: u64,
}

/// Complete Ring-3 signal frame bytes, user VAs, updated blocked mask, and `_sigtramp` entry context.
#[derive(Debug, Clone)]
pub struct BuiltDarwinSignalFrame {
    pub switched_to_altstack: bool,
    pub infostyle: u32,
    pub mcontext_va: u64,
    pub ucontext_va: u64,
    pub siginfo_va: u64,
    pub return_slot_va: u64,
    pub mcontext_bytes: [u8; DARWIN_MCONTEXT64_WIRE_LEN],
    pub ucontext_bytes: [u8; DARWIN_UCONTEXT64_WIRE_LEN],
    pub siginfo_bytes: [u8; DARWIN_SIGINFO64_WIRE_LEN],
    pub next_blocked_mask: u32,
    pub entry_ctx: SavedRing3Context,
}

/// Delivered `EVFILT_USER` (`-10`) event emitted by `evfilt_user_poll_ready` or `EV_RECEIPT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvfiltUserEvent {
    pub ident: u64,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: i64,
    pub udata: u64,
}

#[derive(Debug, Clone, Copy)]
struct ProcessPthreadLayout {
    cfg: NegotiatedPthreadConfig,
    next_stack_cursor: u64,
}

#[derive(Debug, Clone, Copy)]
struct EvfiltUserKnote {
    ident: u64,
    flags: u16,
    stored_fflags: u32,
    udata: u64,
    enabled: bool,
    triggered: bool,
}

struct MacOsCliGoPyState {
    altstacks: BTreeMap<(u32, u64), DarwinStackT>,
    thread_pending_sigs: BTreeMap<(u32, u64), u32>,
    pthread_layouts: BTreeMap<u32, ProcessPthreadLayout>,
    evfilt_user_knotes: BTreeMap<(u32, u64, u64), EvfiltUserKnote>,
    fd_nosigpipe: BTreeMap<(u32, i32), bool>,
    altstack_deliveries: u64,
    sigreturns_restored: u64,
    pthread_registrations: u64,
    evfilt_user_triggers: u64,
}

impl MacOsCliGoPyState {
    const fn new() -> Self {
        Self {
            altstacks: BTreeMap::new(),
            thread_pending_sigs: BTreeMap::new(),
            pthread_layouts: BTreeMap::new(),
            evfilt_user_knotes: BTreeMap::new(),
            fd_nosigpipe: BTreeMap::new(),
            altstack_deliveries: 0,
            sigreturns_restored: 0,
            pthread_registrations: 0,
            evfilt_user_triggers: 0,
        }
    }
}

/// Kernel parity engine closing Darwin `x86_64` `sigaltstack`/`ucontext64_t`, `bsdthread_register` /
/// `bsdthread_create`, thread-targeted `__pthread_kill`, and `EVFILT_USER` `NOTE_TRIGGER` gaps for
/// unmodified macOS `go1.23.x` and `cpython-3.12`.
pub struct MacOsCliGoPyParitySubsystem {
    state: IrqRwLock<MacOsCliGoPyState>,
}

impl Default for MacOsCliGoPyParitySubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MacOsCliGoPyParitySubsystem {
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MacOsCliGoPyState::new()),
        }
    }

    // ── 1. `#53 sigaltstack`, `#328 __pthread_kill`, `ucontext64_t` & `#184 sigreturn` ──

    /// Evaluates `#53 sigaltstack(nss, oss)` for `(pid, tid)` at interrupted user `%rsp` `current_rsp`.
    pub fn sys_sigaltstack(
        &self,
        pid: u32,
        tid: u64,
        current_rsp: u64,
        new_ss: Option<DarwinStackT>,
    ) -> BsdResult<DarwinStackT> {
        if pid == 0 {
            return Err(Errno::Einval);
        }
        let mut st = self.state.write();
        let prev_raw = st
            .altstacks
            .get(&(pid, tid))
            .copied()
            .unwrap_or_else(DarwinStackT::disabled);
        let on_alt = prev_raw.contains_rsp(current_rsp);
        let mut reported_prev = prev_raw;
        if on_alt {
            reported_prev.ss_flags = (reported_prev.ss_flags & !SS_DISABLE) | SS_ONSTACK;
        }

        if let Some(nss) = new_ss {
            if on_alt {
                return Err(Errno::Eperm);
            }
            if (nss.ss_flags & !SS_DISABLE) != 0 {
                return Err(Errno::Einval);
            }
            if (nss.ss_flags & SS_DISABLE) != 0 {
                st.altstacks.insert((pid, tid), DarwinStackT::disabled());
            } else {
                if nss.ss_sp == 0 || nss.ss_sp.checked_add(nss.ss_size).is_none() {
                    return Err(Errno::Einval);
                }
                if nss.ss_size < DARWIN_MINSIGSTKSZ {
                    return Err(Errno::Enomem);
                }
                st.altstacks
                    .insert((pid, tid), DarwinStackT::new(nss.ss_sp, nss.ss_size, 0));
            }
        }
        Ok(reported_prev)
    }

    /// Queries `(pid, tid)`'s currently registered `DarwinStackT` (`SS_DISABLE` if none registered).
    pub fn get_thread_sigaltstack(&self, pid: u32, tid: u64) -> DarwinStackT {
        self.state
            .read()
            .altstacks
            .get(&(pid, tid))
            .copied()
            .unwrap_or_else(DarwinStackT::disabled)
    }

    /// Queues a thread-targeted signal (`#328 __pthread_kill(thread_port, sig)`, e.g. Go `SIGURG = 16`).
    pub fn queue_pthread_kill(&self, pid: u32, target_tid: u64, sig: u32) -> BsdResult<()> {
        if pid == 0 || target_tid == 0 || sig > DARWIN_NSIG_MAX {
            return Err(Errno::Einval);
        }
        if sig != 0 {
            let mut st = self.state.write();
            *st.thread_pending_sigs.entry((pid, target_tid)).or_insert(0) |= sig_bit(sig);
        }
        Ok(())
    }

    /// Checks whether `(pid, tid)` has any unmasked thread-targeted signal queued via `queue_pthread_kill`.
    pub fn has_thread_pending_signal(&self, pid: u32, tid: u64, blocked_mask: u32) -> bool {
        let st = self.state.read();
        let Some(&pending) = st.thread_pending_sigs.get(&(pid, tid)) else {
            return false;
        };
        (pending & !(blocked_mask & !UNBLOCKABLE_SIG_MASK)) != 0
    }

    /// Pops the lowest-numbered unmasked thread-targeted signal queued via `queue_pthread_kill`.
    pub fn take_thread_pending_signal(
        &self,
        pid: u32,
        tid: u64,
        blocked_mask: u32,
    ) -> Option<u32> {
        let mut st = self.state.write();
        let pending = st.thread_pending_sigs.get_mut(&(pid, tid))?;
        let deliverable = *pending & !(blocked_mask & !UNBLOCKABLE_SIG_MASK);
        if deliverable == 0 {
            return None;
        }
        let sig = deliverable.trailing_zeros() + 1;
        *pending &= !sig_bit(sig);
        Some(sig)
    }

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

        if switch_to_alt {
            let mut st = self.state.write();
            st.altstack_deliveries = st.altstack_deliveries.saturating_add(1);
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
    /// `%rsp` (e.g. Go `doSigPreempt` injecting a call to `runtime.asyncPreempt`).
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
            user_gs_base,
            fxsave,
        }
        .sanitized_for_ring3();

        let restored_mask = uctx.uc_sigmask & !UNBLOCKABLE_SIG_MASK;
        let mut st = self.state.write();
        st.sigreturns_restored = st.sigreturns_restored.saturating_add(1);
        Ok((restored, restored_mask))
    }

    // ── 2. `#366 bsdthread_register` & `#360 bsdthread_create` (`%gs:0x00`) ──

    /// Negotiates `#366 bsdthread_register` across all 7 ABI parameters + `_pthread_registration_data`.
    #[allow(clippy::too_many_arguments)]
    pub fn negotiate_bsdthread_register(
        &self,
        pid: u32,
        threadstart: u64,
        wqthread: u64,
        pthsize: u32,
        init_data_ptr: u64,
        init_data_size: usize,
        dispatchqueue_offset: u32,
        stack_arg7_offset: u64,
        init_data_in: Option<&[u8]>,
    ) -> BsdResult<NegotiatedPthreadConfig> {
        if pid == 0 || threadstart == 0 {
            return Err(Errno::Einval);
        }

        let eff_pthsize = if pthsize == 0 { DEFAULT_PTHREAD_STRUCT_SIZE_X86_64 } else { pthsize };
        let mut tsd_offset = if init_data_ptr == 0 && stack_arg7_offset != 0 {
            stack_arg7_offset as u32
        } else {
            DEFAULT_PTHREAD_TSD_OFFSET_X86_64
        };
        let mut mach_self_offset = tsd_offset.saturating_add(0x18);
        let mut eff_dq_offset = dispatchqueue_offset;
        let mut writeback = None;

        if init_data_ptr != 0 && init_data_size >= PTHREAD_INIT_DATA_MIN_WIRE_LEN {
            if let Some(mut parsed) = init_data_in.and_then(PthreadRegistrationDataWire::decode) {
                if parsed.tsd_offset != 0 && parsed.tsd_offset < eff_pthsize {
                    tsd_offset = parsed.tsd_offset;
                }
                let cand_mach_off = if parsed.mach_thread_self_offset != 0 && parsed.mach_thread_self_offset < tsd_offset {
                    tsd_offset.saturating_add(parsed.mach_thread_self_offset)
                } else if parsed.mach_thread_self_offset >= tsd_offset && parsed.mach_thread_self_offset < eff_pthsize {
                    parsed.mach_thread_self_offset
                } else {
                    tsd_offset.saturating_add(0x18)
                };
                mach_self_offset = if cand_mach_off < eff_pthsize && cand_mach_off == tsd_offset.saturating_add(0x18) {
                    cand_mach_off
                } else {
                    tsd_offset.saturating_add(0x18)
                };
                if eff_dq_offset == 0 && parsed.dispatch_queue_offset != 0 {
                    eff_dq_offset = parsed.dispatch_queue_offset as u32;
                }
                parsed.return_zero = 0;
                parsed.stack_addr_hint = DEFAULT_PTHREAD_STACK_ADDR_HINT_X86_64;
                writeback = Some(parsed.encode());
            }
        }

        let cfg = NegotiatedPthreadConfig {
            threadstart,
            wqthread,
            pthsize: eff_pthsize,
            tsd_offset,
            mach_thread_self_offset: mach_self_offset,
            dispatchqueue_offset: eff_dq_offset,
            stack_addr_hint: DEFAULT_PTHREAD_STACK_ADDR_HINT_X86_64,
            feature_bits: DARWIN24_PTHREAD_FEATURES_DEFAULT,
            init_data_writeback: writeback,
        };

        let mut st = self.state.write();
        st.pthread_layouts.insert(
            pid,
            ProcessPthreadLayout {
                cfg,
                next_stack_cursor: DEFAULT_PTHREAD_STACK_ADDR_HINT_X86_64.saturating_add(0x0400_0000),
            },
        );
        st.pthread_registrations = st.pthread_registrations.saturating_add(1);
        Ok(cfg)
    }

    /// Plans `#360 bsdthread_create(func, func_arg, stack, pthread, flags)` for both
    /// `PTHREAD_START_CUSTOM` (`stack` = stack top, `pthread` = pre-allocated `pthread_t`) and
    /// default kernel-allocated `[4 KiB guard][stack][pthread_t]` (`pthread_create(&th, NULL, ...)`),
    /// ensuring `*(pthread + tsd_offset) = pthread` (`%gs:0x00` self pointer) for Go `mstart_stub` & CPython.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_bsdthread_create(
        &self,
        pid: u32,
        func_rip: u64,
        func_arg: u64,
        stack_arg: u64,
        pthread_arg: u64,
        flags: u32,
        kport_name: u32,
        cr3_phys: u64,
    ) -> BsdResult<PlannedBsdThreadStart> {
        if pid == 0 || func_rip == 0 || kport_name == 0 {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let layout = st.pthread_layouts.get_mut(&pid).ok_or(Errno::Einval)?;
        let cfg = layout.cfg;

        let (kernel_vma, pthread_va, stack_top, stack_size_out) =
            if (flags & PTHREAD_START_CUSTOM) != 0 {
                if pthread_arg == 0 || stack_arg == 0 {
                    return Err(Errno::Einval);
                }
                (None, pthread_arg, stack_arg & !0xFu64, 0u64)
            } else {
                let raw_stk = if stack_arg == 0 {
                    DEFAULT_PTHREAD_STACK_SIZE_X86_64
                } else {
                    stack_arg
                };
                let stk_bytes = (raw_stk.saturating_add(0xFFF)) & !0xFFFu64;
                let pth_bytes = ((cfg.pthsize as u64).saturating_add(0xFFF)) & !0xFFFu64;
                let guard_va = layout.next_stack_cursor;
                let usable_base = guard_va.checked_add(PTHREAD_GUARD_PAGE_BYTES).ok_or(Errno::Enomem)?;
                let stack_top_va = usable_base.checked_add(stk_bytes).ok_or(Errno::Enomem)?;
                let region_end = stack_top_va.checked_add(pth_bytes).ok_or(Errno::Enomem)?;
                layout.next_stack_cursor = region_end.saturating_add(PTHREAD_GUARD_PAGE_BYTES);
                (Some((guard_va, usable_base, stk_bytes + pth_bytes)), stack_top_va, stack_top_va, stk_bytes)
            };

        let tsd_base_va = pthread_va.checked_add(cfg.tsd_offset as u64).ok_or(Errno::Efault)?;
        let mach_slot_va =
            pthread_va.checked_add(cfg.mach_thread_self_offset as u64).ok_or(Errno::Efault)?;

        let mut entry_ctx =
            SavedRing3Context::new_entry(cfg.threadstart, stack_top, pthread_va, cr3_phys);
        entry_ctx.rsi = kport_name as u64;
        entry_ctx.rdx = func_rip;
        entry_ctx.rcx = func_arg;
        entry_ctx.r8 = stack_size_out;
        entry_ctx.r9 = (flags | PTHREAD_START_TSD_BASE_SET) as u64;
        entry_ctx.user_gs_base = tsd_base_va;

        Ok(PlannedBsdThreadStart {
            kernel_stack_vma: kernel_vma,
            pthread_va,
            stack_top_va: stack_top,
            stack_size_bytes: stack_size_out,
            tsd_self_slot_va: tsd_base_va,
            mach_port_slot_va: mach_slot_va,
            kport_name,
            entry_ctx,
            syscall_return_va: pthread_va,
        })
    }

    // ── 3. `EVFILT_USER` (`-10`) `NOTE_TRIGGER` / `NOTE_FF*` State Machine ───

    /// Processes an `EVFILT_USER` (`-10`) `kevent`/`kevent64`/`kevent_qos` changelist entry.
    pub fn evfilt_user_kevent(
        &self,
        pid: u32,
        kq_id: u64,
        ident: u64,
        flags: u16,
        fflags: u32,
        udata: u64,
    ) -> BsdResult<Option<EvfiltUserEvent>> {
        if pid == 0 {
            return Err(Errno::Einval);
        }
        let key = (pid, kq_id, ident);
        let mut st = self.state.write();

        if (flags & EV_DELETE_DARWIN) != 0 {
            st.evfilt_user_knotes.remove(&key).ok_or(Errno::Enoent)?;
        } else if (flags & EV_ADD_DARWIN) != 0 {
            let kn = st.evfilt_user_knotes.entry(key).or_insert(EvfiltUserKnote {
                ident,
                flags: flags & !EV_RECEIPT_DARWIN,
                stored_fflags: 0,
                udata,
                enabled: (flags & EV_DISABLE_DARWIN) == 0,
                triggered: false,
            });
            kn.flags = (kn.flags & (EV_CLEAR_DARWIN | EV_ONESHOT_DARWIN | EV_DISPATCH_DARWIN))
                | (flags & (EV_CLEAR_DARWIN | EV_ONESHOT_DARWIN | EV_DISPATCH_DARWIN));
            kn.udata = udata;
            kn.stored_fflags = apply_evfilt_user_fflags(kn.stored_fflags, fflags);
            if (flags & EV_DISABLE_DARWIN) != 0 {
                kn.enabled = false;
            } else {
                kn.enabled = true;
            }
            if (fflags & NOTE_TRIGGER) != 0 {
                kn.triggered = true;
                st.evfilt_user_triggers = st.evfilt_user_triggers.saturating_add(1);
            }
        } else {
            let kn = st.evfilt_user_knotes.get_mut(&key).ok_or(Errno::Enoent)?;
            kn.stored_fflags = apply_evfilt_user_fflags(kn.stored_fflags, fflags);
            if udata != 0 {
                kn.udata = udata;
            }
            if (flags & EV_DISABLE_DARWIN) != 0 {
                kn.enabled = false;
            } else if (flags & EV_ENABLE_DARWIN) != 0 {
                kn.enabled = true;
            }
            if (fflags & NOTE_TRIGGER) != 0 {
                kn.triggered = true;
                st.evfilt_user_triggers = st.evfilt_user_triggers.saturating_add(1);
            }
        }

        if (flags & EV_RECEIPT_DARWIN) != 0 {
            Ok(Some(EvfiltUserEvent {
                ident,
                filter: EVFILT_USER_DARWIN,
                flags: EV_ERROR_DARWIN,
                fflags: 0,
                data: 0,
                udata,
            }))
        } else {
            Ok(None)
        }
    }

    /// Polls & dequeues up to `max_events` triggered, enabled `EVFILT_USER` knotes on `(pid, kq_id)`,
    /// honoring `EV_CLEAR` (used by Go `netpollinit`), `EV_DISPATCH`, and `EV_ONESHOT`.
    pub fn evfilt_user_poll_ready(
        &self,
        pid: u32,
        kq_id: u64,
        max_events: usize,
    ) -> Vec<EvfiltUserEvent> {
        if max_events == 0 {
            return Vec::new();
        }
        let mut st = self.state.write();
        let mut out = Vec::new();
        let mut to_remove = Vec::new();

        for (&key, kn) in st
            .evfilt_user_knotes
            .range_mut((pid, kq_id, 0)..=(pid, kq_id, u64::MAX))
        {
            if out.len() >= max_events {
                break;
            }
            if !kn.enabled || !kn.triggered {
                continue;
            }
            out.push(EvfiltUserEvent {
                ident: kn.ident,
                filter: EVFILT_USER_DARWIN,
                flags: kn.flags,
                fflags: kn.stored_fflags & NOTE_FFLAGSMASK,
                data: 0,
                udata: kn.udata,
            });
            if (kn.flags & EV_CLEAR_DARWIN) != 0 {
                kn.triggered = false;
                kn.stored_fflags = 0;
            }
            if (kn.flags & EV_DISPATCH_DARWIN) != 0 {
                kn.enabled = false;
            }
            if (kn.flags & EV_ONESHOT_DARWIN) != 0 {
                to_remove.push(key);
            }
        }
        for k in to_remove {
            st.evfilt_user_knotes.remove(&k);
        }
        out
    }

    // ── 4. Per-FD `F_SETNOSIGPIPE` / `F_GETNOSIGPIPE` & Lifecycle Reaping ───

    pub fn set_fd_nosigpipe(&self, pid: u32, fd: i32, enabled: bool) {
        if pid != 0 && fd >= 0 {
            self.state.write().fd_nosigpipe.insert((pid, fd), enabled);
        }
    }

    pub fn get_fd_nosigpipe(&self, pid: u32, fd: i32) -> i32 {
        i32::from(self.state.read().fd_nosigpipe.get(&(pid, fd)).copied().unwrap_or(false))
    }

    pub fn clear_fd_nosigpipe(&self, pid: u32, fd: i32) {
        if pid != 0 && fd >= 0 {
            self.state.write().fd_nosigpipe.remove(&(pid, fd));
        }
    }

    pub fn on_process_exec(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        st.altstacks.retain(|&(p, _), _| p != pid);
        st.thread_pending_sigs.retain(|&(p, _), _| p != pid);
        st.pthread_layouts.remove(&pid);
        st.evfilt_user_knotes.retain(|&(p, _, _), _| p != pid);
    }

    pub fn on_thread_exit(&self, pid: u32, tid: u64) {
        let mut st = self.state.write();
        st.altstacks.remove(&(pid, tid));
        st.thread_pending_sigs.remove(&(pid, tid));
    }

    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut st = self.state.write();
        st.altstacks.retain(|&(p, _), _| p != pid);
        st.thread_pending_sigs.retain(|&(p, _), _| p != pid);
        st.pthread_layouts.remove(&pid);
        st.evfilt_user_knotes.retain(|&(p, _, _), _| p != pid);
        st.fd_nosigpipe.retain(|&(p, _), _| p != pid);
    }

    pub fn format_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_altstacks={} altstack_deliveries={} sigreturns_restored={} pthread_registrations={} evfilt_user_knotes={} evfilt_user_triggers={}",
            st.altstacks.len(),
            st.altstack_deliveries,
            st.sigreturns_restored,
            st.pthread_registrations,
            st.evfilt_user_knotes.len(),
            st.evfilt_user_triggers,
        )
    }

    pub fn reset_for_test(&self) {
        *self.state.write() = MacOsCliGoPyState::new();
    }
}
