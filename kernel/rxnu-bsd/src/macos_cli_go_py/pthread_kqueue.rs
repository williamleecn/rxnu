#![forbid(unsafe_code)]

//! `#366 bsdthread_register` / `#360 bsdthread_create` (`%gs:0x00`), `EVFILT_USER` (`-10`)
//! `NOTE_TRIGGER` / `NOTE_FF*` state machine, and per-FD `F_SETNOSIGPIPE` / `F_GETNOSIGPIPE`
//! lifecycle methods on `MacOsCliGoPyParitySubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rxnu_hal::arch::SavedRing3Context;

use super::*;

impl MacOsCliGoPyParitySubsystem {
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

        let mut st = self.pid_shards[pid_shard(pid)].0.write();
        if st
            .pthread_layouts
            .insert(
                pid,
                ProcessPthreadLayout {
                    cfg,
                    next_stack_cursor: DEFAULT_PTHREAD_STACK_ADDR_HINT_X86_64.saturating_add(0x0400_0000),
                },
            )
            .is_none()
        {
            self.active_pthread_layouts.fetch_add(1, Ordering::AcqRel);
        }
        self.pthread_registrations.fetch_add(1, Ordering::Relaxed);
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
        if self.active_pthread_layouts.load(Ordering::Acquire) == 0 {
            return Err(Errno::Einval);
        }

        let mut st = self.pid_shards[pid_shard(pid)].0.write();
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
        let mut st = self.pid_shards[pid_shard(pid)].0.write();

        if (flags & EV_DELETE_DARWIN) != 0 {
            st.evfilt_user_knotes.remove(&key).ok_or(Errno::Enoent)?;
            self.active_evfilt_user_knotes.fetch_sub(1, Ordering::AcqRel);
        } else if (flags & EV_ADD_DARWIN) != 0 {
            let kn = st.evfilt_user_knotes.entry(key).or_insert_with(|| {
                self.active_evfilt_user_knotes.fetch_add(1, Ordering::AcqRel);
                EvfiltUserKnote {
                    ident,
                    flags: flags & !EV_RECEIPT_DARWIN,
                    stored_fflags: 0,
                    udata,
                    enabled: (flags & EV_DISABLE_DARWIN) == 0,
                    triggered: false,
                }
            });
            kn.flags = (kn.flags & (EV_CLEAR_DARWIN | EV_ONESHOT_DARWIN | EV_DISPATCH_DARWIN))
                | (flags & (EV_CLEAR_DARWIN | EV_ONESHOT_DARWIN | EV_DISPATCH_DARWIN));
            kn.udata = udata;
            kn.stored_fflags = apply_evfilt_user_fflags(kn.stored_fflags, fflags);
            kn.enabled = (flags & EV_DISABLE_DARWIN) == 0;
            if (fflags & NOTE_TRIGGER) != 0 {
                kn.triggered = true;
                self.evfilt_user_triggers.fetch_add(1, Ordering::Relaxed);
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
                self.evfilt_user_triggers.fetch_add(1, Ordering::Relaxed);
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
        if max_events == 0 || self.active_evfilt_user_knotes.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let mut st = self.pid_shards[pid_shard(pid)].0.write();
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
        if !to_remove.is_empty() {
            let mut removed = 0usize;
            for k in to_remove {
                if st.evfilt_user_knotes.remove(&k).is_some() {
                    removed += 1;
                }
            }
            if removed > 0 {
                self.active_evfilt_user_knotes.fetch_sub(removed, Ordering::AcqRel);
            }
        }
        out
    }

    // ── 4. Per-FD `F_SETNOSIGPIPE` / `F_GETNOSIGPIPE` & Lifecycle Reaping ───

    pub fn set_fd_nosigpipe(&self, pid: u32, fd: i32, enabled: bool) {
        if pid == 0 || fd < 0 {
            return;
        }
        if !enabled && self.active_nosigpipe_fds.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut st = self.pid_shards[pid_shard(pid)].0.write();
        if enabled {
            if st.fd_nosigpipe.insert((pid, fd), true).is_none() {
                self.active_nosigpipe_fds.fetch_add(1, Ordering::AcqRel);
            }
        } else if st.fd_nosigpipe.remove(&(pid, fd)).is_some() {
            self.active_nosigpipe_fds.fetch_sub(1, Ordering::AcqRel);
        }
    }

    #[inline]
    pub fn get_fd_nosigpipe(&self, pid: u32, fd: i32) -> i32 {
        if pid == 0 || fd < 0 || self.active_nosigpipe_fds.load(Ordering::Acquire) == 0 {
            return 0;
        }
        i32::from(
            self.pid_shards[pid_shard(pid)]
                .0
                .read()
                .fd_nosigpipe
                .get(&(pid, fd))
                .copied()
                .unwrap_or(false),
        )
    }

    #[inline]
    pub fn clear_fd_nosigpipe(&self, pid: u32, fd: i32) {
        if pid == 0 || fd < 0 || self.active_nosigpipe_fds.load(Ordering::Acquire) == 0 {
            return;
        }
        if self.pid_shards[pid_shard(pid)]
            .0
            .write()
            .fd_nosigpipe
            .remove(&(pid, fd))
            .is_some()
        {
            self.active_nosigpipe_fds.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn reap_process_state(&self, pid: u32, include_nosigpipe: bool) {
        let has_pid_state = self.active_altstacks.load(Ordering::Acquire) != 0
            || self.active_thread_pending_sigs.load(Ordering::Acquire) != 0
            || self.active_pthread_layouts.load(Ordering::Acquire) != 0
            || self.active_evfilt_user_knotes.load(Ordering::Acquire) != 0
            || (include_nosigpipe && self.active_nosigpipe_fds.load(Ordering::Acquire) != 0);

        if has_pid_state {
            let mut st = self.pid_shards[pid_shard(pid)].0.write();
            let a_before = st.altstacks.len();
            st.altstacks.retain(|&(p, _), _| p != pid);
            let a_removed = a_before - st.altstacks.len();
            if a_removed > 0 {
                self.active_altstacks.fetch_sub(a_removed, Ordering::AcqRel);
            }
            let t_before = st.thread_pending_sigs.len();
            st.thread_pending_sigs.retain(|&(p, _), _| p != pid);
            let t_removed = t_before - st.thread_pending_sigs.len();
            if t_removed > 0 {
                self.active_thread_pending_sigs.fetch_sub(t_removed, Ordering::AcqRel);
                THREAD_PENDING_SIGS_ACTIVE.fetch_sub(t_removed, Ordering::AcqRel);
            }
            if st.pthread_layouts.remove(&pid).is_some() {
                self.active_pthread_layouts.fetch_sub(1, Ordering::AcqRel);
            }
            let k_before = st.evfilt_user_knotes.len();
            st.evfilt_user_knotes.retain(|&(p, _, _), _| p != pid);
            let k_removed = k_before - st.evfilt_user_knotes.len();
            if k_removed > 0 {
                self.active_evfilt_user_knotes.fetch_sub(k_removed, Ordering::AcqRel);
            }
            if include_nosigpipe {
                let f_before = st.fd_nosigpipe.len();
                st.fd_nosigpipe.retain(|&(p, _), _| p != pid);
                let f_removed = f_before - st.fd_nosigpipe.len();
                if f_removed > 0 {
                    self.active_nosigpipe_fds.fetch_sub(f_removed, Ordering::AcqRel);
                }
            }
        }

        if self.active_saved_ymm.load(Ordering::Acquire) != 0 {
            let mut y_removed = 0usize;
            for shard in &self.ymm_shards {
                let mut map = shard.0.write();
                if map.is_empty() {
                    continue;
                }
                let before = map.len();
                map.retain(|_, &mut (p, _)| p != pid);
                y_removed += before - map.len();
            }
            if y_removed > 0 {
                self.active_saved_ymm.fetch_sub(y_removed, Ordering::AcqRel);
            }
        }
    }

    pub fn on_process_exec(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.reap_process_state(pid, false);
    }

    pub fn on_thread_exit(&self, pid: u32, tid: u64) {
        if self.active_altstacks.load(Ordering::Acquire) == 0
            && self.active_thread_pending_sigs.load(Ordering::Acquire) == 0
        {
            return;
        }
        let mut st = self.pid_shards[pid_shard(pid)].0.write();
        if st.altstacks.remove(&(pid, tid)).is_some() {
            self.active_altstacks.fetch_sub(1, Ordering::AcqRel);
        }
        if st.thread_pending_sigs.remove(&(pid, tid)).is_some() {
            self.active_thread_pending_sigs.fetch_sub(1, Ordering::AcqRel);
            THREAD_PENDING_SIGS_ACTIVE.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.reap_process_state(pid, true);
    }

    pub fn format_summary(&self) -> String {
        format!(
            "active_altstacks={} altstack_deliveries={} sigreturns_restored={} pthread_registrations={} evfilt_user_knotes={} evfilt_user_triggers={}",
            self.active_altstacks.load(Ordering::Acquire),
            self.altstack_deliveries.load(Ordering::Relaxed),
            self.sigreturns_restored.load(Ordering::Relaxed),
            self.pthread_registrations.load(Ordering::Relaxed),
            self.active_evfilt_user_knotes.load(Ordering::Acquire),
            self.evfilt_user_triggers.load(Ordering::Relaxed),
        )
    }

    pub fn reset_for_test(&self) {
        let mut t_removed = 0usize;
        for shard in &self.pid_shards {
            let mut st = shard.0.write();
            t_removed += st.thread_pending_sigs.len();
            *st = PidParityState::new();
        }
        for shard in &self.ymm_shards {
            shard.0.write().clear();
        }
        if t_removed > 0 {
            THREAD_PENDING_SIGS_ACTIVE.fetch_sub(t_removed, Ordering::AcqRel);
        }
        self.active_altstacks.store(0, Ordering::Release);
        self.active_thread_pending_sigs.store(0, Ordering::Release);
        self.active_pthread_layouts.store(0, Ordering::Release);
        self.active_evfilt_user_knotes.store(0, Ordering::Release);
        self.active_nosigpipe_fds.store(0, Ordering::Release);
        self.active_saved_ymm.store(0, Ordering::Release);
        self.altstack_deliveries.store(0, Ordering::Relaxed);
        self.sigreturns_restored.store(0, Ordering::Relaxed);
        self.pthread_registrations.store(0, Ordering::Relaxed);
        self.evfilt_user_triggers.store(0, Ordering::Relaxed);
    }
}
