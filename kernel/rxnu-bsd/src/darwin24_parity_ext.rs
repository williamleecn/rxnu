#![forbid(unsafe_code)]

//! Mach Port Guard Trap Handlers (`Trap -18`, `-24`, `-25`, `-41`, `-42`),
//! Process Exit Cleanup, and `sysctl [1, 206]` (`kern.darwin24_parity_summary`) Telemetry.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::{KernReturn, PortName, MACH_PORT_DEAD, MACH_PORT_NULL};

use crate::proc::BsdProcess;

use super::*;

impl Darwin24ParitySubsystem {
    /// Handles Mach `Trap -41` (`0x0100_0029` `_kernelrpc_mach_port_guard_trap(target, name, guard, strict)`).
    pub fn handle_trap_port_guard(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let target = frame.arg0_rdi as u32;
        let name = frame.arg1_rsi as u32;
        let guard = frame.arg2_rdx;
        let strict = frame.arg3_r10 != 0;

        if target == MACH_PORT_DEAD {
            return KernReturn::InvalidTask.code() as i64;
        }
        if name == MACH_PORT_NULL || name == MACH_PORT_DEAD || guard == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }
        let port_obj = match proc.task.ipc.lock().lookup_receive_or_send(PortName(name)) {
            Ok(p) => p,
            Err(kr) => return kr.code() as i64,
        };
        self.purge_stale_guard_for_kuid(proc.pid, name, port_obj.kuid());
        if let Err(kr) = self.guard_port_raw(proc.pid, name, guard, strict, strict) {
            return kr.code() as i64;
        }
        self.guarded_port_kuids
            .write()
            .insert((proc.pid, name), port_obj.kuid());
        port_obj.set_context(guard);
        let mut gf = 0x02u32; // MACH_PORT_STATUS_FLAG_GUARDED
        if strict {
            gf |= 0x04 | 0x40; // STRICT_GUARD | GUARD_IMMOVABLE_RECEIVE
        }
        port_obj.or_status_flags(gf);
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -24` (`_kernelrpc_mach_port_construct_trap`): allocates a receive port,
    /// clears any stale guard on its recycled name, and installs a guard if `MPO_CONTEXT_AS_GUARD`
    /// (`0x01`) is set with a non-zero context.
    pub fn handle_trap_port_construct(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let opts_va = frame.arg1_rsi;
        let ctx_val = frame.arg2_rdx;
        let out_va = frame.arg3_r10;
        let (opts_flags, opts_qlimit) = if opts_va != 0 {
            proc.task
                .vm
                .lock()
                .read_user_bytes(opts_va, 8)
                .ok()
                .map(|b| {
                    (
                        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
                    )
                })
                .unwrap_or((0, 5))
        } else {
            (0, 5)
        };
        let (pname, port_kuid) = {
            let mut ipc = proc.task.ipc.lock();
            let p = ipc.allocate_receive_port();
            // `MPO_INSERT_SEND_RIGHT` (0x10) in `osfmk/mach/mach_port.h`
            if (opts_flags & 0x10) != 0 {
                let _ = ipc.make_send_from_receive(p);
            }
            let kuid = if let Ok(port_obj) = ipc.lookup_receive_or_send(p) {
                if (opts_flags & 0x02) != 0 {
                    port_obj.set_qlimit(opts_qlimit);
                }
                let mut sf = 0u32;
                if (opts_flags & 0x04) != 0 {
                    sf |= 0x01; // TEMPOWNER
                }
                if (opts_flags & 0x08) != 0 {
                    sf |= 0x08; // IMP_DONATION
                }
                if (opts_flags & 0x01) != 0 && ctx_val != 0 {
                    sf |= 0x02; // GUARDED
                    if (opts_flags & 0x20) != 0 {
                        sf |= 0x04; // STRICT_GUARD
                    }
                    if (opts_flags & 0x80) != 0 {
                        sf |= 0x40; // GUARD_IMMOVABLE_RECEIVE
                    }
                }
                if sf != 0 {
                    port_obj.or_status_flags(sf);
                }
                if ctx_val != 0 {
                    port_obj.set_context(ctx_val);
                }
                Some(port_obj.kuid())
            } else {
                None
            };
            (p, kuid)
        };
        self.clear_port_guard_raw(proc.pid, pname.raw());
        // `MPO_CONTEXT_AS_GUARD` (`0x01`), `MPO_STRICT` (`0x20`), `MPO_IMMOVABLE_RECEIVE` (`0x80`)
        if (opts_flags & 0x01) != 0 && ctx_val != 0 {
            let strict = (opts_flags & 0x20) != 0;
            let immovable = (opts_flags & 0x80) != 0;
            if self
                .guard_port_raw(proc.pid, pname.raw(), ctx_val, strict, immovable)
                .is_ok()
            {
                if let Some(kuid) = port_kuid {
                    self.guarded_port_kuids
                        .write()
                        .insert((proc.pid, pname.raw()), kuid);
                }
            }
        }
        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(out_va, &pname.raw().to_le_bytes())
        {
            return kr.code() as i64;
        }
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -18` (`_kernelrpc_mach_port_deallocate_trap`), enforcing strict guards
    /// only when deallocation would actually destroy the receive right and clearing guard tracking
    /// once the receive right is gone.
    pub fn handle_trap_port_deallocate(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let name = PortName(frame.arg1_rsi as u32);
        let (live_kuid, only_receive) = {
            let ipc = proc.task.ipc.lock();
            let kuid = ipc.lookup_any_port(name).ok().map(|p| p.kuid());
            let only_rcv = ipc.port_type_mask(name).ok() == Some(0x0002_0000);
            (kuid, only_rcv)
        };
        if let Some(kuid) = live_kuid {
            self.purge_stale_guard_for_kuid(proc.pid, name.raw(), kuid);
        }
        if only_receive {
            if let Err(kr) = self.check_port_destroy_or_move_raw(proc.pid, name.raw(), false) {
                return kr.code() as i64;
            }
        }
        if name.raw() != 0
            && name != proc.task_self_port
            && name != proc.thread_self_port
            && name != proc.host_self_port
        {
            let mut ipc = proc.task.ipc.lock();
            let _ = ipc.deallocate_port(name);
            if ipc.lookup_receive_only(name).is_err() {
                drop(ipc);
                self.clear_port_guard_raw(proc.pid, name.raw());
            }
        }
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -25` (`_kernelrpc_mach_port_destruct_trap(target, name, srdelta, guard)`),
    /// verifying `guard` against `guarded_ports`, clearing the guard entry on match, and destroying
    /// the receive right atomically.
    pub fn handle_trap_port_destruct(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let name = PortName(frame.arg1_rsi as u32);
        let srdelta = frame.arg2_rdx as i32;
        let guard = frame.arg3_r10;
        let live_kuid = proc
            .task
            .ipc
            .lock()
            .lookup_any_port(name)
            .ok()
            .map(|p| p.kuid());
        if let Err(kr) = self.destruct_port_guard_raw(proc.pid, name.raw(), guard, live_kuid) {
            return kr.code() as i64;
        }
        if name.raw() != 0
            && name != proc.task_self_port
            && name != proc.thread_self_port
            && name != proc.host_self_port
        {
            let _ = proc.task.ipc.lock().destruct_port(name, srdelta);
        }
        KernReturn::Success.code() as i64
    }

    /// Handles Mach `Trap -42` (`0x0100_002A` `_kernelrpc_mach_port_unguard_trap(target, name, guard)`).
    pub fn handle_trap_port_unguard(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let target = frame.arg0_rdi as u32;
        let name = frame.arg1_rsi as u32;
        let guard = frame.arg2_rdx;

        if target == MACH_PORT_DEAD {
            return KernReturn::InvalidTask.code() as i64;
        }
        match self.unguard_port_raw(proc.pid, name, guard) {
            Ok(()) => {
                if let Ok(port_obj) = proc.task.ipc.lock().lookup_receive_or_send(PortName(name)) {
                    port_obj.set_context(0);
                    port_obj.clear_status_flags(0x02 | 0x04 | 0x40);
                }
                KernReturn::Success.code() as i64
            }
            Err(kr) => kr.code() as i64,
        }
    }

    /// Reclaims all per-process Mach port guard table entries when `pid` exits.
    pub fn on_process_exit(&self, pid: u32) {
        if self.guarded_ports.active() > 0 {
            let has_any = self
                .guarded_ports
                .read()
                .range((pid, 0)..=(pid, u32::MAX))
                .next()
                .is_some();
            if has_any {
                self.guarded_ports
                    .write()
                    .retain(|&(owner_pid, _), _| owner_pid != pid);
            }
        }
        if self.guarded_port_kuids.active() > 0 {
            let has_any = self
                .guarded_port_kuids
                .read()
                .range((pid, 0)..=(pid, u32::MAX))
                .next()
                .is_some();
            if has_any {
                self.guarded_port_kuids
                    .write()
                    .retain(|&(owner_pid, _), _| owner_pid != pid);
            }
        }
    }

    #[inline]
    pub fn guarded_ports_count(&self) -> usize {
        self.guarded_ports.active()
    }

    #[inline]
    pub fn guard_ops_count(&self) -> u64 {
        self.guard_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unguard_ops_count(&self) -> u64 {
        self.unguard_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn guard_violations_count(&self) -> u64 {
        self.guard_violations.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cap_checks_count(&self) -> u64 {
        self.cap_checks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cap_denials_count(&self) -> u64 {
        self.cap_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn commpage_syncs_count(&self) -> u64 {
        self.commpage_syncs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn total_sleep_delta_ns(&self) -> u64 {
        self.total_sleep_delta_ns.load(Ordering::Acquire)
    }

    /// Formats `sysctl kern.darwin24_parity_summary` (`[1, 206]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} guarded_ports={} guard_ops={} unguard_ops={} guard_violations={} cap_denials={} commpage_syncs={}",
            RXNU_V24_RELEASE_TAG,
            RXNU_V24_MILESTONE_COUNT,
            RXNU_V24_VTD_DOMAINS,
            RXNU_V24_BSD_SYSCALL_PARITY,
            RXNU_V24_BSD_SYSCALL_PARITY,
            self.guarded_ports_count(),
            self.guard_ops_count(),
            self.unguard_ops_count(),
            self.guard_violations_count(),
            self.cap_denials_count(),
            self.commpage_syncs_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub`..`Phase25Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
