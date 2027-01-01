#![forbid(unsafe_code)]

//! Stage M93 (`v17.3.0`) — Darwin `#454 system_override`, `#455 vfs_purge`,
//! `#446 proc_rlimit_control` & `#450 socket_delegate` Resource Throttling & Delegated
//! Socket Attribution Engine + `sysctl kern.sys_override_summary` (`[1, 174]`) Subsystem.

pub use crate::sys_override_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Kernel-wide Darwin Resource Throttling Override (`#454 system_override`), VFS Cache Purge
/// (`#455 vfs_purge`), Per-Process Resource Monitor (`#446 proc_rlimit_control`), and Delegated
/// Socket Attribution (`#450 socket_delegate`) Engine backed by `AtomicU64`, `AtomicUsize`, and `IrqRwLock`.
pub struct SysOverrideSubsystem {
    active_mask: AtomicU64,
    deadline_ns: AtomicU64,
    rlimit_monitors: IrqRwLock<BTreeMap<(u32, i32), u64>>,
    active_rlimit_monitors: AtomicUsize,
    delegated_sockets: IrqRwLock<BTreeMap<(u32, i32), u32>>,
    active_delegated_sockets: AtomicUsize,
    override_calls: AtomicU64,
    vfs_purges: AtomicU64,
    rlimit_ctl_calls: AtomicU64,
    delegated_socks: AtomicU64,
}

impl Default for SysOverrideSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SysOverrideSubsystem {
    /// Creates a new `SysOverrideSubsystem` with all overrides disabled and empty tables.
    pub const fn new() -> Self {
        Self {
            active_mask: AtomicU64::new(0),
            deadline_ns: AtomicU64::new(0),
            rlimit_monitors: IrqRwLock::new(BTreeMap::new()),
            active_rlimit_monitors: AtomicUsize::new(0),
            delegated_sockets: IrqRwLock::new(BTreeMap::new()),
            active_delegated_sockets: AtomicUsize::new(0),
            override_calls: AtomicU64::new(0),
            vfs_purges: AtomicU64::new(0),
            rlimit_ctl_calls: AtomicU64::new(0),
            delegated_socks: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_rlimit_monitors_count(&self) -> usize {
        self.active_rlimit_monitors.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_delegated_sockets_count(&self) -> usize {
        self.active_delegated_sockets.load(Ordering::Acquire)
    }

    /// Returns the currently configured `SYS_OVERRIDE_*` bitmask.
    #[inline]
    pub fn active_mask(&self) -> u64 {
        self.active_mask.load(Ordering::Acquire)
    }

    /// Returns the monotonic expiration deadline in nanoseconds (`0` when disabled).
    #[inline]
    pub fn deadline_ns(&self) -> u64 {
        self.deadline_ns.load(Ordering::Acquire)
    }

    /// Returns `true` when `flag` is active in `active_mask` and `now_ns < deadline_ns`.
    #[inline]
    pub fn is_override_flag_active(&self, flag: u64, now_ns: u64) -> bool {
        let mask = self.active_mask.load(Ordering::Acquire);
        let deadline = self.deadline_ns.load(Ordering::Acquire);
        (mask & flag) == flag && deadline != 0 && now_ns < deadline
    }

    /// Looks up the packed 64-bit `proc_rlimit_control` monitor word for `(pid, flavor)`.
    #[inline]
    pub fn lookup_rlimit_monitor(&self, pid: u32, flavor: i32) -> Option<u64> {
        if self.active_rlimit_monitors.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.rlimit_monitors.read().get(&(pid, flavor)).copied()
    }

    /// Looks up the delegated effective PID (`epid`) attributed to `(owner_pid, fd)`.
    #[inline]
    pub fn lookup_delegated_epid(&self, owner_pid: u32, fd: i32) -> Option<u32> {
        if self.active_delegated_sockets.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.delegated_sockets.read().get(&(owner_pid, fd)).copied()
    }

    /// Removes delegated socket attribution for `(owner_pid, fd)` on descriptor close.
    #[inline]
    pub fn clear_delegated_fd(&self, owner_pid: u32, fd: i32) -> Option<u32> {
        if self.active_delegated_sockets.load(Ordering::Acquire) == 0 {
            return None;
        }
        let removed = self.delegated_sockets.write().remove(&(owner_pid, fd));
        if removed.is_some() {
            self.active_delegated_sockets.fetch_sub(1, Ordering::AcqRel);
        }
        removed
    }

    /// Cleans up per-PID `rlimit_monitors` and `delegated_sockets` state on process exit.
    pub fn cleanup_pid(&self, pid: u32) {
        if self.active_rlimit_monitors.load(Ordering::Acquire) != 0 {
            let has_pid = self.rlimit_monitors.read().keys().any(|&(p, _)| p == pid);
            if has_pid {
                let mut map = self.rlimit_monitors.write();
                let before = map.len();
                map.retain(|&(p, _), _| p != pid);
                let removed = before.saturating_sub(map.len());
                if removed > 0 {
                    self.active_rlimit_monitors
                        .fetch_sub(removed, Ordering::AcqRel);
                }
            }
        }
        if self.active_delegated_sockets.load(Ordering::Acquire) != 0 {
            let has_pid = self
                .delegated_sockets
                .read()
                .keys()
                .any(|&(p, _)| p == pid);
            if has_pid {
                let mut map = self.delegated_sockets.write();
                let before = map.len();
                map.retain(|&(p, _), _| p != pid);
                let removed = before.saturating_sub(map.len());
                if removed > 0 {
                    self.active_delegated_sockets
                        .fetch_sub(removed, Ordering::AcqRel);
                }
            }
        }
    }

    #[inline]
    pub fn override_calls_count(&self) -> u64 {
        self.override_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn vfs_purges_count(&self) -> u64 {
        self.vfs_purges.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn rlimit_ctl_calls_count(&self) -> u64 {
        self.rlimit_ctl_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn delegated_socks_count(&self) -> u64 {
        self.delegated_socks.load(Ordering::Relaxed)
    }

    /// Handles Darwin BSD syscall `#454 system_override(uint64_t timeout, uint64_t flags)`.
    pub fn handle_sys_system_override(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (timeout_ns, flags) = (frame.arg0_rdi, frame.arg1_rsi);
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if (flags & !SYS_OVERRIDE_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }

        if flags == 0 || (flags & SYS_OVERRIDE_DISABLE) != 0 || timeout_ns == 0 {
            let disable_bits = flags & !SYS_OVERRIDE_DISABLE;
            if flags == 0 || timeout_ns == 0 || disable_bits == 0 {
                self.active_mask.store(0, Ordering::Release);
                self.deadline_ns.store(0, Ordering::Release);
            } else {
                let prev = self.active_mask.load(Ordering::Acquire);
                let next = prev & !disable_bits;
                self.active_mask.store(next, Ordering::Release);
                if next == 0 {
                    self.deadline_ns.store(0, Ordering::Release);
                }
            }
        } else {
            let clamped_ns = timeout_ns.min(SYS_OVERRIDE_MAX_TIMEOUT_NS);
            let deadline = rxnu_hal::time::monotonic_ns().saturating_add(clamped_ns);
            self.deadline_ns.store(deadline, Ordering::Release);
            self.active_mask.store(flags, Ordering::Release);
        }

        self.override_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#455 vfs_purge(void)`.
    pub fn handle_sys_vfs_purge(
        &self,
        proc: &BsdProcess,
        _frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let _ = proc.vfs.ubc.stats();
        self.vfs_purges.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#446 proc_rlimit_control(pid_t pid, int flavor, void *arg)`.
    pub fn handle_sys_proc_rlimit_control(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (target_pid_i32, flavor, arg_va) =
            (frame.arg0_rdi as i32, frame.arg1_rsi as i32, frame.arg2_rdx);

        let target_pid = if target_pid_i32 == -1 {
            proc.pid
        } else if target_pid_i32 > 0 {
            target_pid_i32 as u32
        } else {
            return Err(Errno::Einval);
        };

        if target_pid != proc.pid && proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_rlimit_control_flavor(flavor) {
            return Err(Errno::Einval);
        }
        if flavor != RLIMIT_FOOTPRINT_INTERVAL && arg_va == 0 {
            return Err(Errno::Einval);
        }

        let packed = if arg_va != 0 {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_va, RLIMIT_CONTROL_PACKED_LEN)
                .map_err(Errno::from_kern_return)?;
            u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ])
        } else {
            0
        };

        if self
            .rlimit_monitors
            .write()
            .insert((target_pid, flavor), packed)
            .is_none()
        {
            self.active_rlimit_monitors.fetch_add(1, Ordering::AcqRel);
        }
        self.rlimit_ctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#450 socket_delegate(int domain, int type, int protocol, pid_t epid)`.
    pub fn handle_sys_socket_delegate(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (domain, sock_type, protocol, epid) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi as i32,
            frame.arg2_rdx as i32,
            frame.arg3_r10 as i32,
        );

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if epid <= 0 || !(0..=255).contains(&domain) {
            return Err(Errno::Einval);
        }

        let domain_u8 = domain as u8;
        let sock_type_low = sock_type & 0xFF;
        let effective_epid = epid as u32;

        let fd = if domain_u8 == crate::vsock_consts::AF_VSOCK_DARWIN {
            let vid = proc.vfs.vsock.alloc_socket(sock_type_low)?;
            proc.vfs.vsock.set_owner_pid(vid, effective_epid);
            proc.fds.lock().alloc_vsock_fd(vid)?
        } else {
            let sid = proc
                .vfs
                .net_stack
                .socket_with_proto(domain_u8, sock_type_low, protocol)
                .map_err(Errno::from_net_error)?;
            proc.vfs.net_stack.set_socket_owner_pid(sid, effective_epid);
            proc.fds.lock().alloc_socket_fd(sid)?
        };

        if self
            .delegated_sockets
            .write()
            .insert((proc.pid, fd), effective_epid)
            .is_none()
        {
            self.active_delegated_sockets.fetch_add(1, Ordering::AcqRel);
        }
        self.delegated_socks.fetch_add(1, Ordering::Relaxed);
        Ok(fd as i64)
    }

    /// Formats `sysctl kern.sys_override_summary` (`[1, 174]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "active_mask=0x{:x} override_calls={} vfs_purges={} rlimit_ctls={} delegated_socks={}",
            self.active_mask.load(Ordering::Acquire),
            self.override_calls.load(Ordering::Relaxed),
            self.vfs_purges.load(Ordering::Relaxed),
            self.rlimit_ctl_calls.load(Ordering::Relaxed),
            self.delegated_socks.load(Ordering::Relaxed),
        )
    }
}
