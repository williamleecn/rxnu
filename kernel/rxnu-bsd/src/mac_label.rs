#![forbid(unsafe_code)]

//! Stage M92 (`v17.2.0`) — Darwin `#382..#390 __mac_get_*` / `__mac_set_*` Mandatory Access
//! Control Label Policy Bus (`xnu/bsd/sys/mac.h`), `#489 mremap_encrypted` FairPlay/Encrypted
//! Segment Remapper, & `sysctl kern.mac_label_summary` (`[1, 173]`) Subsystem.

pub use crate::mac_label_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::VmProt;
use rxnu_mach::KernReturn;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::resolve_cwd_path;

const MAC_LABEL_SHARDS: usize = 16;

#[repr(align(64))]
struct MacProcShard(IrqRwLock<BTreeMap<u32, String>>);

impl MacProcShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct MacPathShard(IrqRwLock<BTreeMap<String, String>>);

impl MacPathShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn mac_pid_shard(pid: u32) -> usize {
    (pid as usize) & (MAC_LABEL_SHARDS - 1)
}

#[inline]
fn mac_path_shard(path: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (h as usize) & (MAC_LABEL_SHARDS - 1)
}

/// Kernel-wide Darwin Mandatory Access Control Label Policy Bus (`#382..#390`) and
/// FairPlay/Encrypted Mach-O Segment Remapper (`#489 mremap_encrypted`) backed by
/// 16-shard 64B-aligned `IrqRwLock` tables and lock-free atomic counters.
pub struct MacLabelSubsystem {
    proc_labels: [MacProcShard; MAC_LABEL_SHARDS],
    path_labels: [MacPathShard; MAC_LABEL_SHARDS],
    active_proc_labels: AtomicUsize,
    active_path_labels: AtomicUsize,
    label_gets: AtomicU64,
    label_sets: AtomicU64,
    policy_denials: AtomicU64,
    mremap_calls: AtomicU64,
    decrypted_pages: AtomicU64,
}

impl Default for MacLabelSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MacLabelSubsystem {
    /// Creates an empty `MacLabelSubsystem` with zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            proc_labels: [const { MacProcShard::new() }; MAC_LABEL_SHARDS],
            path_labels: [const { MacPathShard::new() }; MAC_LABEL_SHARDS],
            active_proc_labels: AtomicUsize::new(0),
            active_path_labels: AtomicUsize::new(0),
            label_gets: AtomicU64::new(0),
            label_sets: AtomicU64::new(0),
            policy_denials: AtomicU64::new(0),
            mremap_calls: AtomicU64::new(0),
            decrypted_pages: AtomicU64::new(0),
        }
    }

    /// Returns the effective MAC label for `pid`, defaulting to `MAC_DEFAULT_PROC_LABEL`.
    #[inline]
    pub fn lookup_proc_label(&self, pid: u32) -> String {
        if self.active_proc_labels.load(Ordering::Acquire) == 0 {
            return String::from(MAC_DEFAULT_PROC_LABEL);
        }
        self.proc_labels[mac_pid_shard(pid)]
            .0
            .read()
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| String::from(MAC_DEFAULT_PROC_LABEL))
    }

    /// Returns the effective MAC label for `resolved_path`, defaulting to `MAC_DEFAULT_VNODE_LABEL`.
    #[inline]
    pub fn lookup_path_label(&self, resolved_path: &str) -> String {
        if self.active_path_labels.load(Ordering::Acquire) == 0 {
            return String::from(MAC_DEFAULT_VNODE_LABEL);
        }
        self.path_labels[mac_path_shard(resolved_path)]
            .0
            .read()
            .get(resolved_path)
            .cloned()
            .unwrap_or_else(|| String::from(MAC_DEFAULT_VNODE_LABEL))
    }

    /// Propagates a parent's custom MAC label (if any) to `child_pid` across `fork`.
    pub fn inherit_proc_label_on_fork(&self, parent_pid: u32, child_pid: u32) {
        if self.active_proc_labels.load(Ordering::Acquire) == 0 {
            return;
        }
        let inherited = self.proc_labels[mac_pid_shard(parent_pid)]
            .0
            .read()
            .get(&parent_pid)
            .cloned();
        if let Some(lbl) = inherited {
            let mut shard = self.proc_labels[mac_pid_shard(child_pid)].0.write();
            if shard.insert(child_pid, lbl).is_none() {
                self.active_proc_labels.fetch_add(1, Ordering::Release);
            }
        }
    }

    /// Removes per-PID MAC label state on process exit.
    pub fn cleanup_pid(&self, pid: u32) {
        if self.active_proc_labels.load(Ordering::Acquire) == 0 {
            return;
        }
        if self.proc_labels[mac_pid_shard(pid)]
            .0
            .write()
            .remove(&pid)
            .is_some()
        {
            self.active_proc_labels.fetch_sub(1, Ordering::Release);
        }
    }

    #[inline]
    pub fn label_gets_count(&self) -> u64 {
        self.label_gets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn label_sets_count(&self) -> u64 {
        self.label_sets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn policy_denials_count(&self) -> u64 {
        self.policy_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mremap_calls_count(&self) -> u64 {
        self.mremap_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn decrypted_pages_count(&self) -> u64 {
        self.decrypted_pages.load(Ordering::Relaxed)
    }

    fn read_mac_wire(proc: &BsdProcess, mac_uptr: u64) -> BsdResult<User64MacWire> {
        if mac_uptr == 0 {
            return Err(Errno::Einval);
        }
        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(mac_uptr, USER64_MAC_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        User64MacWire::decode(&raw).ok_or(Errno::Einval)
    }

    fn read_validated_label(proc: &BsdProcess, wire: &User64MacWire) -> BsdResult<String> {
        if wire.m_string == 0 || wire.m_buflen == 0 {
            return Err(Errno::Einval);
        }
        let label = proc
            .task
            .vm
            .lock()
            .read_user_cstring(wire.m_string, MAC_MAX_LABEL_LEN + 1)
            .map_err(Errno::from_kern_return)?;
        if label.len() > MAC_MAX_LABEL_LEN || !is_valid_mac_label(&label) {
            return Err(Errno::Einval);
        }
        Ok(label)
    }

    fn write_label_out(proc: &BsdProcess, wire: &User64MacWire, label: &str) -> BsdResult<()> {
        let needed = label.len().saturating_add(1);
        if (wire.m_buflen as usize) < needed {
            return Err(Errno::Erange);
        }
        if wire.m_string == 0 {
            return Err(Errno::Einval);
        }
        let mut out = Vec::with_capacity(needed);
        out.extend_from_slice(label.as_bytes());
        out.push(0);
        proc.task
            .vm
            .lock()
            .write_user_bytes(wire.m_string, &out)
            .map_err(Errno::from_kern_return)
    }

    fn resolve_existing_vfs_path(
        proc: &BsdProcess,
        path_uptr: u64,
        follow_leaf: bool,
    ) -> BsdResult<String> {
        if path_uptr == 0 {
            return Err(Errno::Einval);
        }
        let raw_path = proc
            .task
            .vm
            .lock()
            .read_user_cstring(path_uptr, MAC_MAX_PATH_LEN)
            .map_err(Errno::from_kern_return)?;
        let cwd = proc.cwd.lock().clone();
        let norm = resolve_cwd_path(&cwd, &raw_path)?;
        let resolved = proc.vfs.resolve_path_with_symlinks(&norm, follow_leaf)?;
        let _ = proc.vfs.stat_path_ex(&resolved, follow_leaf)?;
        Ok(resolved)
    }

    #[inline]
    fn require_root_for_set(&self, proc: &BsdProcess) -> BsdResult<()> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            self.policy_denials.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eperm)
        } else {
            Ok(())
        }
    }

    /// Dispatches all 9 Darwin MAC policy label syscalls (`#382..=#390`).
    pub fn handle_mac_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        match num {
            SYS_MAC_SET_PROC_NUM => {
                self.require_root_for_set(proc)?;
                let wire = Self::read_mac_wire(proc, frame.arg0_rdi)?;
                let label = Self::read_validated_label(proc, &wire)?;
                let mut shard = self.proc_labels[mac_pid_shard(proc.pid)].0.write();
                if shard.insert(proc.pid, label).is_none() {
                    self.active_proc_labels.fetch_add(1, Ordering::Release);
                }
                self.label_sets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SYS_MAC_SET_FILE_NUM | SYS_MAC_SET_LINK_NUM => {
                self.require_root_for_set(proc)?;
                let follow_leaf = num == SYS_MAC_SET_FILE_NUM;
                let resolved_path =
                    Self::resolve_existing_vfs_path(proc, frame.arg0_rdi, follow_leaf)?;
                let wire = Self::read_mac_wire(proc, frame.arg1_rsi)?;
                let label = Self::read_validated_label(proc, &wire)?;
                let mut shard = self.path_labels[mac_path_shard(&resolved_path)].0.write();
                if shard.insert(resolved_path, label).is_none() {
                    self.active_path_labels.fetch_add(1, Ordering::Release);
                }
                self.label_sets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SYS_MAC_SET_FD_NUM => {
                self.require_root_for_set(proc)?;
                let fd = frame.arg0_rdi as i32;
                let fd_path = proc.fds.lock().get_fd_path(fd)?;
                let wire = Self::read_mac_wire(proc, frame.arg1_rsi)?;
                let label = Self::read_validated_label(proc, &wire)?;
                let mut shard = self.path_labels[mac_path_shard(&fd_path)].0.write();
                if shard.insert(fd_path, label).is_none() {
                    self.active_path_labels.fetch_add(1, Ordering::Release);
                }
                self.label_sets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SYS_MAC_GET_PROC_NUM => {
                let wire = Self::read_mac_wire(proc, frame.arg0_rdi)?;
                let label = self.lookup_proc_label(proc.pid);
                Self::write_label_out(proc, &wire, &label)?;
                self.label_gets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SYS_MAC_GET_PID_NUM => {
                let pid_raw = frame.arg0_rdi as i32;
                if pid_raw <= 0 {
                    return Err(Errno::Einval);
                }
                let wire = Self::read_mac_wire(proc, frame.arg1_rsi)?;
                let label = self.lookup_proc_label(pid_raw as u32);
                Self::write_label_out(proc, &wire, &label)?;
                self.label_gets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SYS_MAC_GET_FILE_NUM | SYS_MAC_GET_LINK_NUM => {
                let follow_leaf = num == SYS_MAC_GET_FILE_NUM;
                let resolved_path =
                    Self::resolve_existing_vfs_path(proc, frame.arg0_rdi, follow_leaf)?;
                let wire = Self::read_mac_wire(proc, frame.arg1_rsi)?;
                let label = self.lookup_path_label(&resolved_path);
                Self::write_label_out(proc, &wire, &label)?;
                self.label_gets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            SYS_MAC_GET_FD_NUM => {
                let fd = frame.arg0_rdi as i32;
                let fd_path = proc.fds.lock().get_fd_path(fd)?;
                let wire = Self::read_mac_wire(proc, frame.arg1_rsi)?;
                let label = self.lookup_path_label(&fd_path);
                Self::write_label_out(proc, &wire, &label)?;
                self.label_gets.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Handles Darwin BSD syscall `#489 mremap_encrypted(addr, len, cryptid, cputype, cpusubtype)`.
    pub fn handle_sys_mremap_encrypted(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (addr, len, cryptid, cputype, _cpusubtype) = (
            frame.arg0_rdi,
            frame.arg1_rsi,
            frame.arg2_rdx as u32,
            frame.arg3_r10 as u32,
            frame.arg4_r8 as u32,
        );

        if addr < MREMAP_MIN_USER_VA
            || (addr & MREMAP_PAGE_OFFSET_MASK) != 0
            || len == 0
            || (len & MREMAP_PAGE_OFFSET_MASK) != 0
            || cryptid > MREMAP_CRYPTID_FAIRPLAY
            || cputype != CPU_TYPE_X86_64_DARWIN
        {
            return Err(Errno::Einval);
        }
        let Some(end_va) = addr.checked_add(len) else {
            return Err(Errno::Einval);
        };
        if end_va > MREMAP_MAX_USER_VA_LIMIT {
            return Err(Errno::Einval);
        }
        let size_bytes = usize::try_from(len).map_err(|_| Errno::Einval)?;

        {
            let mut vm = proc.task.vm.lock();
            let mut buf = vm.read_user_bytes(addr, size_bytes).map_err(|kr| match kr {
                KernReturn::InvalidAddress
                | KernReturn::NoSpace
                | KernReturn::ResourceShortage => Errno::Enomem,
                _ => Errno::Einval,
            })?;

            if cryptid == MREMAP_CRYPTID_FAIRPLAY {
                unwrap_fairplay_bytes_in_place(&mut buf);
                vm.map_fixed_overwrite_range(addr, size_bytes, &buf, VmProt::RW)
                    .map_err(Errno::from_kern_return)?;
            }

            vm.mprotect_region(addr, size_bytes, VmProt::RX)
                .map_err(Errno::from_kern_return)?;
        }

        let pages = len / MREMAP_PAGE_SIZE;
        self.mremap_calls.fetch_add(1, Ordering::Relaxed);
        if cryptid == MREMAP_CRYPTID_FAIRPLAY {
            self.decrypted_pages.fetch_add(pages, Ordering::Relaxed);
        }
        Ok(0)
    }

    /// Formats `sysctl kern.mac_label_summary` (`[1, 173]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> alloc::string::String {
        format!(
            "label_gets={} label_sets={} policy_denials={} mremap_calls={} decrypted_pages={}",
            self.label_gets.load(Ordering::Relaxed),
            self.label_sets.load(Ordering::Relaxed),
            self.policy_denials.load(Ordering::Relaxed),
            self.mremap_calls.load(Ordering::Relaxed),
            self.decrypted_pages.load(Ordering::Relaxed),
        )
    }
}
