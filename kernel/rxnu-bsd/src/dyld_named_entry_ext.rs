#![forbid(unsafe_code)]

//! `sysctl [1, 219]` `DyldNamedCtlWire` control operations, process-exit cleanup,
//! and telemetry summary counters for `DyldNamedEntrySubsystem`.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};

use super::*;

impl DyldNamedEntrySubsystem {
    /// Decodes a 24-byte `DyldNamedCtlWire` submitted via `sysctl [1, 219]` `newp`/`newlen`
    /// and executes `DYLDMEM_OP_*` on behalf of `pid`.
    pub fn apply_sysctl_ctl_wire(&self, pid: u32, raw: &[u8]) -> BsdResult<()> {
        let wire = DyldNamedCtlWire::decode(raw).ok_or(Errno::Einval)?;
        match wire.op {
            DYLDMEM_OP_REGISTER_IMAGE_INFOS => {
                let va = if wire.size_or_va != 0 {
                    wire.size_or_va
                } else {
                    0x0000_0001_0000_4000
                };
                let size = if wire.pad != 0 {
                    wire.pad as u64
                } else if wire.entry_id != 0 {
                    wire.entry_id as u64
                } else if wire.prot_flags > 0 {
                    wire.prot_flags as u64
                } else {
                    256
                };
                self.register_dyld_image_infos_raw(pid, va, size)
            }
            DYLDMEM_OP_CREATE_NAMED_ENTRY => {
                let size_bytes = if wire.size_or_va != 0 {
                    wire.size_or_va
                } else {
                    0x4000
                };
                let stripped = wire.prot_flags & !MAP_MEM_NAMED_CREATE;
                let max_prot = if stripped == 0
                    && (wire.prot_flags == 0 || wire.prot_flags == MAP_MEM_NAMED_CREATE)
                {
                    VM_PROT_DEFAULT
                } else {
                    stripped
                };
                self.make_named_memory_entry_64_raw(pid, size_bytes, max_prot)
                    .map(|_| ())
            }
            DYLDMEM_OP_MAP_AND_WX_CHECK => {
                let entry_id = if wire.entry_id != 0 {
                    wire.entry_id
                } else {
                    let guard = self.inner.read();
                    guard
                        .entries
                        .iter()
                        .rev()
                        .find_map(|(&id, rec)| (rec.owner_pid == pid).then_some(id))
                        .or_else(|| guard.entries.keys().next_back().copied())
                        .unwrap_or(0)
                };

                // 1. Verify Framekernel W^X hardware invariant rejects W+X with EACCES.
                match self.map_named_entry_into_pid_raw(
                    pid,
                    entry_id,
                    VM_PROT_WRITE | VM_PROT_EXECUTE,
                ) {
                    Err(Errno::Eacces) => {}
                    _ => return Err(Errno::Eperm),
                }

                // 2. Map valid non-executable R|W (or caller-specified W^X-compliant) protection.
                let stripped = wire.prot_flags & !MAP_MEM_NAMED_CREATE;
                let wx_mask = VM_PROT_WRITE | VM_PROT_EXECUTE;
                let valid_prot = if stripped == 0 || (stripped & wx_mask) == wx_mask {
                    VM_PROT_READ | VM_PROT_WRITE
                } else {
                    stripped
                };
                let mapped_va = self.map_named_entry_into_pid_raw(pid, entry_id, valid_prot)?;

                // 3. Inspect mapped named entry via MIG 4813 mach_vm_region_recurse.
                let probe_va = if wire.size_or_va != 0 {
                    wire.size_or_va
                } else {
                    mapped_va
                };
                let depth = if wire.pad != 0 { wire.pad } else { 1 };
                self.query_vm_region_recurse_raw(pid, probe_va, depth)
                    .map(|_| ())
            }
            DYLDMEM_OP_RELEASE_ENTRY => {
                let entry_id = if wire.entry_id != 0 {
                    wire.entry_id
                } else {
                    let guard = self.inner.read();
                    guard
                        .entries
                        .iter()
                        .rev()
                        .find_map(|(&id, rec)| (rec.owner_pid == pid).then_some(id))
                        .unwrap_or(0)
                };
                self.release_named_entry_raw(entry_id)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Reclaims all registered `dyld_all_image_infos` descriptors, watcher subscriptions,
    /// `IKOT_NAMED_ENTRY` handles owned by `pid`, and per-PID mappings on process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.inner.active_pid_items() == 0 {
            return;
        }
        {
            let guard = self.inner.read();
            let has_owned = guard.dyld_tasks.contains_key(&pid)
                || guard.watchers_by_target.contains_key(&pid)
                || guard
                    .watchers_by_target
                    .values()
                    .any(|subs| subs.keys().any(|&(watcher_pid, _)| watcher_pid == pid))
                || guard.pid_mappings.contains_key(&pid)
                || guard.entries.values().any(|entry| entry.owner_pid == pid);
            if !has_owned {
                return;
            }
        }
        let mut guard = self.inner.write();
        guard.dyld_tasks.remove(&pid);
        guard.watchers_by_target.remove(&pid);
        for subscribers in guard.watchers_by_target.values_mut() {
            subscribers.retain(|&(watcher_pid, _), _| watcher_pid != pid);
        }
        guard
            .watchers_by_target
            .retain(|_, subscribers| !subscribers.is_empty());

        guard.pid_mappings.remove(&pid);
        guard.entries.retain(|_, entry| entry.owner_pid != pid);
    }

    /// Returns the number of currently active `IKOT_NAMED_ENTRY` memory entry handles.
    #[inline]
    pub fn active_named_entries_count(&self) -> usize {
        self.inner.read().entries.len()
    }

    /// Returns the number of tasks with currently registered `dyld_all_image_infos`.
    #[inline]
    pub fn dyld_registered_tasks_count(&self) -> usize {
        self.inner.read().dyld_tasks.len()
    }

    /// Returns cumulative `MIG 3434` `dyld_all_image_infos` registrations since boot.
    #[inline]
    pub fn dyld_registrations_count(&self) -> u64 {
        self.dyld_registrations.load(Ordering::Relaxed)
    }

    /// Returns cumulative cross-process `dyld` image-load notifications delivered since boot.
    #[inline]
    pub fn dyld_notifications_count(&self) -> u64 {
        self.dyld_notifications.load(Ordering::Relaxed)
    }

    /// Returns cumulative `IKOT_NAMED_ENTRY` memory entries created via `MIG 4815` since boot.
    #[inline]
    pub fn entries_created_count(&self) -> u64 {
        self.entries_created.load(Ordering::Relaxed)
    }

    /// Returns cumulative zero-copy named entry mappings performed via `MIG 4811` since boot.
    #[inline]
    pub fn cross_maps_count(&self) -> u64 {
        self.cross_maps.load(Ordering::Relaxed)
    }

    /// Returns cumulative Framekernel W^X protection violations rejected with `EACCES` since boot.
    #[inline]
    pub fn wx_rejects_count(&self) -> u64 {
        self.wx_rejects.load(Ordering::Relaxed)
    }

    /// Returns cumulative `MIG 4813` `mach_vm_region_recurse` queries handled since boot.
    #[inline]
    pub fn recurse_queries_count(&self) -> u64 {
        self.recurse_queries.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.dyld_named_entry_summary` (`[1, 219]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_entries={} dyld_tasks={} dyld_notifies={} entries_created={} cross_maps={} wx_rejects={} recurse_queries={}",
            self.active_named_entries_count(),
            self.dyld_registered_tasks_count(),
            self.dyld_notifications_count(),
            self.entries_created_count(),
            self.cross_maps_count(),
            self.wx_rejects_count(),
            self.recurse_queries_count(),
        )
    }

    /// Alias for `format_summary` returning `sysctl kern.dyld_named_entry_summary` (`[1, 219]`).
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
