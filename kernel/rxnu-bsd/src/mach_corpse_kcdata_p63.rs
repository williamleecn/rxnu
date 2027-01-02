#![forbid(unsafe_code)]

//! `/dev/corpse` Character Device `ioctl` Bridge, Process-Exit Cleanup, and
//! `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`) Telemetry
//! (extracted from `mach_corpse_kcdata.rs`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use super::MachCorpseKcdataSubsystem;
use crate::errno::{BsdResult, Errno};
use crate::mach_corpse_kcdata_consts::*;
use crate::proc::{BsdProcess, DEFAULT_PIE_SLIDE};

fn resolve_proc_name_for_corpse(proc: &BsdProcess, target_pid: u32) -> String {
    if target_pid == proc.pid {
        let own = proc.comm.read().clone();
        if !own.is_empty() {
            return own;
        }
    } else {
        let remote_comm = proc
            .vfs
            .proc_signals
            .read()
            .get(&target_pid)
            .map(|meta| Arc::clone(&meta.comm));
        if let Some(comm_arc) = remote_comm {
            let name = comm_arc.read().clone();
            if !name.is_empty() {
                return name;
            }
        }
    }
    let fallback = proc.comm.read().clone();
    if fallback.is_empty() {
        String::from("corpse_task")
    } else {
        fallback
    }
}

impl MachCorpseKcdataSubsystem {
    /// Character device `ioctl` entry point for `/dev/corpse`.
    pub fn ioctl_dev_corpse(&self, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        match cmd {
            CORPSE_IOC_SET_EXC_PORT => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_EXC_PORT_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let wire = CorpseExcPortWire::decode(&raw).ok_or(Errno::Einval)?;
                self.set_exception_ports_raw(
                    proc.pid,
                    wire.exc_mask,
                    wire.port_name,
                    wire.behavior,
                    wire.flavor,
                )
                .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CORPSE_IOC_GEN_CORPSE => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_GEN_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mut wire = CorpseGenWire::decode(&raw).ok_or(Errno::Einval)?;
                let target_pid = if wire.target_pid == 0 {
                    proc.pid
                } else {
                    wire.target_pid
                };
                let proc_name = resolve_proc_name_for_corpse(proc, target_pid);
                let rsp = proc.user_stack_top.load(Ordering::Relaxed);
                let rip = DEFAULT_PIE_SLIDE;
                let (corpse_id, blob) = self.generate_corpse_kcdata_raw(
                    target_pid,
                    &proc_name,
                    wire.crash_sig,
                    rip,
                    rsp,
                )?;
                if self
                    .lookup_exception_port_for_type(target_pid, EXC_CORPSE_NOTIFY)
                    .is_none()
                    && target_pid != proc.pid
                {
                    let _ = self.lookup_exception_port_for_type(proc.pid, EXC_CORPSE_NOTIFY);
                }
                wire.out_corpse_id = corpse_id;
                wire.out_kcdata_bytes = blob.len() as u32;
                let out = wire.encode();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_va, &out)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CORPSE_IOC_READ_KCDATA => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_READ_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let wire = CorpseReadWire::decode(&raw).ok_or(Errno::Einval)?;
                if wire.user_buf_va == 0 {
                    return Err(Errno::Efault);
                }
                if wire.max_bytes == 0 {
                    return Err(Errno::Einval);
                }
                let blob = self.read_corpse_kcdata_raw(wire.corpse_id)?;
                let copy_len = blob.len().min(wire.max_bytes as usize);
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(wire.user_buf_va, &blob[..copy_len])
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CORPSE_IOC_REAP => {
                if arg_va == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_va, CORPSE_REAP_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let corpse_id = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                self.reap_corpse_raw(corpse_id)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Releases per-PID Mach exception handler registrations when `pid` exits while preserving
    /// any active post-mortem KCData corpse snapshots until explicitly reaped.
    pub fn on_process_exit(&self, pid: u32) {
        if self.registry.active_pid_items() == 0 {
            return;
        }
        if !self.registry.read().exc_ports_by_pid.contains_key(&pid) {
            return;
        }
        self.registry.write().exc_ports_by_pid.remove(&pid);
    }

    #[inline]
    pub fn active_corpses_count(&self) -> usize {
        self.registry.read().corpses.len()
    }

    #[inline]
    pub fn exc_port_sets_count(&self) -> u64 {
        self.exc_port_sets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn exc_deliveries_count(&self) -> u64 {
        self.exc_deliveries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn corpses_generated_count(&self) -> u64 {
        self.corpses_generated.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn corpses_reaped_count(&self) -> u64 {
        self.corpses_reaped.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn kcdata_bytes_total(&self) -> u64 {
        self.kcdata_bytes_emitted.load(Ordering::Relaxed)
    }

    /// Formats the `sysctl kern.mach_corpse_kcdata_summary` (`[1, 212]`) telemetry summary string.
    pub fn format_summary(&self) -> String {
        format!(
            "active_corpses={} exc_port_sets={} exc_deliveries={} corpses_gen={} corpses_reaped={} kcdata_bytes={}",
            self.active_corpses_count(),
            self.exc_port_sets_count(),
            self.exc_deliveries_count(),
            self.corpses_generated_count(),
            self.corpses_reaped_count(),
            self.kcdata_bytes_total(),
        )
    }

    /// Alias for `format_summary()` matching RXNU `Phase20Hub..Phase27Hub` conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
