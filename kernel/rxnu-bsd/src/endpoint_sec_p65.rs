#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `endpoint_sec.rs`.

use super::*;
use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::IpcPort;
use rxnu_mach::KernelObject;
use crate::proc::BsdProcess;

impl EndpointSecSubsystem {
    /// Handles Darwin `#538 task_inspect_for_pid` (`is_read == false`) and
    /// `#539 task_read_for_pid` (`is_read == true`).
    pub fn handle_sys_task_inspect_or_read_for_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
        is_read: bool,
    ) -> BsdResult<i64> {
        let _target_tport = frame.arg0_rdi as u32;
        let pid_i32 = frame.arg1_rsi as i32;
        let port_out_va = frame.arg2_rdx;

        if port_out_va == 0 || pid_i32 <= 0 {
            return Err(Errno::Einval);
        }
        let target_pid = pid_i32 as u32;
        let caller_euid = proc.euid.load(Ordering::Acquire);

        let target_uid = if target_pid == proc.pid {
            caller_euid
        } else {
            let g = proc.vfs.proc_signals.lock();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            if meta.sigs.strong_count() == 0 {
                return Err(Errno::Esrch);
            }
            meta.uid.load(Ordering::Acquire)
        };

        if (is_read && target_pid == 1 && caller_euid != 0)
            || (caller_euid != 0 && caller_euid != target_uid)
        {
            self.port_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let port_name = proc
            .task
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: target_pid,
                uid: target_uid,
            }))
            .map_err(Errno::from_kern_return)?;

        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(port_out_va, &port_name.raw().to_le_bytes())
        {
            let _ = proc.task.ipc.lock().deallocate_port(port_name);
            return Err(Errno::from_kern_return(kr));
        }

        if is_read {
            self.read_ports_granted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inspect_ports_granted.fetch_add(1, Ordering::Relaxed);
        }
        Ok(0)
    }

    /// Convenience wrapper for `#538 task_inspect_for_pid`.
    #[inline]
    pub fn handle_sys_task_inspect_for_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_sys_task_inspect_or_read_for_pid(proc, frame, false)
    }

    /// Convenience wrapper for `#539 task_read_for_pid`.
    #[inline]
    pub fn handle_sys_task_read_for_pid(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.handle_sys_task_inspect_or_read_for_pid(proc, frame, true)
    }

    /// Handles Darwin `#552 record_system_event(type, subsystem, event_str_va, payload_str_va)`.
    pub fn handle_sys_record_system_event(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let event_type = frame.arg0_rdi as u32;
        let subsystem = frame.arg1_rsi as u32;
        let event_str_va = frame.arg2_rdx;
        let payload_str_va = frame.arg3_r10;

        if event_str_va == 0 {
            return Err(Errno::Einval);
        }

        let (event, payload) = {
            let mut vm = proc.task.vm.lock();
            let ev = copyin_bounded_utf8(&mut vm, event_str_va, SYSTEM_EVENT_MAX_STR)?;
            let pl = if payload_str_va == 0 {
                String::new()
            } else {
                copyin_bounded_utf8(&mut vm, payload_str_va, SYSTEM_EVENT_MAX_STR)?
            };
            (ev, pl)
        };

        let seq = self.next_sys_event_seq.fetch_add(1, Ordering::Relaxed);
        let rec = SystemEventRecord {
            seq,
            pid: proc.pid,
            event_type,
            subsystem,
            event,
            payload,
        };

        {
            let mut ring = self.system_events.write();
            if ring.len() >= SYSTEM_EVENT_RING_CAP {
                let _ = ring.pop_front();
            }
            ring.push_back(rec);
            self.system_event_count.store(ring.len(), Ordering::Release);
        }
        self.sys_events_recorded.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }
}
