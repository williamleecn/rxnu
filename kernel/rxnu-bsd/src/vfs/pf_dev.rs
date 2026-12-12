//! Stage M58 (`v10.3.0`) — Darwin `/dev/pf` Character Device `SYS_IOCTL` (`#54`) Dispatcher
//! (`xnu/bsd/net/pf_ioctl.c`, `xnu/bsd/net/pfvar.h`).

use alloc::sync::Arc;
use rxnu_hal::time::wall_clock_unix_us;
use rxnu_net::{
    PfRule, DIOCADDRULE_LITE, DIOCBEGINRULES_LITE, DIOCCLRRULECTRS, DIOCCLRSTATES_LITE,
    DIOCCLRSTATUS, DIOCCOMMITRULES_LITE, DIOCGETRULES_LITE, DIOCGETRULE_LITE, DIOCGETSTATES_LITE,
    DIOCGETSTATUS, DIOCSTART, DIOCSTOP, PF_RULE_IOCTL_WIRE_SIZE, PF_STATES_IOCTL_WIRE_SIZE,
    PF_STATE_WIRE_SIZE,
};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub fn handle_pf_device_ioctl(
    proc: &Arc<BsdProcess>,
    cmd: u64,
    arg_uptr: u64,
) -> BsdResult<i64> {
    let pf = &proc.vfs.net_stack.pf;
    match cmd {
        DIOCSTART => {
            let (now_sec, _) = wall_clock_unix_us();
            if !pf.start(now_sec.max(0) as u64) {
                return Err(Errno::Eexist);
            }
            Ok(0)
        }
        DIOCSTOP => {
            if !pf.stop() {
                return Err(Errno::Enoent);
            }
            Ok(0)
        }
        DIOCCLRSTATUS => {
            pf.clear_status_counters();
            Ok(0)
        }
        DIOCCLRRULECTRS => {
            pf.clear_rule_counters();
            Ok(0)
        }
        DIOCGETSTATUS => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let status_bytes = pf.encode_pf_status();
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &status_bytes)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        DIOCBEGINRULES_LITE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let ticket = pf.begin_rules_transaction() as u64;
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &ticket.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        DIOCCOMMITRULES_LITE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 8)
                .map_err(Errno::from_kern_return)?;
            let ticket = u64::from_le_bytes(raw.try_into().unwrap()) as u32;
            pf.commit_rules_transaction(ticket)
                .map_err(|_| Errno::Ebusy)?;
            Ok(0)
        }
        DIOCADDRULE_LITE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, PF_RULE_IOCTL_WIRE_SIZE)
                .map_err(Errno::from_kern_return)?;
            let (ticket, _in_nr, rule) = PfRule::decode_ioctl_wire(&raw).ok_or(Errno::Einval)?;
            let assigned_nr = pf.add_staged_rule(ticket, rule).map_err(|_| Errno::Ebusy)?;
            let mut out = raw;
            out[4..8].copy_from_slice(&assigned_nr.to_le_bytes());
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        DIOCGETRULES_LITE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let mut out = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, PF_RULE_IOCTL_WIRE_SIZE)
                .map_err(Errno::from_kern_return)?;
            let (ticket, count) = pf.get_active_rules_meta();
            out[0..4].copy_from_slice(&ticket.to_le_bytes());
            out[4..8].copy_from_slice(&count.to_le_bytes());
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        DIOCGETRULE_LITE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, PF_RULE_IOCTL_WIRE_SIZE)
                .map_err(Errno::from_kern_return)?;
            let nr = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
            let (ticket, rule) = pf.get_active_rule(nr).ok_or(Errno::Einval)?;
            let out = rule.encode_ioctl_wire(ticket, nr);
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        DIOCCLRSTATES_LITE => {
            let killed = pf.clear_states();
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &killed.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            Ok(0)
        }
        DIOCGETSTATES_LITE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, PF_STATES_IOCTL_WIRE_SIZE)
                .map_err(Errno::from_kern_return)?;
            let cap_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            let buf_va = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            let blob = pf.snapshot_states_wire();
            let total_len = blob.len() as u32;
            let total_cnt = (blob.len() / PF_STATE_WIRE_SIZE) as u32;
            if buf_va != 0 && cap_len > 0 && !blob.is_empty() {
                let take = cap_len.min(blob.len());
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_va, &blob[..take])
                    .map_err(Errno::from_kern_return)?;
            }
            let mut hdr = [0u8; PF_STATES_IOCTL_WIRE_SIZE];
            hdr[0..4].copy_from_slice(&total_len.to_le_bytes());
            hdr[4..8].copy_from_slice(&total_cnt.to_le_bytes());
            hdr[8..16].copy_from_slice(&buf_va.to_le_bytes());
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &hdr)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}
