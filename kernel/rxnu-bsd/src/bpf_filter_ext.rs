#![forbid(unsafe_code)]

//! `/dev/bpf0..bpf3` `BIOC*` character device `ioctl` dispatcher, process-exit cleanup,
//! `sysctl kern.bpf_capture_summary` (`[1, 208]`) formatter, and telemetry counters.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

use super::{
    BpfFilterSubsystem, BpfInsnWire, BpfProgramWire, BIOCGBLEN_CMD, BIOCGDLT_CMD, BIOCGETIF_CMD,
    BIOCGSTATS_CMD, BIOCIMMEDIATE_CMD, BIOCPROMISC_CMD, BIOCSBLEN_CMD, BIOCSETF_CMD, BIOCSETIF_CMD,
    BIOCSFILDROP_CMD, BPF_IFNAMESIZ, BPF_IFREQ_WIRE_LEN, BPF_INSN_WIRE_LEN, BPF_MAXINSNS,
    BPF_MAX_BUFLEN, BPF_MIN_BUFLEN, BPF_PROGRAM_WIRE_LEN, MAX_BPF_SLOTS,
};

impl BpfFilterSubsystem {
    /// Services Darwin `BIOC*` character device `ioctl` operations on `/dev/bpf{slot_id}`.
    pub fn ioctl_dev_bpf(&self, slot_id: usize, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        match cmd {
            BIOCGBLEN_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let buflen = {
                    let slot = self.slots[slot_id].lock.read();
                    if !slot.is_open {
                        return Err(Errno::Ebadf);
                    }
                    slot.buflen
                };
                Self::write_user(proc, ptr, &buflen.to_le_bytes())?;
                Ok(0)
            }
            BIOCSBLEN_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let applied = Self::read_user_u32(proc, ptr)?.clamp(BPF_MIN_BUFLEN, BPF_MAX_BUFLEN);
                {
                    let mut slot = self.slots[slot_id].lock.write();
                    if !slot.is_open {
                        return Err(Errno::Ebadf);
                    }
                    slot.buflen = applied;
                    slot.store_buf.clear();
                    slot.hold_buf.clear();
                }
                Self::write_user(proc, ptr, &applied.to_le_bytes())?;
                Ok(0)
            }
            BIOCSETF_CMD => {
                let prog_raw = Self::read_user(proc, Self::require_uptr(arg_va)?, BPF_PROGRAM_WIRE_LEN)?;
                let prog = BpfProgramWire::decode(&prog_raw).ok_or(Errno::Einval)?;
                let insn_count = prog.bf_len as usize;
                if insn_count == 0 || insn_count > BPF_MAXINSNS {
                    return Err(Errno::Einval);
                }
                let insns_ptr = Self::require_uptr(prog.bf_insns_va)?;
                let byte_len = insn_count.checked_mul(BPF_INSN_WIRE_LEN).ok_or(Errno::Einval)?;
                let insns_raw = Self::read_user(proc, insns_ptr, byte_len)?;
                let mut insns = Vec::with_capacity(insn_count);
                for chunk in insns_raw.chunks_exact(BPF_INSN_WIRE_LEN) {
                    insns.push(BpfInsnWire::decode(chunk).ok_or(Errno::Einval)?);
                }
                self.install_filter_raw(slot_id, &insns)?;
                Ok(0)
            }
            BIOCPROMISC_CMD => {
                let mut slot = self.slots[slot_id].lock.write();
                if !slot.is_open {
                    return Err(Errno::Ebadf);
                }
                if slot.bound_ifname.is_empty() {
                    return Err(Errno::Einval);
                }
                slot.promisc = true;
                Ok(0)
            }
            BIOCGDLT_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let dlt = {
                    let slot = self.slots[slot_id].lock.read();
                    if !slot.is_open {
                        return Err(Errno::Ebadf);
                    }
                    slot.dlt
                };
                Self::write_user(proc, ptr, &dlt.to_le_bytes())?;
                Ok(0)
            }
            BIOCGETIF_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let mut ifreq = [0u8; BPF_IFREQ_WIRE_LEN];
                {
                    let slot = self.slots[slot_id].lock.read();
                    if !slot.is_open {
                        return Err(Errno::Ebadf);
                    }
                    if slot.bound_ifname.is_empty() {
                        return Err(Errno::Einval);
                    }
                    let src = slot.bound_ifname.as_bytes();
                    let n = src.len().min(BPF_IFNAMESIZ - 1);
                    ifreq[..n].copy_from_slice(&src[..n]);
                }
                Self::write_user(proc, ptr, &ifreq)?;
                Ok(0)
            }
            BIOCSETIF_CMD => {
                let raw = Self::read_user(proc, Self::require_uptr(arg_va)?, BPF_IFREQ_WIRE_LEN)?;
                let nul = raw[..BPF_IFNAMESIZ].iter().position(|&b| b == 0).unwrap_or(BPF_IFNAMESIZ);
                let ifname = core::str::from_utf8(&raw[..nul]).map_err(|_| Errno::Einval)?;
                let _ = self.bind_interface_raw(slot_id, ifname)?;
                Ok(0)
            }
            BIOCGSTATS_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                Self::write_user(proc, ptr, &self.slot_stats_raw(slot_id)?.encode())?;
                Ok(0)
            }
            BIOCIMMEDIATE_CMD => {
                let imm = Self::read_user_u32(proc, Self::require_uptr(arg_va)?)?;
                self.set_immediate_raw(slot_id, imm != 0)?;
                Ok(0)
            }
            BIOCSFILDROP_CMD => {
                let fildrop = Self::read_user_u32(proc, Self::require_uptr(arg_va)?)?;
                self.set_fildrop_raw(slot_id, fildrop)?;
                Ok(0)
            }
            _ => Err(Errno::Enotty),
        }
    }

    pub fn on_process_exit(&self, pid: u32) {
        if self.active_open_slots.load(Ordering::Acquire) == 0 {
            return;
        }
        for shard in &self.slots {
            let matches_pid = {
                let slot = shard.lock.read();
                slot.is_open && slot.owner_pid == pid
            };
            if matches_pid {
                let mut slot = shard.lock.write();
                if slot.is_open && slot.owner_pid == pid {
                    slot.reset(false, 0);
                    self.active_open_slots.fetch_sub(1, Ordering::Release);
                }
            }
        }
    }

    #[inline]
    pub fn open_slots_count(&self) -> usize {
        self.active_open_slots.load(Ordering::Acquire)
    }

    #[inline]
    pub fn filters_installed_count(&self) -> u64 {
        self.filters_installed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn packets_seen_count(&self) -> u64 {
        self.packets_seen.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn packets_matched_count(&self) -> u64 {
        self.packets_matched.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn packets_dropped_count(&self) -> u64 {
        self.packets_filtered_out
            .load(Ordering::Relaxed)
            .saturating_add(self.packets_buf_dropped.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn captured_bytes_count(&self) -> u64 {
        self.captured_bytes.load(Ordering::Relaxed)
    }

    pub fn format_summary(&self) -> String {
        format!(
            "open_slots={} filters_installed={} pkts_seen={} pkts_matched={} pkts_filtered={} captured_bytes={}",
            self.open_slots_count(),
            self.filters_installed_count(),
            self.packets_seen_count(),
            self.packets_matched_count(),
            self.packets_filtered_out.load(Ordering::Relaxed),
            self.captured_bytes_count(),
        )
    }

    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 { Err(Errno::Efault) } else { Ok(arg_va) }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task.vm.lock().read_user_bytes(uptr, len).map_err(Errno::from_kern_return)
    }

    #[inline]
    fn read_user_u32(proc: &BsdProcess, uptr: u64) -> BsdResult<u32> {
        let raw = Self::read_user(proc, uptr, 4)?;
        Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task.vm.lock().write_user_bytes(uptr, data).map_err(Errno::from_kern_return)
    }
}
