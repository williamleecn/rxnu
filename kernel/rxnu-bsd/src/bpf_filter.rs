#![forbid(unsafe_code)]

//! Stage M127 (`v24.2.0`, Phase XXVI) — Darwin `BPF` (`/dev/bpf0..bpf3`) Safe Single-Pass DAG
//! Bytecode Verifier & Execution VM (`<= 512` insns), Store/Hold Double-Buffer Capture Ring,
//! `BIOCSETIF` / `BIOCSETF` / `BIOCIMMEDIATE` / `BIOCGSTATS` Packet Tap/Injection Subsystem, &
//! `sysctl kern.bpf_capture_summary` (`[1, 208]`).

pub use crate::bpf_filter_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/bpf0..bpf3` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_BPF_FILTER: BpfFilterSubsystem = BpfFilterSubsystem::new();

/// Validates a classic BPF instruction slice (`1..=512` insns) in a single O(N) forward-DAG pass.
pub fn validate_bpf_program_raw(insns: &[BpfInsnWire]) -> BsdResult<()> {
    if insns.is_empty() || insns.len() > BPF_MAXINSNS {
        return Err(Errno::Einval);
    }
    let last_code = insns[insns.len() - 1].code;
    if last_code != BPF_RET_K && last_code != BPF_RET_A {
        return Err(Errno::Einval);
    }
    let prog_len = insns.len();
    for (pc, insn) in insns.iter().enumerate() {
        let next_pc = pc.checked_add(1).ok_or(Errno::Einval)?;
        match insn.code {
            BPF_LD_H_ABS | BPF_LD_B_ABS | BPF_LD_W_ABS | BPF_LD_W_LEN | BPF_ALU_ADD_K
            | BPF_ALU_AND_K | BPF_ALU_RSH_K | BPF_RET_K | BPF_RET_A => {}
            BPF_ALU_DIV_K if insn.k == 0 => return Err(Errno::Einval),
            BPF_ALU_DIV_K => {}
            BPF_JMP_JA => {
                if next_pc.checked_add(insn.k as usize).ok_or(Errno::Einval)? >= prog_len {
                    return Err(Errno::Einval);
                }
            }
            BPF_JMP_JEQ_K | BPF_JMP_JGT_K | BPF_JMP_JSET_K => {
                let t_true = next_pc.checked_add(insn.jt as usize).ok_or(Errno::Einval)?;
                let t_false = next_pc.checked_add(insn.jf as usize).ok_or(Errno::Einval)?;
                if t_true >= prog_len || t_false >= prog_len {
                    return Err(Errno::Einval);
                }
            }
            _ => return Err(Errno::Einval),
        }
    }
    Ok(())
}

/// Evaluates a classic BPF filter program over `packet`, returning snaplen (`0` = drop).
pub fn eval_bpf_program_raw(insns: &[BpfInsnWire], packet: &[u8]) -> u32 {
    if insns.is_empty() {
        return 0;
    }
    let (mut a, mut pc, mut steps, prog_len) = (0u32, 0usize, 0usize, insns.len());
    while pc < prog_len && steps < BPF_MAXINSNS {
        steps += 1;
        let insn = insns[pc];
        match insn.code {
            BPF_LD_B_ABS => {
                let Some(&b) = packet.get(insn.k as usize) else { return 0 };
                a = u32::from(b);
                pc += 1;
            }
            BPF_LD_H_ABS => {
                let off = insn.k as usize;
                let Some(s) = off.checked_add(2).and_then(|end| packet.get(off..end)) else {
                    return 0;
                };
                a = u32::from(u16::from_be_bytes([s[0], s[1]]));
                pc += 1;
            }
            BPF_LD_W_ABS => {
                let off = insn.k as usize;
                let Some(s) = off.checked_add(4).and_then(|end| packet.get(off..end)) else {
                    return 0;
                };
                a = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                pc += 1;
            }
            BPF_LD_W_LEN => {
                a = u32::try_from(packet.len()).unwrap_or(u32::MAX);
                pc += 1;
            }
            BPF_JMP_JA => {
                let Some(next) = pc.checked_add(1).and_then(|n| n.checked_add(insn.k as usize)) else {
                    return 0;
                };
                if next >= prog_len {
                    return 0;
                }
                pc = next;
            }
            BPF_JMP_JEQ_K | BPF_JMP_JGT_K | BPF_JMP_JSET_K => {
                let cond = match insn.code {
                    BPF_JMP_JEQ_K => a == insn.k,
                    BPF_JMP_JGT_K => a > insn.k,
                    _ => (a & insn.k) != 0,
                };
                let delta = if cond { insn.jt as usize } else { insn.jf as usize };
                let Some(next) = pc.checked_add(1).and_then(|n| n.checked_add(delta)) else {
                    return 0;
                };
                if next >= prog_len {
                    return 0;
                }
                pc = next;
            }
            BPF_ALU_ADD_K => {
                a = a.wrapping_add(insn.k);
                pc += 1;
            }
            BPF_ALU_AND_K => {
                a &= insn.k;
                pc += 1;
            }
            BPF_ALU_RSH_K => {
                a = a.checked_shr(insn.k).unwrap_or(0);
                pc += 1;
            }
            BPF_ALU_DIV_K => {
                let Some(q) = a.checked_div(insn.k) else { return 0 };
                a = q;
                pc += 1;
            }
            BPF_RET_K => return insn.k,
            BPF_RET_A => return a,
            _ => return 0,
        }
    }
    0
}

#[inline]
fn resolve_rxnu_ifname_dlt(raw_ifname: &str) -> Option<(&str, u32)> {
    match raw_ifname.split('\0').next().unwrap_or("") {
        name @ ("en0" | "en1") => Some((name, DLT_EN10MB)),
        name @ ("lo0" | "utun0" | "utun1" | "utun2" | "utun3" | "utun4" | "utun5" | "utun6" | "utun7") => {
            Some((name, DLT_NULL))
        }
        _ => None,
    }
}

struct BpfSlotState {
    is_open: bool,
    owner_pid: u32,
    buflen: u32,
    bound_ifname: String,
    dlt: u32,
    promisc: bool,
    immediate: bool,
    fildrop: u32,
    has_filter: bool,
    filter: Vec<BpfInsnWire>,
    store_buf: Vec<u8>,
    hold_buf: Vec<u8>,
    bs_recv: u32,
    bs_drop: u32,
    record_seq: u32,
}

impl BpfSlotState {
    const fn new() -> Self {
        Self {
            is_open: false, owner_pid: 0, buflen: BPF_DEFAULT_BUFLEN, bound_ifname: String::new(),
            dlt: DLT_NULL, promisc: false, immediate: false, fildrop: BPF_FILDROP_PASS,
            has_filter: false, filter: Vec::new(), store_buf: Vec::new(), hold_buf: Vec::new(),
            bs_recv: 0, bs_drop: 0, record_seq: 0,
        }
    }

    fn reset(&mut self, is_open: bool, pid: u32) {
        self.is_open = is_open;
        self.owner_pid = pid;
        self.buflen = BPF_DEFAULT_BUFLEN;
        self.bound_ifname.clear();
        self.dlt = DLT_NULL;
        self.promisc = false;
        self.immediate = false;
        self.fildrop = BPF_FILDROP_PASS;
        self.has_filter = false;
        self.filter.clear();
        self.store_buf.clear();
        self.hold_buf.clear();
        self.bs_recv = 0;
        self.bs_drop = 0;
        self.record_seq = 0;
    }
}

/// Kernel-wide Stage M127 (`v24.2.0`) Darwin `BPF` (`/dev/bpf0..bpf3`) Safe Single-Pass DAG
/// Bytecode Verifier, Execution VM, & Store/Hold Double-Buffer Capture Ring Subsystem.
pub struct BpfFilterSubsystem {
    slots: IrqRwLock<[BpfSlotState; MAX_BPF_SLOTS]>,
    filters_installed: AtomicU64,
    packets_seen: AtomicU64,
    packets_matched: AtomicU64,
    packets_filtered_out: AtomicU64,
    packets_buf_dropped: AtomicU64,
    captured_bytes: AtomicU64,
}

impl Default for BpfFilterSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl BpfFilterSubsystem {
    /// Const-constructible `/dev/bpf0..bpf3` subsystem with 4 closed Store/Hold capture slots.
    pub const fn new() -> Self {
        Self {
            slots: IrqRwLock::new([
                BpfSlotState::new(), BpfSlotState::new(), BpfSlotState::new(), BpfSlotState::new(),
            ]),
            filters_installed: AtomicU64::new(0),
            packets_seen: AtomicU64::new(0),
            packets_matched: AtomicU64::new(0),
            packets_filtered_out: AtomicU64::new(0),
            packets_buf_dropped: AtomicU64::new(0),
            captured_bytes: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn validate_bpf_program_raw(insns: &[BpfInsnWire]) -> BsdResult<()> {
        validate_bpf_program_raw(insns)
    }

    #[inline]
    pub fn eval_bpf_program_raw(insns: &[BpfInsnWire], packet: &[u8]) -> u32 {
        eval_bpf_program_raw(insns, packet)
    }

    /// Opens `/dev/bpf{slot_id}` for `pid` (`Eperm` if `caller_euid != 0`, `Enxio`, or `Ebusy`).
    pub fn open_slot_for_pid_raw(&self, caller_euid: u32, pid: u32, slot_id: usize) -> BsdResult<()> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let mut slots = self.slots.write();
        if slots[slot_id].is_open {
            return Err(Errno::Ebusy);
        }
        slots[slot_id].reset(true, pid);
        Ok(())
    }

    /// Closes `/dev/bpf{slot_id}` and clears its Store/Hold buffers and installed filter.
    pub fn close_slot_raw(&self, slot_id: usize) {
        if slot_id < MAX_BPF_SLOTS {
            self.slots.write()[slot_id].reset(false, 0);
        }
    }

    #[inline]
    pub fn is_slot_open(&self, slot_id: usize) -> bool {
        slot_id < MAX_BPF_SLOTS && self.slots.read()[slot_id].is_open
    }

    /// Binds open `slot_id` to `"lo0"`, `"en0"`, `"en1"`, or `"utun0".."utun7"` (`Enxio` otherwise).
    pub fn bind_interface_raw(&self, slot_id: usize, ifname: &str) -> BsdResult<u32> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let (canon_ifname, dlt) = resolve_rxnu_ifname_dlt(ifname).ok_or(Errno::Enxio)?;
        let mut slots = self.slots.write();
        let slot = &mut slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        slot.bound_ifname = String::from(canon_ifname);
        slot.dlt = dlt;
        slot.store_buf.clear();
        slot.hold_buf.clear();
        Ok(dlt)
    }

    /// Validates `insns` and installs the filter on open `slot_id`, incrementing `filters_installed`.
    pub fn install_filter_raw(&self, slot_id: usize, insns: &[BpfInsnWire]) -> BsdResult<()> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        Self::validate_bpf_program_raw(insns)?;
        let mut slots = self.slots.write();
        let slot = &mut slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        slot.filter.clear();
        slot.filter.extend_from_slice(insns);
        slot.has_filter = true;
        slot.store_buf.clear();
        slot.hold_buf.clear();
        self.filters_installed.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn set_immediate_raw(&self, slot_id: usize, immediate: bool) -> BsdResult<()> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let mut slots = self.slots.write();
        if !slots[slot_id].is_open {
            return Err(Errno::Ebadf);
        }
        slots[slot_id].immediate = immediate;
        Ok(())
    }

    pub fn set_fildrop_raw(&self, slot_id: usize, fildrop: u32) -> BsdResult<()> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let mut slots = self.slots.write();
        if !slots[slot_id].is_open {
            return Err(Errno::Ebadf);
        }
        slots[slot_id].fildrop = fildrop;
        Ok(())
    }

    /// Evaluates installed filter (default `65535`) and appends `20B` `BPF_WORDALIGN` header +
    /// captured slice padded to 4B boundary into the slot's Store/Hold double-buffer ring.
    pub fn inject_or_tap_packet_raw(&self, slot_id: usize, packet: &[u8]) -> BsdResult<usize> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        if packet.len() > BPF_MAX_PACKET_LEN {
            return Err(Errno::Emsgsize);
        }
        let mut slots = self.slots.write();
        let slot = &mut slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }

        self.packets_seen.fetch_add(1, Ordering::Relaxed);
        slot.bs_recv = slot.bs_recv.saturating_add(1);
        let snaplen = if slot.has_filter {
            Self::eval_bpf_program_raw(&slot.filter, packet)
        } else {
            BPF_DEFAULT_ACCEPT_ALL_SNAPLEN
        };
        let _ = (slot.immediate, slot.fildrop, slot.promisc);

        if snaplen == 0 {
            slot.bs_drop = slot.bs_drop.saturating_add(1);
            self.packets_filtered_out.fetch_add(1, Ordering::Relaxed);
            return Ok(packet.len());
        }

        let cap_len = packet.len().min(snaplen as usize);
        let unaligned_len = BPF_HDR_WIRE_LEN + cap_len;
        let aligned_len = bpf_wordalign(unaligned_len);
        let buflen = slot.buflen as usize;

        if slot.store_buf.len().saturating_add(aligned_len) > buflen {
            if slot.hold_buf.is_empty() && !slot.store_buf.is_empty() && aligned_len <= buflen {
                core::mem::swap(&mut slot.store_buf, &mut slot.hold_buf);
            }
            if slot.store_buf.len().saturating_add(aligned_len) > buflen {
                slot.bs_drop = slot.bs_drop.saturating_add(1);
                self.packets_buf_dropped.fetch_add(1, Ordering::Relaxed);
                return Ok(packet.len());
            }
        }

        slot.record_seq = slot.record_seq.wrapping_add(1);
        let hdr = BpfHdrWire::new(1, slot.record_seq, cap_len as u32, packet.len() as u32);
        slot.store_buf.extend_from_slice(&hdr.encode());
        slot.store_buf.extend_from_slice(&packet[..cap_len]);
        let pad_bytes = aligned_len - unaligned_len;
        if pad_bytes > 0 {
            slot.store_buf.extend_from_slice(&[0u8; 4][..pad_bytes]);
        }

        self.packets_matched.fetch_add(1, Ordering::Relaxed);
        self.captured_bytes.fetch_add(cap_len as u64, Ordering::Relaxed);
        Ok(packet.len())
    }

    /// Rotates Store -> Hold buffer and drains captured BPF records into `dst` (`Eagain` if empty).
    pub fn read_captured_bytes(&self, slot_id: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let mut slots = self.slots.write();
        let slot = &mut slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        if dst.is_empty() {
            return Ok(0);
        }
        if slot.hold_buf.is_empty() {
            if slot.store_buf.is_empty() {
                return Err(Errno::Eagain);
            }
            core::mem::swap(&mut slot.store_buf, &mut slot.hold_buf);
        }
        let take = dst.len().min(slot.hold_buf.len());
        dst[..take].copy_from_slice(&slot.hold_buf[..take]);
        if take == slot.hold_buf.len() {
            slot.hold_buf.clear();
        } else {
            slot.hold_buf.drain(..take);
        }
        Ok(take)
    }

    pub fn slot_stats_raw(&self, slot_id: usize) -> BsdResult<BpfStatWire> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let slots = self.slots.read();
        let slot = &slots[slot_id];
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        Ok(BpfStatWire::new(slot.bs_recv, slot.bs_drop))
    }

    pub fn poll_readiness(&self, slot_id: usize) -> (usize, bool) {
        if slot_id >= MAX_BPF_SLOTS {
            return (0, false);
        }
        let slots = self.slots.read();
        let slot = &slots[slot_id];
        if !slot.is_open {
            return (0, false);
        }
        (slot.hold_buf.len().saturating_add(slot.store_buf.len()), true)
    }

    /// Services Darwin `BIOC*` character device `ioctl` operations on `/dev/bpf{slot_id}`.
    pub fn ioctl_dev_bpf(&self, slot_id: usize, cmd: u64, arg_va: u64, proc: &BsdProcess) -> BsdResult<i64> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        match cmd {
            BIOCGBLEN_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let buflen = {
                    let slots = self.slots.read();
                    if !slots[slot_id].is_open {
                        return Err(Errno::Ebadf);
                    }
                    slots[slot_id].buflen
                };
                Self::write_user(proc, ptr, &buflen.to_le_bytes())?;
                Ok(0)
            }
            BIOCSBLEN_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let applied = Self::read_user_u32(proc, ptr)?.clamp(BPF_MIN_BUFLEN, BPF_MAX_BUFLEN);
                {
                    let mut slots = self.slots.write();
                    let slot = &mut slots[slot_id];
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
                let mut slots = self.slots.write();
                let slot = &mut slots[slot_id];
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
                    let slots = self.slots.read();
                    if !slots[slot_id].is_open {
                        return Err(Errno::Ebadf);
                    }
                    slots[slot_id].dlt
                };
                Self::write_user(proc, ptr, &dlt.to_le_bytes())?;
                Ok(0)
            }
            BIOCGETIF_CMD => {
                let ptr = Self::require_uptr(arg_va)?;
                let mut ifreq = [0u8; BPF_IFREQ_WIRE_LEN];
                {
                    let slots = self.slots.read();
                    let slot = &slots[slot_id];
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
        let mut slots = self.slots.write();
        for slot in slots.iter_mut() {
            if slot.is_open && slot.owner_pid == pid {
                slot.reset(false, 0);
            }
        }
    }

    pub fn open_slots_count(&self) -> usize {
        self.slots.read().iter().filter(|s| s.is_open).count()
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
