#![forbid(unsafe_code)]

//! Stage M127 (`v24.2.0`, Phase XXVI) — Darwin `BPF` (`/dev/bpf0..bpf3`) Safe Single-Pass DAG
//! Bytecode Verifier & Execution VM (`<= 512` insns), Store/Hold Double-Buffer Capture Ring,
//! `BIOCSETIF` / `BIOCSETF` / `BIOCIMMEDIATE` / `BIOCGSTATS` Packet Tap/Injection Subsystem, &
//! `sysctl kern.bpf_capture_summary` (`[1, 208]`).

#[path = "bpf_filter_p65.rs"]
mod bpf_filter_p65;

pub use crate::bpf_filter_consts::*;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use crate::errno::{BsdResult, Errno};

#[path = "bpf_filter_ext.rs"]
mod bpf_filter_ext;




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

#[repr(align(64))]
struct AlignedBpfSlot {
    lock: IrqRwLock<BpfSlotState>,
}

impl AlignedBpfSlot {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BpfSlotState::new()),
        }
    }
}

/// Alignment in bytes of each per-slot `/dev/bpf0..bpf3` lock shard (`64` bytes).
pub const BPF_SLOT_SHARD_ALIGN: usize = core::mem::align_of::<AlignedBpfSlot>();

/// Kernel-wide Stage M127 (`v24.2.0`) Darwin `BPF` (`/dev/bpf0..bpf3`) Safe Single-Pass DAG
/// Bytecode Verifier, Execution VM, & Store/Hold Double-Buffer Capture Ring Subsystem.
pub struct BpfFilterSubsystem {
    slots: [AlignedBpfSlot; MAX_BPF_SLOTS],
    active_open_slots: AtomicUsize,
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
            slots: [
                AlignedBpfSlot::new(),
                AlignedBpfSlot::new(),
                AlignedBpfSlot::new(),
                AlignedBpfSlot::new(),
            ],
            active_open_slots: AtomicUsize::new(0),
            filters_installed: AtomicU64::new(0),
            packets_seen: AtomicU64::new(0),
            packets_matched: AtomicU64::new(0),
            packets_filtered_out: AtomicU64::new(0),
            packets_buf_dropped: AtomicU64::new(0),
            captured_bytes: AtomicU64::new(0),
        }
    }

    /// Returns the addresses of each 64-byte-aligned per-slot lock shard.
    #[inline]
    pub fn slot_shard_addrs(&self) -> [usize; MAX_BPF_SLOTS] {
        [
            (&self.slots[0] as *const AlignedBpfSlot) as usize,
            (&self.slots[1] as *const AlignedBpfSlot) as usize,
            (&self.slots[2] as *const AlignedBpfSlot) as usize,
            (&self.slots[3] as *const AlignedBpfSlot) as usize,
        ]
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
        let mut slot = self.slots[slot_id].lock.write();
        if slot.is_open {
            return Err(Errno::Ebusy);
        }
        slot.reset(true, pid);
        self.active_open_slots.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Closes `/dev/bpf{slot_id}` and clears its Store/Hold buffers and installed filter.
    pub fn close_slot_raw(&self, slot_id: usize) {
        if slot_id >= MAX_BPF_SLOTS || self.active_open_slots.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut slot = self.slots[slot_id].lock.write();
        if slot.is_open {
            slot.reset(false, 0);
            self.active_open_slots.fetch_sub(1, Ordering::Release);
        }
    }

    #[inline]
    pub fn is_slot_open(&self, slot_id: usize) -> bool {
        slot_id < MAX_BPF_SLOTS
            && self.active_open_slots.load(Ordering::Acquire) != 0
            && self.slots[slot_id].lock.read().is_open
    }

    /// Binds open `slot_id` to `"lo0"`, `"en0"`, `"en1"`, or `"utun0".."utun7"` (`Enxio` otherwise).
    pub fn bind_interface_raw(&self, slot_id: usize, ifname: &str) -> BsdResult<u32> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        let (canon_ifname, dlt) = resolve_rxnu_ifname_dlt(ifname).ok_or(Errno::Enxio)?;
        if self.active_open_slots.load(Ordering::Acquire) == 0 {
            return Err(Errno::Ebadf);
        }
        let mut slot = self.slots[slot_id].lock.write();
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
        if self.active_open_slots.load(Ordering::Acquire) == 0 {
            return Err(Errno::Ebadf);
        }
        let mut slot = self.slots[slot_id].lock.write();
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
        if self.active_open_slots.load(Ordering::Acquire) == 0 {
            return Err(Errno::Ebadf);
        }
        let mut slot = self.slots[slot_id].lock.write();
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        slot.immediate = immediate;
        Ok(())
    }

    pub fn set_fildrop_raw(&self, slot_id: usize, fildrop: u32) -> BsdResult<()> {
        if slot_id >= MAX_BPF_SLOTS {
            return Err(Errno::Enxio);
        }
        if self.active_open_slots.load(Ordering::Acquire) == 0 {
            return Err(Errno::Ebadf);
        }
        let mut slot = self.slots[slot_id].lock.write();
        if !slot.is_open {
            return Err(Errno::Ebadf);
        }
        slot.fildrop = fildrop;
        Ok(())
    }
}
