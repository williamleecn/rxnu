#![forbid(unsafe_code)]

//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity definitions for:
//! - `bsd/sys/imgact.h` & `bsd/kern/kern_exec.c:610-705` (`IMG_SHSIZE`, `IMGPF_*`, `#!` parser)
//! - `bsd/kern/socket_flows.h` (`SOFLOW_HASH_SIZE`, `SOFLOWF_SO_DELAYED_DEAD`, `SocketFlowTable`)
//! - `bsd/kern/mem_acct.h` (`MEMACCT_PRESOFTLIMIT`..`MEMACCT_HARDLIMIT`, `MemAcctSubsystemTracker`)
//! - `bsd/sys/buf.h`, `bsd/sys/buf_internal.h`, and `bsd/sys/bitstring.h`
//!
//! Verified notes from `xnu-12377.121.6`:
//! - `IMG_SHSIZE` and `IMGPF_*` live in `bsd/sys/imgact.h`. `IMGPF_MAC_SIGNED` is absent.
//! - `B_AGE` and `B_FILTER` are not defined in `bsd/sys/buf.h`.
//! - `mem_acct.h` defines `MEMACCT_PRESOFTLIMIT=1`, `MEMACCT_SOFTLIMIT=2`, `MEMACCT_HARDLIMIT=3`.

use alloc::vec::Vec;

// ============================================================================
// 1. bsd/sys/imgact.h & kern_exec.c — IMGPF_* flags & #! shebang parser
// ============================================================================

pub const IMG_SHSIZE: usize = 512;

pub const IMGPF_NONE: u32 = 0x0000_0000;
pub const IMGPF_INTERPRET: u32 = 0x0000_0001;
pub const IMGPF_RESERVED: u32 = 0x0000_0002;
pub const IMGPF_WAS_64BIT_ADDR: u32 = 0x0000_0004;
pub const IMGPF_IS_64BIT_ADDR: u32 = 0x0000_0008;
pub const IMGPF_SPAWN: u32 = 0x0000_0010;
pub const IMGPF_DISABLE_ASLR: u32 = 0x0000_0020;
pub const IMGPF_ALLOW_DATA_EXEC: u32 = 0x0000_0040;
pub const IMGPF_3P_PLUGINS: u32 = 0x0000_0080;
pub const IMGPF_EXEC: u32 = 0x0000_0100;
pub const IMGPF_HIGH_BITS_ASLR: u32 = 0x0000_0200;
pub const IMGPF_IS_64BIT_DATA: u32 = 0x0000_0400;
pub const IMGPF_DRIVER: u32 = 0x0000_0800;
pub const IMGPF_RESLIDE: u32 = 0x0000_1000;
pub const IMGPF_PLUGIN_HOST_DISABLE_A_KEYS: u32 = 0x0000_2000;
pub const IMGPF_HW_TPRO: u32 = 0x0000_4000;
pub const IMGPF_HARDENED_HEAP: u32 = 0x0000_8000;
pub const IMGPF_ROSETTA: u32 = 0x1000_0000;
pub const IMGPF_ALT_ROSETTA: u32 = 0x2000_0000;
pub const IMGPF_NOJOP: u32 = 0x8000_0000;

/// Darwin `ENOEXEC` errno returned for malformed `#!` lines.
pub const ENOEXEC_ERRNO: i32 = 8;

/// Parsed interpreter path and optional single combined argument from `#!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedShebang<'a> {
    pub interpreter: &'a [u8],
    pub arg: Option<&'a [u8]>,
}

#[inline]
const fn is_sh_eol(b: u8) -> bool {
    b == b'\n' || b == b'\r' || b == 0
}

#[inline]
const fn is_sh_ws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Parses a `#!` shebang line using XNU `exec_shell_imgact` (`bsd/kern/kern_exec.c:613-700`).
/// Returns `Ok(None)` if `header` does not begin with `#!`, `Err(ENOEXEC_ERRNO)` if empty or
/// unterminated within `IMG_SHSIZE` (512) bytes.
pub fn parse_exec_shebang_512(header: &[u8]) -> Result<Option<ParsedShebang<'_>>, i32> {
    if header.len() < 2 || header[0] != b'#' || header[1] != b'!' {
        return Ok(None);
    }
    let limit = if header.len() < IMG_SHSIZE {
        header.len()
    } else {
        IMG_SHSIZE
    };
    let slice = &header[..limit];

    let mut i = 2;
    while i < limit {
        if is_sh_eol(slice[i]) {
            return Err(ENOEXEC_ERRNO);
        }
        if !is_sh_ws(slice[i]) {
            break;
        }
        i += 1;
    }
    if i >= limit {
        return Err(ENOEXEC_ERRNO);
    }
    let line_start = i;

    while i < limit && !is_sh_eol(slice[i]) {
        i += 1;
    }
    // Require an EOL within IMG_SHSIZE bytes (if the full 512B window had no EOL -> ENOEXEC).
    if i == IMG_SHSIZE {
        return Err(ENOEXEC_ERRNO);
    }

    // Trim trailing whitespace/EOL.
    let mut line_end = i;
    while line_end > line_start && (is_sh_eol(slice[line_end - 1]) || is_sh_ws(slice[line_end - 1]))
    {
        line_end -= 1;
    }
    if line_end <= line_start {
        return Err(ENOEXEC_ERRNO);
    }

    // Split interpreter token from optional combined argument string.
    let mut interp_end = line_start;
    while interp_end < line_end && !is_sh_ws(slice[interp_end]) {
        interp_end += 1;
    }
    let interpreter = &slice[line_start..interp_end];

    let mut arg_start = interp_end;
    while arg_start < line_end && is_sh_ws(slice[arg_start]) {
        arg_start += 1;
    }
    let arg = if arg_start < line_end {
        Some(&slice[arg_start..line_end])
    } else {
        None
    };

    Ok(Some(ParsedShebang { interpreter, arg }))
}

// ============================================================================
// 2. bsd/kern/socket_flows.h — Per-socket flow accounting table
// ============================================================================

pub const SOFLOW_HASH_SIZE: usize = 16;
pub const SOFLOWF_SO_DELAYED_DEAD: u64 = 0x0001;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketFlowEntry {
    pub flow_hash: u32,
    pub local_port: u16,
    pub remote_port: u16,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_used_mach_time: u64,
}

/// Bounded LRU/idle-evicting per-socket flow table mirroring `struct soflow_db`.
#[derive(Debug, Clone)]
pub struct SocketFlowTable {
    max_entries: usize,
    entries: Vec<SocketFlowEntry>,
    pub db_flags: u64,
}

impl SocketFlowTable {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Vec::new(),
            db_flags: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, flow_hash: u32) -> Option<&SocketFlowEntry> {
        self.entries.iter().find(|e| e.flow_hash == flow_hash)
    }

    /// Records traffic on `flow_hash`, evicting the oldest `last_used_mach_time` entry if full.
    pub fn record(
        &mut self,
        flow_hash: u32,
        local_port: u16,
        remote_port: u16,
        bytes: u64,
        is_tx: bool,
        now_mach_time: u64,
    ) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.flow_hash == flow_hash) {
            if is_tx {
                entry.tx_packets = entry.tx_packets.saturating_add(1);
                entry.tx_bytes = entry.tx_bytes.saturating_add(bytes);
            } else {
                entry.rx_packets = entry.rx_packets.saturating_add(1);
                entry.rx_bytes = entry.rx_bytes.saturating_add(bytes);
            }
            entry.last_used_mach_time = now_mach_time;
            return;
        }
        if self.entries.len() >= self.max_entries {
            if let Some((evict_idx, _)) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used_mach_time)
            {
                self.entries.remove(evict_idx);
            }
        }
        self.entries.push(SocketFlowEntry {
            flow_hash,
            local_port,
            remote_port,
            rx_packets: u64::from(!is_tx),
            tx_packets: u64::from(is_tx),
            rx_bytes: if is_tx { 0 } else { bytes },
            tx_bytes: if is_tx { bytes } else { 0 },
            last_used_mach_time: now_mach_time,
        });
    }

    /// Removes entries idle for strictly longer than `max_idle_ticks`; returns evicted count.
    pub fn evict_idle(&mut self, now_mach_time: u64, max_idle_ticks: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|e| now_mach_time.saturating_sub(e.last_used_mach_time) <= max_idle_ticks);
        before - self.entries.len()
    }
}

// ============================================================================
// 3. bsd/kern/mem_acct.h — Subsystem memory accounting
// ============================================================================

pub const MEMACCT_OK: u8 = 0;
pub const MEMACCT_PRESOFTLIMIT: u8 = 1;
pub const MEMACCT_SOFTLIMIT: u8 = 2;
pub const MEMACCT_HARDLIMIT: u8 = 3;

/// Pure subsystem memory accounting tracker matching `mem_acct.h` semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemAcctSubsystemTracker {
    pub hard_limit: u64,
    pub soft_limit: u64,
    pub pre_soft_limit: u64,
    pub current_bytes: u64,
}

impl MemAcctSubsystemTracker {
    pub const fn new(hard_limit: u64, soft_percent: u8) -> Self {
        let pct = if soft_percent > 100 { 100 } else { soft_percent } as u64;
        let soft_limit = (hard_limit.saturating_mul(pct)) / 100;
        let pre_soft_limit = (soft_limit.saturating_mul(80)) / 100;
        Self {
            hard_limit,
            soft_limit,
            pre_soft_limit,
            current_bytes: 0,
        }
    }

    pub fn add(&mut self, bytes: u64) -> u8 {
        self.current_bytes = self.current_bytes.saturating_add(bytes);
        self.limit_state()
    }

    pub fn sub(&mut self, bytes: u64) -> u8 {
        self.current_bytes = self.current_bytes.saturating_sub(bytes);
        self.limit_state()
    }

    #[inline]
    pub const fn limit_state(&self) -> u8 {
        if self.hard_limit > 0 && self.current_bytes >= self.hard_limit {
            MEMACCT_HARDLIMIT
        } else if self.soft_limit > 0 && self.current_bytes >= self.soft_limit {
            MEMACCT_SOFTLIMIT
        } else if self.pre_soft_limit > 0 && self.current_bytes >= self.pre_soft_limit {
            MEMACCT_PRESOFTLIMIT
        } else {
            MEMACCT_OK
        }
    }
}

// ============================================================================
// 4. bsd/sys/{buf.h,buf_internal.h} — Buffer-cache flags
// ============================================================================

pub const B_WRITE: u32 = 0x0000_0000;
pub const B_READ: u32 = 0x0000_0001;
pub const B_ASYNC: u32 = 0x0000_0002;
pub const B_NOCACHE: u32 = 0x0000_0004;
pub const B_DELWRI: u32 = 0x0000_0008;
pub const B_LOCKED: u32 = 0x0000_0010;
pub const B_PHYS: u32 = 0x0000_0020;
pub const B_CLUSTER: u32 = 0x0000_0040;
pub const B_PAGEIO: u32 = 0x0000_0080;
pub const B_META: u32 = 0x0000_0100;
pub const B_RAW: u32 = 0x0000_0200;
pub const B_FUA: u32 = 0x0000_0400;
pub const B_PASSIVE: u32 = 0x0000_0800;
pub const B_IOSTREAMING: u32 = 0x0000_1000;
pub const B_THROTTLED_IO: u32 = 0x0000_2000;
pub const B_ENCRYPTED_IO: u32 = 0x0000_4000;
pub const B_STATICCONTENT: u32 = 0x0000_8000;

pub const BL_BUSY: u32 = 0x0000_0001;
pub const BL_WANTED: u32 = 0x0000_0002;
pub const BL_IOBUF: u32 = 0x0000_0004;
pub const BL_WANTDEALLOC: u32 = 0x0000_0010;
pub const BL_SHADOW: u32 = 0x0000_0020;
pub const BL_EXTERNAL: u32 = 0x0000_0040;
pub const BL_WAITSHADOW: u32 = 0x0000_0080;
pub const BL_IOBUF_ALLOC: u32 = 0x0000_0100;
pub const BL_WANTED_REF: u32 = 0x0000_0200;
pub const BL_IOBUF_VDEV: u32 = 0x0000_0400;

pub const BUF_STALE_THRESHHOLD: u32 = 30;
pub const BUF_MAX_GC_BATCH_SIZE: usize = 64;

// ============================================================================
// 5. bsd/sys/bitstring.h — Bitstring operations & contiguous run finders
// ============================================================================

#[inline]
pub const fn bitstr_size(nbits: usize) -> usize {
    (nbits + 7) >> 3
}

#[inline]
pub fn bit_test(bits: &[u8], bit: usize) -> bool {
    let byte = bit >> 3;
    if byte >= bits.len() {
        return false;
    }
    (bits[byte] & (1u8 << (bit & 7))) != 0
}

#[inline]
pub fn bit_set(bits: &mut [u8], bit: usize) {
    let byte = bit >> 3;
    if byte < bits.len() {
        bits[byte] |= 1u8 << (bit & 7);
    }
}

#[inline]
pub fn bit_clear(bits: &mut [u8], bit: usize) {
    let byte = bit >> 3;
    if byte < bits.len() {
        bits[byte] &= !(1u8 << (bit & 7));
    }
}

/// Clears bits in the inclusive range `start..=stop` (`bitstr_nclear`).
pub fn bit_nclear(bits: &mut [u8], start: usize, stop: usize) {
    if start > stop || bits.is_empty() {
        return;
    }
    let end = stop.min(bits.len() * 8 - 1);
    for b in start..=end {
        bit_clear(bits, b);
    }
}

/// Sets bits in the inclusive range `start..=stop` (`bitstr_nset`).
pub fn bit_nset(bits: &mut [u8], start: usize, stop: usize) {
    if start > stop || bits.is_empty() {
        return;
    }
    let end = stop.min(bits.len() * 8 - 1);
    for b in start..=end {
        bit_set(bits, b);
    }
}

/// Finds the first set bit index within `0..nbits` (`bitstr_ffs`).
pub fn bit_ffs(bits: &[u8], nbits: usize) -> Option<usize> {
    let limit = nbits.min(bits.len() * 8);
    (0..limit).find(|&b| bit_test(bits, b))
}

/// Finds the first clear bit index within `0..nbits` (`bitstr_ffc`).
pub fn bit_ffc(bits: &[u8], nbits: usize) -> Option<usize> {
    let limit = nbits.min(bits.len() * 8);
    (0..limit).find(|&b| !bit_test(bits, b))
}

/// Finds the start of the first contiguous run of `size` set bits within `0..nbits`.
pub fn bit_ffs_area(bits: &[u8], nbits: usize, size: usize) -> Option<usize> {
    find_bit_area(bits, nbits, size, true)
}

/// Finds the start of the first contiguous run of `size` clear bits within `0..nbits`.
pub fn bit_ffc_area(bits: &[u8], nbits: usize, size: usize) -> Option<usize> {
    find_bit_area(bits, nbits, size, false)
}

fn find_bit_area(bits: &[u8], nbits: usize, size: usize, want_set: bool) -> Option<usize> {
    if size == 0 {
        return Some(0);
    }
    let limit = nbits.min(bits.len() * 8);
    if size > limit {
        return None;
    }
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for b in 0..limit {
        if bit_test(bits, b) == want_set {
            if run_len == 0 {
                run_start = b;
            }
            run_len += 1;
            if run_len == size {
                return Some(run_start);
            }
        } else {
            run_len = 0;
        }
    }
    None
}
