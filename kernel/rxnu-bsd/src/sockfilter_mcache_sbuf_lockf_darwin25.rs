#![forbid(unsafe_code)]
//! Wave 43 Track 10 (Phase 318): Darwin 25 (`xnu-12377.121.6`) parity for
//! `bsd/sys/{kpi_socket,kpi_socketfilter,mcache,sbuf,lockf,utsname,vadvise}.h`.
//! Pure safe `#![no_std]` + `alloc`.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

// ---- 1. Socket KPI & Filter Chain (bsd/sys/kpi_socket{,filter}.h) ----
pub type SfltHandle = u32;
pub type SfltFlags = u32;
pub type SfltEvent = u32;
pub type SfltDataFlag = u32;
pub type Errno = i32;

pub const EDEADLK: Errno = 11;
pub const EINVAL: Errno = 22;
pub const ENOENT: Errno = 2;
pub const EACCES: Errno = 13;
pub const EJUSTRETURN: Errno = -2;

pub const SFLT_GLOBAL: SfltFlags = 0x01;
pub const SFLT_PROG: SfltFlags = 0x02;
pub const SFLT_EXTENDED: SfltFlags = 0x04;
pub const SFLT_EXTENDED_REGISTRY: SfltFlags = 0x08;
pub const SFLT_INTERNAL: SfltFlags = 0x10;

pub const SOCK_EVT_CONNECTING: SfltEvent = 1;
pub const SOCK_EVT_CONNECTED: SfltEvent = 2;
pub const SOCK_EVT_DISCONNECTING: SfltEvent = 3;
pub const SOCK_EVT_DISCONNECTED: SfltEvent = 4;
pub const SOCK_EVT_FLUSH_READ: SfltEvent = 5;
pub const SOCK_EVT_SHUTDOWN: SfltEvent = 6;
pub const SOCK_EVT_CANTRECVMORE: SfltEvent = 7;
pub const SOCK_EVT_CANTSENDMORE: SfltEvent = 8;
pub const SOCK_EVT_CLOSING: SfltEvent = 9;
pub const SOCK_EVT_BOUND: SfltEvent = 10;

pub const SOCK_DATA_FILT_FLAG_OOB: SfltDataFlag = 1;
pub const SOCK_DATA_FILT_FLAG_RECORD: SfltDataFlag = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfltVerdict { Pass, Swallow, Reject(Errno) }
impl SfltVerdict {
    #[must_use]
    pub fn to_errno(self) -> Errno {
        match self { Self::Pass => 0, Self::Swallow => EJUSTRETURN, Self::Reject(e) => e }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfltHook { DataIn(SfltDataFlag), DataOut(SfltDataFlag), ConnectIn, ConnectOut, Notify(SfltEvent) }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfltEntry {
    pub handle: SfltHandle,
    pub flags: SfltFlags,
    pub priority: u16,
    pub data_in_verdict: SfltVerdict,
    pub data_out_verdict: SfltVerdict,
    pub connect_in_verdict: SfltVerdict,
    pub connect_out_verdict: SfltVerdict,
    pub notify_count: u32,
}

impl SfltEntry {
    #[must_use]
    pub fn new(handle: SfltHandle, flags: SfltFlags, priority: u16) -> Self {
        Self {
            handle,
            flags,
            priority,
            data_in_verdict: SfltVerdict::Pass,
            data_out_verdict: SfltVerdict::Pass,
            connect_in_verdict: SfltVerdict::Pass,
            connect_out_verdict: SfltVerdict::Pass,
            notify_count: 0,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct SocketFilterChain {
    filters: Vec<SfltEntry>,
}

impl SocketFilterChain {
    #[must_use]
    pub fn new() -> Self { Self { filters: Vec::new() } }
    #[must_use]
    pub fn len(&self) -> usize { self.filters.len() }
    #[must_use]
    pub fn is_empty(&self) -> bool { self.filters.is_empty() }

    pub fn register(&mut self, entry: SfltEntry) -> Result<(), Errno> {
        if self.filters.iter().any(|f| f.handle == entry.handle) {
            return Err(EINVAL);
        }
        self.filters.push(entry);
        self.filters.sort_by_key(|f| (f.priority, f.handle));
        Ok(())
    }

    pub fn unregister(&mut self, handle: SfltHandle) -> Result<SfltEntry, Errno> {
        let pos = self.filters.iter().position(|f| f.handle == handle).ok_or(ENOENT)?;
        Ok(self.filters.remove(pos))
    }

    /// Dispatch hook in priority order; stops on `EJUSTRETURN` (Swallow) or `Reject(errno)`.
    pub fn dispatch(&mut self, hook: SfltHook) -> (SfltVerdict, Vec<SfltHandle>) {
        let mut visited = Vec::new();
        for f in &mut self.filters {
            visited.push(f.handle);
            let verdict = match hook {
                SfltHook::DataIn(_) => f.data_in_verdict,
                SfltHook::DataOut(_) => f.data_out_verdict,
                SfltHook::ConnectIn => f.connect_in_verdict,
                SfltHook::ConnectOut => f.connect_out_verdict,
                SfltHook::Notify(_) => {
                    f.notify_count = f.notify_count.saturating_add(1);
                    SfltVerdict::Pass
                }
            };
            if verdict != SfltVerdict::Pass {
                return (verdict, visited);
            }
        }
        (SfltVerdict::Pass, visited)
    }
}

// ---- 2. Slab mcache Magazine Layer & Poison Auditor (bsd/sys/mcache.h) ----
pub const MCACHE_FREE_PATTERN: u64 = 0xdead_beef_dead_beef;
pub const MCACHE_UNINITIALIZED_PATTERN: u64 = 0xbadd_cafe_badd_cafe;
pub const MCACHE_ALIGN: usize = 8;
pub const MAX_CPU_CACHE_LINE_SIZE: usize = 128;
pub const MCACHE_MALLOC_LIMIT: usize = 128 * 1024;

pub const MCR_SLEEP: u32 = 0x0000;
pub const MCR_NOSLEEP: u32 = 0x0001;
pub const MCR_FAILOK: u32 = 0x0100;
pub const MCR_TRYHARD: u32 = 0x0200;
pub const MCR_USR1: u32 = 0x1000;
pub const MCR_NONBLOCKING: u32 = MCR_NOSLEEP | MCR_FAILOK | MCR_TRYHARD;

pub const MCF_VERIFY: u32 = 0x0001;
pub const MCF_TRACE: u32 = 0x0002;
pub const MCF_NOCPUCACHE: u32 = 0x0010;
pub const MCF_NOLEAKLOG: u32 = 0x0100;
pub const MCF_EXPLEAKLOG: u32 = 0x0200;
pub const MCF_DEBUG: u32 = MCF_VERIFY | MCF_TRACE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McacheBucket {
    capacity: usize,
    items: Vec<u32>,
}

impl McacheBucket {
    #[must_use]
    pub fn new(capacity: usize) -> Self { Self { capacity, items: Vec::with_capacity(capacity) } }
    #[must_use]
    pub fn is_full(&self) -> bool { self.items.len() >= self.capacity }
    #[must_use]
    pub fn is_empty(&self) -> bool { self.items.is_empty() }
    #[must_use]
    pub fn len(&self) -> usize { self.items.len() }
}

#[derive(Debug, Clone)]
pub struct McacheCpu {
    pub loaded: McacheBucket,
    pub previous: McacheBucket,
}

#[derive(Debug, Clone)]
pub struct McacheDepot {
    pub bufsize: usize,
    pub bucket_cap: usize,
    pub flags: u32,
    pub cpus: Vec<McacheCpu>,
    pub mc_full: Vec<McacheBucket>,
    pub mc_empty: Vec<McacheBucket>,
    slab_tags: Vec<u64>,
    pub redzone_errors: u32,
    pub depot_swaps: u32,
}

impl McacheDepot {
    #[must_use]
    pub fn new(bufsize: usize, bucket_cap: usize, num_cpus: usize, flags: u32) -> Self {
        let cap = bucket_cap.max(1);
        let cpus = (0..num_cpus.max(1))
            .map(|_| McacheCpu { loaded: McacheBucket::new(cap), previous: McacheBucket::new(cap) })
            .collect();
        Self {
            bufsize,
            bucket_cap: cap,
            flags,
            cpus,
            mc_full: Vec::new(),
            mc_empty: Vec::new(),
            slab_tags: Vec::new(),
            redzone_errors: 0,
            depot_swaps: 0,
        }
    }

    pub fn seed_full_buckets(&mut self, count: usize) {
        for _ in 0..count {
            let mut bkt = McacheBucket::new(self.bucket_cap);
            for _ in 0..self.bucket_cap {
                let id = self.slab_tags.len() as u32;
                self.slab_tags.push(MCACHE_FREE_PATTERN);
                bkt.items.push(id);
            }
            self.mc_full.push(bkt);
        }
    }

    pub fn alloc(&mut self, cpu_idx: usize, wait_flags: u32) -> Option<u32> {
        let no_sleep = (wait_flags & MCR_NONBLOCKING) != 0;
        let cpu = self.cpus.get_mut(cpu_idx)?;
        if let Some(id) = cpu.loaded.items.pop() {
            return Some(self.audit_on_alloc(id));
        }
        if !cpu.previous.is_empty() {
            core::mem::swap(&mut cpu.loaded, &mut cpu.previous);
            let id = cpu.loaded.items.pop()?;
            return Some(self.audit_on_alloc(id));
        }
        if let Some(full) = self.mc_full.pop() {
            let old_empty = core::mem::replace(&mut cpu.previous, full);
            self.mc_empty.push(old_empty);
            core::mem::swap(&mut cpu.loaded, &mut cpu.previous);
            self.depot_swaps = self.depot_swaps.saturating_add(1);
            let id = cpu.loaded.items.pop()?;
            return Some(self.audit_on_alloc(id));
        }
        if no_sleep || self.bufsize > MCACHE_MALLOC_LIMIT {
            return None;
        }
        let id = self.slab_tags.len() as u32;
        self.slab_tags.push(MCACHE_UNINITIALIZED_PATTERN);
        Some(id)
    }

    pub fn free(&mut self, cpu_idx: usize, slot_id: u32) -> Result<(), Errno> {
        let tag = self.slab_tags.get_mut(slot_id as usize).ok_or(EINVAL)?;
        if (self.flags & MCF_VERIFY) != 0 && *tag == MCACHE_FREE_PATTERN {
            self.redzone_errors = self.redzone_errors.saturating_add(1);
            return Err(EINVAL);
        }
        *tag = MCACHE_FREE_PATTERN;
        let cpu = self.cpus.get_mut(cpu_idx).ok_or(EINVAL)?;
        if !cpu.loaded.is_full() {
            cpu.loaded.items.push(slot_id);
            return Ok(());
        }
        if !cpu.previous.is_full() {
            core::mem::swap(&mut cpu.loaded, &mut cpu.previous);
            cpu.loaded.items.push(slot_id);
            return Ok(());
        }
        let cap = self.bucket_cap;
        let replacement = self.mc_empty.pop().unwrap_or_else(|| McacheBucket::new(cap));
        let full = core::mem::replace(&mut cpu.previous, replacement);
        self.mc_full.push(full);
        core::mem::swap(&mut cpu.loaded, &mut cpu.previous);
        self.depot_swaps = self.depot_swaps.saturating_add(1);
        cpu.loaded.items.push(slot_id);
        Ok(())
    }

    pub fn corrupt_slot(&mut self, slot_id: u32, bad_value: u64) {
        if let Some(tag) = self.slab_tags.get_mut(slot_id as usize) {
            *tag = bad_value;
        }
    }

    fn audit_on_alloc(&mut self, slot_id: u32) -> u32 {
        if (self.flags & MCF_VERIFY) != 0 {
            if let Some(tag) = self.slab_tags.get_mut(slot_id as usize) {
                if *tag != MCACHE_FREE_PATTERN {
                    self.redzone_errors = self.redzone_errors.saturating_add(1);
                }
                *tag = MCACHE_UNINITIALIZED_PATTERN;
            }
        }
        slot_id
    }
}

// ---- 3. Dynamic Safe Buffer Builder (bsd/sys/sbuf.h) ----
pub const SBUF_FIXEDLEN: u32 = 0x0000_0000;
pub const SBUF_AUTOEXTEND: u32 = 0x0000_0001;
pub const SBUF_INCLUDENUL: u32 = 0x0000_0002;
pub const SBUF_USRFLAGMSK: u32 = 0x0000_ffff;
pub const SBUF_DYNAMIC: u32 = 0x0001_0000;
pub const SBUF_FINISHED: u32 = 0x0002_0000;
pub const SBUF_OVERFLOWED: u32 = 0x0004_0000;
pub const SBUF_DYNSTRUCT: u32 = 0x0008_0000;

#[derive(Debug, Clone)]
pub struct Sbuf {
    buf: Vec<u8>,
    max_len: usize,
    flags: u32,
}

impl Sbuf {
    #[must_use]
    pub fn new(size: usize, flags: u32) -> Self {
        let usr = flags & SBUF_USRFLAGMSK;
        let dyn_flag = if (usr & SBUF_AUTOEXTEND) != 0 { SBUF_DYNAMIC } else { 0 };
        Self { buf: Vec::with_capacity(size), max_len: size, flags: usr | dyn_flag }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.flags &= !(SBUF_FINISHED | SBUF_OVERFLOWED);
    }

    #[must_use]
    pub fn overflowed(&self) -> bool { (self.flags & SBUF_OVERFLOWED) != 0 }
    #[must_use]
    pub fn done(&self) -> bool { (self.flags & SBUF_FINISHED) != 0 }
    #[must_use]
    pub fn len(&self) -> usize { self.buf.len() }
    #[must_use]
    pub fn is_empty(&self) -> bool { self.buf.is_empty() }
    #[must_use]
    pub fn flags(&self) -> u32 { self.flags }
    #[must_use]
    pub fn data(&self) -> &[u8] { &self.buf }

    pub fn bcat(&mut self, data: &[u8]) -> Errno {
        if self.done() { return EINVAL; }
        if self.overflowed() { return -1; }
        let auto = (self.flags & SBUF_AUTOEXTEND) != 0;
        let Some(needed) = self.buf.len().checked_add(data.len()) else {
            self.flags |= SBUF_OVERFLOWED;
            return -1;
        };
        if !auto && needed > self.max_len {
            let avail = self.max_len.saturating_sub(self.buf.len());
            self.buf.extend_from_slice(&data[..avail]);
            self.flags |= SBUF_OVERFLOWED;
            return -1;
        }
        self.buf.extend_from_slice(data);
        0
    }

    pub fn cat(&mut self, s: &str) -> Errno { self.bcat(s.as_bytes()) }

    pub fn trim(&mut self) {
        if self.done() || self.overflowed() { return; }
        while matches!(self.buf.last(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.buf.pop();
        }
    }

    pub fn finish(&mut self) -> Errno {
        if self.done() { return 0; }
        if (self.flags & SBUF_INCLUDENUL) != 0 && !self.overflowed() && self.bcat(&[0]) != 0 {
            return -1;
        }
        self.flags |= SBUF_FINISHED;
        if self.overflowed() { -1 } else { 0 }
    }
}

// ---- 4. POSIX Byte-Range lockf & EDEADLK Cycle Detector (bsd/sys/lockf.h) ----
pub const F_RDLCK: u16 = 1;
pub const F_UNLCK: u16 = 2;
pub const F_WRLCK: u16 = 3;
pub const LF_WAIT: u32 = 0x010;
pub const LF_FLOCK: u32 = 0x020;
pub const LF_POSIX: u32 = 0x040;
pub const LF_OFD: u32 = 0x400;
pub const LF_ADVISORY: u32 = LF_POSIX | LF_FLOCK | LF_OFD;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRange {
    pub owner: u64,
    pub lock_type: u16,
    pub flags: u32,
    pub start: u64,
    pub end: u64,
}

impl LockRange {
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }
    #[must_use]
    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.owner != other.owner
            && self.overlaps(other)
            && (self.lock_type == F_WRLCK || other.lock_type == F_WRLCK)
    }
}

#[derive(Debug, Default, Clone)]
pub struct LockfTable {
    locks: Vec<LockRange>,
    wait_edges: Vec<(u64, u64)>,
}

impl LockfTable {
    #[must_use]
    pub fn new() -> Self { Self::default() }
    #[must_use]
    pub fn locks(&self) -> &[LockRange] { &self.locks }

    fn would_deadlock(&self, waiter: u64, blocker: u64) -> bool {
        if waiter == blocker { return true; }
        let mut stack = vec![blocker];
        let mut visited = BTreeSet::new();
        while let Some(curr) = stack.pop() {
            if curr == waiter { return true; }
            if visited.insert(curr) {
                for &(w, b) in &self.wait_edges {
                    if w == curr { stack.push(b); }
                }
            }
        }
        false
    }

    pub fn advlock(&mut self, req: LockRange) -> Result<(), Errno> {
        if req.start > req.end { return Err(EINVAL); }
        if req.lock_type == F_UNLCK {
            self.apply_owner_range(req);
            self.wait_edges.retain(|&(w, _)| w != req.owner);
            return Ok(());
        }
        let blockers: Vec<u64> = self
            .locks
            .iter()
            .filter(|existing| existing.conflicts_with(&req))
            .map(|existing| existing.owner)
            .collect();
        if !blockers.is_empty() {
            if (req.flags & LF_WAIT) == 0 { return Err(EACCES); }
            for b in &blockers {
                if self.would_deadlock(req.owner, *b) { return Err(EDEADLK); }
            }
            for b in blockers {
                if !self.wait_edges.contains(&(req.owner, b)) {
                    self.wait_edges.push((req.owner, b));
                }
            }
            return Ok(());
        }
        self.wait_edges.retain(|&(w, _)| w != req.owner);
        self.apply_owner_range(req);
        Ok(())
    }

    fn apply_owner_range(&mut self, req: LockRange) {
        let mut next = Vec::with_capacity(self.locks.len() + 2);
        for existing in self.locks.drain(..) {
            if existing.owner != req.owner || !existing.overlaps(&req) {
                next.push(existing);
                continue;
            }
            if existing.start < req.start {
                next.push(LockRange { end: req.start - 1, ..existing });
            }
            if existing.end > req.end {
                next.push(LockRange { start: req.end + 1, ..existing });
            }
        }
        if req.lock_type != F_UNLCK { next.push(req); }
        next.sort_by_key(|r| (r.owner, r.lock_type, r.start));
        let mut merged: Vec<LockRange> = Vec::with_capacity(next.len());
        for r in next {
            if let Some(last) = merged.last_mut() {
                if last.owner == r.owner
                    && last.lock_type == r.lock_type
                    && last.end.saturating_add(1) >= r.start
                {
                    last.end = last.end.max(r.end);
                    continue;
                }
            }
            merged.push(r);
        }
        self.locks = merged;
    }
}

// ---- 5. utsname 5x256B Wire Codec & vadvise (bsd/sys/{utsname,vadvise}.h) ----
pub const SYS_NAMELEN: usize = 256;
pub const UTSNAME_WIRE_LEN: usize = 5 * SYS_NAMELEN;
pub const VA_NORM: i32 = 0;
pub const VA_ANOM: i32 = 1;
pub const VA_SEQL: i32 = 2;
pub const VA_FLUSH: i32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utsname {
    pub sysname: [u8; SYS_NAMELEN],
    pub nodename: [u8; SYS_NAMELEN],
    pub release: [u8; SYS_NAMELEN],
    pub version: [u8; SYS_NAMELEN],
    pub machine: [u8; SYS_NAMELEN],
}

fn copy_cfield(src: &[u8]) -> [u8; SYS_NAMELEN] {
    let mut out = [0u8; SYS_NAMELEN];
    let n = src.len().min(SYS_NAMELEN - 1);
    out[..n].copy_from_slice(&src[..n]);
    out
}

impl Utsname {
    #[must_use]
    pub fn darwin25(nodename: &str, machine: &str) -> Self {
        Self {
            sysname: copy_cfield(b"Darwin"),
            nodename: copy_cfield(nodename.as_bytes()),
            release: copy_cfield(b"25.0.0"),
            version: copy_cfield(b"Darwin Kernel Version 25.0.0: rxnu-bsd"),
            machine: copy_cfield(machine.as_bytes()),
        }
    }
    #[must_use]
    pub fn encode(&self) -> [u8; UTSNAME_WIRE_LEN] {
        let mut out = [0u8; UTSNAME_WIRE_LEN];
        out[0..256].copy_from_slice(&self.sysname);
        out[256..512].copy_from_slice(&self.nodename);
        out[512..768].copy_from_slice(&self.release);
        out[768..1024].copy_from_slice(&self.version);
        out[1024..1280].copy_from_slice(&self.machine);
        out
    }
    #[must_use]
    pub fn decode(raw: &[u8; UTSNAME_WIRE_LEN]) -> Self {
        let mut s = Self {
            sysname: [0; SYS_NAMELEN],
            nodename: [0; SYS_NAMELEN],
            release: [0; SYS_NAMELEN],
            version: [0; SYS_NAMELEN],
            machine: [0; SYS_NAMELEN],
        };
        s.sysname.copy_from_slice(&raw[0..256]);
        s.nodename.copy_from_slice(&raw[256..512]);
        s.release.copy_from_slice(&raw[512..768]);
        s.version.copy_from_slice(&raw[768..1024]);
        s.machine.copy_from_slice(&raw[1024..1280]);
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VadviseHint { Normal, Anomalous, Sequential, Flush }

pub fn classify_vadvise(hint: i32) -> Result<VadviseHint, Errno> {
    match hint {
        VA_NORM => Ok(VadviseHint::Normal),
        VA_ANOM => Ok(VadviseHint::Anomalous),
        VA_SEQL => Ok(VadviseHint::Sequential),
        VA_FLUSH => Ok(VadviseHint::Flush),
        _ => Err(EINVAL),
    }
}
