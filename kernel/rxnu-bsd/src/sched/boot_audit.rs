#![forbid(unsafe_code)]

//! Zero-Overhead-When-Off Boot-to-Desktop Program, File & `dyld_shared_cache` Audit Tracer.
//!
//! Armed from early kernel boot via NVRAM `boot-args` containing `rxnu_boot_audit=1`, or toggled
//! dynamically via `sysctl -w kern.rxnu_boot_audit=1` (write `2` to reset while staying armed):
//! - `kern.rxnu_boot_audit` (`[1, 361]`, RW int): `0` = off (single `Relaxed` atomic load), `1` = on,
//!   write `2` = clear captured state and keep enabled.
//! - `kern.rxnu_boot_audit_summary` (`[1, 362]`, RD string): high-level counts and per-subcache DSC stats.
//! - `kern.rxnu_boot_audit_execs` (`[1, 363]`, RD string): unique executed binaries & chronological exec log.
//! - `kern.rxnu_boot_audit_files` (`[1, 364]`, RD string): unique accessed files/dirs/symlinks with volume
//!   origin (`sys`, `data`, `ovl`, `dsc`) and access flags (`X/O/R/W/M/S/D/L`).
//! - `kern.rxnu_boot_audit_dsc_map` (`[1, 365]`, RD string): mapped `dyld_shared_cache` subcache files
//!   and virtual/file segment descriptors (for mapping faulted pages back to exact DSC dylibs).
//! - `kern.rxnu_boot_audit_dsc_ranges` (`[1, 366]`, RD string): run-length-encoded 4 KiB page ranges
//!   faulted (`#PF`) or directly read (`pread`/header/`slide_info`) per DSC subcache file.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;

pub const VOL_BIT_SYS: u8 = 1 << 0;
pub const VOL_BIT_DATA: u8 = 1 << 1;
pub const VOL_BIT_OVL: u8 = 1 << 2;
pub const VOL_BIT_DSC: u8 = 1 << 3;

pub const ACC_EXEC: u16 = 1 << 0;
pub const ACC_OPEN: u16 = 1 << 1;
pub const ACC_READ: u16 = 1 << 2;
pub const ACC_WRITE: u16 = 1 << 3;
pub const ACC_MMAP: u16 = 1 << 4;
pub const ACC_STAT: u16 = 1 << 5;
pub const ACC_READDIR: u16 = 1 << 6;
pub const ACC_SYMLINK: u16 = 1 << 7;

const MAX_UNIQUE_FILES: usize = 65_536;
const MAX_EXEC_LOG: usize = 4_096;
const MAX_DSC_FILES: usize = 32;
const PAGE_SIZE_U64: u64 = 4096;

static BOOT_AUDIT_ENABLED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn is_enabled() -> bool {
    BOOT_AUDIT_ENABLED.load(Ordering::Relaxed)
}

#[inline]
pub fn get_enabled_i32() -> i32 {
    i32::from(BOOT_AUDIT_ENABLED.load(Ordering::Acquire))
}

/// Returns `true` when `path` refers to a `dyld_shared_cache` binary or split subcache file.
#[inline]
pub fn is_dyld_cache_path(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    base.starts_with("dyld_shared_cache_")
}

#[derive(Debug, Clone)]
struct ExecSummary {
    first_ts_us: u64,
    count: u32,
    first_pid: u32,
    first_ppid: u32,
    raw_path: String,
}

#[derive(Debug, Clone)]
struct ExecEvent {
    ts_us: u64,
    pid: u32,
    ppid: u32,
    raw_path: String,
    resolved_path: String,
}

#[derive(Debug, Clone, Copy)]
struct FileAccessRecord {
    vol_mask: u8,
    flags: u16,
    size: u64,
    hits: u32,
    first_ts_us: u64,
}

/// Lock-free 4 KiB page-level bitmap for a single `dyld_shared_cache` subcache file.
pub struct DscSubcacheTracker {
    pub index: u32,
    pub path: String,
    pub file_len: u64,
    pub num_pages: usize,
    fault_bits: Box<[AtomicU64]>,
    direct_read_bits: Box<[AtomicU64]>,
    fault_calls: AtomicU64,
    direct_read_calls: AtomicU64,
}

impl DscSubcacheTracker {
    fn new(index: u32, path: String, file_len: u64) -> Arc<Self> {
        let num_pages = (file_len.div_ceil(PAGE_SIZE_U64) as usize).min(1_048_576);
        let words = num_pages.div_ceil(64);
        let mut fb = Vec::with_capacity(words);
        let mut rb = Vec::with_capacity(words);
        for _ in 0..words {
            fb.push(AtomicU64::new(0));
            rb.push(AtomicU64::new(0));
        }
        Arc::new(Self {
            index,
            path,
            file_len,
            num_pages,
            fault_bits: fb.into_boxed_slice(),
            direct_read_bits: rb.into_boxed_slice(),
            fault_calls: AtomicU64::new(0),
            direct_read_calls: AtomicU64::new(0),
        })
    }

    #[inline]
    fn mark_bits(bits: &[AtomicU64], num_pages: usize, file_offset: u64, len: u64) {
        if len == 0 || num_pages == 0 {
            return;
        }
        let start_page = (file_offset / PAGE_SIZE_U64) as usize;
        if start_page >= num_pages {
            return;
        }
        let end_byte = file_offset.saturating_add(len);
        let end_page = (end_byte.div_ceil(PAGE_SIZE_U64) as usize).min(num_pages);
        for p in start_page..end_page {
            let word_idx = p >> 6;
            let bit_mask = 1u64 << (p & 63);
            if let Some(atom) = bits.get(word_idx) {
                if (atom.load(Ordering::Relaxed) & bit_mask) == 0 {
                    atom.fetch_or(bit_mask, Ordering::Relaxed);
                }
            }
        }
    }

    #[inline]
    pub fn mark_fault_range(&self, file_offset: u64, len: u64) {
        self.fault_calls.fetch_add(1, Ordering::Relaxed);
        Self::mark_bits(&self.fault_bits, self.num_pages, file_offset, len);
    }

    #[inline]
    pub fn mark_direct_read_range(&self, file_offset: u64, len: u64) {
        self.direct_read_calls.fetch_add(1, Ordering::Relaxed);
        Self::mark_bits(&self.direct_read_bits, self.num_pages, file_offset, len);
    }

    fn count_bits(bits: &[AtomicU64]) -> usize {
        bits.iter()
            .map(|w| w.load(Ordering::Relaxed).count_ones() as usize)
            .sum()
    }

    fn count_union_bits(&self) -> usize {
        self.fault_bits
            .iter()
            .zip(self.direct_read_bits.iter())
            .map(|(f, r)| (f.load(Ordering::Relaxed) | r.load(Ordering::Relaxed)).count_ones() as usize)
            .sum()
    }

    fn count_segment_fault_pages(&self, file_offset: u64, seg_size: u64) -> usize {
        if seg_size == 0 || self.num_pages == 0 {
            return 0;
        }
        let start_p = (file_offset / PAGE_SIZE_U64) as usize;
        let end_p = (file_offset.saturating_add(seg_size).div_ceil(PAGE_SIZE_U64) as usize)
            .min(self.num_pages);
        let mut cnt = 0usize;
        for p in start_p..end_p {
            let w = self.fault_bits[p >> 6].load(Ordering::Relaxed)
                | self.direct_read_bits[p >> 6].load(Ordering::Relaxed);
            if (w & (1u64 << (p & 63))) != 0 {
                cnt += 1;
            }
        }
        cnt
    }

    fn dump_rle(&self, kind: &str, bits: &[AtomicU64], out: &mut String) {
        let mut run_start: Option<usize> = None;
        for p in 0..self.num_pages {
            let set = (bits[p >> 6].load(Ordering::Relaxed) & (1u64 << (p & 63))) != 0;
            match (run_start, set) {
                (None, true) => run_start = Some(p),
                (Some(s), false) => {
                    let cnt = p - s;
                    let off = (s as u64) * PAGE_SIZE_U64;
                    let len = (cnt as u64) * PAGE_SIZE_U64;
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t0x{:x}\t0x{:x}\n",
                        self.index, kind, s, cnt, off, len
                    ));
                    run_start = None;
                }
                _ => {}
            }
        }
        if let Some(s) = run_start {
            let cnt = self.num_pages - s;
            let off = (s as u64) * PAGE_SIZE_U64;
            let len = (cnt as u64) * PAGE_SIZE_U64;
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t0x{:x}\t0x{:x}\n",
                self.index, kind, s, cnt, off, len
            ));
        }
    }
}

/// Zero-copy `FilePageSource` wrapper that records every cold `#PF` / cluster read into the
/// subcache's lock-free 4 KiB page bitmap while preserving `cache_id()` for global page sharing.
pub struct DscTrackedPageSource {
    inner: Arc<dyn FilePageSource>,
    tracker: Arc<DscSubcacheTracker>,
}

impl DscTrackedPageSource {
    pub fn new(inner: Arc<dyn FilePageSource>, tracker: Arc<DscSubcacheTracker>) -> Arc<Self> {
        Arc::new(Self { inner, tracker })
    }
}

impl FilePageSource for DscTrackedPageSource {
    #[inline]
    fn cache_id(&self) -> u64 {
        self.inner.cache_id()
    }

    #[inline]
    fn file_len(&self) -> u64 {
        self.inner.file_len()
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let got = self.inner.read_at(file_offset, dst)?;
        if got > 0 && is_enabled() {
            self.tracker.mark_fault_range(file_offset, got as u64);
        }
        Ok(got)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DscSegmentRecord {
    subcache_idx: u32,
    unslid_va: u64,
    slid_va: u64,
    region_slide: u64,
    size: u64,
    file_offset: u64,
    init_prot: i32,
    max_prot: i32,
    is_slid: bool,
}

struct BootAuditState {
    exec_unique: BTreeMap<String, ExecSummary>,
    exec_log: Vec<ExecEvent>,
    exec_log_dropped: u64,
    files: BTreeMap<String, FileAccessRecord>,
    files_dropped: u64,
    dsc_files: Vec<Arc<DscSubcacheTracker>>,
    dsc_segments: Vec<DscSegmentRecord>,
}

impl BootAuditState {
    const fn new() -> Self {
        Self {
            exec_unique: BTreeMap::new(),
            exec_log: Vec::new(),
            exec_log_dropped: 0,
            files: BTreeMap::new(),
            files_dropped: 0,
            dsc_files: Vec::new(),
            dsc_segments: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.exec_unique.clear();
        self.exec_log.clear();
        self.exec_log_dropped = 0;
        self.files.clear();
        self.files_dropped = 0;
        self.dsc_files.clear();
        self.dsc_segments.clear();
    }
}

static BOOT_AUDIT_ENTRIES: AtomicUsize = AtomicUsize::new(0);
static BOOT_AUDIT: IrqRwLock<BootAuditState> = IrqRwLock::new(BootAuditState::new());

/// Returns the total mirrored count of recorded audit entries (`0` when empty).
#[inline]
pub fn entry_count() -> usize {
    BOOT_AUDIT_ENTRIES.load(Ordering::Acquire)
}

/// Arms/disables the boot audit tracer.
/// - `val == 0`: disable
/// - `val == 1`: enable (preserving existing records)
/// - `val == 2`: clear all captured records and enable
pub fn control_from_sysctl(val: i32) {
    match val {
        0 => BOOT_AUDIT_ENABLED.store(false, Ordering::Release),
        2 => {
            BOOT_AUDIT.write().clear();
            BOOT_AUDIT_ENTRIES.store(0, Ordering::Release);
            BOOT_AUDIT_ENABLED.store(true, Ordering::Release);
        }
        _ => BOOT_AUDIT_ENABLED.store(true, Ordering::Release),
    }
}

pub fn set_enabled(enabled: bool) {
    BOOT_AUDIT_ENABLED.store(enabled, Ordering::Release);
}

pub fn reset_for_test() {
    BOOT_AUDIT.write().clear();
    BOOT_AUDIT_ENTRIES.store(0, Ordering::Release);
    BOOT_AUDIT_ENABLED.store(false, Ordering::Release);
}

pub fn record_exec(pid: u32, ppid: u32, raw_path: &str, resolved_path: &str) {
    if !is_enabled() || resolved_path.is_empty() {
        return;
    }
    let ts_us = monotonic_ns() / 1_000;
    let mut g = BOOT_AUDIT.write();
    if let Some(sum) = g.exec_unique.get_mut(resolved_path) {
        sum.count = sum.count.saturating_add(1);
    } else {
        g.exec_unique.insert(
            String::from(resolved_path),
            ExecSummary {
                first_ts_us: ts_us,
                count: 1,
                first_pid: pid,
                first_ppid: ppid,
                raw_path: String::from(raw_path),
            },
        );
        BOOT_AUDIT_ENTRIES.fetch_add(1, Ordering::Release);
    }
    if g.exec_log.len() < MAX_EXEC_LOG {
        g.exec_log.push(ExecEvent {
            ts_us,
            pid,
            ppid,
            raw_path: String::from(raw_path),
            resolved_path: String::from(resolved_path),
        });
        BOOT_AUDIT_ENTRIES.fetch_add(1, Ordering::Release);
    } else {
        g.exec_log_dropped = g.exec_log_dropped.saturating_add(1);
    }
    drop(g);
    record_file_access(resolved_path, 0, ACC_EXEC, 0);
    if !raw_path.is_empty() && raw_path != resolved_path {
        record_file_access(raw_path, 0, ACC_EXEC | ACC_SYMLINK, 0);
    }
}

pub fn record_file_access(path: &str, vol_hint: u8, flags: u16, size: u64) {
    if !is_enabled() || path.is_empty() || !path.starts_with('/') {
        return;
    }
    if path == "/dev" || path.starts_with("/dev/") {
        return;
    }
    let eff_vol = if is_dyld_cache_path(path) {
        vol_hint | VOL_BIT_DSC
    } else {
        vol_hint
    };
    let ts_us = monotonic_ns() / 1_000;
    let mut g = BOOT_AUDIT.write();
    if let Some(rec) = g.files.get_mut(path) {
        rec.vol_mask |= eff_vol;
        rec.flags |= flags;
        if size > rec.size {
            rec.size = size;
        }
        rec.hits = rec.hits.saturating_add(1);
    } else if g.files.len() < MAX_UNIQUE_FILES {
        g.files.insert(
            String::from(path),
            FileAccessRecord {
                vol_mask: eff_vol,
                flags,
                size,
                hits: 1,
                first_ts_us: ts_us,
            },
        );
        BOOT_AUDIT_ENTRIES.fetch_add(1, Ordering::Release);
    } else {
        g.files_dropped = g.files_dropped.saturating_add(1);
    }
}

/// Registers (or retrieves) the lock-free 4 KiB page bitmap tracker for a `dyld_shared_cache` file.
pub fn register_dsc_subcache(path: &str, file_len: u64) -> Option<Arc<DscSubcacheTracker>> {
    if !is_enabled() || path.is_empty() {
        return None;
    }
    let mut g = BOOT_AUDIT.write();
    for existing in &g.dsc_files {
        if existing.path == path {
            return Some(Arc::clone(existing));
        }
    }
    if g.dsc_files.len() >= MAX_DSC_FILES {
        return None;
    }
    let idx = g.dsc_files.len() as u32;
    let tracker = DscSubcacheTracker::new(idx, String::from(path), file_len);
    g.dsc_files.push(Arc::clone(&tracker));
    BOOT_AUDIT_ENTRIES.fetch_add(1, Ordering::Release);
    Some(tracker)
}

#[allow(clippy::too_many_arguments)]
pub fn record_dsc_segment(
    subcache_idx: u32,
    unslid_va: u64,
    slid_va: u64,
    region_slide: u64,
    size: u64,
    file_offset: u64,
    init_prot: i32,
    max_prot: i32,
    is_slid: bool,
) {
    if !is_enabled() {
        return;
    }
    let rec = DscSegmentRecord {
        subcache_idx,
        unslid_va,
        slid_va,
        region_slide,
        size,
        file_offset,
        init_prot,
        max_prot,
        is_slid,
    };
    let mut g = BOOT_AUDIT.write();
    if !g.dsc_segments.contains(&rec) {
        g.dsc_segments.push(rec);
        BOOT_AUDIT_ENTRIES.fetch_add(1, Ordering::Release);
    }
}

/// Records direct `pread`/`read` access against a `dyld_shared_cache` file (e.g. header/metadata reads).
pub fn record_dsc_direct_read(path: &str, file_len: u64, file_offset: u64, len: u64) {
    if !is_enabled() || len == 0 || !is_dyld_cache_path(path) {
        return;
    }
    if let Some(tracker) = register_dsc_subcache(path, file_len) {
        tracker.mark_direct_read_range(file_offset, len);
    }
}

fn format_vol_mask(mask: u8) -> String {
    if mask == 0 {
        return String::from("unk");
    }
    let mut s = String::new();
    let pairs = [
        (VOL_BIT_DSC, "dsc"),
        (VOL_BIT_SYS, "sys"),
        (VOL_BIT_DATA, "data"),
        (VOL_BIT_OVL, "ovl"),
    ];
    for (bit, name) in pairs {
        if (mask & bit) != 0 {
            if !s.is_empty() {
                s.push('+');
            }
            s.push_str(name);
        }
    }
    s
}

fn format_access_flags(flags: u16) -> String {
    let mut s = String::with_capacity(8);
    if (flags & ACC_EXEC) != 0 { s.push('X'); }
    if (flags & ACC_OPEN) != 0 { s.push('O'); }
    if (flags & ACC_READ) != 0 { s.push('R'); }
    if (flags & ACC_WRITE) != 0 { s.push('W'); }
    if (flags & ACC_MMAP) != 0 { s.push('M'); }
    if (flags & ACC_STAT) != 0 { s.push('S'); }
    if (flags & ACC_READDIR) != 0 { s.push('D'); }
    if (flags & ACC_SYMLINK) != 0 { s.push('L'); }
    if s.is_empty() { s.push('-'); }
    s
}

pub fn format_summary() -> String {
    if BOOT_AUDIT_ENTRIES.load(Ordering::Acquire) == 0 {
        return format!(
            "enabled={}\nunique_execs=0\texec_log=0\texec_log_dropped=0\nunique_files=0\tfiles_dropped=0\tvol_sys=0\tvol_data=0\tvol_ovl=0\tvol_dsc=0\tvol_unk=0\ndsc_subcaches=0\tdsc_segments=0\tdsc_total_kib=0\tdsc_fault_kib=0\tdsc_read_kib=0\tdsc_union_kib=0\tdsc_used_pct=0.0\n",
            get_enabled_i32(),
        );
    }
    let g = BOOT_AUDIT.read();
    let mut sys_cnt = 0usize;
    let mut data_cnt = 0usize;
    let mut ovl_cnt = 0usize;
    let mut dsc_cnt = 0usize;
    let mut unk_cnt = 0usize;
    for rec in g.files.values() {
        if (rec.vol_mask & VOL_BIT_DSC) != 0 {
            dsc_cnt += 1;
        } else if (rec.vol_mask & VOL_BIT_SYS) != 0 {
            sys_cnt += 1;
        } else if (rec.vol_mask & VOL_BIT_DATA) != 0 {
            data_cnt += 1;
        } else if (rec.vol_mask & VOL_BIT_OVL) != 0 {
            ovl_cnt += 1;
        } else {
            unk_cnt += 1;
        }
    }

    let mut total_dsc_pages = 0usize;
    let mut total_dsc_fault_pages = 0usize;
    let mut total_dsc_read_pages = 0usize;
    let mut total_dsc_union_pages = 0usize;
    let mut dsc_lines = String::new();
    for d in &g.dsc_files {
        let fp = DscSubcacheTracker::count_bits(&d.fault_bits);
        let rp = DscSubcacheTracker::count_bits(&d.direct_read_bits);
        let up = d.count_union_bits();
        total_dsc_pages += d.num_pages;
        total_dsc_fault_pages += fp;
        total_dsc_read_pages += rp;
        total_dsc_union_pages += up;
        let pct_x10 = if d.num_pages > 0 {
            (up * 1000) / d.num_pages
        } else {
            0
        };
        dsc_lines.push_str(&format!(
            "dsc[{}]\t{}\ttotal_pages={}\tfault_pages={}\tread_pages={}\tunion_pages={}\tused_kib={}\ttotal_kib={}\tpct={}.{}\tfault_calls={}\tread_calls={}\n",
            d.index,
            d.path,
            d.num_pages,
            fp,
            rp,
            up,
            up * 4,
            d.num_pages * 4,
            pct_x10 / 10,
            pct_x10 % 10,
            d.fault_calls.load(Ordering::Relaxed),
            d.direct_read_calls.load(Ordering::Relaxed),
        ));
    }

    let total_pct_x10 = if total_dsc_pages > 0 {
        (total_dsc_union_pages * 1000) / total_dsc_pages
    } else {
        0
    };

    format!(
        "enabled={}\nunique_execs={}\texec_log={}\texec_log_dropped={}\nunique_files={}\tfiles_dropped={}\tvol_sys={}\tvol_data={}\tvol_ovl={}\tvol_dsc={}\tvol_unk={}\ndsc_subcaches={}\tdsc_segments={}\tdsc_total_kib={}\tdsc_fault_kib={}\tdsc_read_kib={}\tdsc_union_kib={}\tdsc_used_pct={}.{}\n{}",
        get_enabled_i32(),
        g.exec_unique.len(),
        g.exec_log.len(),
        g.exec_log_dropped,
        g.files.len(),
        g.files_dropped,
        sys_cnt,
        data_cnt,
        ovl_cnt,
        dsc_cnt,
        unk_cnt,
        g.dsc_files.len(),
        g.dsc_segments.len(),
        total_dsc_pages * 4,
        total_dsc_fault_pages * 4,
        total_dsc_read_pages * 4,
        total_dsc_union_pages * 4,
        total_pct_x10 / 10,
        total_pct_x10 % 10,
        dsc_lines,
    )
}

pub fn format_execs() -> String {
    if BOOT_AUDIT_ENTRIES.load(Ordering::Acquire) == 0 {
        return String::from("#UNIQUE_EXECS\tfirst_ts_us\tcount\tfirst_pid\tfirst_ppid\traw_path\tresolved_path\n#EXEC_LOG\tcount=0\tdropped=0\tts_us\tpid\tppid\traw_path\tresolved_path\n");
    }
    let g = BOOT_AUDIT.read();
    let mut out = String::with_capacity(g.exec_unique.len() * 96 + g.exec_log.len() * 80 + 128);
    out.push_str("#UNIQUE_EXECS\tfirst_ts_us\tcount\tfirst_pid\tfirst_ppid\traw_path\tresolved_path\n");
    for (resolved, s) in &g.exec_unique {
        out.push_str(&format!(
            "U\t{}\t{}\t{}\t{}\t{}\t{}\n",
            s.first_ts_us, s.count, s.first_pid, s.first_ppid, s.raw_path, resolved
        ));
    }
    out.push_str(&format!(
        "#EXEC_LOG\tcount={}\tdropped={}\tts_us\tpid\tppid\traw_path\tresolved_path\n",
        g.exec_log.len(),
        g.exec_log_dropped
    ));
    for ev in &g.exec_log {
        out.push_str(&format!(
            "E\t{}\t{}\t{}\t{}\t{}\n",
            ev.ts_us, ev.pid, ev.ppid, ev.raw_path, ev.resolved_path
        ));
    }
    out
}

pub fn format_files() -> String {
    if BOOT_AUDIT_ENTRIES.load(Ordering::Acquire) == 0 {
        return String::from("#FILES\tcount=0\tdropped=0\tvol\tflags\tsize\thits\tfirst_ts_us\tpath\n");
    }
    let g = BOOT_AUDIT.read();
    let mut out = String::with_capacity(g.files.len() * 88 + 128);
    out.push_str(&format!(
        "#FILES\tcount={}\tdropped={}\tvol\tflags\tsize\thits\tfirst_ts_us\tpath\n",
        g.files.len(),
        g.files_dropped
    ));
    for (path, rec) in &g.files {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            format_vol_mask(rec.vol_mask),
            format_access_flags(rec.flags),
            rec.size,
            rec.hits,
            rec.first_ts_us,
            path
        ));
    }
    out
}

pub fn format_dsc_map() -> String {
    if BOOT_AUDIT_ENTRIES.load(Ordering::Acquire) == 0 {
        return String::from("#DSC_FILES\tidx\tfile_len\tnum_pages\tfault_pages\tread_pages\tunion_pages\tpath\n#DSC_SEGMENTS\tidx\tunslid_va\tslid_va\tregion_slide\tsize\tfile_off\tinit_prot\tmax_prot\tis_slid\tused_pages\ttotal_pages\n");
    }
    let g = BOOT_AUDIT.read();
    let mut out = String::with_capacity(4096);
    out.push_str("#DSC_FILES\tidx\tfile_len\tnum_pages\tfault_pages\tread_pages\tunion_pages\tpath\n");
    for d in &g.dsc_files {
        out.push_str(&format!(
            "F\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            d.index,
            d.file_len,
            d.num_pages,
            DscSubcacheTracker::count_bits(&d.fault_bits),
            DscSubcacheTracker::count_bits(&d.direct_read_bits),
            d.count_union_bits(),
            d.path
        ));
    }
    out.push_str("#DSC_SEGMENTS\tidx\tunslid_va\tslid_va\tregion_slide\tsize\tfile_off\tinit_prot\tmax_prot\tis_slid\tused_pages\ttotal_pages\n");
    for s in &g.dsc_segments {
        let used = g
            .dsc_files
            .get(s.subcache_idx as usize)
            .map(|d| d.count_segment_fault_pages(s.file_offset, s.size))
            .unwrap_or(0);
        let total = s.size.div_ceil(PAGE_SIZE_U64) as usize;
        out.push_str(&format!(
            "S\t{}\t0x{:x}\t0x{:x}\t0x{:x}\t0x{:x}\t0x{:x}\t{}\t{}\t{}\t{}\t{}\n",
            s.subcache_idx,
            s.unslid_va,
            s.slid_va,
            s.region_slide,
            s.size,
            s.file_offset,
            s.init_prot,
            s.max_prot,
            u8::from(s.is_slid),
            used,
            total
        ));
    }
    out
}

pub fn format_dsc_ranges() -> String {
    if BOOT_AUDIT_ENTRIES.load(Ordering::Acquire) == 0 {
        return String::from("#DSC_RANGES\tsubcache_idx\tkind\tstart_page\tpage_count\tfile_off\tbyte_len\n");
    }
    let g = BOOT_AUDIT.read();
    let mut out = String::with_capacity(32 * 1024);
    out.push_str("#DSC_RANGES\tsubcache_idx\tkind\tstart_page\tpage_count\tfile_off\tbyte_len\n");
    for d in &g.dsc_files {
        d.dump_rle("fault", &d.fault_bits, &mut out);
        d.dump_rle("read", &d.direct_read_bits, &mut out);
    }
    out
}
