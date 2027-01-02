#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity in `rxnu-hal`:
//! - `osfmk/i386/cpu_affinity.h` — cache-level affinity sets & thread tag resolver
//! - `osfmk/i386/machine_routines.h` — CPU info, IRQ/context/timebase/delay & phys bounds model
//! - `osfmk/i386/panic_hooks.h` — registered panic hooks & physical dump-range validator
//! - `osfmk/i386/vm_tuning.h` — x86_64 VM pageout/steal tuning thresholds (empty header in XNU)
//! - `osfmk/prng/entropy.h` — interrupt/TSC jitter ring accumulator & NIST SP 800-90B health tests
//! - `osfmk/console/video_console.h` — `vc_info`, damage-rect tracker & BGRA32/RGB30 glyph blitter

extern crate alloc;
use alloc::{vec, vec::Vec};

// 1. osfmk/i386/cpu_affinity.h (& cpu_topology.h cache depth constants)
pub const CPU_CACHE_DEPTH_L1: u8 = 0;
pub const CPU_CACHE_DEPTH_L2: u8 = 1;
pub const CPU_CACHE_DEPTH_L3: u8 = 2;
pub const MAX_CACHE_DEPTH: usize = 3;
pub const THREAD_AFFINITY_TAG_NULL: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86AffinitySet {
    pub num: u32,
    pub cache_level: u8,
    pub cache_id: u32,
    pub pset_id: u32,
    pub cpu_mask: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuCacheTopologyEntry {
    pub cpu_id: u8,
    pub cache_ids: [u32; MAX_CACHE_DEPTH],
}

#[derive(Clone, Debug)]
pub struct AffinitySetTable {
    sets: Vec<X86AffinitySet>,
    all_cpus_mask: u64,
}

impl AffinitySetTable {
    /// Builds affinity sets grouped by cache depth (`L1=0`, `L2=1`, `L3=2`).
    pub fn build(entries: &[CpuCacheTopologyEntry], cache_level: u8) -> Option<Self> {
        let lvl = cache_level as usize;
        if lvl >= MAX_CACHE_DEPTH {
            return None;
        }
        let mut sets: Vec<X86AffinitySet> = Vec::new();
        let mut all_cpus_mask = 0u64;
        for entry in entries {
            if entry.cpu_id >= 64 {
                return None;
            }
            let bit = 1u64 << entry.cpu_id;
            all_cpus_mask |= bit;
            let cid = entry.cache_ids[lvl];
            if let Some(s) = sets.iter_mut().find(|s| s.cache_id == cid) {
                s.cpu_mask |= bit;
            } else {
                let num = sets.len() as u32;
                sets.push(X86AffinitySet { num, cache_level, cache_id: cid, pset_id: num, cpu_mask: bit });
            }
        }
        Some(Self { sets, all_cpus_mask })
    }

    #[inline]
    pub fn ml_get_max_affinity_sets(&self) -> usize { self.sets.len() }

    #[inline]
    pub fn ml_affinity_to_pset(&self, affinity_num: u32) -> Option<u32> {
        self.sets.get(affinity_num as usize).map(|s| s.pset_id)
    }

    #[inline]
    pub fn sets(&self) -> &[X86AffinitySet] { &self.sets }

    /// Resolves a thread affinity tag to a logical CPU mask (`0` = unrestricted).
    pub fn resolve_tag_to_cpu_mask(&self, affinity_tag: u32) -> u64 {
        if affinity_tag == THREAD_AFFINITY_TAG_NULL || self.sets.is_empty() {
            return self.all_cpus_mask;
        }
        self.sets[((affinity_tag - 1) as usize) % self.sets.len()].cpu_mask
    }
}

// 2. osfmk/i386/machine_routines.h
pub const MACHINE_GROUP: u32 = 0x0000_0001;
pub const MACHINE_NETWORK_GROUP: u32 = 0x1000_0000;
pub const MACHINE_NETWORK_WORKLOOP: u32 = 0x0000_0001;
pub const MACHINE_NETWORK_NETISR: u32 = 0x0000_0002;
pub const MAX_CPU_TYPES: usize = 1;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClusterType { Smp = 0 }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlCpuInfo {
    pub vector_unit: u32,
    pub cache_line_size: u32,
    pub l1_icache_size: u32,
    pub l1_dcache_size: u32,
    pub l2_settings: u32,
    pub l2_cache_size: u32,
    pub l3_settings: u32,
    pub l3_cache_size: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhysAccessError { InvalidSize, Misaligned, OutOfBounds }

/// Validates physical memory read/write bounds and natural alignment (`ml_phys_read`/`write`).
pub fn ml_phys_validate_access(paddr: u64, size: usize, max_phys_addr: u64) -> Result<u64, PhysAccessError> {
    if !matches!(size, 1 | 2 | 4 | 8) {
        return Err(PhysAccessError::InvalidSize);
    }
    if (paddr & (size as u64 - 1)) != 0 {
        return Err(PhysAccessError::Misaligned);
    }
    let end = paddr.checked_add(size as u64).ok_or(PhysAccessError::OutOfBounds)?;
    if end > max_phys_addr {
        return Err(PhysAccessError::OutOfBounds);
    }
    Ok(end)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlMachineState {
    interrupts_enabled: bool,
    interrupt_depth: u32,
    timebase: u64,
    delay_spin_threshold: u64,
    cpu_info: MlCpuInfo,
}

impl MlMachineState {
    pub const fn new(cpu_info: MlCpuInfo, delay_spin_threshold: u64) -> Self {
        Self { interrupts_enabled: true, interrupt_depth: 0, timebase: 0, delay_spin_threshold, cpu_info }
    }

    #[inline]
    pub const fn ml_get_interrupts_enabled(&self) -> bool { self.interrupts_enabled }

    #[inline]
    pub fn ml_set_interrupts_enabled(&mut self, enable: bool) -> bool {
        let prev = self.interrupts_enabled;
        self.interrupts_enabled = enable;
        prev
    }

    #[inline]
    pub fn enter_interrupt_context(&mut self) { self.interrupt_depth = self.interrupt_depth.saturating_add(1); }

    #[inline]
    pub fn exit_interrupt_context(&mut self) { self.interrupt_depth = self.interrupt_depth.saturating_sub(1); }

    #[inline]
    pub const fn ml_at_interrupt_context(&self) -> bool { self.interrupt_depth > 0 }

    #[inline]
    pub fn advance_timebase(&mut self, delta: u64) -> u64 {
        self.timebase = self.timebase.wrapping_add(delta);
        self.timebase
    }

    #[inline]
    pub const fn ml_get_timebase(&self) -> u64 { self.timebase }

    #[inline]
    pub fn ml_init_delay_spin_threshold(&mut self, threshold: u64) { self.delay_spin_threshold = threshold; }

    #[inline]
    pub const fn ml_delay_should_spin(&self, interval: u64) -> bool { interval <= self.delay_spin_threshold }

    #[inline]
    pub const fn ml_cpu_get_info(&self) -> MlCpuInfo { self.cpu_info }
}

// 3. osfmk/i386/panic_hooks.h & osfmk/i386/vm_tuning.h
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicHook { pub id: u64, pub opaque: [u64; 6] }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanicPhysRange { pub range_type: u32, pub phys_start: u64, pub len: u64 }

impl PanicPhysRange {
    #[inline]
    pub fn validate(&self, max_phys_addr: u64) -> bool {
        self.len > 0 && self.phys_start.checked_add(self.len).is_some_and(|e| e <= max_phys_addr)
    }

    #[inline]
    pub fn phys_end(&self) -> Option<u64> { self.phys_start.checked_add(self.len) }
}

#[derive(Clone, Debug, Default)]
pub struct PanicHookRegistry {
    hooks: Vec<PanicHook>,
    ranges: Vec<PanicPhysRange>,
}

impl PanicHookRegistry {
    pub const fn new() -> Self { Self { hooks: Vec::new(), ranges: Vec::new() } }

    pub fn panic_hook(&mut self, hook: PanicHook) -> bool {
        if self.hooks.iter().any(|h| h.id == hook.id) { return false; }
        self.hooks.push(hook);
        true
    }

    pub fn panic_unhook(&mut self, id: u64) -> bool {
        if let Some(pos) = self.hooks.iter().position(|h| h.id == id) {
            self.hooks.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn hook_count(&self) -> usize { self.hooks.len() }

    pub fn register_dump_range(&mut self, range: PanicPhysRange, max_phys_addr: u64) -> bool {
        if !range.validate(max_phys_addr) { return false; }
        let Some(new_end) = range.phys_end() else { return false; };
        for r in &self.ranges {
            if let Some(r_end) = r.phys_end() {
                if range.phys_start < r_end && r.phys_start < new_end { return false; }
            }
        }
        self.ranges.push(range);
        self.ranges.sort_by_key(|r| r.phys_start);
        true
    }

    pub fn panic_phys_range_before(&self, addr: u64) -> Option<PanicPhysRange> {
        self.ranges.iter().rev().find(|r| r.phys_start < addr).copied()
    }
}

/// x86_64 VM pageout/steal tuning thresholds.
/// Note: `osfmk/i386/vm_tuning.h` in `xnu-12377.121.6` is intentionally empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmTuningParams {
    pub page_free_reserved: u64,
    pub page_free_min: u64,
    pub page_free_target: u64,
    pub page_speculative_limit: u64,
    pub pageout_steal_threshold: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmPressureLevel { Normal, Warning, Critical, Emergency }

impl VmTuningParams {
    pub const fn default_x86_64(total_pages: u64) -> Self {
        let reserved = total_pages / 128;
        let min = reserved * 2;
        let target = reserved * 4;
        Self {
            page_free_reserved: reserved,
            page_free_min: min,
            page_free_target: target,
            page_speculative_limit: total_pages / 16,
            pageout_steal_threshold: min + (target - min) / 2,
        }
    }

    pub const fn is_valid(&self) -> bool {
        self.page_free_reserved <= self.page_free_min
            && self.page_free_min <= self.page_free_target
            && self.pageout_steal_threshold >= self.page_free_reserved
            && self.pageout_steal_threshold <= self.page_free_target
    }

    pub const fn should_steal(&self, free_pages: u64) -> bool {
        free_pages < self.pageout_steal_threshold
    }

    pub const fn pressure_level(&self, free_pages: u64) -> VmPressureLevel {
        if free_pages < self.page_free_reserved {
            VmPressureLevel::Emergency
        } else if free_pages < self.page_free_min {
            VmPressureLevel::Critical
        } else if free_pages < self.page_free_target {
            VmPressureLevel::Warning
        } else {
            VmPressureLevel::Normal
        }
    }
}

// 4. osfmk/prng/entropy.h (Ring accumulator + NIST SP 800-90B RCT & APT)
pub type EntropySample = u32;
pub const ENTROPY_ANALYSIS_BOOTARG: &str = "entropy-analysis-sample-count";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntropyHealthStats {
    pub reset_count: u32,
    pub failure_count: u32,
    pub max_observation_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyError { HealthTestFailed, InsufficientEntropy }

#[derive(Clone, Debug)]
pub struct EntropyAccumulator {
    ring: Vec<EntropySample>,
    head: usize,
    count: usize,
    rct_cutoff: u32,
    rct_last: Option<EntropySample>,
    rct_run: u32,
    pub rct_stats: EntropyHealthStats,
    apt_window_size: u32,
    apt_cutoff: u32,
    apt_anchor: Option<EntropySample>,
    apt_pos: u32,
    apt_hits: u32,
    pub apt_stats: EntropyHealthStats,
    pub startup_done: bool,
    pub total_samples: u64,
    pub accepted_samples: u64,
    pub rejected_samples: u64,
}

impl EntropyAccumulator {
    pub fn new(ring_capacity: usize, rct_cutoff: u32, apt_window_size: u32, apt_cutoff: u32) -> Self {
        Self {
            ring: vec![0u32; ring_capacity.max(8)],
            head: 0,
            count: 0,
            rct_cutoff: rct_cutoff.max(2),
            rct_last: None,
            rct_run: 0,
            rct_stats: EntropyHealthStats::default(),
            apt_window_size: apt_window_size.max(4),
            apt_cutoff: apt_cutoff.max(2),
            apt_anchor: None,
            apt_pos: 0,
            apt_hits: 0,
            apt_stats: EntropyHealthStats::default(),
            startup_done: false,
            total_samples: 0,
            accepted_samples: 0,
            rejected_samples: 0,
        }
    }

    pub fn entropy_collect(&mut self, sample: EntropySample) {
        self.total_samples = self.total_samples.saturating_add(1);
        let cap = self.ring.len();
        self.ring[self.head] = sample;
        self.head = (self.head + 1) % cap;
        if self.count < cap { self.count += 1; }
        // Repetition Count Test (RCT)
        match self.rct_last {
            Some(prev) if prev == sample => {
                self.rct_run = self.rct_run.saturating_add(1);
                self.rct_stats.max_observation_count = self.rct_stats.max_observation_count.max(self.rct_run);
                if self.rct_run >= self.rct_cutoff {
                    self.rct_stats.failure_count = self.rct_stats.failure_count.saturating_add(1);
                }
            }
            _ => {
                self.rct_last = Some(sample);
                self.rct_run = 1;
                self.rct_stats.reset_count = self.rct_stats.reset_count.saturating_add(1);
                self.rct_stats.max_observation_count = self.rct_stats.max_observation_count.max(1);
            }
        }
        // Adaptive Proportion Test (APT)
        match self.apt_anchor {
            None => {
                self.apt_anchor = Some(sample);
                self.apt_pos = 1;
                self.apt_hits = 1;
                self.apt_stats.reset_count = self.apt_stats.reset_count.saturating_add(1);
                self.apt_stats.max_observation_count = self.apt_stats.max_observation_count.max(1);
            }
            Some(anchor) => {
                self.apt_pos = self.apt_pos.saturating_add(1);
                if sample == anchor {
                    self.apt_hits = self.apt_hits.saturating_add(1);
                    self.apt_stats.max_observation_count = self.apt_stats.max_observation_count.max(self.apt_hits);
                    if self.apt_hits >= self.apt_cutoff {
                        self.apt_stats.failure_count = self.apt_stats.failure_count.saturating_add(1);
                    }
                }
                if self.apt_pos >= self.apt_window_size {
                    self.apt_anchor = None;
                    self.apt_pos = 0;
                    self.apt_hits = 0;
                    self.startup_done = true;
                }
            }
        }
    }

    pub fn entropy_filter(&mut self, samples: &[EntropySample], out_kept: &mut Vec<bool>) -> usize {
        out_kept.clear();
        let (mut accepted, mut prev) = (0usize, None);
        for &s in samples {
            let keep = prev != Some(s);
            out_kept.push(keep);
            if keep {
                accepted += 1;
                self.accepted_samples = self.accepted_samples.saturating_add(1);
            } else {
                self.rejected_samples = self.rejected_samples.saturating_add(1);
            }
            prev = Some(s);
        }
        accepted
    }

    pub fn entropy_provide(&mut self, out: &mut [u8]) -> Result<usize, EntropyError> {
        if self.rct_stats.failure_count > 0 || self.apt_stats.failure_count > 0 {
            return Err(EntropyError::HealthTestFailed);
        }
        if self.count == 0 {
            return Err(EntropyError::InsufficientEntropy);
        }
        let cap = self.ring.len();
        let start = (self.head + cap - self.count) % cap;
        let (mut idx, mut written) = (0usize, 0usize);
        while idx < self.count && written < out.len() {
            let bytes = self.ring[(start + idx) % cap].to_le_bytes();
            let take = (out.len() - written).min(4);
            out[written..written + take].copy_from_slice(&bytes[..take]);
            written += take;
            idx += 1;
        }
        self.count = 0;
        Ok(written)
    }

    #[inline]
    pub const fn buffered_samples(&self) -> usize { self.count }
}

// 5. osfmk/console/video_console.h
pub const K_VC_DARK_REBOOT: u32 = 0x0000_0001;
pub const K_VC_ACQUIRE_IMMEDIATE: u32 = 0x0000_0002;
pub const K_VC_USE_POSITION: u32 = 0x0000_0004;
pub const K_VC_DARK_BACKGROUND: u32 = 0x0000_0008;
pub const K_VC_LIGHT_BACKGROUND: u32 = 0x0000_0010;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VcRotate { Rotate0 = 0, Rotate90 = 1, Rotate180 = 2, Rotate270 = 3 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcInfo {
    pub v_height: u32,
    pub v_width: u32,
    pub v_depth: u32,
    pub v_rowbytes: u32,
    pub v_baseaddr: u64,
    pub v_type: u32,
    pub v_physaddr: u64,
    pub v_rows: u32,
    pub v_columns: u32,
    pub v_rowscanbytes: u32,
    pub v_scale: u32,
    pub v_rotate: VcRotate,
}

impl VcInfo {
    pub const fn is_valid(&self) -> bool {
        if self.v_width == 0 || self.v_height == 0 { return false; }
        let bpp = match self.v_depth { 8 | 16 | 24 | 30 | 32 => (self.v_depth + 7) / 8, _ => return false };
        match self.v_width.checked_mul(bpp) { Some(min_row) => self.v_rowbytes >= min_row, None => false }
    }

    #[inline]
    pub const fn fb_size_bytes(&self) -> Option<usize> {
        match self.v_rowbytes.checked_mul(self.v_height) { Some(n) => Some(n as usize), None => None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VcPixelFormat { Bgra32, Rgb30 }

#[inline]
pub const fn encode_bgra32(r: u8, g: u8, b: u8, a: u8) -> u32 {
    (b as u32) | ((g as u32) << 8) | ((r as u32) << 16) | ((a as u32) << 24)
}

#[inline]
pub const fn encode_rgb30(r10: u16, g10: u16, b10: u16) -> u32 {
    ((b10 as u32) & 0x3FF) | (((g10 as u32) & 0x3FF) << 10) | (((r10 as u32) & 0x3FF) << 20) | (0x3u32 << 30)
}

#[derive(Clone, Debug)]
pub struct DamageRectTracker {
    height: u32,
    dirty_rows: Vec<bool>,
    min_row: Option<u32>,
    max_row: Option<u32>,
}

impl DamageRectTracker {
    pub fn new(height: u32) -> Self {
        Self { height, dirty_rows: vec![false; height as usize], min_row: None, max_row: None }
    }

    pub fn mark_rect(&mut self, y: u32, h: u32) {
        if h == 0 || y >= self.height { return; }
        let end = y.saturating_add(h).min(self.height);
        for row in y..end { self.dirty_rows[row as usize] = true; }
        let last = end - 1;
        self.min_row = Some(self.min_row.map_or(y, |m| m.min(y)));
        self.max_row = Some(self.max_row.map_or(last, |m| m.max(last)));
    }

    #[inline]
    pub fn is_dirty(&self) -> bool { self.min_row.is_some() }

    pub fn dirty_row_count(&self) -> usize { self.dirty_rows.iter().filter(|&&d| d).count() }

    pub fn take_damage(&mut self) -> Option<(u32, u32)> {
        let span = match (self.min_row.take(), self.max_row.take()) {
            (Some(lo), Some(hi)) => Some((lo, hi)),
            _ => None,
        };
        if span.is_some() { self.dirty_rows.fill(false); }
        span
    }
}

/// Blits a 1-bpp monochrome glyph cell into a 32-bpp BGRA or 10-bit RGB30 framebuffer.
#[allow(clippy::too_many_arguments)]
pub fn blit_glyph_cell(
    fb: &mut [u8],
    info: &VcInfo,
    col: u32,
    row: u32,
    glyph_w: u32,
    glyph_h: u32,
    rows_bits: &[u8],
    fg: u32,
    bg: u32,
    damage: &mut DamageRectTracker,
) -> bool {
    if !info.is_valid() || glyph_w == 0 || glyph_w > 8 || rows_bits.len() < glyph_h as usize {
        return false;
    }
    let (Some(x0), Some(y0)) = (col.checked_mul(glyph_w), row.checked_mul(glyph_h)) else { return false; };
    if x0.checked_add(glyph_w).is_none_or(|e| e > info.v_width)
        || y0.checked_add(glyph_h).is_none_or(|e| e > info.v_height)
    {
        return false;
    }
    for gy in 0..glyph_h {
        let bits = rows_bits[gy as usize];
        let row_off = ((y0 + gy) as usize).saturating_mul(info.v_rowbytes as usize);
        for gx in 0..glyph_w {
            let off = row_off.saturating_add(((x0 + gx) as usize) * 4);
            if off + 4 > fb.len() { return false; }
            let px = if (bits & (1u8 << (7 - gx))) != 0 { fg } else { bg };
            fb[off..off + 4].copy_from_slice(&px.to_le_bytes());
        }
    }
    damage.mark_rect(y0, glyph_h);
    true
}
