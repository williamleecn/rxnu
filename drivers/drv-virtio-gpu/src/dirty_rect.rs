//! Multi-band disjoint dirty-rectangle accumulator for VirtIO-GPU 2D shadow VRAM diffing.
//!
//! Splits the display vertically into `DIRTY_BAND_COUNT` horizontal strips (`64 px` each) so fast
//! pointer motion between distant screen regions flushes two tiny `~32x32` cursor rects instead
//! of transferring megabytes of unchanged desktop pixels between them, while adjacent dirty bands
//! (menus, windows, dialogs) automatically coalesce into a single tight rectangle.

use alloc::vec::Vec;

pub const DIRTY_BAND_SHIFT: u32 = 6; // 64 scanlines per band
pub const DIRTY_BAND_COUNT: usize = 32; // covers up to 2048px vertical resolution

#[derive(Clone, Copy)]
struct BandBounds {
    min_x: u32,
    min_y: u32,
    max_x: u32,
    max_y: u32,
}

impl BandBounds {
    const EMPTY: Self = Self {
        min_x: u32::MAX,
        min_y: u32::MAX,
        max_x: 0,
        max_y: 0,
    };

    #[inline]
    const fn is_dirty(&self) -> bool {
        self.min_x <= self.max_x && self.min_y <= self.max_y
    }

    #[inline]
    fn include(&mut self, x0: u32, x1: u32, y: u32) {
        if x0 < self.min_x {
            self.min_x = x0;
        }
        if x1 > self.max_x {
            self.max_x = x1;
        }
        if y < self.min_y {
            self.min_y = y;
        }
        if y > self.max_y {
            self.max_y = y;
        }
    }
}

/// Zero-allocation stack accumulator collecting dirty pixel bounds across horizontal screen bands.
pub struct DirtyBandAccumulator {
    bands: [BandBounds; DIRTY_BAND_COUNT],
    any_dirty: bool,
}

impl Default for DirtyBandAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl DirtyBandAccumulator {
    pub const fn new() -> Self {
        Self {
            bands: [BandBounds::EMPTY; DIRTY_BAND_COUNT],
            any_dirty: false,
        }
    }

    #[inline]
    pub fn record_word(
        &mut self,
        byte_off: usize,
        active_bytes: usize,
        width: u32,
        height: u32,
        stride: usize,
    ) {
        if byte_off >= active_bytes || stride == 0 {
            return;
        }
        let y = (byte_off / stride) as u32;
        let x = ((byte_off % stride) / 4) as u32;
        if y < height && x < width {
            let x_hi = x.saturating_add(1).min(width.saturating_sub(1));
            let b_idx = ((y >> DIRTY_BAND_SHIFT) as usize).min(DIRTY_BAND_COUNT - 1);
            self.bands[b_idx].include(x, x_hi, y);
            self.any_dirty = true;
        }
    }

    /// Returns merged dirty rectangles `(rx, ry, rw, rh)`. Vertically adjacent dirty bands
    /// (gap `<= 1` scanline) coalesce into one rectangle, while distant bands (e.g. old and new
    /// cursor positions on a fast sweep) remain separate minimal transfers.
    pub fn into_merged_rects(self) -> Vec<(u32, u32, u32, u32)> {
        if !self.any_dirty {
            return Vec::new();
        }
        let mut out: Vec<BandBounds> = Vec::new();
        for b in self.bands {
            if !b.is_dirty() {
                continue;
            }
            if let Some(prev) = out.last_mut() {
                // Coalesce bands whose vertical span touches or is within 8 scanlines
                if b.min_y <= prev.max_y.saturating_add(8) {
                    prev.min_x = prev.min_x.min(b.min_x);
                    prev.max_x = prev.max_x.max(b.max_x);
                    prev.max_y = prev.max_y.max(b.max_y);
                    continue;
                }
            }
            out.push(b);
        }
        out.into_iter()
            .map(|b| (b.min_x, b.min_y, (b.max_x - b.min_x) + 1, (b.max_y - b.min_y) + 1))
            .collect()
    }
}

/// Computes merged disjoint dirty rectangles `(rx, ry, rw, rh)` between `current_words` and
/// `shadow_words` (updating `shadow_words` in place).
pub fn diff_vram_words_dirty_rects(
    shadow_words: &mut [u64],
    current_words: &[u64],
    width: u32,
    height: u32,
    stride_bytes: u32,
) -> Vec<(u32, u32, u32, u32)> {
    let stride = stride_bytes as usize;
    let active_bytes = (height as usize).saturating_mul(stride);
    let len = shadow_words.len().min(current_words.len());
    let mut acc = DirtyBandAccumulator::new();
    for idx in 0..len {
        let cur = current_words[idx];
        if cur != shadow_words[idx] {
            shadow_words[idx] = cur;
            acc.record_word(idx * 8, active_bytes, width, height, stride);
        }
    }
    acc.into_merged_rects()
}

/// Computes the single union dirty bounding box `(rx, ry, rw, rh)` between `current_words` and
/// `shadow_words` (updating `shadow_words` in place). Returns `None` when identical.
pub fn diff_vram_words_dirty_rect(
    shadow_words: &mut [u64],
    current_words: &[u64],
    width: u32,
    height: u32,
    stride_bytes: u32,
) -> Option<(u32, u32, u32, u32)> {
    let rects = diff_vram_words_dirty_rects(shadow_words, current_words, width, height, stride_bytes);
    let first = *rects.first()?;
    let mut min_x = first.0;
    let mut min_y = first.1;
    let mut max_x = first.0 + first.2 - 1;
    let mut max_y = first.1 + first.3 - 1;
    for &(rx, ry, rw, rh) in &rects[1..] {
        min_x = min_x.min(rx);
        min_y = min_y.min(ry);
        max_x = max_x.max(rx + rw - 1);
        max_y = max_y.max(ry + rh - 1);
    }
    Some((min_x, min_y, (max_x - min_x) + 1, (max_y - min_y) + 1))
}
