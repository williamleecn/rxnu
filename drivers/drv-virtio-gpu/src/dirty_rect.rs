//! Disjoint 2D dirty-tile bounding-box engine (`TileSpanBoundingBoxBuilder`) and multi-band
//! dirty-rectangle accumulator for VirtIO-GPU 2D shadow VRAM & Dual-Head UEFI GOP scanout diffing.

#![forbid(unsafe_code)]


#[path = "dirty_rect_p65.rs"]
mod dirty_rect_p65;
pub use self::dirty_rect_p65::coalesce_damage_rects_cap;
use alloc::vec::Vec;
use rxnu_hal::io::ScanlineDiffDigest;

pub const DIRTY_BAND_SHIFT: u32 = 6; // 64 scanlines per band
pub const DIRTY_BAND_COUNT: usize = 40; // covers up to 2560px vertical resolution (incl. 2880x1800 & 4K UHD 2160p)

pub const DIRTY_TILE_WIDTH_PX: u32 = 64;
pub const DIRTY_TILES_PER_ROW: usize = 32;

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
    /// coalesce into one rectangle, while distant bands remain separate minimal transfers.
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
    if width == 0 || height == 0 || stride == 0 {
        return Vec::new();
    }
    if (stride & 7) == 0 {
        let row_words = stride / 8;
        let max_x = width.saturating_sub(1);
        for y in 0..height {
            let row_start = (y as usize).saturating_mul(row_words);
            if row_start >= len {
                break;
            }
            let row_end = row_start.saturating_add(row_words).min(len);
            let cur_row = &current_words[row_start..row_end];
            let shd_row = &mut shadow_words[row_start..row_end];
            if cur_row == shd_row {
                continue;
            }
            let mut row_min_x = u32::MAX;
            let mut row_max_x = 0u32;
            for (w_idx, (&cur, shd)) in cur_row.iter().zip(shd_row.iter_mut()).enumerate() {
                if cur != *shd {
                    *shd = cur;
                    let x = (w_idx as u32).saturating_mul(2);
                    if x < width {
                        let x_hi = x.saturating_add(1).min(max_x);
                        row_min_x = row_min_x.min(x);
                        row_max_x = row_max_x.max(x_hi);
                    }
                }
            }
            if row_min_x <= row_max_x {
                let b_idx = ((y >> DIRTY_BAND_SHIFT) as usize).min(DIRTY_BAND_COUNT - 1);
                acc.bands[b_idx].include(row_min_x, row_max_x, y);
                acc.any_dirty = true;
            }
        }
        return acc.into_merged_rects();
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveBoundingBox {
    bx0: u32,
    by0: u32,
    bx1: u32,
    by1: u32,
}

/// 2D per-scanline dirty-tile span extractor & disjoint bounding-box builder (`Phase LVIII M286a`).
///
/// Splits distant horizontal updates on the same or different scanlines into tight separate spans
/// (bridging at most 1 clean `64px` tile gap while splitting gaps `>= 2` clean tiles / `>= 96..128px`),
/// merges proximate spans vertically when `y <= by1 + 4` and `x0 <= bx1 + 32 && bx0 <= x1 + 32`,
/// and finalizes into up to `max_rects` clamped `(x, y, w, h)` damage rectangles.
pub struct TileSpanBoundingBoxBuilder {
    fb_width: u32,
    fb_height: u32,
    active_boxes: Vec<ActiveBoundingBox>,
    closed_boxes: Vec<ActiveBoundingBox>,
}

impl TileSpanBoundingBoxBuilder {
    pub fn new(fb_width: u32, fb_height: u32) -> Self {
        Self {
            fb_width,
            fb_height,
            active_boxes: Vec::with_capacity(16),
            closed_boxes: Vec::with_capacity(16),
        }
    }

    #[inline]
    pub fn push_scanline_digest(&mut self, y: u32, digest: &ScanlineDiffDigest) {
        if digest.tile_dirty_mask != 0 {
            self.push_row(
                y,
                digest.tile_dirty_mask,
                &digest.tile_min_x,
                &digest.tile_max_x,
            );
        }
    }

    /// Extracts horizontal dirty tile runs for scanline `y` and merges each tight `[span_x0, span_x1]`
    /// span into the active 2D bounding-box set.
    pub fn push_row(
        &mut self,
        y: u32,
        tile_dirty_mask: u32,
        tile_min_x: &[u16; DIRTY_TILES_PER_ROW],
        tile_max_x: &[u16; DIRTY_TILES_PER_ROW],
    ) {
        if tile_dirty_mask == 0 || self.fb_width == 0 || self.fb_height == 0 || y >= self.fb_height
        {
            return;
        }
        let max_valid_x = self.fb_width - 1;
        let mut open_span: Option<(usize, u32, u32)> = None;

        for t in 0..DIRTY_TILES_PER_ROW {
            if (tile_dirty_mask & (1u32 << t)) == 0 {
                continue;
            }
            let raw_min = tile_min_x[t] as u32;
            let raw_max = tile_max_x[t] as u32;
            if raw_min > raw_max || raw_min > max_valid_x {
                continue;
            }
            let t_min = raw_min.min(max_valid_x);
            let t_max = raw_max.min(max_valid_x);

            if let Some((prev_t, sx0, sx1)) = open_span {
                let clean_tile_gap = t.saturating_sub(prev_t + 1);
                let px_distance = t_min.saturating_sub(sx1);
                // Bridge at most 1 clean 64px tile gap when pixel span gap stays compact (< 96px);
                // split distant horizontal updates (>= 2 clean tiles / >= 128px, or wide intra-tile gap).
                if clean_tile_gap <= 1 && px_distance < 96 {
                    open_span = Some((t, sx0, sx1.max(t_max)));
                } else {
                    self.push_span(y, sx0, sx1);
                    open_span = Some((t, t_min, t_max));
                }
            } else {
                open_span = Some((t, t_min, t_max));
            }
        }

        if let Some((_, sx0, sx1)) = open_span {
            self.push_span(y, sx0, sx1);
        }
    }

    /// Merges a single horizontal dirty pixel span `[x0, x1]` on scanline `y` into an open active
    /// bounding box `(bx0, by0, bx1, by1)` when `y <= by1 + 4` and `x0 <= bx1 + 32 && bx0 <= x1 + 32`.
    pub fn push_span(&mut self, y: u32, x0: u32, x1: u32) {
        if self.fb_width == 0 || self.fb_height == 0 || y >= self.fb_height || x0 > x1 {
            return;
        }
        let max_valid_x = self.fb_width - 1;
        if x0 > max_valid_x {
            return;
        }
        let cx0 = x0.min(max_valid_x);
        let cx1 = x1.min(max_valid_x);

        let mut idx = 0usize;
        while idx < self.active_boxes.len() {
            if y > self.active_boxes[idx].by1.saturating_add(4) {
                let retired = self.active_boxes.swap_remove(idx);
                self.closed_boxes.push(retired);
            } else {
                idx += 1;
            }
        }

        let mut matched_idx: Option<usize> = None;
        let mut i = 0usize;
        while i < self.active_boxes.len() {
            let b = self.active_boxes[i];
            if y <= b.by1.saturating_add(4)
                && cx0 <= b.bx1.saturating_add(32)
                && b.bx0 <= cx1.saturating_add(32)
            {
                if let Some(first) = matched_idx {
                    let other = self.active_boxes.remove(i);
                    let primary = &mut self.active_boxes[first];
                    primary.bx0 = primary.bx0.min(other.bx0);
                    primary.by0 = primary.by0.min(other.by0);
                    primary.bx1 = primary.bx1.max(other.bx1);
                    primary.by1 = primary.by1.max(other.by1).max(y);
                    continue;
                } else {
                    let primary = &mut self.active_boxes[i];
                    primary.bx0 = primary.bx0.min(cx0);
                    primary.bx1 = primary.bx1.max(cx1);
                    primary.by1 = primary.by1.max(y);
                    matched_idx = Some(i);
                }
            }
            i += 1;
        }

        if matched_idx.is_none() {
            self.active_boxes.push(ActiveBoundingBox {
                bx0: cx0,
                by0: y,
                bx1: cx1,
                by1: y,
            });
        }
    }

    /// Finalizes all accumulated bounding boxes into up to `max_rects` clamped `(x, y, w, h)`
    /// damage rectangles via `coalesce_damage_rects_cap`.
    pub fn finish(mut self, max_rects: usize) -> Vec<(u32, u32, u32, u32)> {
        if self.fb_width == 0 || self.fb_height == 0 {
            return Vec::new();
        }
        self.closed_boxes.append(&mut self.active_boxes);
        if self.closed_boxes.is_empty() {
            return Vec::new();
        }

        let max_x = self.fb_width - 1;
        let max_y = self.fb_height - 1;
        let mut boxes = self.closed_boxes;
        for b in &mut boxes {
            b.bx0 = b.bx0.min(max_x);
            b.bx1 = b.bx1.min(max_x).max(b.bx0);
            b.by0 = b.by0.min(max_y);
            b.by1 = b.by1.min(max_y).max(b.by0);
        }

        // Coalesce any strictly overlapping 2D boxes so damage transfers are pairwise disjoint.
        let mut merged_any = true;
        while merged_any {
            merged_any = false;
            let mut i = 0usize;
            while i < boxes.len() {
                let mut j = i + 1;
                while j < boxes.len() {
                    let (a, b) = (boxes[i], boxes[j]);
                    if a.bx0 <= b.bx1 && b.bx0 <= a.bx1 && a.by0 <= b.by1 && b.by0 <= a.by1 {
                        boxes[i] = ActiveBoundingBox {
                            bx0: a.bx0.min(b.bx0),
                            by0: a.by0.min(b.by0),
                            bx1: a.bx1.max(b.bx1),
                            by1: a.by1.max(b.by1),
                        };
                        boxes.remove(j);
                        merged_any = true;
                    } else {
                        j += 1;
                    }
                }
                i += 1;
            }
        }

        boxes.sort_unstable_by_key(|b| (b.by0, b.bx0));
        let mut rects: Vec<(u32, u32, u32, u32)> = boxes
            .into_iter()
            .map(|b| (b.bx0, b.by0, (b.bx1 - b.bx0) + 1, (b.by1 - b.by0) + 1))
            .collect();
        coalesce_damage_rects_cap(&mut rects, max_rects);
        rects
    }
}

