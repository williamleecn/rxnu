#![forbid(unsafe_code)]

use super::*;

/// Coalesces `rects` `(x, y, w, h)` down to at most `max_rects` rectangles by iteratively merging
/// the 2D pair `(i, j)` with minimum dead-pixel union area overhead.
pub fn coalesce_damage_rects_cap(rects: &mut Vec<(u32, u32, u32, u32)>, max_rects: usize) {
    let cap = max_rects.max(1);
    while rects.len() > cap {
        let mut best_pair = (0usize, 1usize);
        let mut best_waste = u64::MAX;
        for i in 0..rects.len() {
            let (ax, ay, aw, ah) = rects[i];
            let area_a = (aw as u64) * (ah as u64);
            for (j, &(bx, by, bw, bh)) in rects.iter().enumerate().skip(i + 1) {
                let ux0 = ax.min(bx);
                let uy0 = ay.min(by);
                let ux1 = ax.saturating_add(aw).max(bx.saturating_add(bw));
                let uy1 = ay.saturating_add(ah).max(by.saturating_add(bh));
                let union_area = ((ux1 - ux0) as u64) * ((uy1 - uy0) as u64);
                let area_b = (bw as u64) * (bh as u64);
                let waste = union_area.saturating_sub(area_a.saturating_add(area_b));
                if waste < best_waste {
                    best_waste = waste;
                    best_pair = (i, j);
                }
            }
        }
        let (i, j) = best_pair;
        let ((ax, ay, aw, ah), (bx, by, bw, bh)) = (rects[i], rects[j]);
        let ux0 = ax.min(bx);
        let uy0 = ay.min(by);
        let ux1 = ax.saturating_add(aw).max(bx.saturating_add(bw));
        let uy1 = ay.saturating_add(ah).max(by.saturating_add(bh));
        rects[i] = (ux0, uy0, ux1 - ux0, uy1 - uy0);
        rects.remove(j);
    }
}
