#![forbid(unsafe_code)]

//! Scanline FNV-1a-64 diff-and-copy helpers (`diff_or_copy_scanlines` + odd-width pixel tail sync)
//! for `VirtioGopScanoutMirror`.

use alloc::vec::Vec;
use rxnu_hal::boot_proto::PixelFormat;
use rxnu_hal::io::{
    fnv1a64_mix_u64, transform_gop_u64_to_bgrx, IoMem, SCANLINE_FNV1A64_OFFSET_BASIS,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::KernReturn;

use super::GOP_MIRROR_MAX_DAMAGE_RECTS;
use crate::dirty_rect::{TileSpanBoundingBoxBuilder, DIRTY_TILES_PER_ROW};

#[inline]
fn mark_dirty_page_bit(page_bits: &mut [u64; 64], byte_off: usize) {
    let p = byte_off / PAGE_SIZE;
    if p < 4096 {
        page_bits[p / 64] |= 1u64 << (p % 64);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn diff_or_copy_scanlines(
    gop_vram: &IoMem,
    page_ios: &[IoMem],
    row_hashes: &mut [u64],
    width: u32,
    height: u32,
    gop_pps: u32,
    surf_stride: u32,
    format: PixelFormat,
    force_write: bool,
) -> Result<(Vec<(u32, u32, u32, u32)>, u64), KernReturn> {
    let gop_bpr = (gop_pps as usize) * 4;
    let surf_bpr = surf_stride as usize;
    let words_per_row = (width as usize) / 2;
    let row_word_bytes = words_per_row * 8;
    let mut builder = TileSpanBoundingBoxBuilder::new(width, height);
    let mut dirty_page_bits = [0u64; 64];
    let can_fast_scanline = !force_write && (gop_bpr & 7) == 0 && (surf_bpr & 7) == 0;

    for y in 0..(height as usize) {
        let src_row_off = y * gop_bpr;
        let dst_row_off = y * surf_bpr;
        if can_fast_scanline && src_row_off + row_word_bytes <= gop_vram.len() {
            let mut digest = gop_vram
                .diff_copy_and_hash_scanline_u64(src_row_off, page_ios, dst_row_off, width, format)
                .map_err(|_| KernReturn::Failure)?;
            if (width & 1) != 0 {
                sync_odd_tail_pixel(
                    gop_vram,
                    page_ios,
                    src_row_off,
                    dst_row_off,
                    width,
                    format,
                    false,
                    &mut digest.row_hash,
                    &mut digest.tile_dirty_mask,
                    &mut digest.tile_min_x,
                    &mut digest.tile_max_x,
                )?;
            }
            row_hashes[y] = digest.row_hash;
            if digest.tile_dirty_mask != 0 {
                for t in 0..DIRTY_TILES_PER_ROW {
                    if (digest.tile_dirty_mask & (1u32 << t)) != 0 {
                        mark_dirty_page_bit(
                            &mut dirty_page_bits,
                            dst_row_off + (digest.tile_min_x[t] as usize) * 4,
                        );
                        mark_dirty_page_bit(
                            &mut dirty_page_bits,
                            dst_row_off + (digest.tile_max_x[t] as usize) * 4,
                        );
                    }
                }
                builder.push_scanline_digest(y as u32, &digest);
            }
            continue;
        }

        // Unaligned GOP pitch or `force_write` full pitched copy fallback
        let mut r_hash = SCANLINE_FNV1A64_OFFSET_BASIS;
        let mut mask = 0u32;
        let mut t_min = [u16::MAX; DIRTY_TILES_PER_ROW];
        let mut t_max = [0u16; DIRTY_TILES_PER_ROW];
        let mut cached_page_idx = usize::MAX;
        let mut cached_dst_page: Option<&IoMem> = None;
        for w_idx in 0..words_per_row {
            let (s_off, d_off) = (src_row_off + w_idx * 8, dst_row_off + w_idx * 8);
            if s_off + 8 > gop_vram.len() {
                break;
            }
            let raw = if (s_off & 7) == 0 {
                gop_vram.read_u64(s_off).map_err(|_| KernReturn::Failure)?
            } else {
                let lo = gop_vram.read_u32(s_off).map_err(|_| KernReturn::Failure)? as u64;
                let hi = gop_vram
                    .read_u32(s_off + 4)
                    .map_err(|_| KernReturn::Failure)? as u64;
                (hi << 32) | lo
            };
            let cur = transform_gop_u64_to_bgrx(raw, format);
            r_hash = fnv1a64_mix_u64(r_hash, cur);
            let page_idx = d_off / PAGE_SIZE;
            let page_off = d_off % PAGE_SIZE;
            let dst_page = if page_idx == cached_page_idx {
                cached_dst_page.ok_or(KernReturn::Failure)?
            } else {
                let p = page_ios.get(page_idx).ok_or(KernReturn::Failure)?;
                cached_page_idx = page_idx;
                cached_dst_page = Some(p);
                p
            };
            let prev = dst_page
                .read_u64(page_off)
                .map_err(|_| KernReturn::Failure)?;
            if force_write || cur != prev {
                dst_page
                    .write_u64(page_off, cur)
                    .map_err(|_| KernReturn::Failure)?;
                let px0 = (w_idx * 2).min((u16::MAX - 1) as usize) as u16;
                let px1 = px0 + 1;
                let t = ((px0 as usize) / 64).min(DIRTY_TILES_PER_ROW - 1);
                mask |= 1u32 << t;
                t_min[t] = t_min[t].min(px0);
                t_max[t] = t_max[t].max(px1);
                mark_dirty_page_bit(&mut dirty_page_bits, d_off);
            }
        }
        if (width & 1) != 0 {
            sync_odd_tail_pixel(
                gop_vram,
                page_ios,
                src_row_off,
                dst_row_off,
                width,
                format,
                force_write,
                &mut r_hash,
                &mut mask,
                &mut t_min,
                &mut t_max,
            )?;
        }
        row_hashes[y] = r_hash;
        if mask != 0 {
            builder.push_row(y as u32, mask, &t_min, &t_max);
        }
    }

    let dp: u64 = dirty_page_bits.iter().map(|w| w.count_ones() as u64).sum();
    Ok((builder.finish(GOP_MIRROR_MAX_DAMAGE_RECTS), dp))
}

#[allow(clippy::too_many_arguments)]
fn sync_odd_tail_pixel(
    gop_vram: &IoMem,
    page_ios: &[IoMem],
    src_row_off: usize,
    dst_row_off: usize,
    width: u32,
    format: PixelFormat,
    force_write: bool,
    row_hash: &mut u64,
    mask: &mut u32,
    t_min: &mut [u16; DIRTY_TILES_PER_ROW],
    t_max: &mut [u16; DIRTY_TILES_PER_ROW],
) -> Result<(), KernReturn> {
    let tail_px = (width - 1) as usize;
    let s_off = src_row_off + tail_px * 4;
    let d_off = dst_row_off + tail_px * 4;
    if s_off + 4 > gop_vram.len() {
        return Ok(());
    }
    let raw = gop_vram.read_u32(s_off).map_err(|_| KernReturn::Failure)? as u64;
    let cur = transform_gop_u64_to_bgrx(raw, format) as u32;
    *row_hash = fnv1a64_mix_u64(*row_hash, cur as u64);
    let dst_page = page_ios.get(d_off / PAGE_SIZE).ok_or(KernReturn::Failure)?;
    let prev = dst_page
        .read_u32(d_off % PAGE_SIZE)
        .map_err(|_| KernReturn::Failure)?;
    if force_write || cur != prev {
        dst_page
            .write_u32(d_off % PAGE_SIZE, cur)
            .map_err(|_| KernReturn::Failure)?;
        let px = tail_px.min(u16::MAX as usize) as u16;
        let t = (tail_px / 64).min(DIRTY_TILES_PER_ROW - 1);
        *mask |= 1u32 << t;
        t_min[t] = t_min[t].min(px);
        t_max[t] = t_max[t].max(px);
    }
    Ok(())
}
