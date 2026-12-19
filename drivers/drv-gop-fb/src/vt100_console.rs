#![forbid(unsafe_code)]

//! 8×16 Pixel Bitmap Font ANSI/VT100 Framebuffer Terminal Emulator (`Vt100FramebufferConsole`).

#[path = "vt100_console_p64.rs"]
mod vt100_console_p64;
pub use vt100_console_p64::{glyph_8x16_scanlines, FONT_GLYPH_H, FONT_GLYPH_W};
use vt100_console_p64::ANSI_PALETTE_RGB;

use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PAGE_SIZE};
use rxnu_mach::KernReturn;

#[derive(Clone, Copy, PartialEq, Eq)]
struct TermCell {
    ch: u8,
    fg_idx: u8,
    bg_idx: u8,
}

impl Default for TermCell {
    fn default() -> Self {
        Self {
            ch: b' ',
            fg_idx: 7,
            bg_idx: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VtParseState {
    Ground,
    Esc,
    Csi,
}

/// 100% `#![forbid(unsafe_code)]` VT100/ANSI Graphical Terminal Emulator backed by UEFI GOP VRAM.
pub struct Vt100FramebufferConsole {
    vram: IoMem,
    fb_width: usize,
    fb_height: usize,
    stride: usize,
    format: PixelFormat,
    cols: usize,
    rows: usize,
    cur_col: usize,
    cur_row: usize,
    fg_idx: u8,
    bg_idx: u8,
    bold: bool,
    state: VtParseState,
    csi_params: [u16; 4],
    csi_count: usize,
    cells: Vec<TermCell>,
    glyphs_drawn: u64,
    scroll_count: u64,
}

impl Vt100FramebufferConsole {
    /// Opens a full-resolution VT100 terminal window over `fb_info` (starting below the 16px boot banner!).
    pub fn open_on_framebuffer(fb_info: FramebufferInfo) -> Result<Self, KernReturn> {
        let (vram, width, height, stride, format) = if fb_info.is_present() {
            let map_sz = (fb_info.size_bytes as usize).max(PAGE_SIZE);
            let io = IoMem::map_mmio(fb_info.phys_addr, map_sz).map_err(|_| KernReturn::IoNoDevice)?;
            (
                io,
                fb_info.width as usize,
                fb_info.height as usize,
                fb_info.pixels_per_scanline as usize,
                fb_info.format,
            )
        } else {
            let f = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
            let io = IoMem::from_phys_range(f.phys_addr(), PAGE_SIZE).map_err(|_| KernReturn::IoNoDevice)?;
            core::mem::forget(f);
            (io, 64, 16, 64, PixelFormat::Bgrx8888)
        };

        let cols = (width / FONT_GLYPH_W).max(1);
        let usable_h = height.saturating_sub(16).max(FONT_GLYPH_H);
        let rows = (usable_h / FONT_GLYPH_H).max(1);

        Ok(Self {
            vram,
            fb_width: width,
            fb_height: height,
            stride,
            format,
            cols,
            rows,
            cur_col: 0,
            cur_row: 0,
            fg_idx: 7,
            bg_idx: 0,
            bold: false,
            state: VtParseState::Ground,
            csi_params: [0; 4],
            csi_count: 0,
            cells: vec![TermCell::default(); cols * rows],
            glyphs_drawn: 0,
            scroll_count: 0,
        })
    }

    #[inline]
    pub const fn dimensions(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    #[inline]
    pub const fn cursor(&self) -> (usize, usize) {
        (self.cur_col, self.cur_row)
    }

    #[inline]
    pub const fn stats(&self) -> (u64, u64) {
        (self.glyphs_drawn, self.scroll_count)
    }

    #[inline]
    fn encode_pixel(&self, rgb: u32) -> u32 {
        match self.format {
            PixelFormat::Rgbx8888 => {
                let r = (rgb >> 16) & 0xFF;
                let g = (rgb >> 8) & 0xFF;
                let b = rgb & 0xFF;
                (b << 16) | (g << 8) | r
            }
            PixelFormat::Bgrx8888 | PixelFormat::None => rgb,
        }
    }

    fn blit_cell(&mut self, col: usize, row: usize, cell: TermCell) {
        let px0 = col * FONT_GLYPH_W;
        let py0 = 16 + row * FONT_GLYPH_H;
        if px0 + FONT_GLYPH_W > self.fb_width || py0 + FONT_GLYPH_H > self.fb_height {
            return;
        }
        let fg = self.encode_pixel(ANSI_PALETTE_RGB[(cell.fg_idx & 0xF) as usize]);
        let bg = self.encode_pixel(ANSI_PALETTE_RGB[(cell.bg_idx & 0xF) as usize]);
        let bitmap = glyph_8x16_scanlines(cell.ch);

        for gy in 0..FONT_GLYPH_H {
            let bits = bitmap[gy];
            let line_base = ((py0 + gy) * self.stride + px0) * 4;
            for gx in 0..FONT_GLYPH_W {
                let mask = 0x80u8 >> gx;
                let color = if (bits & mask) != 0 { fg } else { bg };
                let off = line_base + gx * 4;
                if off + 4 <= self.vram.len() {
                    let _ = self.vram.write_u32(off, color);
                }
            }
        }
        self.glyphs_drawn += 1;
    }

    /// Reads back a raw 32-bit pixel inside character cell `(col, row)` at glyph offset `(gx, gy)` from GOP VRAM!
    pub fn read_cell_pixel(&self, col: usize, row: usize, gx: usize, gy: usize) -> Option<u32> {
        let px = col * FONT_GLYPH_W + gx;
        let py = 16 + row * FONT_GLYPH_H + gy;
        let off = (py * self.stride + px) * 4;
        self.vram.read_u32(off).ok()
    }

    fn scroll_up_one_row(&mut self) {
        let cols = self.cols;
        let rows = self.rows;
        for r in 1..rows {
            for c in 0..cols {
                self.cells[(r - 1) * cols + c] = self.cells[r * cols + c];
            }
        }
        let blank = TermCell {
            ch: b' ',
            fg_idx: if self.bold && self.fg_idx < 8 {
                self.fg_idx + 8
            } else {
                self.fg_idx
            },
            bg_idx: self.bg_idx,
        };
        for c in 0..cols {
            self.cells[(rows - 1) * cols + c] = blank;
        }
        for r in 0..rows {
            for c in 0..cols {
                let cell = self.cells[r * cols + c];
                self.blit_cell(c, r, cell);
            }
        }
        self.scroll_count += 1;
    }

    fn newline(&mut self) {
        self.cur_col = 0;
        if self.cur_row + 1 < self.rows {
            self.cur_row += 1;
        } else {
            self.scroll_up_one_row();
        }
    }

    fn apply_sgr(&mut self) {
        let count = if self.csi_count == 0 { 1 } else { self.csi_count };
        for i in 0..count {
            match self.csi_params[i] {
                0 => {
                    self.fg_idx = 7;
                    self.bg_idx = 0;
                    self.bold = false;
                }
                1 => self.bold = true,
                22 => self.bold = false,
                n @ 30..=37 => self.fg_idx = (n - 30) as u8,
                39 => self.fg_idx = 7,
                n @ 40..=47 => self.bg_idx = (n - 40) as u8,
                49 => self.bg_idx = 0,
                n @ 90..=97 => self.fg_idx = (n - 90 + 8) as u8,
                n @ 100..=107 => self.bg_idx = (n - 100 + 8) as u8,
                _ => {}
            }
        }
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }

    pub fn write_byte(&mut self, b: u8) {
        match self.state {
            VtParseState::Ground => match b {
                0x1B => {
                    self.state = VtParseState::Esc;
                }
                b'\r' => {
                    self.cur_col = 0;
                }
                b'\n' => {
                    self.newline();
                }
                0x08 => {
                    if self.cur_col > 0 {
                        self.cur_col -= 1;
                    }
                }
                b'\t' => {
                    let next_tab = ((self.cur_col / 8) + 1) * 8;
                    self.cur_col = next_tab.min(self.cols - 1);
                }
                0x20..=0x7E => {
                    let eff_fg = if self.bold && self.fg_idx < 8 {
                        self.fg_idx + 8
                    } else {
                        self.fg_idx
                    };
                    let cell = TermCell {
                        ch: b,
                        fg_idx: eff_fg,
                        bg_idx: self.bg_idx,
                    };
                    let idx = self.cur_row * self.cols + self.cur_col;
                    self.cells[idx] = cell;
                    self.blit_cell(self.cur_col, self.cur_row, cell);
                    self.cur_col += 1;
                    if self.cur_col >= self.cols {
                        self.newline();
                    }
                }
                _ => {}
            },
            VtParseState::Esc => {
                if b == b'[' {
                    self.state = VtParseState::Csi;
                    self.csi_params = [0; 4];
                    self.csi_count = 0;
                } else {
                    self.state = VtParseState::Ground;
                }
            }
            VtParseState::Csi => match b {
                b'0'..=b'9' => {
                    if self.csi_count == 0 {
                        self.csi_count = 1;
                    }
                    let slot = self.csi_count - 1;
                    if slot < self.csi_params.len() {
                        self.csi_params[slot] = self.csi_params[slot]
                            .saturating_mul(10)
                            .saturating_add((b - b'0') as u16);
                    }
                }
                b';' => {
                    if self.csi_count == 0 {
                        self.csi_count = 1;
                    }
                    if self.csi_count < self.csi_params.len() {
                        self.csi_count += 1;
                    }
                }
                b'm' => {
                    self.apply_sgr();
                    self.state = VtParseState::Ground;
                }
                b'H' | b'f' => {
                    let r = self.csi_params[0].saturating_sub(1) as usize;
                    let c = if self.csi_count >= 2 {
                        self.csi_params[1].saturating_sub(1) as usize
                    } else {
                        0
                    };
                    self.cur_row = r.min(self.rows - 1);
                    self.cur_col = c.min(self.cols - 1);
                    self.state = VtParseState::Ground;
                }
                b'J' => {
                    if self.csi_params[0] == 2 {
                        let blank = TermCell {
                            ch: b' ',
                            fg_idx: self.fg_idx,
                            bg_idx: self.bg_idx,
                        };
                        for r in 0..self.rows {
                            for c in 0..self.cols {
                                self.cells[r * self.cols + c] = blank;
                                self.blit_cell(c, r, blank);
                            }
                        }
                        self.cur_row = 0;
                        self.cur_col = 0;
                    }
                    self.state = VtParseState::Ground;
                }
                b'K' => {
                    let blank = TermCell {
                        ch: b' ',
                        fg_idx: self.fg_idx,
                        bg_idx: self.bg_idx,
                    };
                    for c in self.cur_col..self.cols {
                        self.cells[self.cur_row * self.cols + c] = blank;
                        self.blit_cell(c, self.cur_row, blank);
                    }
                    self.state = VtParseState::Ground;
                }
                _ => {
                    self.state = VtParseState::Ground;
                }
            },
        }
    }
}
