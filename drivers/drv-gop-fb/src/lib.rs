#![no_std]
#![forbid(unsafe_code)]

//! `drv-gop-fb` — 100% `#![forbid(unsafe_code)]` UEFI GOP `AppleGOPFramebuffer` (`IOFramebuffer`)
//! display service AND **8×16 Pixel Bitmap Font ANSI/VT100 Framebuffer Terminal Emulator**
//! (`Vt100FramebufferConsole`) rendering live text, ANSI 16-color SGR attributes, cursor positioning,
//! and scrolling directly into UEFI GOP VRAM (`0xC000_0000`)!

extern crate alloc;

pub mod iographics_bridge;
pub mod iographics_consts;
pub mod scanout_mirror;
pub use iographics_bridge::{
    register_gop_iographics_framebuffer, register_gop_iographics_framebuffer_with_backend,
    GopCursorSnapshot, GopFramebufferBackend, GopScanoutMirror,
};

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub const K_GOP_FB_GET_MODE_INFO: u32 = 0;
pub const K_GOP_FB_FILL_RECT: u32 = 1;

pub const FONT_GLYPH_W: usize = 8;
pub const FONT_GLYPH_H: usize = 16;

static GOP_FB_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: K_GOP_FB_GET_MODE_INFO,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(4),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_GOP_FB_FILL_RECT,
        scalar_in: CountSpec::Exact(5), // x, y, w, h, bgrx_color
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1), // pixels_painted
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

/// Crisp 8×8 core patterns expanded cleanly to 8×16 scanlines (rows `2..14`) with baseline descenders
/// for all 95 printable ASCII characters (`0x20..=0x7E`).
const ASCII_8X8_CORE: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ' '
    [0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00], // '!'
    [0x66, 0x66, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00], // '"'
    [0x6C, 0x6C, 0xFE, 0x6C, 0xFE, 0x6C, 0x6C, 0x00], // '#'
    [0x18, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x18, 0x00], // '$'
    [0x00, 0xC6, 0xCC, 0x18, 0x30, 0x66, 0xC6, 0x00], // '%'
    [0x38, 0x6C, 0x38, 0x76, 0xDC, 0xCC, 0x76, 0x00], // '&'
    [0x18, 0x18, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00], // '\''
    [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00], // '('
    [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00], // ')'
    [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00], // '*'
    [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00], // '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30], // ','
    [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00], // '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00], // '.'
    [0x06, 0x0C, 0x18, 0x30, 0x60, 0xC0, 0x80, 0x00], // '/'
    [0x7C, 0xC6, 0xCE, 0xD6, 0xE6, 0xC6, 0x7C, 0x00], // '0'
    [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00], // '1'
    [0x7C, 0xC6, 0x06, 0x1C, 0x30, 0x66, 0xFE, 0x00], // '2'
    [0x7C, 0xC6, 0x06, 0x3C, 0x06, 0xC6, 0x7C, 0x00], // '3'
    [0x1C, 0x3C, 0x6C, 0xCC, 0xFE, 0x0C, 0x1E, 0x00], // '4'
    [0xFE, 0xC0, 0xFC, 0x06, 0x06, 0xC6, 0x7C, 0x00], // '5'
    [0x38, 0x60, 0xC0, 0xFC, 0xC6, 0xC6, 0x7C, 0x00], // '6'
    [0xFE, 0xC6, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00], // '7'
    [0x7C, 0xC6, 0xC6, 0x7C, 0xC6, 0xC6, 0x7C, 0x00], // '8'
    [0x7C, 0xC6, 0xC6, 0x7E, 0x06, 0x0C, 0x78, 0x00], // '9'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00], // ':'
    [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30], // ';'
    [0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00], // '<'
    [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00], // '='
    [0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00], // '>'
    [0x7C, 0xC6, 0x0C, 0x18, 0x18, 0x00, 0x18, 0x00], // '?'
    [0x7C, 0xC6, 0xDE, 0xDE, 0xDE, 0xC0, 0x78, 0x00], // '@'
    [0x38, 0x6C, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0x00], // 'A'
    [0xFC, 0x66, 0x66, 0x7C, 0x66, 0x66, 0xFC, 0x00], // 'B'
    [0x3C, 0x66, 0xC0, 0xC0, 0xC0, 0x66, 0x3C, 0x00], // 'C'
    [0xF8, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0xF8, 0x00], // 'D'
    [0xFE, 0x62, 0x68, 0x78, 0x68, 0x62, 0xFE, 0x00], // 'E'
    [0xFE, 0x62, 0x68, 0x78, 0x68, 0x60, 0xF0, 0x00], // 'F'
    [0x3C, 0x66, 0xC0, 0xC0, 0xCE, 0x66, 0x3E, 0x00], // 'G'
    [0xC6, 0xC6, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0x00], // 'H'
    [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'I'
    [0x1E, 0x0C, 0x0C, 0x0C, 0xCC, 0xCC, 0x78, 0x00], // 'J'
    [0xE6, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0xE6, 0x00], // 'K'
    [0xF0, 0x60, 0x60, 0x60, 0x62, 0x66, 0xFE, 0x00], // 'L'
    [0xC6, 0xEE, 0xFE, 0xFE, 0xD6, 0xC6, 0xC6, 0x00], // 'M'
    [0xC6, 0xE6, 0xF6, 0xDE, 0xCE, 0xC6, 0xC6, 0x00], // 'N'
    [0x7C, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x7C, 0x00], // 'O'
    [0xFC, 0x66, 0x66, 0x7C, 0x60, 0x60, 0xF0, 0x00], // 'P'
    [0x7C, 0xC6, 0xC6, 0xC6, 0xD6, 0xDE, 0x7C, 0x0E], // 'Q'
    [0xFC, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0xE6, 0x00], // 'R'
    [0x7C, 0xC6, 0x60, 0x38, 0x0C, 0xC6, 0x7C, 0x00], // 'S'
    [0x7E, 0x5A, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'T'
    [0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x7C, 0x00], // 'U'
    [0xC6, 0xC6, 0xC6, 0xC6, 0xC6, 0x6C, 0x38, 0x00], // 'V'
    [0xC6, 0xC6, 0xD6, 0xFE, 0xFE, 0xEE, 0xC6, 0x00], // 'W'
    [0xC6, 0xC6, 0x6C, 0x38, 0x6C, 0xC6, 0xC6, 0x00], // 'X'
    [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x3C, 0x00], // 'Y'
    [0xFE, 0xC6, 0x8C, 0x18, 0x32, 0x66, 0xFE, 0x00], // 'Z'
    [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00], // '['
    [0xC0, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x02, 0x00], // '\\'
    [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00], // ']'
    [0x10, 0x38, 0x6C, 0xC6, 0x00, 0x00, 0x00, 0x00], // '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], // '_'
    [0x30, 0x18, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00], // '`'
    [0x00, 0x00, 0x78, 0x0C, 0x7C, 0xCC, 0x76, 0x00], // 'a'
    [0xE0, 0x60, 0x7C, 0x66, 0x66, 0x66, 0xDC, 0x00], // 'b'
    [0x00, 0x00, 0x7C, 0xC6, 0xC0, 0xC6, 0x7C, 0x00], // 'c'
    [0x1C, 0x0C, 0x7C, 0xCC, 0xCC, 0xCC, 0x76, 0x00], // 'd'
    [0x00, 0x00, 0x7C, 0xC6, 0xFE, 0xC0, 0x7C, 0x00], // 'e'
    [0x3C, 0x66, 0x60, 0xF8, 0x60, 0x60, 0xF0, 0x00], // 'f'
    [0x00, 0x00, 0x76, 0xCC, 0xCC, 0x7C, 0x0C, 0xF8], // 'g'
    [0xE0, 0x60, 0x6C, 0x76, 0x66, 0x66, 0xE6, 0x00], // 'h'
    [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'i'
    [0x06, 0x00, 0x06, 0x06, 0x06, 0x66, 0x66, 0x3C], // 'j'
    [0xE0, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0xE6, 0x00], // 'k'
    [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00], // 'l'
    [0x00, 0x00, 0xEC, 0xFE, 0xD6, 0xC6, 0xC6, 0x00], // 'm'
    [0x00, 0x00, 0xDC, 0x66, 0x66, 0x66, 0x66, 0x00], // 'n'
    [0x00, 0x00, 0x7C, 0xC6, 0xC6, 0xC6, 0x7C, 0x00], // 'o'
    [0x00, 0x00, 0xDC, 0x66, 0x66, 0x7C, 0x60, 0xF0], // 'p'
    [0x00, 0x00, 0x76, 0xCC, 0xCC, 0x7C, 0x0C, 0x1E], // 'q'
    [0x00, 0x00, 0xDC, 0x76, 0x60, 0x60, 0xF0, 0x00], // 'r'
    [0x00, 0x00, 0x7E, 0xC0, 0x7C, 0x06, 0xFC, 0x00], // 's'
    [0x30, 0x30, 0xFC, 0x30, 0x30, 0x36, 0x1C, 0x00], // 't'
    [0x00, 0x00, 0xCC, 0xCC, 0xCC, 0xCC, 0x76, 0x00], // 'u'
    [0x00, 0x00, 0xC6, 0xC6, 0xC6, 0x6C, 0x38, 0x00], // 'v'
    [0x00, 0x00, 0xC6, 0xC6, 0xD6, 0xFE, 0x6C, 0x00], // 'w'
    [0x00, 0x00, 0xC6, 0x6C, 0x38, 0x6C, 0xC6, 0x00], // 'x'
    [0x00, 0x00, 0xC6, 0xC6, 0xCE, 0x76, 0x06, 0x7C], // 'y'
    [0x00, 0x00, 0xFE, 0x8C, 0x18, 0x32, 0xFE, 0x00], // 'z'
    [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00], // '{'
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // '|'
    [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00], // '}'
    [0x76, 0xDC, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // '~'
];

/// Expands any printable ASCII byte into a crisp 8×16 pixel scanline bitmap.
#[inline]
pub fn glyph_8x16_scanlines(ch: u8) -> [u8; 16] {
    let idx = if (0x20..=0x7E).contains(&ch) {
        (ch - 0x20) as usize
    } else {
        (b'?' - 0x20) as usize
    };
    let core = ASCII_8X8_CORE[idx];
    let mut out = [0u8; 16];
    for r in 0..7 {
        out[2 + r * 2] = core[r];
        out[3 + r * 2] = core[r];
    }
    out[14] = core[7];
    out[15] = core[7];
    out
}

const ANSI_PALETTE_RGB: [u32; 16] = [
    0x0010_141C, // 0 Black (deep slate)
    0x00E0_5252, // 1 Red
    0x004E_C978, // 2 Green
    0x00E5_C07B, // 3 Yellow
    0x0061_AFEF, // 4 Blue
    0x00C6_78DD, // 5 Magenta
    0x0056_B6C2, // 6 Cyan
    0x00DC_DFE4, // 7 White
    0x005C_6370, // 8 Bright Black
    0x00FF_6B6B, // 9 Bright Red
    0x0073_F59F, // 10 Bright Green
    0x00FF_DF80, // 11 Bright Yellow
    0x0082_C4FF, // 12 Bright Blue
    0x00E0_9EFF, // 13 Bright Magenta
    0x0070_E1F5, // 14 Bright Cyan
    0x00FF_FFFF, // 15 Bright White
];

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

struct GopFbHw {
    info: FramebufferInfo,
    vram: Revocable<IoMem>,
    mapped_pages: usize,
    _fallback_frame: Option<PhysFrame>,
}

pub struct AppleGopFramebufferService {
    hw: Arc<GopFbHw>,
}

impl ServiceInstance for AppleGopFramebufferService {
    fn class_name(&self) -> &'static str {
        "AppleGOPFramebuffer"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string("display0"));
        out.insert("FramebufferPhysAddr", OsValue::u64(self.hw.info.phys_addr));
        out.insert("Width", OsValue::u32(self.hw.info.width));
        out.insert("Height", OsValue::u32(self.hw.info.height));
        out.insert(
            "PixelsPerScanline",
            OsValue::u32(self.hw.info.pixels_per_scanline),
        );
        out.insert("BitsPerPixel", OsValue::u32(32));
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(AppleGopUserClient {
            hw: Arc::clone(&self.hw),
        }))
    }
}

struct AppleGopUserClient {
    hw: Arc<GopFbHw>,
}

impl UserClient for AppleGopUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOFramebufferUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &GOP_FB_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_GOP_FB_GET_MODE_INFO => {
                args.scalars_out.push(self.hw.info.width as u64);
                args.scalars_out.push(self.hw.info.height as u64);
                args.scalars_out
                    .push(self.hw.info.pixels_per_scanline as u64);
                args.scalars_out.push(4);
                Ok(())
            }
            K_GOP_FB_FILL_RECT => {
                let x0 = (args.scalars_in[0] as u32).min(self.hw.info.width);
                let y0 = (args.scalars_in[1] as u32).min(self.hw.info.height);
                let w = args.scalars_in[2] as u32;
                let h = args.scalars_in[3] as u32;
                let color = args.scalars_in[4] as u32;

                let x1 = x0.saturating_add(w).min(self.hw.info.width);
                let y1 = y0.saturating_add(h).min(self.hw.info.height);
                let guard = self.hw.vram.try_access().ok_or(KernReturn::IoNoDevice)?;

                let stride = self.hw.info.pixels_per_scanline as usize;
                let mut painted = 0u64;
                for y in y0..y1 {
                    for x in x0..x1 {
                        let byte_off = ((y as usize) * stride + (x as usize)) * 4;
                        if byte_off + 4 <= guard.len() {
                            guard
                                .write_u32(byte_off, color)
                                .map_err(|_| KernReturn::Failure)?;
                            painted += 1;
                        }
                    }
                }
                args.scalars_out.push(painted);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let base_pa = self.hw.info.phys_addr & !0xFFFu64;
        let mut phys_frames = Vec::with_capacity(self.hw.mapped_pages);
        for i in 0..self.hw.mapped_pages {
            phys_frames.push(base_pa + (i as u64) * (PAGE_SIZE as u64));
        }
        Ok(SharedMemGrant {
            phys_frames,
            writable: true,
        })
    }
}

/// Registers the UEFI GOP framebuffer into `IoRegistry` as `AppleGOPFramebuffer`.
pub fn register_gop_framebuffer(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
) -> Result<(Arc<RegistryEntry>, u64), KernReturn> {
    let map_window_bytes = if fb_info.is_present() {
        (fb_info.size_bytes as usize).min(16 * PAGE_SIZE).max(PAGE_SIZE)
    } else {
        PAGE_SIZE
    };

    let (effective_info, vram, fallback_frame) = if fb_info.is_present() {
        let io = IoMem::map_mmio(fb_info.phys_addr, map_window_bytes)
            .map_err(|_| KernReturn::IoNoDevice)?;
        (fb_info, Revocable::new(io), None)
    } else {
        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = frame.phys_addr();
        let io = IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::IoNoDevice)?;
        let synth = FramebufferInfo {
            phys_addr: pa,
            size_bytes: PAGE_SIZE as u64,
            width: 320,
            height: 2,
            pixels_per_scanline: 320,
            format: fb_info.format,
        };
        (synth, Revocable::new(io), Some(frame))
    };

    let mapped_pages = (map_window_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    let phys_base = effective_info.phys_addr;
    let svc = Arc::new(AppleGopFramebufferService {
        hw: Arc::new(GopFbHw {
            info: effective_info,
            vram,
            mapped_pages,
            _fallback_frame: fallback_frame,
        }),
    });

    let node = RegistryEntry::with_service(
        "AppleGOPFramebuffer@0",
        "org.rxnu.driver.AppleGOPFramebuffer",
        svc,
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    Ok((node, phys_base))
}
