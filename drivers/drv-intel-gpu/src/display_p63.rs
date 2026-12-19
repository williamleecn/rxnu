#![forbid(unsafe_code)]

//! Concrete `drv_iographics::FramebufferBackend` (`IntelPipeBackend` / `AppleIntelFramebuffer`)
//! for a single Intel Display Pipe.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};

use drv_iographics::{synthesize_default_edid_128, DisplayModeDesc, FramebufferBackend};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use super::IntelDisplayEngine;

/// Concrete `drv_iographics::FramebufferBackend` for a single Intel Display Pipe (`AppleIntelFramebuffer`).
pub struct IntelPipeBackend {
    display: Arc<IntelDisplayEngine>,
    pipe_index: u32,
    is_edp: bool,
    slot_name: String,
    modes: Vec<DisplayModeDesc>,
    cur_mode: AtomicI32,
    cur_depth: AtomicI32,
    vram_frames: Vec<u64>,
    vram_size_bytes: u64,
    primary_ggtt_addr: u64,
    cursor_ggtt_addr: u64,
    cursor_x: AtomicI32,
    cursor_y: AtomicI32,
    cursor_width: AtomicU32,
    cursor_visible: AtomicBool,
    edid: Vec<u8>,
}

impl IntelPipeBackend {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        display: Arc<IntelDisplayEngine>,
        pipe_index: u32,
        is_edp: bool,
        slot_name: String,
        vram_frames: Vec<u64>,
        vram_size_bytes: u64,
        primary_ggtt_addr: u64,
        cursor_ggtt_addr: u64,
    ) -> Arc<Self> {
        let modes = vec![
            DisplayModeDesc::simple_32bpp(1, 1920, 1080, 60),
            DisplayModeDesc::simple_32bpp(2, 1280, 800, 60),
            DisplayModeDesc::simple_32bpp(3, 2560, 1440, 60),
        ];
        let label = format!("Intel Pipe {}", pipe_index);
        let edid = synthesize_default_edid_128(1920, 1080, 60, &label).to_vec();
        Arc::new(Self {
            display,
            pipe_index,
            is_edp,
            slot_name,
            modes,
            cur_mode: AtomicI32::new(1),
            cur_depth: AtomicI32::new(0),
            vram_frames,
            vram_size_bytes,
            primary_ggtt_addr,
            cursor_ggtt_addr,
            cursor_x: AtomicI32::new(0),
            cursor_y: AtomicI32::new(0),
            cursor_width: AtomicU32::new(64),
            cursor_visible: AtomicBool::new(false),
            edid,
        })
    }

    #[inline]
    pub const fn pipe_index(&self) -> u32 {
        self.pipe_index
    }

    #[inline]
    pub const fn primary_ggtt_addr(&self) -> u64 {
        self.primary_ggtt_addr
    }

    #[inline]
    pub const fn cursor_ggtt_addr(&self) -> u64 {
        self.cursor_ggtt_addr
    }
}

impl FramebufferBackend for IntelPipeBackend {
    fn driver_class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }

    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        self.modes.clone()
    }

    fn current_mode(&self) -> (i32, i32) {
        (
            self.cur_mode.load(Ordering::Acquire),
            self.cur_depth.load(Ordering::Acquire),
        )
    }

    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        let mode = self
            .modes
            .iter()
            .find(|m| m.mode_id == mode_id)
            .copied()
            .ok_or(KernReturn::IoBadArgument)?;
        self.display
            .program_pipe_timing(self.pipe_index, &mode, self.is_edp)?;
        self.display.program_primary_plane(
            self.pipe_index,
            mode.width,
            mode.height,
            mode.bytes_per_row,
            self.primary_ggtt_addr,
        )?;
        self.cur_mode.store(mode_id, Ordering::Release);
        self.cur_depth.store(depth, Ordering::Release);
        Ok(mode)
    }

    fn vram_phys_frames(&self) -> Vec<u64> {
        self.vram_frames.clone()
    }

    fn vram_size_bytes(&self) -> u64 {
        self.vram_size_bytes
    }

    fn edid_bytes(&self) -> Option<Vec<u8>> {
        Some(self.edid.clone())
    }

    fn supports_hw_cursor(&self) -> bool {
        true
    }

    fn max_cursor_size(&self) -> (u32, u32) {
        (64, 64)
    }

    fn set_cursor_image(
        &self,
        _frame: u32,
        width: u32,
        _height: u32,
        _hot_x: i16,
        _hot_y: i16,
        _rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        let eff_w = width.max(64);
        self.cursor_width.store(eff_w, Ordering::Release);
        let x = self.cursor_x.load(Ordering::Acquire);
        let y = self.cursor_y.load(Ordering::Acquire);
        let vis = self.cursor_visible.load(Ordering::Acquire);
        self.display
            .program_cursor(self.pipe_index, x, y, eff_w, vis, self.cursor_ggtt_addr)
    }

    fn set_cursor_state(
        &self,
        x: i32,
        y: i32,
        visible: bool,
        _frame: u32,
    ) -> Result<(), KernReturn> {
        self.cursor_x.store(x, Ordering::Release);
        self.cursor_y.store(y, Ordering::Release);
        self.cursor_visible.store(visible, Ordering::Release);
        let width = self.cursor_width.load(Ordering::Acquire);
        self.display
            .program_cursor(self.pipe_index, x, y, width, visible, self.cursor_ggtt_addr)
    }

    fn extra_properties(&self, out: &mut PropMap) {
        let plat = self.display.platform();
        out.insert(
            "AAPL,ig-platform-id",
            OsValue::Data(plat.ig_platform_id.to_le_bytes().to_vec()),
        );
        out.insert("AAPL,slot-name", OsValue::string(&self.slot_name));
        out.insert("RXNU_Intel_Gen", OsValue::string(plat.gen.name()));
        out.insert("RXNU_Intel_Experimental", OsValue::Bool(true));
    }
}
