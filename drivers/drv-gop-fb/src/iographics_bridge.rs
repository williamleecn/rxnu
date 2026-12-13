//! macOS 15.2 `IOGraphicsFamily` (`AppleGOPFramebuffer` -> `display0` -> `AppleDisplay`)
//! bridge backed by full UEFI GOP linear VRAM (up to `64 MiB` / `16,384` pages).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use drv_iographics::{
    publish_framebuffer_tree, synthesize_default_edid_128, DisplayModeDesc, FramebufferBackend,
    IoDisplayWranglerService, PublishedFramebufferTree, SharedPageBuffer,
    K_IO_DISPLAY_MODE_DEFAULT_FLAG, K_IO_DISPLAY_MODE_SAFE_FLAG, K_IO_DISPLAY_MODE_VALID_FLAG,
};
use rio_kit::IoRegistry;
use rxnu_hal::boot_proto::{FramebufferInfo, PixelFormat};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::iographics_consts::*;

/// Immutable snapshot of software/hardware cursor state tracked by `GopFramebufferBackend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GopCursorSnapshot {
    pub frame: u32,
    pub width: u32,
    pub height: u32,
    pub hot_x: i16,
    pub hot_y: i16,
    pub x: i32,
    pub y: i32,
    pub visible: bool,
    pub image: Vec<u8>,
    pub image_updates: u64,
    pub state_updates: u64,
}

struct GopCursorState {
    frame: u32,
    width: u32,
    height: u32,
    hot_x: i16,
    hot_y: i16,
    x: i32,
    y: i32,
    visible: bool,
    image: Vec<u8>,
    image_updates: u64,
    state_updates: u64,
}

impl Default for GopCursorState {
    fn default() -> Self {
        Self {
            frame: 0,
            width: 0,
            height: 0,
            hot_x: 0,
            hot_y: 0,
            x: 0,
            y: 0,
            visible: true,
            image: Vec::new(),
            image_updates: 0,
            state_updates: 0,
        }
    }
}

/// Concrete `drv_iographics::FramebufferBackend` for UEFI GOP linear framebuffers.
///
/// Exposes the complete contiguous UEFI GOP VRAM physical frame list (rounded up to `PAGE_SIZE`,
/// capped safely at `64 MiB` / `16,384` pages) when `fb_info.phys_addr != 0`, or a page-backed
/// `SharedPageBuffer` fallback when `fb_info.phys_addr == 0` (host/headless tests).
pub struct GopFramebufferBackend {
    info: FramebufferInfo,
    effective_width: u32,
    effective_height: u32,
    effective_pps: u32,
    bytes_per_row: u32,
    vram_pages: usize,
    vram_bytes: u64,
    vram_mmio: Option<Revocable<IoMem>>,
    fallback_vram: Option<IrqSpinLock<SharedPageBuffer>>,
    cursor: IrqSpinLock<GopCursorState>,
}

impl GopFramebufferBackend {
    /// Creates a new UEFI GOP `FramebufferBackend` from boot handoff `FramebufferInfo`.
    pub fn new(fb_info: FramebufferInfo) -> Arc<Self> {
        let effective_width = if fb_info.width > 0 {
            fb_info.width
        } else {
            GOP_DEFAULT_WIDTH
        };
        let effective_height = if fb_info.height > 0 {
            fb_info.height
        } else {
            GOP_DEFAULT_HEIGHT
        };
        let effective_pps = fb_info.pixels_per_scanline.max(effective_width);
        let bytes_per_row = effective_pps.saturating_mul(4);
        let raw_vram_bytes = (bytes_per_row as u64).saturating_mul(effective_height as u64);

        let page_mask = (PAGE_SIZE as u64) - 1;
        let page_offset = if fb_info.phys_addr != 0 {
            fb_info.phys_addr & page_mask
        } else {
            0
        };
        let covered_bytes = raw_vram_bytes.saturating_add(page_offset);
        let vram_pages = covered_bytes
            .div_ceil(PAGE_SIZE as u64)
            .clamp(1, GOP_MAX_VRAM_PAGES as u64) as usize;
        let vram_bytes = (vram_pages as u64).saturating_mul(PAGE_SIZE as u64);

        let (vram_mmio, fallback_vram) = if fb_info.phys_addr != 0 {
            let mmio = IoMem::map_mmio(fb_info.phys_addr, vram_bytes as usize)
                .ok()
                .map(Revocable::new);
            (mmio, None)
        } else {
            (
                None,
                Some(IrqSpinLock::new(SharedPageBuffer::new(
                    GOP_FALLBACK_VRAM_PAGES,
                ))),
            )
        };

        Arc::new(Self {
            info: fb_info,
            effective_width,
            effective_height,
            effective_pps,
            bytes_per_row,
            vram_pages,
            vram_bytes,
            vram_mmio,
            fallback_vram,
            cursor: IrqSpinLock::new(GopCursorState::default()),
        })
    }

    #[inline]
    pub fn framebuffer_info(&self) -> FramebufferInfo {
        self.info
    }

    #[inline]
    pub fn effective_dimensions(&self) -> (u32, u32, u32) {
        (self.effective_width, self.effective_height, self.effective_pps)
    }

    #[inline]
    pub fn has_live_vram_mmio(&self) -> bool {
        self.vram_mmio.is_some()
    }

    /// Returns a snapshot of the tracked cursor image, hotspot, position, and visibility.
    pub fn cursor_snapshot(&self) -> GopCursorSnapshot {
        let g = self.cursor.lock();
        GopCursorSnapshot {
            frame: g.frame,
            width: g.width,
            height: g.height,
            hot_x: g.hot_x,
            hot_y: g.hot_y,
            x: g.x,
            y: g.y,
            visible: g.visible,
            image: g.image.clone(),
            image_updates: g.image_updates,
            state_updates: g.state_updates,
        }
    }

    /// Paints a clipped solid 32bpp rectangle directly into mapped GOP VRAM (or fallback buffer).
    pub fn fill_rect(
        &self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        pixel: u32,
    ) -> Result<u64, KernReturn> {
        let x0 = x.min(self.effective_width);
        let y0 = y.min(self.effective_height);
        let x1 = x0.saturating_add(w).min(self.effective_width);
        let y1 = y0.saturating_add(h).min(self.effective_height);
        let stride = self.effective_pps as usize;

        if let Some(ref rev) = self.vram_mmio {
            let guard = rev.try_access().ok_or(KernReturn::IoNoDevice)?;
            let mut painted = 0u64;
            for py in y0..y1 {
                for px in x0..x1 {
                    let off = ((py as usize) * stride + (px as usize)) * 4;
                    if off + 4 <= guard.len() {
                        guard.write_u32(off, pixel).map_err(|_| KernReturn::Failure)?;
                        painted += 1;
                    }
                }
            }
            return Ok(painted);
        }

        if let Some(ref fb_lock) = self.fallback_vram {
            let mut buf = fb_lock.lock();
            let mut painted = 0u64;
            for py in y0..y1 {
                for px in x0..x1 {
                    let off = ((py as usize) * stride + (px as usize)) * 4;
                    if off + 4 <= buf.len() {
                        buf.write_u32(off, pixel);
                        painted += 1;
                    }
                }
            }
            return Ok(painted);
        }

        Err(KernReturn::IoNoDevice)
    }

    fn native_mode(&self) -> DisplayModeDesc {
        let mut mode = DisplayModeDesc::simple_32bpp(
            GOP_NATIVE_MODE_ID,
            self.effective_width,
            self.effective_height,
            GOP_DEFAULT_REFRESH_HZ,
        );
        mode.bits_per_pixel = GOP_DEFAULT_BPP;
        mode.bytes_per_row = self.bytes_per_row;
        mode.flags = K_IO_DISPLAY_MODE_VALID_FLAG
            | K_IO_DISPLAY_MODE_SAFE_FLAG
            | K_IO_DISPLAY_MODE_DEFAULT_FLAG;
        mode
    }

    fn pixel_format_str(&self) -> &'static str {
        match self.info.format {
            PixelFormat::Rgbx8888 => "RGBX8888",
            PixelFormat::Bgrx8888 | PixelFormat::None => "BGRX8888",
        }
    }
}

impl FramebufferBackend for GopFramebufferBackend {
    fn driver_class_name(&self) -> &'static str {
        GOP_DRIVER_CLASS_NAME
    }

    fn display_modes(&self) -> Vec<DisplayModeDesc> {
        vec![self.native_mode()]
    }

    fn current_mode(&self) -> (i32, i32) {
        (GOP_NATIVE_MODE_ID, GOP_NATIVE_DEPTH_INDEX)
    }

    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn> {
        if (mode_id == 0 || mode_id == GOP_NATIVE_MODE_ID) && depth == GOP_NATIVE_DEPTH_INDEX {
            Ok(self.native_mode())
        } else {
            Err(KernReturn::IoBadArgument)
        }
    }

    fn vram_phys_frames(&self) -> Vec<u64> {
        if self.info.phys_addr != 0 {
            let base_page = self.info.phys_addr & !((PAGE_SIZE as u64) - 1);
            let mut frames = Vec::with_capacity(self.vram_pages);
            for idx in 0..self.vram_pages {
                frames.push(base_page.saturating_add((idx as u64) * (PAGE_SIZE as u64)));
            }
            frames
        } else if let Some(ref fb_lock) = self.fallback_vram {
            fb_lock.lock().phys_frames()
        } else {
            Vec::new()
        }
    }

    fn vram_size_bytes(&self) -> u64 {
        if self.info.phys_addr != 0 {
            self.vram_bytes
        } else if let Some(ref fb_lock) = self.fallback_vram {
            fb_lock.lock().len() as u64
        } else {
            0
        }
    }

    fn edid_bytes(&self) -> Option<Vec<u8>> {
        Some(
            synthesize_default_edid_128(
                self.effective_width,
                self.effective_height,
                GOP_DEFAULT_REFRESH_HZ,
                GOP_DISPLAY_NAME,
            )
            .to_vec(),
        )
    }

    fn supports_hw_cursor(&self) -> bool {
        true
    }

    fn max_cursor_size(&self) -> (u32, u32) {
        (GOP_MAX_CURSOR_W, GOP_MAX_CURSOR_H)
    }

    fn set_cursor_image(
        &self,
        frame: u32,
        width: u32,
        height: u32,
        hot_x: i16,
        hot_y: i16,
        rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        let mut g = self.cursor.lock();
        g.frame = frame;
        g.width = width;
        g.height = height;
        g.hot_x = hot_x;
        g.hot_y = hot_y;
        g.image = rgba_pixels.to_vec();
        g.image_updates = g.image_updates.saturating_add(1);
        Ok(())
    }

    fn set_cursor_state(
        &self,
        x: i32,
        y: i32,
        visible: bool,
        frame: u32,
    ) -> Result<(), KernReturn> {
        let mut g = self.cursor.lock();
        g.x = x;
        g.y = y;
        g.visible = visible;
        g.frame = frame;
        g.state_updates = g.state_updates.saturating_add(1);
        Ok(())
    }

    fn extra_properties(&self, out: &mut PropMap) {
        out.insert("FramebufferPhysAddr", OsValue::u64(self.info.phys_addr));
        out.insert("Width", OsValue::u32(self.effective_width));
        out.insert("Height", OsValue::u32(self.effective_height));
        out.insert("PixelsPerScanline", OsValue::u32(self.effective_pps));
        out.insert("BitsPerPixel", OsValue::u32(GOP_DEFAULT_BPP));
        out.insert("PixelFormat", OsValue::string(self.pixel_format_str()));
        out.insert("RXNU_GOP_VRAMBytes", OsValue::u64(self.vram_size_bytes()));
        out.insert("RXNU_GOP_Primary", OsValue::Bool(true));
    }
}

/// Publishes the full macOS 15.2 UEFI GOP display tree:
/// `AppleGOPFramebuffer@0` (`IOFramebuffer`) -> `display0` (`IODisplayConnect`) -> `AppleDisplay`
/// under `registry.root()`, attaching to `wrangler` when provided.
pub fn register_gop_iographics_framebuffer(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> Result<PublishedFramebufferTree, KernReturn> {
    let backend = GopFramebufferBackend::new(fb_info);
    let tree = publish_framebuffer_tree(registry, registry.root(), backend, 0, wrangler);
    Ok(tree)
}
