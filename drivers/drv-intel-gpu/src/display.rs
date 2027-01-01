#![forbid(unsafe_code)]

//! Intel Gen9.5 (KBL/CFL) & Gen12 (TGL/ADL-P) Display Engine:
//! pipe timing/transcoder programming, ADL-P DPT bypass & arbiter workarounds,
//! atomic primary plane & hardware cursor programming, VBlank/Flip IRQ demux,
//! and `IntelPipeBackend` (`drv_iographics::FramebufferBackend`).

#[path = "display_p63.rs"]
mod display_p63;
pub use self::display_p63::*;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use drv_iographics::DisplayModeDesc;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::mmio::IntelMmioBus;

/// Computes the transcoder register offset for `(gen, pipe, is_edp)`.
/// On KBL/CFL & TGL, eDP on pipe 0 uses dedicated Transcoder eDP (`0xF000`).
/// On ADL-P, Transcoder eDP was removed and eDP uses Transcoder A (`0x0000`).
#[inline]
pub const fn transcoder_offset(gen: IntelGpuGen, pipe: u32, is_edp: bool) -> usize {
    if is_edp && pipe == 0 {
        if gen.is_adlp() {
            TRANSCODER_A_OFFSET
        } else {
            TRANSCODER_EDP_OFFSET
        }
    } else {
        (pipe as usize) * PIPE_REG_STRIDE
    }
}

/// Computes the per-pipe MMIO register stride offset (`pipe * 0x1000`).
#[inline]
pub const fn pipe_offset(pipe: u32) -> usize {
    (pipe as usize) * PIPE_REG_STRIDE
}

/// Encodes `CUR_POS` (`pipe_off + 0x70088`) signed X/Y coordinates.
#[inline]
pub const fn encode_cursor_pos(x: i32, y: i32) -> u32 {
    let y_sign = if y < 0 { CUR_POS_Y_SIGN } else { 0 };
    let y_mag = (y.unsigned_abs() & CUR_POS_COORD_MASK) << 16;
    let x_sign = if x < 0 { CUR_POS_X_SIGN } else { 0 };
    let x_mag = x.unsigned_abs() & CUR_POS_COORD_MASK;
    y_sign | y_mag | x_sign | x_mag
}

/// Encodes `CUR_CTL` (`pipe_off + 0x70080`) for hidden or 64/128/256 ARGB8888 cursor modes.
#[inline]
pub const fn encode_cursor_ctl(gen: IntelGpuGen, width: u32, visible: bool) -> u32 {
    if !visible {
        return CUR_CTL_DISABLED;
    }
    let mode = if width <= 64 {
        CUR_CTL_MODE_64X64_ARGB
    } else if width <= 128 {
        CUR_CTL_MODE_128X128_ARGB
    } else {
        CUR_CTL_MODE_256X256_ARGB
    };
    if gen.is_adlp() {
        mode | CUR_CTL_ADLP_ENABLE_BIT28
    } else {
        mode
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PipeShadowState {
    primary_ggtt_addr: u64,
    cursor_ggtt_addr: u64,
    vblank_count: u64,
    flip_count: u64,
}

/// Intel Display Engine programming pipes, transcoders, primary planes, cursors, and display IRQs.
pub struct IntelDisplayEngine {
    platform: IntelPlatformInfo,
    mmio: Arc<dyn IntelMmioBus>,
    pipes: IrqRwLock<[PipeShadowState; 4]>,
    primary_ggtt_mirror: [AtomicU64; 4],
    cursor_ggtt_mirror: [AtomicU64; 4],
    vblank_count_mirror: [AtomicU64; 4],
    flip_count_mirror: [AtomicU64; 4],
}

impl IntelDisplayEngine {
    /// Initializes the Display Engine and applies generation-specific hardware workarounds
    /// (including ADL-P `CHICKEN_MISC_2` bit 30 DPT bypass & `PIPE_ARB_CTL` bit 13 `Wa_22012358565`).
    pub fn new(
        platform: IntelPlatformInfo,
        mmio: Arc<dyn IntelMmioBus>,
    ) -> Result<Arc<Self>, KernReturn> {
        let engine = Arc::new(Self {
            platform,
            mmio,
            pipes: IrqRwLock::new([PipeShadowState::default(); 4]),
            primary_ggtt_mirror: [const { AtomicU64::new(0) }; 4],
            cursor_ggtt_mirror: [const { AtomicU64::new(0) }; 4],
            vblank_count_mirror: [const { AtomicU64::new(0) }; 4],
            flip_count_mirror: [const { AtomicU64::new(0) }; 4],
        });
        engine.apply_init_workarounds()?;
        Ok(engine)
    }

    #[inline]
    pub const fn platform(&self) -> IntelPlatformInfo {
        self.platform
    }

    #[inline]
    pub const fn pipe_count(&self) -> u32 {
        self.platform.gen.pipe_count()
    }

    fn validate_pipe(&self, pipe: u32) -> Result<(), KernReturn> {
        if pipe >= self.pipe_count() {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(())
    }

    fn apply_init_workarounds(&self) -> Result<(), KernReturn> {
        if self.platform.gen.is_adlp() {
            let chicken = self.mmio.read32(CHICKEN_MISC_2)?;
            self.mmio
                .write32(CHICKEN_MISC_2, chicken | CHICKEN_MISC_2_ADLP_BYPASS_DPT)?;

            for pipe in 0..self.pipe_count() {
                let reg = pipe_offset(pipe) + PIPE_ARB_CTL_BASE;
                let val = self.mmio.read32(reg)?;
                self.mmio.write32(reg, val | PIPE_ARB_CTL_WA_22012358565)?;
            }
        }
        Ok(())
    }

    /// Programs transcoder timing (`HTOTAL..VSYNC`), `PIPE_SRCSZ`, `TRANS_DDI_FUNC_CTL`,
    /// and enables `PIPECONF`/`TRANS_CONF` (bit 31).
    pub fn program_pipe_timing(
        &self,
        pipe: u32,
        mode: &DisplayModeDesc,
        is_edp: bool,
    ) -> Result<(), KernReturn> {
        self.validate_pipe(pipe)?;
        if mode.width == 0 || mode.height == 0 {
            return Err(KernReturn::IoBadArgument);
        }

        let t_off = transcoder_offset(self.platform.gen, pipe, is_edp);
        let p_off = pipe_offset(pipe);
        let det = mode.to_detailed_timing_v2();

        let h_active = mode.width;
        let h_total = h_active.saturating_add(det.horizontal_blanking.max(16));
        let h_sync_start = h_active.saturating_add(det.horizontal_sync_offset);
        let h_sync_end = h_sync_start.saturating_add(det.horizontal_sync_pulse_width.max(8));

        let v_active = mode.height;
        let v_total = v_active.saturating_add(det.vertical_blanking.max(4));
        let v_sync_start = v_active.saturating_add(det.vertical_sync_offset);
        let v_sync_end = v_sync_start.saturating_add(det.vertical_sync_pulse_width.max(2));

        let htotal_val = ((h_total - 1) << 16) | (h_active - 1);
        let hblank_val = ((h_total - 1) << 16) | (h_active - 1);
        let hsync_val = ((h_sync_end - 1) << 16) | (h_sync_start - 1);
        let vtotal_val = ((v_total - 1) << 16) | (v_active - 1);
        let vblank_val = ((v_total - 1) << 16) | (v_active - 1);
        let vsync_val = ((v_sync_end - 1) << 16) | (v_sync_start - 1);
        let srcsz_val = ((h_active - 1) << 16) | (v_active - 1);
        let ddi_ctl =
            TRANS_DDI_FUNC_ENABLE | ((pipe & 0x7) << 12) | TRANS_DDI_MODE_DP_SST | TRANS_DDI_BPC_8;

        self.mmio.write32(t_off + TRANS_HTOTAL_BASE, htotal_val)?;
        self.mmio.write32(t_off + TRANS_HBLANK_BASE, hblank_val)?;
        self.mmio.write32(t_off + TRANS_HSYNC_BASE, hsync_val)?;
        self.mmio.write32(t_off + TRANS_VTOTAL_BASE, vtotal_val)?;
        self.mmio.write32(t_off + TRANS_VBLANK_BASE, vblank_val)?;
        self.mmio.write32(t_off + TRANS_VSYNC_BASE, vsync_val)?;
        self.mmio.write32(p_off + PIPE_SRCSZ_BASE, srcsz_val)?;
        self.mmio.write32(t_off + TRANS_DDI_FUNC_CTL_BASE, ddi_ctl)?;
        self.mmio.write32(t_off + PIPECONF_BASE, PIPECONF_ENABLE)?;
        Ok(())
    }

    /// Programs the primary scanout plane in strict Intel hardware order, writing `PLANE_SURF`
    /// LAST to atomically arm the double-buffered update on the next VBlank.
    pub fn program_primary_plane(
        &self,
        pipe: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        ggtt_addr: u64,
    ) -> Result<(), KernReturn> {
        self.validate_pipe(pipe)?;
        if width == 0 || height == 0 {
            return Err(KernReturn::IoBadArgument);
        }

        let p_off = pipe_offset(pipe);
        let mut plane_ctl = PLANE_CTL_ENABLE | PLANE_CTL_FORMAT_BGRA8888 | PLANE_CTL_TILED_LINEAR;
        if self.platform.gen.is_adlp() {
            plane_ctl |= PLANE_CTL_ADLP_ARB_SLOTS_DEFAULT;
        }
        let stride_chunks = (stride_bytes >> 6).max(1);
        let plane_size = ((height - 1) << 16) | (width - 1);
        let surf_addr = (ggtt_addr as u32) & PLANE_SURF_ADDR_MASK;

        self.mmio.write32(p_off + PLANE_CTL_BASE, plane_ctl)?;
        self.mmio.write32(p_off + PLANE_STRIDE_BASE, stride_chunks)?;
        self.mmio.write32(p_off + PLANE_POS_BASE, 0)?;
        self.mmio.write32(p_off + PLANE_SIZE_BASE, plane_size)?;
        self.mmio.write32(p_off + PLANE_OFFSET_BASE, 0)?;
        // Hardware arming write MUST be last!
        self.mmio.write32(p_off + PLANE_SURF_BASE, surf_addr)?;

        let aligned = ggtt_addr & !0xFFFu64;
        self.pipes.write()[pipe as usize].primary_ggtt_addr = aligned;
        self.primary_ggtt_mirror[pipe as usize].store(aligned, Ordering::Release);
        Ok(())
    }

    /// Arms a page flip on `pipe` by writing `PLANE_SURF` with the new page-aligned GGTT address.
    pub fn flip_primary_surface(&self, pipe: u32, ggtt_addr: u64) -> Result<u64, KernReturn> {
        self.validate_pipe(pipe)?;
        let p_off = pipe_offset(pipe);
        let surf_addr = (ggtt_addr as u32) & PLANE_SURF_ADDR_MASK;
        self.mmio.write32(p_off + PLANE_SURF_BASE, surf_addr)?;
        let aligned = ggtt_addr & !0xFFFu64;
        let mut guard = self.pipes.write();
        let st = &mut guard[pipe as usize];
        st.primary_ggtt_addr = aligned;
        st.flip_count = st.flip_count.saturating_add(1);
        let flips = st.flip_count;
        self.primary_ggtt_mirror[pipe as usize].store(aligned, Ordering::Release);
        self.flip_count_mirror[pipe as usize].store(flips, Ordering::Release);
        Ok(flips)
    }

    /// Returns the last programmed primary scanout GGTT address for `pipe` (0 locks).
    #[inline]
    pub fn primary_surface_ggtt(&self, pipe: u32) -> u64 {
        if pipe >= self.pipe_count() {
            return 0;
        }
        self.primary_ggtt_mirror[pipe as usize].load(Ordering::Acquire)
    }

    /// Returns the last programmed cursor GGTT address for `pipe` (0 locks).
    #[inline]
    pub fn cursor_surface_ggtt(&self, pipe: u32) -> u64 {
        if pipe >= self.pipe_count() {
            return 0;
        }
        self.cursor_ggtt_mirror[pipe as usize].load(Ordering::Acquire)
    }

    /// Records a fallback primary scanout GGTT address for `pipe` before the first modeset.
    pub fn set_default_primary_ggtt(&self, pipe: u32, ggtt_addr: u64) {
        if pipe < self.pipe_count() {
            let aligned = ggtt_addr & !0xFFFu64;
            self.pipes.write()[pipe as usize].primary_ggtt_addr = aligned;
            self.primary_ggtt_mirror[pipe as usize].store(aligned, Ordering::Release);
        }
    }

    /// Programs the hardware cursor plane (`CUR_POS`, `CUR_CTL`, and arming write `CUR_BASE` LAST).
    pub fn program_cursor(
        &self,
        pipe: u32,
        x: i32,
        y: i32,
        width: u32,
        visible: bool,
        ggtt_addr: u64,
    ) -> Result<(), KernReturn> {
        self.validate_pipe(pipe)?;
        let p_off = pipe_offset(pipe);
        let cur_pos = encode_cursor_pos(x, y);
        let cur_ctl = encode_cursor_ctl(self.platform.gen, width, visible);
        let cur_base = (ggtt_addr as u32) & CUR_BASE_ADDR_MASK;

        self.mmio.write32(p_off + CUR_POS_BASE, cur_pos)?;
        self.mmio.write32(p_off + CUR_CTL_BASE, cur_ctl)?;
        // Hardware arming write MUST be last!
        self.mmio.write32(p_off + CUR_BASE_BASE, cur_base)?;

        let aligned = ggtt_addr & !0xFFFu64;
        self.pipes.write()[pipe as usize].cursor_ggtt_addr = aligned;
        self.cursor_ggtt_mirror[pipe as usize].store(aligned, Ordering::Release);
        Ok(())
    }

    /// Enables or masks per-pipe VBlank and Flip-Done interrupts and master display interrupt routing.
    pub fn set_pipe_irq_enable(&self, pipe: u32, enable: bool) -> Result<(), KernReturn> {
        self.validate_pipe(pipe)?;
        let mask_bits = DE_PIPE_VBLANK | DE_PIPE_FLIP_DONE;
        let off = (pipe as usize) * DE_PIPE_IRQ_STRIDE;
        let imr = if enable { !mask_bits } else { 0xFFFF_FFFF };
        let ier = if enable { mask_bits } else { 0 };
        self.mmio.write32(DE_PIPE_IMR_BASE + off, imr)?;
        self.mmio.write32(DE_PIPE_IER_BASE + off, ier)?;
        if enable {
            let mstr = self.mmio.read32(GEN8_MASTER_IRQ)?;
            self.mmio
                .write32(GEN8_MASTER_IRQ, mstr | GEN8_MASTER_IRQ_ENABLE)?;
            if self.platform.gen.is_gen12() {
                let gfx_mstr = self.mmio.read32(GEN11_GFX_MSTR_IRQ)?;
                self.mmio
                    .write32(GEN11_GFX_MSTR_IRQ, gfx_mstr | GEN11_MASTER_IRQ_ENABLE)?;
            }
        }
        Ok(())
    }

    /// Demuxes Display Master IRQ (`0x44200` on Gen9.5, `0x190010` bit 16 -> `0x44200` on Gen12/ADL-P)
    /// and per-pipe `DE_PIPE_IIR (0x44408 + pipe * 0x10)`, acknowledging pending bits via W1C writeback.
    /// Returns `(pipe, vblank, flip_done)` for each pipe with a pending display event.
    pub fn handle_display_irq(&self) -> Vec<(u32, bool, bool)> {
        if self.platform.gen.is_gen12() {
            let Ok(gfx_mstr) = self.mmio.read32(GEN11_GFX_MSTR_IRQ) else {
                return Vec::new();
            };
            if (gfx_mstr & GEN11_DISPLAY_IRQ) == 0 {
                return Vec::new();
            }
        }

        let Ok(de_mstr) = self.mmio.read32(GEN8_MASTER_IRQ) else {
            return Vec::new();
        };

        let mut events = Vec::new();
        for pipe in 0..self.pipe_count() {
            let pipe_bit = 1u32 << (GEN8_DE_PIPE_IRQ_SHIFT + pipe);
            if (de_mstr & pipe_bit) == 0 {
                continue;
            }
            let iir_off = DE_PIPE_IIR_BASE + (pipe as usize) * DE_PIPE_IRQ_STRIDE;
            let Ok(iir) = self.mmio.read32(iir_off) else {
                continue;
            };
            if iir == 0 {
                continue;
            }
            let _ = self.mmio.write32(iir_off, iir);
            let vblank = (iir & DE_PIPE_VBLANK) != 0;
            let flip_done = (iir & DE_PIPE_FLIP_DONE) != 0;
            if vblank || flip_done {
                let mut guard = self.pipes.write();
                let st = &mut guard[pipe as usize];
                if vblank {
                    st.vblank_count = st.vblank_count.saturating_add(1);
                    self.vblank_count_mirror[pipe as usize]
                        .store(st.vblank_count, Ordering::Release);
                }
                if flip_done {
                    st.flip_count = st.flip_count.saturating_add(1);
                    self.flip_count_mirror[pipe as usize].store(st.flip_count, Ordering::Release);
                }
                events.push((pipe, vblank, flip_done));
            }
        }
        events
    }

    /// Returns `(vblank_count, flip_count)` observed on `pipe` (0 locks).
    #[inline]
    pub fn pipe_counters(&self, pipe: u32) -> (u64, u64) {
        if pipe >= self.pipe_count() {
            return (0, 0);
        }
        (
            self.vblank_count_mirror[pipe as usize].load(Ordering::Acquire),
            self.flip_count_mirror[pipe as usize].load(Ordering::Acquire),
        )
    }
}
