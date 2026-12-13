//! Lightweight Experimental Intel `RCS0` / `BCS0` Command Engine:
//! MI & `PIPE_CONTROL` ring command builder, minimal LRC Page 1 builder,
//! Gen9.5 (`ELSP`) & Gen12/ADL-P (`ELSQ` + `ELSQ_CTL`) Execlist submission under Forcewake,
//! and `drv_iographics::AcceleratorBackend` (`IntelAccelerator`).

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use drv_iographics::{
    AccelCommandSubmission, AccelDeviceCaps, AccelDisplayPipeFlip, AccelResourceDesc,
    AccelResourceKind, AcceleratorBackend, SharedPageBuffer,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
use crate::display::IntelDisplayEngine;
use crate::mmio::{with_forcewake, ForcewakeDomain, GgttManager, IntelMmioBus};

// ============================================================================
// Intel Command Engines & MI / PIPE_CONTROL Command Builder
// ============================================================================

/// Experimental Intel command streamer engines (`RCS0` Render & `BCS0` Blitter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntelEngineId {
    Rcs0,
    Bcs0,
}

impl IntelEngineId {
    #[inline]
    pub const fn mmio_base(self) -> usize {
        match self {
            Self::Rcs0 => RCS0_MMIO_BASE,
            Self::Bcs0 => BCS0_MMIO_BASE,
        }
    }

    #[inline]
    pub const fn forcewake_domain(self, gen: IntelGpuGen) -> ForcewakeDomain {
        match self {
            Self::Rcs0 => ForcewakeDomain::Render,
            Self::Bcs0 => {
                if gen.is_gen12() {
                    ForcewakeDomain::GlobalBlitter
                } else {
                    ForcewakeDomain::Blitter
                }
            }
        }
    }
}

/// Pure MI & `PIPE_CONTROL` 32-bit dword command stream builder for Intel ring/batch buffers.
#[derive(Debug, Clone, Default)]
pub struct RingCommandBuilder {
    dwords: Vec<u32>,
}

impl RingCommandBuilder {
    pub fn new() -> Self {
        Self { dwords: Vec::new() }
    }

    #[inline]
    pub fn dwords(&self) -> &[u32] {
        &self.dwords
    }

    #[inline]
    pub fn into_dwords(self) -> Vec<u32> {
        self.dwords
    }

    #[inline]
    pub fn len_dwords(&self) -> usize {
        self.dwords.len()
    }

    #[inline]
    pub fn len_bytes(&self) -> usize {
        self.dwords.len() * 4
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.dwords.is_empty()
    }

    /// Emits `MI_NOOP` (`0x0000_0000`).
    pub fn emit_noop(&mut self) {
        self.dwords.push(MI_NOOP);
    }

    /// Emits `MI_LOAD_REGISTER_IMM` (`0x1100_0001`, `reg`, `val`).
    pub fn emit_mi_load_register_imm(&mut self, reg: u32, val: u32) {
        self.dwords.push(MI_LOAD_REGISTER_IMM_1);
        self.dwords.push(reg);
        self.dwords.push(val);
    }

    /// Emits 64-bit `MI_STORE_DATA_IMM` (`0x1040_0003`, `lo`, `hi`, `val_lo`, `val_hi`).
    pub fn emit_mi_store_data_imm(&mut self, ggtt_addr: u64, val64: u64) {
        self.dwords.push(MI_STORE_DATA_IMM_QWORD);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
        self.dwords.push(val64 as u32);
        self.dwords.push((val64 >> 32) as u32);
    }

    /// Emits 64-bit `MI_FLUSH_DW` (`0x1300_4003`, `lo`, `hi`, `val_lo`, `val_hi`).
    pub fn emit_mi_flush_dw(&mut self, ggtt_addr: u64, val64: u64) {
        self.dwords.push(MI_FLUSH_DW_QWORD);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
        self.dwords.push(val64 as u32);
        self.dwords.push((val64 >> 32) as u32);
    }

    /// Emits `MI_BATCH_BUFFER_START` (`0x1880_0001`, `lo`, `hi`).
    pub fn emit_mi_batch_buffer_start(&mut self, ggtt_addr: u64) {
        self.dwords.push(MI_BATCH_BUFFER_START_GGTT);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
    }

    /// Emits a 6-dword `PIPE_CONTROL` (`0x7A00_0004`) post-sync immediate fence write.
    /// Automatically appends Gen12/ADL-P `HDC_PIPELINE_FLUSH (0x200)` & `DEPTH_STALL (0x2000)`.
    pub fn emit_pipe_control(&mut self, gen: IntelGpuGen, ggtt_addr: u64, fence_val: u64) {
        let mut flags = PIPE_CONTROL_CS_STALL
            | PIPE_CONTROL_RENDER_TARGET_CACHE_FLUSH
            | PIPE_CONTROL_DC_FLUSH_ENABLE
            | PIPE_CONTROL_POST_SYNC_WRITE_IMM
            | PIPE_CONTROL_GLOBAL_GTT_IVB;
        if gen.is_gen12() {
            flags |= PIPE_CONTROL_HDC_PIPELINE_FLUSH | PIPE_CONTROL_DEPTH_STALL;
        }
        self.dwords.push(GFX_OP_PIPE_CONTROL_6DW);
        self.dwords.push(flags);
        self.dwords.push(ggtt_addr as u32);
        self.dwords.push((ggtt_addr >> 32) as u32);
        self.dwords.push(fence_val as u32);
        self.dwords.push((fence_val >> 32) as u32);
    }

    /// Emits `MI_BATCH_BUFFER_END` (`0x0500_0000`).
    pub fn emit_batch_buffer_end(&mut self) {
        self.dwords.push(MI_BATCH_BUFFER_END);
    }

    /// Pads the command stream with `MI_NOOP` to an 8-byte (QWord) boundary required by ring tails.
    pub fn pad_to_qword(&mut self) {
        if (self.dwords.len() & 1) != 0 {
            self.emit_noop();
        }
    }
}

/// Builds a minimal 4 KiB (1024-dword) Logical Ring Context (LRC) Page 1 register state image.
pub fn build_lrc_register_context_page(
    engine_base: usize,
    ring_start_ggtt: u64,
    ring_tail: u32,
    ring_len_bytes: u32,
) -> Vec<u32> {
    let mut page = vec![0u32; LRC_PAGE_DWORDS];
    let base = engine_base as u32;
    let ring_ctl = (ring_len_bytes.saturating_sub(PAGE_SIZE as u32) & 0x001F_F000) | RING_CTL_ENABLE;

    // Header MI_NOOP followed by 7-pair MI_LOAD_REGISTER_IMM (`length = 2*7 - 1 = 13`).
    let pairs: [(u32, u32); 7] = [
        (base + RING_CTX_CTRL_OFF as u32, RING_CTX_CTRL_INIT),
        (base + RING_HEAD_OFF as u32, 0),
        (base + RING_TAIL_OFF as u32, ring_tail & !0x7),
        (base + RING_START_OFF as u32, ring_start_ggtt as u32),
        (base + RING_CTL_OFF as u32, ring_ctl),
        (base + RING_PDP0_UDW_OFF as u32, 0),
        (base + RING_PDP0_LDW_OFF as u32, 0),
    ];

    page[0] = MI_NOOP;
    page[1] = MI_LOAD_REGISTER_IMM_BASE | ((pairs.len() as u32) * 2 - 1);
    let mut idx = 2usize;
    for (reg, val) in pairs {
        page[idx] = reg;
        page[idx + 1] = val;
        idx += 2;
    }
    page[idx] = MI_BATCH_BUFFER_END;
    page
}

/// Encodes a 64-bit Execlist Context Descriptor (`context_lrca_ggtt | flags | (ctx_id << 32)`).
#[inline]
pub const fn encode_execlist_descriptor(
    gen: IntelGpuGen,
    context_lrca_ggtt: u64,
    ctx_id: u32,
) -> u64 {
    let flags = if gen.is_gen12() {
        EXECLIST_DESC_VALID | EXECLIST_DESC_GEN12_64B | EXECLIST_DESC_PRIVILEGE
    } else {
        EXECLIST_DESC_VALID | EXECLIST_DESC_LEGACY_32B | EXECLIST_DESC_PRIVILEGE
    };
    let lrca = context_lrca_ggtt & EXECLIST_DESC_LRCA_MASK;
    ((ctx_id as u64) << 32) | lrca | flags
}

// ============================================================================
// IntelCommandEngine & AcceleratorBackend Implementation
// ============================================================================

struct TrackedResource {
    ggtt_addr: u64,
    iosurface_id: Option<u32>,
    _backing: SharedPageBuffer,
}

struct CmdEngineState {
    last_ring_dwords: Vec<u32>,
    last_lrc_page1: Vec<u32>,
    submitted_descriptors: Vec<(IntelEngineId, u64)>,
    resources: BTreeMap<u32, TrackedResource>,
    surface_to_ggtt: BTreeMap<u32, u64>,
}

/// Lightweight experimental Intel `RCS0`/`BCS0` Execlist command engine and
/// `drv_iographics::AcceleratorBackend` (`IntelAccelerator`).
pub struct IntelCommandEngine {
    platform: IntelPlatformInfo,
    mmio: Arc<dyn IntelMmioBus>,
    ggtt: Arc<GgttManager>,
    display: Arc<IntelDisplayEngine>,
    vram_total_mb: u32,
    rcs0_ring_ggtt: u64,
    rcs0_lrca_ggtt: u64,
    rcs0_fence_ggtt: u64,
    rcs0_batch_ggtt: u64,
    bcs0_ring_ggtt: u64,
    bcs0_lrca_ggtt: u64,
    _internal_backing: SharedPageBuffer,
    next_fence: AtomicU64,
    completed_fence: AtomicU64,
    next_ctx_id: AtomicU32,
    state: IrqSpinLock<CmdEngineState>,
}

impl IntelCommandEngine {
    /// Allocates GGTT ring/LRC/fence/batch regions for `RCS0` and `BCS0` and builds initial LRC Page 1.
    pub fn new(
        platform: IntelPlatformInfo,
        mmio: Arc<dyn IntelMmioBus>,
        ggtt: Arc<GgttManager>,
        display: Arc<IntelDisplayEngine>,
        vram_total_mb: u32,
    ) -> Result<Arc<Self>, KernReturn> {
        // 12 backing pages: RCS0 ring (4), RCS0 LRC (2), RCS0 fence (1), RCS0 batch (1),
        // BCS0 ring (2), BCS0 LRC (2).
        let internal_backing = SharedPageBuffer::new(12);
        let frames = internal_backing.phys_frames();

        let rcs0_ring = ggtt.map_pages(&frames[0..4], 0)?.ggtt_addr;
        let rcs0_lrca = ggtt.map_pages(&frames[4..6], 0)?.ggtt_addr;
        let rcs0_fence = ggtt.map_pages(&frames[6..7], 0)?.ggtt_addr;
        let rcs0_batch = ggtt.map_pages(&frames[7..8], 0)?.ggtt_addr;
        let bcs0_ring = ggtt.map_pages(&frames[8..10], 0)?.ggtt_addr;
        let bcs0_lrca = ggtt.map_pages(&frames[10..12], 0)?.ggtt_addr;

        let init_lrc =
            build_lrc_register_context_page(RCS0_MMIO_BASE, rcs0_ring, 0, DEFAULT_RING_BYTES);

        Ok(Arc::new(Self {
            platform,
            mmio,
            ggtt,
            display,
            vram_total_mb,
            rcs0_ring_ggtt: rcs0_ring,
            rcs0_lrca_ggtt: rcs0_lrca,
            rcs0_fence_ggtt: rcs0_fence,
            rcs0_batch_ggtt: rcs0_batch,
            bcs0_ring_ggtt: bcs0_ring,
            bcs0_lrca_ggtt: bcs0_lrca,
            _internal_backing: internal_backing,
            next_fence: AtomicU64::new(1),
            completed_fence: AtomicU64::new(0),
            next_ctx_id: AtomicU32::new(1),
            state: IrqSpinLock::new(CmdEngineState {
                last_ring_dwords: Vec::new(),
                last_lrc_page1: init_lrc,
                submitted_descriptors: Vec::new(),
                resources: BTreeMap::new(),
                surface_to_ggtt: BTreeMap::new(),
            }),
        }))
    }

    #[inline]
    pub const fn rcs0_lrca_ggtt(&self) -> u64 {
        self.rcs0_lrca_ggtt
    }

    #[inline]
    pub const fn rcs0_ring_ggtt(&self) -> u64 {
        self.rcs0_ring_ggtt
    }

    #[inline]
    pub const fn rcs0_fence_ggtt(&self) -> u64 {
        self.rcs0_fence_ggtt
    }

    #[inline]
    pub const fn bcs0_ring_ggtt(&self) -> u64 {
        self.bcs0_ring_ggtt
    }

    #[inline]
    pub const fn bcs0_lrca_ggtt(&self) -> u64 {
        self.bcs0_lrca_ggtt
    }

    #[inline]
    pub fn completed_fence(&self) -> u64 {
        self.completed_fence.load(Ordering::Acquire)
    }

    pub fn last_ring_dwords(&self) -> Vec<u32> {
        self.state.lock().last_ring_dwords.clone()
    }

    pub fn last_lrc_page1(&self) -> Vec<u32> {
        self.state.lock().last_lrc_page1.clone()
    }

    pub fn submitted_descriptors(&self) -> Vec<(IntelEngineId, u64)> {
        self.state.lock().submitted_descriptors.clone()
    }

    /// Submits an Execlist descriptor to `engine` under the engine's Forcewake domain:
    /// - Gen9.5: `ELSP (+0x230)` high dword then low dword
    /// - Gen12/ADL-P: `ELSQ (+0x510)` lo, `(+0x514)` hi, then `ELSQ_CTL (+0x550) = 1`
    pub fn submit_execlist(
        &self,
        engine: IntelEngineId,
        lrca_ggtt: u64,
        ctx_id: u32,
    ) -> Result<u64, KernReturn> {
        let gen = self.platform.gen;
        let desc = encode_execlist_descriptor(gen, lrca_ggtt, ctx_id);
        let lo = desc as u32;
        let hi = (desc >> 32) as u32;
        let base = engine.mmio_base();
        let fw_domain = engine.forcewake_domain(gen);

        with_forcewake(self.mmio.as_ref(), gen, fw_domain, |mmio| {
            if gen.is_gen12() {
                mmio.write32(base + RING_ELSQ_LO_OFF, lo)?;
                mmio.write32(base + RING_ELSQ_HI_OFF, hi)?;
                mmio.write32(base + RING_ELSQ_CTL_OFF, ELSQ_CTL_LOAD)?;
            } else {
                // Gen9.5 ELSP requires HIGH dword first, LOW dword second to arm submission.
                mmio.write32(base + RING_ELSP_OFF, hi)?;
                mmio.write32(base + RING_ELSP_OFF, lo)?;
            }
            Ok(())
        })?;

        self.state
            .lock()
            .submitted_descriptors
            .push((engine, desc));
        Ok(desc)
    }

    /// Encodes an `RCS0` command ring packet (`MI_BATCH_BUFFER_START` optional + `PIPE_CONTROL`
    /// fence write), updates LRC Page 1, and submits the Execlist descriptor under Forcewake.
    pub fn submit_rcs0_packet(
        &self,
        batch_ggtt: Option<u64>,
        fence_val: u64,
    ) -> Result<u64, KernReturn> {
        let mut ring = RingCommandBuilder::new();
        if let Some(bb_addr) = batch_ggtt {
            ring.emit_mi_batch_buffer_start(bb_addr);
        }
        ring.emit_pipe_control(self.platform.gen, self.rcs0_fence_ggtt, fence_val);
        ring.pad_to_qword();

        let tail_bytes = ring.len_bytes() as u32;
        let lrc_page1 = build_lrc_register_context_page(
            RCS0_MMIO_BASE,
            self.rcs0_ring_ggtt,
            tail_bytes,
            DEFAULT_RING_BYTES,
        );
        {
            let mut st = self.state.lock();
            st.last_ring_dwords = ring.into_dwords();
            st.last_lrc_page1 = lrc_page1;
        }

        let ctx_id = self.next_ctx_id.fetch_add(1, Ordering::Relaxed);
        let desc = self.submit_execlist(IntelEngineId::Rcs0, self.rcs0_lrca_ggtt, ctx_id)?;
        self.completed_fence.store(fence_val, Ordering::Release);
        Ok(desc)
    }
}

impl AcceleratorBackend for IntelCommandEngine {
    fn caps(&self) -> AccelDeviceCaps {
        AccelDeviceCaps {
            driver_class_name: "IntelAccelerator",
            model_name: self.platform.model_name.to_string(),
            metal_plugin_name: self.platform.metal_plugin_name.to_string(),
            metal_plugin_class_name: "MTLIGAccelDevice".to_string(),
            iogl_bundle_name: self.platform.iogl_bundle_name.to_string(),
            accel_types: "IOAccel".to_string(),
            accel_index: 0,
            renderer_id: self.platform.renderer_id,
            vram_total_mb: self.vram_total_mb,
            vendor_id: INTEL_VENDOR_ID,
            device_id: self.platform.device_id,
            max_buffer_length: 256 * 1024 * 1024,
            supports_metal: true,
        }
    }

    fn alloc_resource(
        &self,
        resource_id: u32,
        kind: AccelResourceKind,
        size_bytes: u64,
        width: u32,
        height: u32,
        bytes_per_row: u32,
        pixel_format: u32,
    ) -> Result<AccelResourceDesc, KernReturn> {
        let aligned = (size_bytes.max(PAGE_SIZE as u64) + (PAGE_SIZE as u64 - 1))
            & !(PAGE_SIZE as u64 - 1);
        let num_pages = ((aligned as usize) / PAGE_SIZE).clamp(1, MAX_RESOURCE_GGTT_PAGES);
        let backing = SharedPageBuffer::new(num_pages);
        let phys_frames = backing.phys_frames();
        let mapping = self.ggtt.map_pages(&phys_frames, 0)?;
        let iosurface_id = match kind {
            AccelResourceKind::IoSurface(sid) => Some(sid),
            _ => None,
        };

        {
            let mut st = self.state.lock();
            if let Some(sid) = iosurface_id {
                st.surface_to_ggtt.insert(sid, mapping.ggtt_addr);
            }
            st.resources.insert(
                resource_id,
                TrackedResource {
                    ggtt_addr: mapping.ggtt_addr,
                    iosurface_id,
                    _backing: backing,
                },
            );
        }

        Ok(AccelResourceDesc {
            resource_id,
            kind,
            size_bytes: (num_pages as u64) * (PAGE_SIZE as u64),
            width,
            height,
            bytes_per_row,
            pixel_format,
            iosurface_id,
            gpu_va: mapping.ggtt_addr,
            phys_frames,
        })
    }

    fn free_resource(&self, resource_id: u32) -> Result<(), KernReturn> {
        let tracked = self
            .state
            .lock()
            .resources
            .remove(&resource_id)
            .ok_or(KernReturn::IoNotFound)?;
        if let Some(sid) = tracked.iosurface_id {
            self.state.lock().surface_to_ggtt.remove(&sid);
        }
        self.ggtt.unmap(tracked.ggtt_addr)
    }

    fn submit_command_buffer(&self, sub: &AccelCommandSubmission) -> Result<u64, KernReturn> {
        let fence = if sub.fence_value != 0 {
            let _ = self.next_fence.fetch_max(sub.fence_value + 1, Ordering::AcqRel);
            sub.fence_value
        } else {
            self.next_fence.fetch_add(1, Ordering::AcqRel)
        };
        let batch_ggtt = if sub.payload.is_empty() {
            None
        } else {
            Some(self.rcs0_batch_ggtt)
        };
        let _ = self.submit_rcs0_packet(batch_ggtt, fence)?;
        Ok(fence)
    }

    fn display_pipe_flip(&self, flip: &AccelDisplayPipeFlip) -> Result<u64, KernReturn> {
        let ggtt_addr = self
            .state
            .lock()
            .surface_to_ggtt
            .get(&flip.surface_id)
            .copied()
            .unwrap_or_else(|| self.display.primary_surface_ggtt(flip.pipe_index));
        self.display.flip_primary_surface(flip.pipe_index, ggtt_addr)
    }

    fn extra_properties(&self, out: &mut PropMap) {
        out.insert(
            "AAPL,ig-platform-id",
            OsValue::Data(self.platform.ig_platform_id.to_le_bytes().to_vec()),
        );
        out.insert("RXNU_Intel_Gen", OsValue::string(self.platform.gen.name()));
        out.insert("RXNU_Experimental", OsValue::Bool(true));
    }
}
