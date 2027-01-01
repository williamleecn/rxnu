#![forbid(unsafe_code)]

//! Lightweight Experimental Intel `RCS0` / `BCS0` Command Engine:
//! MI & `PIPE_CONTROL` ring command builder, minimal LRC Page 1 builder,
//! Gen9.5 (`ELSP`) & Gen12/ADL-P (`ELSQ` + `ELSQ_CTL`) Execlist submission under Forcewake,
//! and `drv_iographics::AcceleratorBackend` (`IntelAccelerator`).

#[path = "cmd_engine_p63.rs"]
mod cmd_engine_p63;
pub use self::cmd_engine_p63::*;

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use drv_iographics::{
    AccelCommandSubmission, AccelDeviceCaps, AccelDisplayPipeFlip, AccelResourceDesc,
    AccelResourceKind, AcceleratorBackend, SharedPageBuffer,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
use crate::display::IntelDisplayEngine;
use crate::mmio::{with_forcewake, GgttManager, IntelMmioBus};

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
    submitted_batches: AtomicU64,
    resource_count: AtomicUsize,
    state: IrqRwLock<CmdEngineState>,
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
            submitted_batches: AtomicU64::new(0),
            resource_count: AtomicUsize::new(0),
            state: IrqRwLock::new(CmdEngineState {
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

    /// Lock-free count of execlist batches submitted since creation.
    #[inline]
    pub fn submitted_batch_count(&self) -> u64 {
        self.submitted_batches.load(Ordering::Acquire)
    }

    /// Lock-free count of currently tracked accelerator resources.
    #[inline]
    pub fn active_resource_count(&self) -> usize {
        self.resource_count.load(Ordering::Acquire)
    }

    pub fn last_ring_dwords(&self) -> Vec<u32> {
        self.state.read().last_ring_dwords.clone()
    }

    pub fn last_lrc_page1(&self) -> Vec<u32> {
        self.state.read().last_lrc_page1.clone()
    }

    pub fn submitted_descriptors(&self) -> Vec<(IntelEngineId, u64)> {
        if self.submitted_batches.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.state.read().submitted_descriptors.clone()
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

        {
            // Serialize multi-dword ELSP/ELSQ MMIO port writes and Forcewake kernel-bit
            // transitions across concurrent GPU command submitters while keeping all
            // telemetry/descriptor queries lock-free or under shared `IrqRwLock::read()`.
            let mut st = self.state.write();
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
            st.submitted_descriptors.push((engine, desc));
        }
        self.submitted_batches.fetch_add(1, Ordering::AcqRel);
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
            let mut st = self.state.write();
            st.last_ring_dwords = ring.into_dwords();
            st.last_lrc_page1 = lrc_page1;
        }

        let ctx_id = self.next_ctx_id.fetch_add(1, Ordering::Relaxed);
        let desc = self.submit_execlist(IntelEngineId::Rcs0, self.rcs0_lrca_ggtt, ctx_id)?;
        let _ = self.completed_fence.fetch_max(fence_val, Ordering::AcqRel);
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
            let mut st = self.state.write();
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
            self.resource_count
                .store(st.resources.len(), Ordering::Release);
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
        let tracked = {
            let mut st = self.state.write();
            let t = st
                .resources
                .remove(&resource_id)
                .ok_or(KernReturn::IoNotFound)?;
            if let Some(sid) = t.iosurface_id {
                st.surface_to_ggtt.remove(&sid);
            }
            self.resource_count
                .store(st.resources.len(), Ordering::Release);
            t
        };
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
        let ggtt_addr = if self.resource_count.load(Ordering::Acquire) == 0 {
            self.display.primary_surface_ggtt(flip.pipe_index)
        } else {
            self.state
                .read()
                .surface_to_ggtt
                .get(&flip.surface_id)
                .copied()
                .unwrap_or_else(|| self.display.primary_surface_ggtt(flip.pipe_index))
        };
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
