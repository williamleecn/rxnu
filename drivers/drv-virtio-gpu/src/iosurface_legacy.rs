//! VirtIO-GPU `IoSurfaceRootService` & `IoSurfaceRootUserClient` scanout surface manager.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
use crate::edid;
use crate::hw::VirtioGpuController;

struct IoSurfaceEntry {
    width: u32,
    height: u32,
    stride: u32,
    pixel_format: u32,
    alloc_bytes: usize,
    seed: AtomicU32,
    phys_addrs: Vec<u64>,
    has_live_frames: bool,
    _owned_frames: Vec<PhysFrame>,
}

struct IoSurfaceRootInner {
    next_id: AtomicU32,
    surfaces: IrqSpinLock<BTreeMap<u32, Arc<IoSurfaceEntry>>>,
    bound_gpu: IrqSpinLock<Option<Arc<VirtioGpuController>>>,
    active_mode: IrqSpinLock<(u32, u32)>,
    mode_switches: AtomicU64,
    mode_surface_pair: IrqSpinLock<Option<(u32, u32)>>,
}

/// VirtIO-GPU scanout & zero-copy `IOSurface` buffer manager.
#[derive(Clone)]
pub struct IoSurfaceRootService {
    inner: Arc<IoSurfaceRootInner>,
}

impl Default for IoSurfaceRootService {
    fn default() -> Self {
        Self::new()
    }
}

impl IoSurfaceRootService {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(IoSurfaceRootInner {
                next_id: AtomicU32::new(1),
                surfaces: IrqSpinLock::new(BTreeMap::new()),
                bound_gpu: IrqSpinLock::new(None),
                active_mode: IrqSpinLock::new((1280, 800)),
                mode_switches: AtomicU64::new(0),
                mode_surface_pair: IrqSpinLock::new(None),
            }),
        }
    }

    pub fn bind_virtio_gpu(&self, gpu: Arc<VirtioGpuController>) {
        *self.inner.bound_gpu.lock() = Some(gpu);
    }

    pub fn surface_phys_frames(&self, surface_id: u32) -> Option<(Vec<u64>, usize)> {
        self.inner
            .surfaces
            .lock()
            .get(&surface_id)
            .map(|ent| (ent.phys_addrs.clone(), ent.alloc_bytes))
    }

    /// Returns `(phys_addrs, width, height, stride_bytes, has_live_frames)` for `surface_id`.
    pub fn surface_backing_info(
        &self,
        surface_id: u32,
    ) -> Option<(Vec<u64>, u32, u32, u32, bool)> {
        self.inner.surfaces.lock().get(&surface_id).map(|ent| {
            (
                ent.phys_addrs.clone(),
                ent.width,
                ent.height,
                ent.stride,
                ent.has_live_frames,
            )
        })
    }

    pub fn fill_surface_solid_bgra(&self, surface_id: u32, bgra_pixel: u32) -> Result<(), KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        if !ent.has_live_frames {
            return Ok(());
        }
        let px64 = ((bgra_pixel as u64) << 32) | (bgra_pixel as u64);
        for &pa in &ent.phys_addrs {
            let io = IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure)?;
            for off in (0..PAGE_SIZE).step_by(8) {
                io.write_u64(off, px64).map_err(|_| KernReturn::Failure)?;
            }
        }
        Ok(())
    }

    /// Paints a clipped BGRA damage rectangle `(rx, ry, rw, rh)` into `surface_id`.
    pub fn fill_surface_rect_bgra(
        &self,
        surface_id: u32,
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
        bgra_pixel: u32,
    ) -> Result<(), KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        if rx >= ent.width || ry >= ent.height || rw == 0 || rh == 0 {
            return Err(KernReturn::IoBadArgument);
        }
        if !ent.has_live_frames {
            return Ok(());
        }
        let x_end = rx.saturating_add(rw).min(ent.width);
        let y_end = ry.saturating_add(rh).min(ent.height);
        let mut cached_page: Option<(usize, IoMem)> = None;
        for y in ry..y_end {
            for x in rx..x_end {
                let byte_off = (y as usize) * (ent.stride as usize) + (x as usize) * 4;
                let page_idx = byte_off / PAGE_SIZE;
                let in_page = byte_off % PAGE_SIZE;
                if cached_page.as_ref().map(|(idx, _)| *idx) != Some(page_idx) {
                    if let Some(&pa) = ent.phys_addrs.get(page_idx) {
                        let io = IoMem::from_phys_range(pa, PAGE_SIZE)
                            .map_err(|_| KernReturn::Failure)?;
                        cached_page = Some((page_idx, io));
                    } else {
                        cached_page = None;
                    }
                }
                if let Some((_, ref io)) = cached_page {
                    io.write_u32(in_page, bgra_pixel)
                        .map_err(|_| KernReturn::Failure)?;
                }
            }
        }
        Ok(())
    }

    pub fn present_surface_to_scanout(&self, surface_id: u32) -> Result<u64, KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_zero_copy(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
        )
    }

    /// Double-buffered damage-rect present: transfers only `(rx, ry, rw, rh)` to the host 2D resource,
    /// performs an atomic `SET_SCANOUT` page-flip if switching front/back `IOSurface`, and flushes
    /// only the damaged rectangle! Returns `(damage_rect_flushes, page_flips)`.
    pub fn present_surface_damage_rect(
        &self,
        surface_id: u32,
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
    ) -> Result<(u64, u64), KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_damage_rect(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
            rx,
            ry,
            rw,
            rh,
        )
    }

    /// Presents one or more disjoint damage rectangles for `surface_id` under a single GPU lock.
    pub fn present_surface_damage_rects(
        &self,
        surface_id: u32,
        rects: &[(u32, u32, u32, u32)],
    ) -> Result<(u64, u64), KernReturn> {
        let ent = self
            .inner
            .surfaces
            .lock()
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.present_iosurface_damage_rects(
            surface_id,
            ent.width,
            ent.height,
            ent.stride,
            &ent.phys_addrs,
            rects,
        )
    }

    /// Uploads the 64x64 BGRA hardware arrow cursor resource and activates it on `cursorq` (`queue #1`).
    pub fn install_hardware_cursor(
        &self,
        x: u32,
        y: u32,
        hot_x: u32,
        hot_y: u32,
    ) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.install_default_cursor(x, y, hot_x, hot_y)
    }

    /// Uploads a real `width x height` `B8G8R8A8` cursor bitmap to the VirtIO-GPU `64x64` hardware
    /// cursor resource and activates it on `cursorq` (`queue #1`).
    #[allow(clippy::too_many_arguments)]
    pub fn install_hardware_cursor_bgra(
        &self,
        width: u32,
        height: u32,
        bgra_pixels: &[u8],
        x: u32,
        y: u32,
        hot_x: u32,
        hot_y: u32,
    ) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.install_cursor_bgra(width, height, bgra_pixels, x, y, hot_x, hot_y)
    }

    /// Hides the active VirtIO-GPU hardware cursor on `cursorq` (`resource_id = 0`).
    pub fn hide_hardware_cursor(&self) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.hide_cursor()
    }

    /// Moves the active 64x64 hardware cursor via `VIRTIO_GPU_CMD_MOVE_CURSOR` on `cursorq` (`queue #1`).
    pub fn move_hardware_cursor(&self, x: u32, y: u32) -> Result<u64, KernReturn> {
        let gpu = self
            .inner
            .bound_gpu
            .lock()
            .clone()
            .ok_or(KernReturn::NotSupported)?;
        gpu.move_cursor(x, y)
    }

    pub fn active_display_mode(&self) -> (u32, u32) {
        let gpu_opt = self.inner.bound_gpu.lock().clone();
        if let Some(gpu) = gpu_opt {
            let t = gpu.telemetry();
            return (t.display_width, t.display_height);
        }
        *self.inner.active_mode.lock()
    }

    /// Commits a display mode change directly onto an already-allocated primary scanout surface
    /// without creating extra scratch surfaces or overwriting the scanout with test patterns.
    pub fn commit_primary_scanout_mode(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), KernReturn> {
        let (_, parsed) = self.edid_info();
        if !parsed.supports_mode(width, height) {
            return Err(KernReturn::IoBadArgument);
        }
        let gpu_opt = self.inner.bound_gpu.lock().clone();
        if let Some(gpu) = gpu_opt {
            let _ = self.present_surface_to_scanout(surface_id)?;
            let switches = gpu.commit_display_mode(width, height)?;
            *self.inner.active_mode.lock() = (width, height);
            self.inner.mode_switches.store(switches, Ordering::Release);
            return Ok(());
        }
        *self.inner.active_mode.lock() = (width, height);
        self.inner.mode_switches.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    pub fn edid_info(&self) -> (Vec<u8>, edid::ParsedVesaEdid) {
        let gpu_opt = self.inner.bound_gpu.lock().clone();
        if let Some(gpu) = gpu_opt {
            return (gpu.edid_blob(), gpu.parsed_edid());
        }
        let raw = edid::synthesize_vesa_edid_128(1280, 800).to_vec();
        let parsed = edid::parse_vesa_edid(&raw).unwrap();
        (raw, parsed)
    }

    /// Dynamically reallocates a double-buffered `(front, back)` `IOSurface` scanout pair at
    /// `(width, height)`, commits the new VirtIO-GPU 2D scanout & page-flip, clamps the hardware
    /// cursor, and safely unrefs/frees any superseded mode's scanout surfaces!
    pub fn switch_display_mode(
        &self,
        width: u32,
        height: u32,
    ) -> Result<(u32, u32, u64, u64), KernReturn> {
        let (_, parsed) = self.edid_info();
        if !parsed.supports_mode(width, height) {
            return Err(KernReturn::IoBadArgument);
        }
        let gpu_opt = self.inner.bound_gpu.lock().clone();
        if let Some(gpu) = gpu_opt {
            let (front_id, _, _, _) =
                self.create_surface(width, height, 4, IOSURFACE_PIXEL_FORMAT_BGRA)?;
            let (back_id, _, _, _) =
                self.create_surface(width, height, 4, IOSURFACE_PIXEL_FORMAT_BGRA)?;
            let dmg_w = width.min(64);
            let dmg_h = height.min(64);
            let _ = self.fill_surface_rect_bgra(front_id, 0, 0, dmg_w, dmg_h, 0xFF10_2848);
            let _ = self.present_surface_damage_rect(front_id, 0, 0, dmg_w, dmg_h)?;
            let _ = self.fill_surface_rect_bgra(back_id, 0, 0, dmg_w, dmg_h, 0xFF18_345C);
            let _ = self.present_surface_damage_rect(back_id, 0, 0, dmg_w, dmg_h)?;
            let switches = gpu.commit_display_mode(width, height)?;
            let prev_pair = self.inner.mode_surface_pair.lock().replace((front_id, back_id));
            if let Some((old_f, old_b)) = prev_pair {
                gpu.unref_resource(old_f);
                gpu.unref_resource(old_b);
                let mut sg = self.inner.surfaces.lock();
                sg.remove(&old_f);
                sg.remove(&old_b);
            }
            *self.inner.active_mode.lock() = (width, height);
            self.inner.mode_switches.store(switches, Ordering::Release);
            let flips = gpu.telemetry().page_flips;
            return Ok((width, height, switches, flips));
        }
        *self.inner.active_mode.lock() = (width, height);
        let sw = self.inner.mode_switches.fetch_add(1, Ordering::AcqRel) + 1;
        Ok((width, height, sw, sw))
    }

    pub fn create_surface(
        &self,
        width: u32,
        height: u32,
        bytes_per_elem: u32,
        pixel_format: u32,
    ) -> Result<(u32, usize, u32, usize), KernReturn> {
        if width == 0
            || height == 0
            || width > IOSURFACE_MAX_DIMENSION
            || height > IOSURFACE_MAX_DIMENSION
            || !(1..=16).contains(&bytes_per_elem)
        {
            return Err(KernReturn::IoBadArgument);
        }
        let raw_row = width
            .checked_mul(bytes_per_elem)
            .ok_or(KernReturn::IoBadArgument)?;
        let stride = (raw_row + 63) & !63u32;
        let total_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or(KernReturn::IoBadArgument)?;
        let page_cnt = total_bytes.div_ceil(PAGE_SIZE).max(1);
        if page_cnt > 4096 || self.inner.surfaces.lock().len() >= IOSURFACE_MAX_SURFACES {
            return Err(KernReturn::ResourceShortage);
        }

        let mut owned_frames = Vec::new();
        let mut phys_addrs = Vec::with_capacity(page_cnt);
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut has_live = true;
        for idx in 0..page_cnt {
            if let Ok(frame) = alloc_frame() {
                phys_addrs.push(frame.phys_addr());
                owned_frames.push(frame);
            } else {
                has_live = false;
                phys_addrs.push(0x9000_0000u64 + ((id as u64) << 20) + ((idx * PAGE_SIZE) as u64));
            }
        }

        let alloc_bytes = page_cnt * PAGE_SIZE;
        let entry = Arc::new(IoSurfaceEntry {
            width,
            height,
            stride,
            pixel_format,
            alloc_bytes,
            seed: AtomicU32::new(1),
            phys_addrs,
            has_live_frames: has_live,
            _owned_frames: owned_frames,
        });
        self.inner.surfaces.lock().insert(id, entry);
        Ok((id, alloc_bytes, stride, page_cnt))
    }
}

static IOSURFACE_METHODS: [MethodSpec; 11] = [
    MethodSpec {
        selector: K_IOSURFACE_CREATE,
        scalar_in: CountSpec::Exact(4),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(4),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_RELEASE,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_LOCK,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_UNLOCK,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_LOOKUP,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(5),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_PRESENT_SCANOUT,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_PRESENT_DAMAGE_RECT,
        scalar_in: CountSpec::Exact(5),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(2),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_UPDATE_CURSOR,
        scalar_in: CountSpec::Exact(4),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_MOVE_CURSOR,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_GET_EDID,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(5),
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: K_IOSURFACE_SET_DISPLAY_MODE,
        scalar_in: CountSpec::Exact(2),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(4),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct IoSurfaceRootUserClient {
    svc: IoSurfaceRootService,
}

impl UserClient for IoSurfaceRootUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOSurfaceRootUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &IOSURFACE_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOSURFACE_CREATE => {
                let (id, alloc_b, stride, pages) = self.svc.create_surface(
                    args.scalars_in[0] as u32,
                    args.scalars_in[1] as u32,
                    args.scalars_in[2] as u32,
                    args.scalars_in[3] as u32,
                )?;
                args.scalars_out.push(id as u64);
                args.scalars_out.push(alloc_b as u64);
                args.scalars_out.push(stride as u64);
                args.scalars_out.push(pages as u64);
                Ok(())
            }
            K_IOSURFACE_RELEASE => {
                let id = args.scalars_in[0] as u32;
                let existed = self.svc.inner.surfaces.lock().remove(&id).is_some();
                args.scalars_out.push(u64::from(existed));
                Ok(())
            }
            K_IOSURFACE_LOCK => {
                let id = args.scalars_in[0] as u32;
                let g = self.svc.inner.surfaces.lock();
                let ent = g.get(&id).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(ent.seed.load(Ordering::Acquire) as u64);
                Ok(())
            }
            K_IOSURFACE_UNLOCK => {
                let id = args.scalars_in[0] as u32;
                let g = self.svc.inner.surfaces.lock();
                let ent = g.get(&id).ok_or(KernReturn::IoNotFound)?;
                let next_seed = ent.seed.fetch_add(1, Ordering::AcqRel) + 1;
                args.scalars_out.push(next_seed as u64);
                Ok(())
            }
            K_IOSURFACE_LOOKUP => {
                let id = args.scalars_in[0] as u32;
                let g = self.svc.inner.surfaces.lock();
                let ent = g.get(&id).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(ent.width as u64);
                args.scalars_out.push(ent.height as u64);
                args.scalars_out.push(ent.stride as u64);
                args.scalars_out.push(ent.alloc_bytes as u64);
                args.scalars_out.push(ent.pixel_format as u64);
                Ok(())
            }
            K_IOSURFACE_PRESENT_SCANOUT => {
                let id = args.scalars_in[0] as u32;
                let flushes = self.svc.present_surface_to_scanout(id)?;
                args.scalars_out.push(flushes);
                Ok(())
            }
            K_IOSURFACE_PRESENT_DAMAGE_RECT => {
                let (dmg_flushes, flips) = self.svc.present_surface_damage_rect(
                    args.scalars_in[0] as u32,
                    args.scalars_in[1] as u32,
                    args.scalars_in[2] as u32,
                    args.scalars_in[3] as u32,
                    args.scalars_in[4] as u32,
                )?;
                args.scalars_out.push(dmg_flushes);
                args.scalars_out.push(flips);
                Ok(())
            }
            K_IOSURFACE_UPDATE_CURSOR => {
                let cmds = self.svc.install_hardware_cursor(
                    args.scalars_in[0] as u32,
                    args.scalars_in[1] as u32,
                    args.scalars_in[2] as u32,
                    args.scalars_in[3] as u32,
                )?;
                args.scalars_out.push(cmds);
                Ok(())
            }
            K_IOSURFACE_MOVE_CURSOR => {
                let cmds = self
                    .svc
                    .move_hardware_cursor(args.scalars_in[0] as u32, args.scalars_in[1] as u32)?;
                args.scalars_out.push(cmds);
                Ok(())
            }
            K_IOSURFACE_GET_EDID => {
                let (raw, parsed) = self.svc.edid_info();
                let mfg_u32 = ((parsed.manufacturer[0] as u32) << 16)
                    | ((parsed.manufacturer[1] as u32) << 8)
                    | (parsed.manufacturer[2] as u32);
                let ver_rev = ((parsed.version as u32) << 8) | (parsed.revision as u32);
                args.scalars_out.push(raw.len() as u64);
                args.scalars_out.push(mfg_u32 as u64);
                args.scalars_out.push(parsed.preferred_width as u64);
                args.scalars_out.push(parsed.preferred_height as u64);
                args.scalars_out.push(ver_rev as u64);
                args.struct_out.extend_from_slice(&raw);
                Ok(())
            }
            K_IOSURFACE_SET_DISPLAY_MODE => {
                let (w, h, sw, flips) = self
                    .svc
                    .switch_display_mode(args.scalars_in[0] as u32, args.scalars_in[1] as u32)?;
                args.scalars_out.push(w as u64);
                args.scalars_out.push(h as u64);
                args.scalars_out.push(sw);
                args.scalars_out.push(flips);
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
        let g = self.svc.inner.surfaces.lock();
        let ent = g.get(&memory_type).ok_or(KernReturn::IoNotFound)?;
        Ok(SharedMemGrant {
            phys_frames: ent.phys_addrs.clone(),
            writable: true,
        })
    }
}

impl ServiceInstance for IoSurfaceRootService {
    fn class_name(&self) -> &'static str {
        "IOSurfaceRoot"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert(
            "IOUserClientClass",
            OsValue::string("IOSurfaceRootUserClient"),
        );
        out.insert("IOSurfaceVersion", OsValue::u32(372));
        out.insert(
            "AllocatedSurfaces",
            OsValue::u64(self.inner.surfaces.lock().len() as u64),
        );
        let gpu_opt = self.inner.bound_gpu.lock().clone();
        if let Some(gpu) = gpu_opt {
            let tel = gpu.telemetry();
            out.insert("VirtioGpuScanoutBound", OsValue::Bool(true));
            out.insert("DoubleBuffered", OsValue::Bool(tel.double_buffered));
            out.insert("VirtioGpuFlushes", OsValue::u64(tel.scanout_flushes));
            out.insert("VirtioGpuDamageFlushes", OsValue::u64(tel.damage_rect_flushes));
            out.insert("VirtioGpuPageFlips", OsValue::u64(tel.page_flips));
            out.insert("VirtioGpuControlqCmds", OsValue::u64(tel.controlq_commands));
            out.insert("VirtioGpuCursorqCmds", OsValue::u64(tel.cursorq_commands));
            out.insert("CursorX", OsValue::u64(tel.cursor_x as u64));
            out.insert("CursorY", OsValue::u64(tel.cursor_y as u64));
        }
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(IoSurfaceRootUserClient { svc: self.clone() }))
    }
}

/// Registers `IOSurfaceRoot` into `IoRegistry` and returns `(entry, service)` so `VirtioGpuController` can bind!
pub fn register_iosurface_root_with_service(
    registry: &Arc<IoRegistry>,
) -> (Arc<RegistryEntry>, IoSurfaceRootService) {
    let svc = IoSurfaceRootService::new();
    let node = RegistryEntry::with_service(
        "IOSurfaceRoot",
        "com.apple.iokit.IOSurface",
        Arc::new(svc.clone()),
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    (node, svc)
}

/// Registers `IOSurfaceRoot` into `IoRegistry` so `IOServiceGetMatchingService("IOSurfaceRoot")` succeeds!
pub fn register_iosurface_root(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    register_iosurface_root_with_service(registry).0
}
