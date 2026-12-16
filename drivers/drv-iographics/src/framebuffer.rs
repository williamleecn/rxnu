//! macOS 15.2 `IOFramebuffer` service, `FramebufferBackend` trait, `DisplayModeDesc`,
//! 60Hz VBL `OSNotificationHeader64` delivery, active framebuffer ticker registry,
//! and `publish_framebuffer_tree`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::{OsValue, PropMap};

use crate::consts::*;
use crate::display::{
    parse_edid_identity, synthesize_default_edid_128, AppleDisplayService, IoDisplayConnectService,
    IoDisplayWranglerService,
};
pub use crate::fb_user_client::{IoFramebufferSharedUserClient, IoFramebufferUserClient};
use crate::wire::{
    encode_os_notification_header64, wake_iographics_notification_port, IoColorEntry,
    IoDetailedTimingV2, IoDisplayModeInfo, IoFbDisplayModeDescription, IoGBounds,
    IoHardwareCursorDescriptor, IoPixelInformation, SharedPageBuffer, StdFbShmemLayout,
};

static NEXT_DEPENDENT_ID: AtomicU64 = AtomicU64::new(0x0000_0001_0000_0001);
static ACTIVE_FRAMEBUFFERS: IrqSpinLock<Vec<Weak<IoFramebufferService>>> =
    IrqSpinLock::new(Vec::new());

/// Registers `fb` in the global 60Hz VBL ticker list (pruning dropped weak references).
pub fn register_active_framebuffer(fb: &Arc<IoFramebufferService>) {
    let mut g = ACTIVE_FRAMEBUFFERS.lock();
    g.retain(|w| w.strong_count() > 0);
    let dep_id = fb.dependent_id();
    let already_present = g
        .iter()
        .filter_map(Weak::upgrade)
        .any(|existing| existing.dependent_id() == dep_id);
    if !already_present {
        g.push(Arc::downgrade(fb));
    }
}

/// Returns the number of currently live `IoFramebufferService` instances in the global VBL registry.
pub fn active_framebuffer_count() -> usize {
    let mut g = ACTIVE_FRAMEBUFFERS.lock();
    g.retain(|w| w.strong_count() > 0);
    g.len()
}

/// Pumps one 60Hz vertical-blanking interval across all active `IoFramebufferService` instances,
/// updating `StdFBShmem_t`, delivering `OSNotificationHeader64` (`msgh_id = 53`) VBL notifications,
/// and triggering backend scanout flushes (e.g. `VirtioFramebufferBackend` software VRAM flush).
pub fn tick_all_framebuffers_vblank(now_ns: u64) -> usize {
    let live: Vec<Arc<IoFramebufferService>> = {
        let mut g = ACTIVE_FRAMEBUFFERS.lock();
        let mut upgraded = Vec::with_capacity(g.len());
        g.retain(|w| {
            if let Some(arc) = w.upgrade() {
                upgraded.push(arc);
                true
            } else {
                false
            }
        });
        upgraded
    };
    let ts = if now_ns == 0 { monotonic_ns() } else { now_ns };
    for fb in &live {
        fb.notify_vblank_at(ts);
    }
    live.len()
}

/// High-level display mode descriptor returned by a `FramebufferBackend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayModeDesc {
    pub mode_id: i32,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub bits_per_pixel: u32,
    pub bytes_per_row: u32,
    pub flags: u32,
    pub apple_timing_id: u32,
    pub image_width_mm: u16,
    pub image_height_mm: u16,
}

impl DisplayModeDesc {
    pub fn simple_32bpp(mode_id: i32, width: u32, height: u32, refresh_hz: u32) -> Self {
        Self {
            mode_id,
            width,
            height,
            refresh_hz,
            bits_per_pixel: 32,
            bytes_per_row: width.saturating_mul(4),
            flags: K_IO_DISPLAY_MODE_VALID_FLAG
                | K_IO_DISPLAY_MODE_SAFE_FLAG
                | K_IO_DISPLAY_MODE_DEFAULT_FLAG
                | K_IO_DISPLAY_MODE_ALWAYS_SHOW_FLAG,
            apple_timing_id: 0,
            image_width_mm: ((width * 26) / 100).clamp(100, 1200) as u16,
            image_height_mm: ((height * 26) / 100).clamp(80, 900) as u16,
        }
    }

    pub fn to_mode_info(&self) -> IoDisplayModeInfo {
        IoDisplayModeInfo {
            nominal_width: self.width,
            nominal_height: self.height,
            refresh_rate: self.refresh_hz << 16,
            max_depth_index: 0,
            flags: self.flags,
            image_width: self.image_width_mm,
            image_height: self.image_height_mm,
            reserved: [0; 3],
        }
    }

    pub fn to_pixel_info(&self) -> IoPixelInformation {
        let bpr = if self.bytes_per_row != 0 {
            self.bytes_per_row
        } else {
            self.width.saturating_mul((self.bits_per_pixel / 8).max(1))
        };
        let mut info = IoPixelInformation::direct_32bpp(self.width, self.height, bpr);
        info.bits_per_pixel = self.bits_per_pixel;
        info
    }

    pub fn to_detailed_timing_v2(&self) -> IoDetailedTimingV2 {
        let h_blank = 160u32;
        let v_blank = 45u32;
        let hz = self.refresh_hz.max(1) as u64;
        let pclk =
            (self.width as u64 + h_blank as u64) * (self.height as u64 + v_blank as u64) * hz;
        IoDetailedTimingV2 {
            pixel_clock: pclk,
            min_pixel_clock: pclk,
            max_pixel_clock: pclk,
            horizontal_active: self.width,
            horizontal_blanking: h_blank,
            horizontal_sync_offset: 48,
            horizontal_sync_pulse_width: 32,
            vertical_active: self.height,
            vertical_blanking: v_blank,
            vertical_sync_offset: 3,
            vertical_sync_pulse_width: 6,
            num_links: 1,
            ..IoDetailedTimingV2::default()
        }
    }

    pub fn to_mode_description(&self) -> IoFbDisplayModeDescription {
        IoFbDisplayModeDescription {
            info: self.to_mode_info(),
            apple_timing_id: self.apple_timing_id,
            timing_flags: K_IO_TIMING_FLAG_VALID,
            detailed: self.to_detailed_timing_v2(),
        }
    }
}

/// Hardware abstraction trait implemented by concrete framebuffer drivers.
pub trait FramebufferBackend: Send + Sync + 'static {
    fn driver_class_name(&self) -> &'static str;
    fn display_modes(&self) -> Vec<DisplayModeDesc>;
    fn current_mode(&self) -> (i32, i32);
    fn set_display_mode(&self, mode_id: i32, depth: i32) -> Result<DisplayModeDesc, KernReturn>;
    fn vram_phys_frames(&self) -> Vec<u64>;
    fn vram_size_bytes(&self) -> u64;

    fn vram_aperture_offset(&self, _mode_id: i32) -> u64 {
        0
    }
    fn edid_bytes(&self) -> Option<Vec<u8>> {
        None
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
        _width: u32,
        _height: u32,
        _hot_x: i16,
        _hot_y: i16,
        _rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn set_cursor_state(
        &self,
        _x: i32,
        _y: i32,
        _visible: bool,
        _frame: u32,
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn set_gamma_table(
        &self,
        _channels: u32,
        _count: u32,
        _width: u32,
        _data: &[u8],
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn set_clut(
        &self,
        _start_index: u32,
        _options: u32,
        _entries: &[IoColorEntry],
    ) -> Result<(), KernReturn> {
        Ok(())
    }
    fn present_damage(&self, _x: u32, _y: u32, _w: u32, _h: u32) -> Result<(), KernReturn> {
        Ok(())
    }
    fn on_vblank_tick(&self) {}
    fn get_attribute(&self, _attr: u32) -> Option<u64> {
        None
    }
    fn set_attribute(&self, _attr: u32, _value: u64) -> Result<bool, KernReturn> {
        Ok(false)
    }
    fn extra_properties(&self, _out: &mut PropMap) {}
    fn display_connect_flags(&self) -> u32 {
        K_IO_DISPLAY_CONNECT_DEFAULT_FLAGS
    }
    /// Unaccelerated UEFI GOP (`AppleGOPFramebuffer`) returns `""` so `IOAccelTypes` / `IOAccelIndex`
    /// are omitted, routing `SkyLight` directly onto its software `kIOFBVRAMMemory` compositor.
    fn accel_types(&self) -> &'static str {
        if self.driver_class_name() == "AppleGOPFramebuffer" {
            ""
        } else {
            "IOAccel"
        }
    }
    fn has_hardware_accelerator(&self) -> bool {
        !self.accel_types().is_empty()
    }
}

pub(crate) struct FbState {
    pub(crate) shmem: Option<SharedPageBuffer>,
    pub(crate) cursor_version: i32,
    pub(crate) cursor_frames_count: usize,
    pub(crate) cursor_max_w: u32,
    pub(crate) cursor_max_h: u32,
    pub(crate) cursor_x: i32,
    pub(crate) cursor_y: i32,
    pub(crate) cursor_visible: bool,
    pub(crate) active_cursor_frame: u32,
    pub(crate) loaded_backend_frame: Option<u32>,
    pub(crate) cursor_image_synced_mask: u32,
    pub(crate) cursor_frame_hashes: [u64; K_IOFB_MAX_CURSOR_FRAMES],
    pub(crate) explicit_new_cursor_called: bool,
    pub(crate) startup_mode: (i32, i32),
    pub(crate) gamma_table: Vec<u8>,
    pub(crate) gamma_params: (u32, u32, u32),
    pub(crate) hibernate_gamma_table: Vec<u8>,
    pub(crate) hibernate_gamma_params: (u32, u32, u32),
    pub(crate) clut: Vec<IoColorEntry>,
    pub(crate) bounds: IoGBounds,
    pub(crate) secondary_bounds: Option<IoGBounds>,
    pub(crate) attributes: BTreeMap<u32, u64>,
    pub(crate) notify_ports: Vec<(u32, Arc<IpcPort>, u64)>,
    pub(crate) ack_notify_mask: u64,
    pub(crate) linked_clients: Vec<String>,
    pub(crate) last_vbl_ns: u64,
    pub(crate) vbl_count: u32,
    pub(crate) transform: u32,
    pub(crate) config_props: BTreeMap<String, OsValue>,
}

impl FbState {
    fn new(backend: &dyn FramebufferBackend) -> Self {
        let cur = backend.current_mode();
        let modes = backend.display_modes();
        let active_mode = modes
            .iter()
            .find(|m| m.mode_id == cur.0)
            .or_else(|| modes.first())
            .copied()
            .unwrap_or_else(|| DisplayModeDesc::simple_32bpp(1, 1280, 800, 60));
        let (max_w, max_h) = backend.max_cursor_size();
        let hw_cursor = backend.supports_hw_cursor();

        let mut attributes = BTreeMap::new();
        for &(k, v) in &[
            (K_IO_ATTR_CRSR, u64::from(hw_cursor)),
            (K_IO_ATTR_WSRV, 1),
            (K_IO_ATTR_MIRR, 0),
            (K_IO_ATTR_WSCH, 0),
            (K_IO_ATTR_WSED, 0),
            (K_IO_ATTR_WSUP, 0),
            (K_IO_ATTR_GSLR, K_IO_GAMMA_SLOPE_UNITY_Q16),
            (K_IO_ATTR_GSLG, K_IO_GAMMA_SLOPE_UNITY_Q16),
            (K_IO_ATTR_GSLB, K_IO_GAMMA_SLOPE_UNITY_Q16),
            (K_IO_ATTR_SOFT, u64::from(!hw_cursor)),
            (K_IO_ATTR_DSTT, 1),
            (K_IO_ATTR_VRR, 0),
            (K_IO_ATTR_FLGS, 0),
            (K_IO_ATTR_DPLY, 1),
            (K_IO_ATTR_PWRD, 1),
            (K_IO_ATTR_PWRS, 1),
            (K_IO_ATTR_CLMS, 0),
            (K_IO_ATTR_VBLM, 1),
            (K_IO_ATTR_CMOD, 0),
            (K_IO_ATTR_HDCP, 0),
        ] {
            attributes.insert(k, v);
        }

        let clut = (0..K_IOFB_CLUT_ENTRIES)
            .map(|i| {
                let c = ((i as u16) << 8) | (i as u16);
                IoColorEntry {
                    index: i as u16,
                    red: c,
                    green: c,
                    blue: c,
                }
            })
            .collect();

        Self {
            shmem: None,
            cursor_version: K_IOFB_CURSOR_VERSION_2 as i32,
            cursor_frames_count: K_IOFB_DEFAULT_CURSOR_FRAMES,
            cursor_max_w: max_w.max(16),
            cursor_max_h: max_h.max(16),
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: true,
            active_cursor_frame: 0,
            loaded_backend_frame: None,
            cursor_image_synced_mask: 0,
            cursor_frame_hashes: [0; K_IOFB_MAX_CURSOR_FRAMES],
            explicit_new_cursor_called: false,
            startup_mode: cur,
            gamma_table: Vec::new(),
            gamma_params: (
                K_IOFB_GAMMA_CHANNELS,
                K_IOFB_DEFAULT_GAMMA_COUNT,
                K_IOFB_DEFAULT_GAMMA_WIDTH,
            ),
            hibernate_gamma_table: Vec::new(),
            hibernate_gamma_params: (
                K_IOFB_GAMMA_CHANNELS,
                K_IOFB_DEFAULT_GAMMA_COUNT,
                K_IOFB_DEFAULT_GAMMA_WIDTH,
            ),
            clut,
            bounds: IoGBounds {
                minx: 0,
                maxx: active_mode.width as i16,
                miny: 0,
                maxy: active_mode.height as i16,
            },
            secondary_bounds: None,
            attributes,
            notify_ports: Vec::new(),
            ack_notify_mask: 0,
            linked_clients: Vec::new(),
            last_vbl_ns: 0,
            vbl_count: 0,
            transform: 0,
            config_props: BTreeMap::new(),
        }
    }

    pub(crate) fn required_shmem_bytes(&self) -> usize {
        let frame_bytes = (self.cursor_max_w as usize)
            .saturating_mul(self.cursor_max_h as usize)
            .saturating_mul(4);
        STD_FB_SHMEM_CURSOR_OFFSET
            .saturating_add(self.cursor_frames_count.saturating_mul(frame_bytes))
            .max(STD_FB_SHMEM_SIZE)
    }

    pub(crate) fn ensure_shmem(&mut self, hw_cursor_capable: bool) -> &mut SharedPageBuffer {
        let total = self.required_shmem_bytes();
        let pages = total.div_ceil(PAGE_SIZE);
        if let Some(ref mut buf) = self.shmem {
            buf.ensure_pages(pages);
        } else {
            let mut buf = SharedPageBuffer::new(pages);
            StdFbShmemLayout::init(
                &mut buf,
                self.cursor_version,
                total as i32,
                self.bounds,
                hw_cursor_capable,
                self.cursor_max_w as u16,
                self.cursor_max_h as u16,
            );
            self.shmem = Some(buf);
        }
        self.shmem.as_mut().unwrap()
    }

    pub(crate) fn apply_properties(&mut self, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        for (k, v) in entries {
            if k == "IOFBTransform" {
                if let Some(t) = v.as_u64() {
                    self.transform = t as u32;
                }
            }
            self.config_props.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    pub(crate) fn register_notify_port(&mut self, notify_type: u32, port: Arc<IpcPort>, refcon: u64) {
        self.notify_ports.retain(|(_, p, _)| p.is_active());
        if port.is_active() {
            self.notify_ports.push((notify_type, port, refcon));
        }
    }
}

pub(crate) struct FbCore {
    pub(crate) backend: Arc<dyn FramebufferBackend>,
    pub(crate) fb_index: u32,
    pub(crate) dependent_id: u64,
    pub(crate) registry: Weak<IoRegistry>,
    pub(crate) self_entry: IrqSpinLock<Weak<RegistryEntry>>,
    pub(crate) server_open: AtomicBool,
    pub(crate) open_clients: AtomicU32,
    pub(crate) ws_started: AtomicBool,
    pub(crate) window_server_published: AtomicBool,
    pub(crate) state: IrqSpinLock<FbState>,
}

impl FbCore {
    pub(crate) fn find_mode(&self, mode_id: i32) -> Option<DisplayModeDesc> {
        let clean = ((mode_id as u32) & !K_IOFB_DISPLAY_MODE_ALIAS_MASK) as i32;
        let modes = self.backend.display_modes();
        if clean == 0 {
            let cur = self.backend.current_mode().0;
            modes
                .iter()
                .find(|m| m.mode_id == cur)
                .or_else(|| modes.first())
                .copied()
        } else {
            modes.into_iter().find(|m| m.mode_id == clean)
        }
    }

    pub(crate) fn publish_window_server_once(&self) {
        if !self.window_server_published.swap(true, Ordering::AcqRel) {
            if let Some(reg) = self.registry.upgrade() {
                reg.publish_resource("WindowServer");
            }
        }
    }

    pub(crate) fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.self_entry.lock().upgrade()
    }
}

/// Core macOS 15.2 `IOFramebuffer` service wrapping a concrete `FramebufferBackend`.
pub struct IoFramebufferService {
    core: Arc<FbCore>,
}

impl IoFramebufferService {
    pub fn new(
        backend: Arc<dyn FramebufferBackend>,
        fb_index: u32,
        registry: &Arc<IoRegistry>,
    ) -> Arc<Self> {
        let st = FbState::new(backend.as_ref());
        let svc = Arc::new(Self {
            core: Arc::new(FbCore {
                backend,
                fb_index,
                dependent_id: NEXT_DEPENDENT_ID.fetch_add(1, Ordering::Relaxed),
                registry: Arc::downgrade(registry),
                self_entry: IrqSpinLock::new(Weak::new()),
                server_open: AtomicBool::new(false),
                open_clients: AtomicU32::new(0),
                ws_started: AtomicBool::new(false),
                window_server_published: AtomicBool::new(false),
                state: IrqSpinLock::new(st),
            }),
        });
        register_active_framebuffer(&svc);
        svc
    }

    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) {
        *self.core.self_entry.lock() = Arc::downgrade(entry);
    }

    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    #[inline]
    pub fn backend(&self) -> &Arc<dyn FramebufferBackend> {
        &self.core.backend
    }

    #[inline]
    pub fn fb_index(&self) -> u32 {
        self.core.fb_index
    }

    #[inline]
    pub fn dependent_id(&self) -> u64 {
        self.core.dependent_id
    }

    #[inline]
    pub fn is_server_open(&self) -> bool {
        self.core.server_open.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_ws_started(&self) -> bool {
        self.core.ws_started.load(Ordering::Acquire)
    }

    #[inline]
    pub fn open_clients(&self) -> u32 {
        self.core.open_clients.load(Ordering::Acquire)
    }

    #[inline]
    pub fn notify_port_count(&self) -> usize {
        self.core.state.lock().notify_ports.len()
    }

    pub fn vbl_count(&self) -> u32 {
        self.core.state.lock().vbl_count
    }

    pub fn snapshot_shmem_bytes(&self) -> Option<Vec<u8>> {
        self.core
            .state
            .lock()
            .shmem
            .as_ref()
            .map(SharedPageBuffer::snapshot_vec)
    }

    pub fn write_shmem_cursor_frame(
        &self,
        frame_idx: usize,
        w: u16,
        h: u16,
        hot_x: i16,
        hot_y: i16,
        rgba_pixels: &[u8],
    ) -> Result<(), KernReturn> {
        let mut st = self.core.state.lock();
        if frame_idx >= st.cursor_frames_count {
            return Err(KernReturn::IoBadArgument);
        }
        if frame_idx < K_IOFB_MAX_CURSOR_FRAMES {
            st.cursor_frame_hashes[frame_idx] = 0;
        }
        let stride = (st.cursor_max_w as usize)
            .saturating_mul(st.cursor_max_h as usize)
            .saturating_mul(4);
        let hw = self.core.backend.supports_hw_cursor();
        let buf = st.ensure_shmem(hw);
        if frame_idx < STD_FB_SHMEM_CURSOR_META_SLOTS {
            StdFbShmemLayout::set_cursor_size(buf, frame_idx, w, h);
            StdFbShmemLayout::set_hot_spot(buf, frame_idx, hot_x, hot_y);
        }
        let off = StdFbShmemLayout::cursor_frame_offset(frame_idx, stride);
        buf.write_bytes(off, rgba_pixels);
        Ok(())
    }

    pub fn linked_clients(&self) -> Vec<String> {
        self.core.state.lock().linked_clients.clone()
    }

    pub fn bounds(&self) -> IoGBounds {
        self.core.state.lock().bounds
    }

    pub fn secondary_bounds(&self) -> Option<IoGBounds> {
        self.core.state.lock().secondary_bounds
    }

    pub fn startup_mode(&self) -> (i32, i32) {
        self.core.state.lock().startup_mode
    }

    pub fn ack_notify_mask(&self) -> u64 {
        self.core.state.lock().ack_notify_mask
    }

    pub fn hibernate_gamma_len(&self) -> usize {
        self.core.state.lock().hibernate_gamma_table.len()
    }

    /// Updates `StdFBShmem_t` (`vblTime`, `vblDelta`, `vblCount`), triggers backend scanout flush,
    /// and enqueues a standard 64-bit `OSNotificationHeader64` (`msgh_id = 53`) Mach message onto
    /// every registered notification port.
    pub fn notify_vblank(&self) {
        self.notify_vblank_at(monotonic_ns());
    }

    pub fn notify_vblank_at(&self, now_ns: u64) {
        let (ports, vbl_time, vbl_delta, vbl_count) = {
            let mut st = self.core.state.lock();
            let (vbl_time, vbl_delta) = if now_ns > st.last_vbl_ns {
                let d = if st.last_vbl_ns == 0 {
                    K_IO_DEFAULT_VBL_PERIOD_NS
                } else {
                    now_ns - st.last_vbl_ns
                };
                (now_ns, d)
            } else {
                let d = K_IO_DEFAULT_VBL_PERIOD_NS;
                (st.last_vbl_ns.saturating_add(d), d)
            };
            st.last_vbl_ns = vbl_time;
            st.vbl_count = st.vbl_count.wrapping_add(1);
            let cnt = st.vbl_count;
            if let Some(ref mut buf) = st.shmem {
                StdFbShmemLayout::set_vbl(buf, vbl_time, vbl_delta, cnt);
            }
            st.notify_ports.retain(|(_, p, _)| p.is_active());
            let cloned = if st.notify_ports.is_empty() {
                Vec::new()
            } else {
                st.notify_ports
                    .iter()
                    .map(|(nt, p, rc)| (*nt, Arc::clone(p), *rc))
                    .collect()
            };
            (cloned, vbl_time, vbl_delta, cnt)
        };

        self.core.backend.on_vblank_tick();
        if ports.is_empty() {
            return;
        }

        let mut content = [0u8; OS_NOTIFICATION_VBL_CONTENT_SIZE];
        content[0..8].copy_from_slice(&vbl_time.to_le_bytes());
        content[8..16].copy_from_slice(&vbl_delta.to_le_bytes());
        content[16..20].copy_from_slice(&vbl_count.to_le_bytes());

        for (notify_type, port, refcon) in ports {
            if notify_type == 0 && refcon == 0 {
                continue;
            }
            if port.pending_messages() >= 2 {
                wake_iographics_notification_port(&port);
                continue;
            }
            let payload = if notify_type == 0 {
                let mut leg = Vec::with_capacity(32);
                leg.extend_from_slice(&refcon.to_le_bytes());
                leg.extend_from_slice(&(vbl_count as u64).to_le_bytes());
                leg.extend_from_slice(&vbl_time.to_le_bytes());
                leg.extend_from_slice(&vbl_delta.to_le_bytes());
                leg
            } else {
                encode_os_notification_header64(notify_type, refcon, &content)
            };
            if port
                .enqueue_message(MachMessage {
                    msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                    msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
                    remote_port: PortName::NULL,
                    local_port: PortName::NULL,
                    payload,
                })
                .is_ok()
            {
                wake_iographics_notification_port(&port);
            }
        }
    }
}

impl ServiceInstance for IoFramebufferService {
    fn class_name(&self) -> &'static str {
        self.core.backend.driver_class_name()
    }

    fn superclasses(&self) -> &'static [&'static str] {
        &["IOFramebuffer", "IOGraphicsDevice", "IOService"]
    }

    fn export_properties(&self, out: &mut PropMap) {
        let cur = self.core.backend.current_mode();
        let mode = self
            .core
            .find_mode(cur.0)
            .unwrap_or_else(|| DisplayModeDesc::simple_32bpp(1, 1280, 800, 60));
        let timing = mode.to_detailed_timing_v2();
        let (cw, ch) = self.core.backend.max_cursor_size();
        let cursor_desc = IoHardwareCursorDescriptor {
            width: cw,
            height: ch,
            ..IoHardwareCursorDescriptor::default()
        };
        let (transform, extra_cfg): (u32, Vec<(String, OsValue)>) = {
            let st = self.core.state.lock();
            (
                st.transform,
                st.config_props
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        };

        out.insert("IOFBDependentID", OsValue::u64(self.core.dependent_id));
        out.insert("IOFBDependentIndex", OsValue::u32(self.core.fb_index));
        out.insert("IOFramebufferOpenGLIndex", OsValue::u32(self.core.fb_index));
        out.insert(
            "IOFBMemorySize",
            OsValue::u64(self.core.backend.vram_size_bytes()),
        );
        out.insert("IOFBCursorInfo", OsValue::Array(vec![OsValue::Data(cursor_desc.encode().to_vec())]));
        out.insert("IOFBGammaWidth", OsValue::u32(K_IOFB_DEFAULT_GAMMA_WIDTH));
        out.insert("IOFBGammaCount", OsValue::u32(K_IOFB_DEFAULT_GAMMA_COUNT));
        out.insert("IOFBGammaHeaderSize", OsValue::u32(0));
        out.insert("IOFBTransform", OsValue::u32(transform));
        out.insert("IOFBNeedsRefresh", OsValue::Bool(false));
        out.insert("IOFBCurrentPixelClock", OsValue::u64(timing.pixel_clock));
        out.insert(
            "IOFBCurrentPixelCount",
            OsValue::u32(mode.width.saturating_mul(mode.height)),
        );
        out.insert(
            "IOPowerManagement",
            OsValue::Dict(vec![
                ("CurrentPowerState".to_string(), OsValue::u32(2)),
                ("MaxPowerState".to_string(), OsValue::u32(2)),
                ("DevicePowerState".to_string(), OsValue::u32(2)),
            ]),
        );
        if self.core.fb_index == 0 {
            out.insert("AAPL,boot-display", OsValue::Bool(true));
        }
        if self.core.backend.has_hardware_accelerator() {
            out.insert(
                "IOAccelTypes",
                OsValue::string(self.core.backend.accel_types()),
            );
            out.insert("IOAccelIndex", OsValue::u32(self.core.fb_index));
            out.insert("IOAccelRevision", OsValue::u32(K_IOACCEL_REVISION));
        }
        out.insert("IOName", OsValue::string("display"));
        for (k, v) in extra_cfg {
            out.insert(&k, v);
        }
        self.core.backend.extra_properties(out);
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.state.lock().apply_properties(props)
    }

    /// Permits UID `88` (`_windowserver`) and any caller UID on `connect_type = 0` (server),
    /// `connect_type = 1` (legacy shared), and `connect_type = 2 | 3` (`WindowServer` Darwin shared `StdFBShmem_t`).
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        match connect_type {
            K_IOFB_SERVER_CONNECT_TYPE => {
                if self
                    .core
                    .server_open
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    return Err(KernReturn::IoExclusiveAccess);
                }
                self.core.open_clients.fetch_add(1, Ordering::AcqRel);
                Ok(Arc::new(IoFramebufferUserClient {
                    core: Arc::clone(&self.core),
                    closed: AtomicBool::new(false),
                }))
            }
            K_IOFB_SHARED_CONNECT_TYPE => {
                if !self.core.server_open.load(Ordering::Acquire) {
                    return Err(KernReturn::IoNotOpen);
                }
                self.core.open_clients.fetch_add(1, Ordering::AcqRel);
                Ok(Arc::new(IoFramebufferSharedUserClient {
                    core: Arc::clone(&self.core),
                    darwin_v3_rw: false,
                    closed: AtomicBool::new(false),
                }))
            }
            K_IOFB_DIAGNOSE_CONNECT_TYPE | K_IOFB_SHARED_CONNECT_TYPE_V3 => {
                self.core.open_clients.fetch_add(1, Ordering::AcqRel);
                Ok(Arc::new(IoFramebufferSharedUserClient {
                    core: Arc::clone(&self.core),
                    darwin_v3_rw: true,
                    closed: AtomicBool::new(false),
                }))
            }
            _ => Err(KernReturn::IoBadArgument),
        }
    }
}

/// Handles returned by `publish_framebuffer_tree` for the full IOGraphics registry branch.
pub struct PublishedFramebufferTree {
    pub fb_service: Arc<IoFramebufferService>,
    pub fb_entry: Arc<RegistryEntry>,
    pub connect_entry: Arc<RegistryEntry>,
    pub display_service: Arc<AppleDisplayService>,
    pub display_entry: Arc<RegistryEntry>,
}

/// Publishes `IOFramebuffer` -> `IODisplayConnect ("display0")` -> `AppleDisplay` under `parent`,
/// and registers the framebuffer entry with `wrangler` if provided.
pub fn publish_framebuffer_tree(
    registry: &Arc<IoRegistry>,
    parent: &Arc<RegistryEntry>,
    backend: Arc<dyn FramebufferBackend>,
    fb_index: u32,
    wrangler: Option<&Arc<IoDisplayWranglerService>>,
) -> PublishedFramebufferTree {
    let cur = backend.current_mode();
    let modes = backend.display_modes();
    let active_mode = modes
        .iter()
        .find(|m| m.mode_id == cur.0)
        .or_else(|| modes.first())
        .copied()
        .unwrap_or_else(|| DisplayModeDesc::simple_32bpp(1, 1280, 800, 60));

    let driver_cls = backend.driver_class_name();
    let edid_bytes = backend.edid_bytes().unwrap_or_else(|| {
        synthesize_default_edid_128(
            active_mode.width,
            active_mode.height,
            active_mode.refresh_hz,
            "RXNU Display",
        )
        .to_vec()
    });
    let connect_flags = backend.display_connect_flags();
    let edid_id = parse_edid_identity(&edid_bytes);

    let fb_service = IoFramebufferService::new(backend, fb_index, registry);
    let fb_name = format!("{}@{}", driver_cls, fb_index);
    let fb_entry = parent.publish_named_child(
        &fb_name,
        "com.apple.iokit.IOGraphicsFamily",
        Arc::clone(&fb_service) as Arc<dyn ServiceInstance>,
    );
    fb_service.bind_entry(&fb_entry);

    let connect_service = IoDisplayConnectService::default_display0();
    let connect_entry = fb_entry.publish_named_child(
        "display0",
        "com.apple.iokit.IOGraphicsFamily",
        connect_service as Arc<dyn ServiceInstance>,
    );

    let prefs_key = format!(
        "IOService:/AppleACPIPlatformExpert/PCI0/GFX0/{}/display0/AppleDisplay-{:x}-{:x}",
        fb_name, edid_id.vendor_id, edid_id.product_id
    );
    let display_service = AppleDisplayService::new(edid_bytes, connect_flags, prefs_key);
    let display_entry = connect_entry.publish_named_child(
        "AppleDisplay",
        "com.apple.iokit.IOGraphicsFamily",
        Arc::clone(&display_service) as Arc<dyn ServiceInstance>,
    );

    if let Some(w) = wrangler {
        w.attach_framebuffer(fb_entry.entry_id());
    }

    PublishedFramebufferTree {
        fb_service,
        fb_entry,
        connect_entry,
        display_service,
        display_entry,
    }
}
