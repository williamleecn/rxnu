//! `IoFramebufferService` (`IOFramebuffer` `ServiceInstance`), 60Hz VBL notification delivery,
//! `PublishedFramebufferTree`, and `publish_framebuffer_tree`.

use alloc::format;
use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{MachMessage, PortName};
use crate::display::{
    parse_edid_identity, synthesize_default_edid_128, AppleDisplayService, IoDisplayConnectService,
    IoDisplayWranglerService,
};
use crate::wire::{
    encode_os_notification_header64, wake_iographics_notification_port,
    IoHardwareCursorDescriptor,
};

use super::*;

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
