//! `IOFramebufferUserClient` (selectors `0..=25`) and read-only `IOFramebufferSharedUserClient`.

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use rio_kit::{
    CountSpec, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, SharedMemGrant, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::OsValue;

use crate::consts::*;
use crate::framebuffer::FbCore;
use crate::wire::{IoColorEntry, IoDetailedTimingV2, IoGBounds, StdFbShmemLayout};

const fn fb_spec(
    selector: u32,
    scalar_in: CountSpec,
    struct_in: SizeSpec,
    scalar_out: CountSpec,
    struct_out: SizeSpec,
) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in,
        struct_in,
        scalar_out,
        struct_out,
        allow_async: false,
    }
}

/// Complete external method validation table for `IOFramebufferUserClient` selectors `0..=25`.
static IOFB_USER_CLIENT_METHODS: [MethodSpec; 24] = [
    fb_spec(K_IOFB_EXT_CREATE_SHARED_CURSOR, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_GET_PIXEL_INFORMATION, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(IO_PIXEL_INFORMATION_SIZE)),
    fb_spec(K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, CountSpec::Exact(0), SizeSpec::Exact(0), CountSpec::Exact(2), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_STARTUP_DISPLAY_MODE, CountSpec::Exact(2), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_DISPLAY_MODE, CountSpec::Exact(2), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Max(IO_FB_DISPLAY_MODE_DESC_SIZE)),
    fb_spec(K_IOFB_EXT_GET_DISPLAY_MODE_COUNT, CountSpec::Exact(0), SizeSpec::Exact(0), CountSpec::Exact(1), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_GET_DISPLAY_MODES, CountSpec::Exact(0), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Any),
    fb_spec(K_IOFB_EXT_GET_VRAM_MAP_OFFSET, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(1), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_BOUNDS, CountSpec::Exact(0), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_NEW_CURSOR, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_GAMMA_TABLE, CountSpec::Exact(5), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_CURSOR_VISIBLE, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_CURSOR_POSITION, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, CountSpec::Any, SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_COLOR_CONVERT_TABLE, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_SET_CLUT_WITH_ENTRIES, CountSpec::Exact(2), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_VALIDATE_DETAILED_TIMING, CountSpec::Exact(0), SizeSpec::Exact(IO_DETAILED_TIMING_V2_SIZE), CountSpec::Exact(0), SizeSpec::Exact(IO_DETAILED_TIMING_V2_SIZE)),
    fb_spec(K_IOFB_EXT_GET_ATTRIBUTE, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(1), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_ATTRIBUTE, CountSpec::Exact(2), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    // Selector 20: `wsStart` (0 scalars) OR `setHibernateGammaTable` (3 scalars).
    fb_spec(K_IOFB_EXT_WS_START, CountSpec::Any, SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_END_CONNECTION_CHANGE, CountSpec::Any, SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_PROCESS_CONNECT_CHANGE, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE_DARWIN24, CountSpec::Exact(3), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
];

/// Exclusive WindowServer `IOFramebufferUserClient` (connect type `0`, selectors `0..=25`).
pub struct IoFramebufferUserClient {
    pub(crate) core: Arc<FbCore>,
    pub(crate) closed: AtomicBool,
}

impl IoFramebufferUserClient {
    fn handle_create_shared_cursor(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let cursor_version = args.scalars_in[0] as u32;
        let max_w = args.scalars_in[1] as u32;
        let max_h = args.scalars_in[2] as u32;
        if max_w == 0 || max_h == 0 || max_w > K_IOFB_MAX_CURSOR_DIM || max_h > K_IOFB_MAX_CURSOR_DIM
        {
            return Err(KernReturn::IoBadArgument);
        }
        let ver_low = cursor_version & 0xFFFF;
        let frames = match ver_low {
            K_IOFB_CURSOR_VERSION_2 => K_IOFB_DEFAULT_CURSOR_FRAMES,
            K_IOFB_CURSOR_VERSION_3 => {
                (((cursor_version >> 16) & 0xFF) as usize).clamp(1, K_IOFB_MAX_CURSOR_FRAMES)
            }
            _ => return Err(KernReturn::IoBadArgument),
        };
        let hw = self.core.backend.supports_hw_cursor();
        let mut st = self.core.state.lock();
        st.cursor_version = ver_low as i32;
        st.cursor_frames_count = frames;
        st.cursor_max_w = max_w;
        st.cursor_max_h = max_h;
        let total = st.required_shmem_bytes();
        let bounds = st.bounds;
        let buf = st.ensure_shmem(hw);
        StdFbShmemLayout::init(
            buf,
            ver_low as i32,
            total as i32,
            bounds,
            hw,
            max_w as u16,
            max_h as u16,
        );
        Ok(())
    }

    fn handle_set_display_mode(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let raw_mode = args.scalars_in[0] as u32;
        let depth = args.scalars_in[1] as i32;
        let clean = (raw_mode & !K_IOFB_DISPLAY_MODE_ALIAS_MASK) as i32;
        let target_mode = if clean == 0 {
            self.core.backend.current_mode().0
        } else {
            clean
        };
        let desc = self.core.backend.set_display_mode(target_mode, depth)?;
        let new_bounds = IoGBounds {
            minx: 0,
            maxx: desc.width as i16,
            miny: 0,
            maxy: desc.height as i16,
        };
        let mut st = self.core.state.lock();
        st.bounds = new_bounds;
        if let Some(ref mut buf) = st.shmem {
            StdFbShmemLayout::set_screen_bounds(buf, new_bounds);
        }
        Ok(())
    }

    fn handle_set_bounds(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.struct_in.len() < IO_GBOUNDS_SIZE {
            return Err(KernReturn::IoBadArgument);
        }
        let primary = IoGBounds::decode(args.struct_in).ok_or(KernReturn::IoBadArgument)?;
        let secondary = if args.struct_in.len() >= IO_GBOUNDS_SIZE * 2 {
            IoGBounds::decode(&args.struct_in[IO_GBOUNDS_SIZE..])
        } else {
            None
        };
        let mut st = self.core.state.lock();
        st.bounds = primary;
        st.secondary_bounds = secondary;
        if let Some(ref mut buf) = st.shmem {
            StdFbShmemLayout::set_screen_bounds(buf, primary);
        }
        Ok(())
    }

    fn handle_set_new_cursor(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let frame = args.scalars_in[1] as u32;
        let (w, h, hx, hy, pixels) = {
            let mut st = self.core.state.lock();
            if (frame as usize) >= st.cursor_frames_count {
                return Err(KernReturn::IoBadArgument);
            }
            let max_w = st.cursor_max_w;
            let max_h = st.cursor_max_h;
            let stride = (max_w as usize).saturating_mul(max_h as usize).saturating_mul(4);
            let hw = self.core.backend.supports_hw_cursor();
            let buf = st.ensure_shmem(hw);
            let slot = (frame as usize).min(STD_FB_SHMEM_CURSOR_META_SLOTS - 1);
            let (sw, sh) = StdFbShmemLayout::cursor_size(buf, slot).unwrap_or((0, 0));
            let w = if sw == 0 { max_w } else { (sw as u32).min(max_w) };
            let h = if sh == 0 { max_h } else { (sh as u32).min(max_h) };
            let (hx, hy) = StdFbShmemLayout::hot_spot(buf, slot).unwrap_or((0, 0));
            let pixel_bytes = (w as usize).saturating_mul(h as usize).saturating_mul(4);
            let pixels = StdFbShmemLayout::read_cursor_frame(buf, frame as usize, stride, pixel_bytes);
            (w, h, hx, hy, pixels)
        };

        self.core
            .backend
            .set_cursor_image(frame, w, h, hx, hy, &pixels)?;

        let mut st = self.core.state.lock();
        st.active_cursor_frame = frame;
        if let Some(ref mut buf) = st.shmem {
            StdFbShmemLayout::set_frame(buf, frame as i32);
            StdFbShmemLayout::set_hw_cursor_active(buf, true);
        }
        Ok(())
    }

    fn handle_set_gamma_table(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let ch = args.scalars_in[0] as u32;
        let count = args.scalars_in[1] as u32;
        let width = args.scalars_in[2] as u32;
        if ch != K_IOFB_GAMMA_CHANNELS
            || !(1..=K_IOFB_MAX_GAMMA_ENTRIES).contains(&count)
            || !(1..=K_IOFB_MAX_GAMMA_WIDTH).contains(&width)
        {
            return Err(KernReturn::IoBadArgument);
        }
        let elem_bytes = if width <= 8 { 1usize } else { 2usize };
        let min_bytes = (ch as usize)
            .saturating_mul(count as usize)
            .saturating_mul(elem_bytes);
        if args.struct_in.len() < min_bytes {
            return Err(KernReturn::IoBadArgument);
        }
        self.core
            .backend
            .set_gamma_table(ch, count, width, args.struct_in)?;
        let mut st = self.core.state.lock();
        st.gamma_params = (ch, count, width);
        st.gamma_table = args.struct_in.to_vec();
        Ok(())
    }

    fn handle_set_clut(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        let start_index = args.scalars_in[0] as u32;
        let options = args.scalars_in[1] as u32;
        if args.struct_in.is_empty() || (args.struct_in.len() % IO_COLOR_ENTRY_SIZE) != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let count = args.struct_in.len() / IO_COLOR_ENTRY_SIZE;
        if (start_index as usize).saturating_add(count) > K_IOFB_CLUT_ENTRIES {
            return Err(KernReturn::IoBadArgument);
        }
        let mut entries = Vec::with_capacity(count);
        for chunk in args.struct_in.chunks_exact(IO_COLOR_ENTRY_SIZE) {
            entries.push(IoColorEntry::decode(chunk).ok_or(KernReturn::IoBadArgument)?);
        }
        self.core.backend.set_clut(start_index, options, &entries)?;
        let mut st = self.core.state.lock();
        for (i, entry) in entries.iter().enumerate() {
            let slot = (start_index as usize) + i;
            if slot < st.clut.len() {
                st.clut[slot] = *entry;
            }
        }
        Ok(())
    }

    fn handle_set_hibernate_gamma(&self, args: &MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.scalars_in.len() < 3 {
            return Err(KernReturn::IoBadArgument);
        }
        let ch = args.scalars_in[0] as u32;
        let count = args.scalars_in[1] as u32;
        let width = args.scalars_in[2] as u32;
        if ch != K_IOFB_GAMMA_CHANNELS
            || !(1..=K_IOFB_MAX_GAMMA_ENTRIES).contains(&count)
            || !(1..=K_IOFB_MAX_GAMMA_WIDTH).contains(&width)
            || args.struct_in.is_empty()
        {
            return Err(KernReturn::IoBadArgument);
        }
        let mut st = self.core.state.lock();
        st.hibernate_gamma_params = (ch, count, width);
        st.hibernate_gamma_table = args.struct_in.to_vec();
        Ok(())
    }
}

impl UserClient for IoFramebufferUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOFramebufferUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &IOFB_USER_CLIENT_METHODS
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOFB_EXT_CREATE_SHARED_CURSOR => self.handle_create_shared_cursor(args),
            K_IOFB_EXT_GET_PIXEL_INFORMATION => {
                let mode_id = args.scalars_in[0] as i32;
                let mode = self.core.find_mode(mode_id).ok_or(KernReturn::IoBadArgument)?;
                args.struct_out.extend_from_slice(&mode.to_pixel_info().encode());
                Ok(())
            }
            K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE => {
                let (mode, depth) = self.core.backend.current_mode();
                args.scalars_out.push(mode as u32 as u64);
                args.scalars_out.push(depth as u32 as u64);
                Ok(())
            }
            K_IOFB_EXT_SET_STARTUP_DISPLAY_MODE => {
                let mode = args.scalars_in[0] as i32;
                let depth = args.scalars_in[1] as i32;
                let _ = self.core.find_mode(mode).ok_or(KernReturn::IoBadArgument)?;
                self.core.state.lock().startup_mode = (mode, depth);
                Ok(())
            }
            K_IOFB_EXT_SET_DISPLAY_MODE => self.handle_set_display_mode(args),
            K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE => {
                let mode_id = args.scalars_in[0] as i32;
                let mode = self.core.find_mode(mode_id).ok_or(KernReturn::IoBadArgument)?;
                args.struct_out
                    .extend_from_slice(&mode.to_mode_description().encode());
                Ok(())
            }
            K_IOFB_EXT_GET_DISPLAY_MODE_COUNT => {
                args.scalars_out
                    .push(self.core.backend.display_modes().len() as u64);
                Ok(())
            }
            K_IOFB_EXT_GET_DISPLAY_MODES => {
                for m in self.core.backend.display_modes() {
                    args.struct_out.extend_from_slice(&m.mode_id.to_le_bytes());
                }
                Ok(())
            }
            K_IOFB_EXT_GET_VRAM_MAP_OFFSET => {
                let mode_id = args.scalars_in[0] as i32;
                let _ = self.core.find_mode(mode_id).ok_or(KernReturn::IoBadArgument)?;
                args.scalars_out
                    .push(self.core.backend.vram_aperture_offset(mode_id));
                Ok(())
            }
            K_IOFB_EXT_SET_BOUNDS => self.handle_set_bounds(args),
            K_IOFB_EXT_SET_NEW_CURSOR => self.handle_set_new_cursor(args),
            K_IOFB_EXT_SET_GAMMA_TABLE => self.handle_set_gamma_table(args),
            K_IOFB_EXT_SET_CURSOR_VISIBLE => {
                let visible = args.scalars_in[0] != 0;
                let (x, y, frame) = {
                    let mut st = self.core.state.lock();
                    st.cursor_visible = visible;
                    let (x, y, f) = (st.cursor_x, st.cursor_y, st.active_cursor_frame);
                    if let Some(ref mut buf) = st.shmem {
                        StdFbShmemLayout::set_cursor_show(buf, i32::from(visible));
                    }
                    (x, y, f)
                };
                self.core.backend.set_cursor_state(x, y, visible, frame)
            }
            K_IOFB_EXT_SET_CURSOR_POSITION => {
                let x = args.scalars_in[0] as i32;
                let y = args.scalars_in[1] as i32;
                let frame = args.scalars_in[2] as u32;
                let visible = {
                    let mut st = self.core.state.lock();
                    if (frame as usize) >= st.cursor_frames_count {
                        return Err(KernReturn::IoBadArgument);
                    }
                    st.cursor_x = x;
                    st.cursor_y = y;
                    st.active_cursor_frame = frame;
                    let vis = st.cursor_visible;
                    if let Some(ref mut buf) = st.shmem {
                        StdFbShmemLayout::set_frame(buf, frame as i32);
                        StdFbShmemLayout::set_cursor_loc(
                            buf,
                            x.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                            y.clamp(i16::MIN as i32, i16::MAX as i32) as i16,
                        );
                    }
                    vis
                };
                self.core.backend.set_cursor_state(x, y, visible, frame)
            }
            K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION => {
                if args.scalars_in.len() > K_IOFB_ACK_NOTIFY_MAX_SCALARS {
                    return Err(KernReturn::IoBadArgument);
                }
                let mask = args.scalars_in.first().copied().unwrap_or(1);
                self.core.state.lock().ack_notify_mask |= mask;
                Ok(())
            }
            K_IOFB_EXT_SET_COLOR_CONVERT_TABLE => Err(KernReturn::IoUnsupported),
            K_IOFB_EXT_SET_CLUT_WITH_ENTRIES => self.handle_set_clut(args),
            K_IOFB_EXT_VALIDATE_DETAILED_TIMING => {
                let timing =
                    IoDetailedTimingV2::decode(args.struct_in).ok_or(KernReturn::IoBadArgument)?;
                if timing.horizontal_active == 0
                    || timing.vertical_active == 0
                    || timing.pixel_clock == 0
                {
                    return Err(KernReturn::IoBadArgument);
                }
                args.struct_out.extend_from_slice(&timing.encode());
                Ok(())
            }
            K_IOFB_EXT_GET_ATTRIBUTE => {
                let attr = args.scalars_in[0] as u32;
                if let Some(val) = self.core.backend.get_attribute(attr) {
                    args.scalars_out.push(val);
                    return Ok(());
                }
                let val = self
                    .core
                    .state
                    .lock()
                    .attributes
                    .get(&attr)
                    .copied()
                    .ok_or(KernReturn::IoUnsupported)?;
                args.scalars_out.push(val);
                Ok(())
            }
            K_IOFB_EXT_SET_ATTRIBUTE => {
                let attr = args.scalars_in[0] as u32;
                let val = args.scalars_in[1];
                let handled = self.core.backend.set_attribute(attr, val)?;
                let mut st = self.core.state.lock();
                if handled || st.attributes.contains_key(&attr) {
                    st.attributes.insert(attr, val);
                    Ok(())
                } else {
                    Err(KernReturn::IoUnsupported)
                }
            }
            K_IOFB_EXT_WS_START => {
                if args.scalars_in.is_empty() {
                    self.core.ws_started.store(true, Ordering::Release);
                    self.core.publish_window_server_once();
                    Ok(())
                } else if args.scalars_in.len() == 3 {
                    self.handle_set_hibernate_gamma(args)
                } else {
                    Err(KernReturn::IoBadArgument)
                }
            }
            K_IOFB_EXT_END_CONNECTION_CHANGE => Ok(()),
            K_IOFB_EXT_PROCESS_CONNECT_CHANGE => {
                if args.scalars_out.is_empty() {
                    let _ = args.scalars_in;
                }
                Ok(())
            }
            K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE_DARWIN24 => self.handle_set_hibernate_gamma(args),
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        match memory_type {
            K_IOFB_SYSTEM_APERTURE | K_IOFB_VRAM_MEMORY => {
                Ok(SharedMemGrant::new(self.core.backend.vram_phys_frames(), true))
            }
            K_IOFB_CURSOR_MEMORY => {
                let frames = {
                    let hw = self.core.backend.supports_hw_cursor();
                    let mut st = self.core.state.lock();
                    st.ensure_shmem(hw).phys_frames()
                };
                self.core.publish_window_server_once();
                Ok(SharedMemGrant::new(frames, true))
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_attrs(&self, memory_type: u32) -> (MemCacheMode, usize, usize) {
        match memory_type {
            K_IOFB_SYSTEM_APERTURE | K_IOFB_VRAM_MEMORY => (MemCacheMode::WriteCombining, 0, 0),
            _ => (MemCacheMode::WriteBack, 0, 0),
        }
    }

    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        self.core
            .state
            .lock()
            .notify_ports
            .push((notify_type, Arc::clone(&port), refcon));
        // Only send the IOGraphics `(0x87654321, -76)` semaphore handshake pair when `notify_type == 0`;
        // non-zero VSync / event notification ports (`'vsyn'`, etc.) receive only `OSNotificationHeader64`.
        if notify_type == 0 {
            port.enqueue_message(MachMessage {
                msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                msgh_id: K_IOFB_NS_RENDEZVOUS,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: Vec::new(),
            })?;
            port.enqueue_message(MachMessage {
                msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                msgh_id: K_IOFB_NS_REV_ID,
                remote_port: PortName::NULL,
                local_port: PortName::NULL,
                payload: Vec::new(),
            })?;
        }
        Ok(())
    }

    fn add_client(&self, other: &Arc<dyn UserClient>) -> Result<(), KernReturn> {
        self.core
            .state
            .lock()
            .linked_clients
            .push(other.client_class_name().to_string());
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else {
            return Err(KernReturn::IoBadArgument);
        };
        let mut st = self.core.state.lock();
        for (k, v) in entries {
            if k == "IOFBTransform" {
                if let Some(t) = v.as_u64() {
                    st.transform = t as u32;
                }
            }
            st.config_props.insert(k, v.clone());
        }
        Ok(())
    }

    fn client_close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.core.state.lock().notify_ports.clear();
            self.core.ws_started.store(false, Ordering::Release);
            self.core.server_open.store(false, Ordering::Release);
        }
    }
}

/// Read-only `IOFramebufferSharedUserClient` (connect type `1`, zero external methods).
pub struct IoFramebufferSharedUserClient {
    pub(crate) core: Arc<FbCore>,
}

impl UserClient for IoFramebufferSharedUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOFramebufferSharedUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }

    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }

    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Err(KernReturn::IoUnsupported)
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        match memory_type {
            K_IOFB_CURSOR_MEMORY => {
                let hw = self.core.backend.supports_hw_cursor();
                let mut st = self.core.state.lock();
                let frames = st.ensure_shmem(hw).phys_frames();
                Ok(SharedMemGrant::new(frames, false))
            }
            K_IOFB_VRAM_MEMORY => {
                Ok(SharedMemGrant::new(self.core.backend.vram_phys_frames(), false))
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_attrs(&self, memory_type: u32) -> (MemCacheMode, usize, usize) {
        match memory_type {
            K_IOFB_VRAM_MEMORY => (MemCacheMode::WriteCombining, 0, 0),
            _ => (MemCacheMode::WriteBack, 0, 0),
        }
    }
}
