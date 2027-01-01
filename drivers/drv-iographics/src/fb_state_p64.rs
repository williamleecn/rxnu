#![forbid(unsafe_code)]

//! Internal mutable `FbState` and shared `FbCore` backing `IoFramebufferService`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::OsValue;

use super::{DisplayModeDesc, FramebufferBackend};
use crate::consts::*;
use crate::wire::{IoColorEntry, IoGBounds, SharedPageBuffer, StdFbShmemLayout};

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
    pub(crate) fn new(backend: &dyn FramebufferBackend) -> Self {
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
    pub(crate) self_entry: IrqRwLock<Weak<RegistryEntry>>,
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
        self.self_entry.read().upgrade()
    }
}
