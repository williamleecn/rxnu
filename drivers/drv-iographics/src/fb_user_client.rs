//! `IOFramebufferUserClient` (selectors `0..=25`) and `IOFramebufferSharedUserClient` (`connect_type = 1` & `3`).

#[path = "fb_connect_methods.rs"]
mod fb_connect_methods;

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
static IOFB_USER_CLIENT_METHODS: [MethodSpec; 26] = [
    fb_spec(K_IOFB_EXT_CREATE_SHARED_CURSOR, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_GET_PIXEL_INFORMATION, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(IO_PIXEL_INFORMATION_SIZE)),
    fb_spec(K_IOFB_EXT_GET_CURRENT_DISPLAY_MODE, CountSpec::Exact(0), SizeSpec::Exact(0), CountSpec::Exact(2), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_STARTUP_DISPLAY_MODE, CountSpec::Exact(2), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_DISPLAY_MODE, CountSpec::Exact(2), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_GET_INFO_FOR_DISPLAY_MODE, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Max(IO_FB_DISPLAY_MODE_DESC_SIZE)),
    fb_spec(K_IOFB_EXT_GET_DISPLAY_MODE_COUNT, CountSpec::Exact(0), SizeSpec::Exact(0), CountSpec::Exact(1), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_GET_DISPLAY_MODES, CountSpec::Exact(0), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Any),
    // Selector 8 (`extGetVRAMMapOffset`): Apple `IOGraphics` passes `0` scalars in (legacy tests pass `1`).
    fb_spec(K_IOFB_EXT_GET_VRAM_MAP_OFFSET, CountSpec::Any, SizeSpec::Exact(0), CountSpec::Exact(1), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_BOUNDS, CountSpec::Exact(0), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_NEW_CURSOR, CountSpec::Exact(3), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_GAMMA_TABLE, CountSpec::Any, SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_CURSOR_VISIBLE, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_CURSOR_POSITION, CountSpec::Any, SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION, CountSpec::Any, SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_COLOR_CONVERT_TABLE, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_SET_CLUT_WITH_ENTRIES, CountSpec::Exact(2), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_VALIDATE_DETAILED_TIMING, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_GET_ATTRIBUTE, CountSpec::Exact(1), SizeSpec::Exact(0), CountSpec::Exact(1), SizeSpec::Exact(0)),
    fb_spec(K_IOFB_EXT_SET_ATTRIBUTE, CountSpec::Exact(2), SizeSpec::Exact(0), CountSpec::Exact(0), SizeSpec::Exact(0)),
    // Selector 20: `wsStart` (0 scalars) OR `setHibernateGammaTable` (3 scalars).
    fb_spec(K_IOFB_EXT_WS_START, CountSpec::Any, SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
    // Selector 21 (`0x15`): `endConnectionChange` (0 scalars) OR `registerForInterruptType` (4 scalars `[1, 0, machPort, 0x20]`).
    fb_spec(K_IOFB_EXT_END_CONNECTION_CHANGE, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_PROCESS_CONNECT_CHANGE, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_REQUEST_PROBE, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_SET_ATTRIBUTE_FOR_INDEX, CountSpec::Any, SizeSpec::Any, CountSpec::Any, SizeSpec::Any),
    fb_spec(K_IOFB_EXT_SET_HIBERNATE_GAMMA_TABLE_DARWIN24, CountSpec::Exact(3), SizeSpec::Any, CountSpec::Exact(0), SizeSpec::Exact(0)),
];

/// Exclusive WindowServer `IOFramebufferUserClient` (connect type `0`, selectors `0..=25`).
pub struct IoFramebufferUserClient {
    pub(crate) core: Arc<FbCore>,
    pub(crate) closed: AtomicBool,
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
                args.struct_out
                    .extend_from_slice(&mode.to_pixel_info().encode());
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
                self.core.state.write().startup_mode = (mode, depth);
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
                // CoreDisplay `IOFBGetFramebufferOffsetForAperture` passes `scalars_in[0] = aperture`
                // (`0` = `kIOFBSystemAperture`), NOT `mode_id`!
                let _aperture = args.scalars_in.first().copied().unwrap_or(0);
                let cur_mode = self.core.backend.current_mode().0;
                args.scalars_out
                    .push(self.core.backend.vram_aperture_offset(cur_mode));
                Ok(())
            }
            K_IOFB_EXT_SET_BOUNDS => self.handle_set_bounds(args),
            K_IOFB_EXT_SET_NEW_CURSOR => self.handle_set_new_cursor(args),
            K_IOFB_EXT_SET_GAMMA_TABLE => self.handle_set_gamma_table(args),
            K_IOFB_EXT_SET_CURSOR_VISIBLE => self.handle_set_cursor_visible(args),
            K_IOFB_EXT_SET_CURSOR_POSITION => self.handle_set_cursor_position(args),
            K_IOFB_EXT_ACKNOWLEDGE_NOTIFICATION => {
                if args.scalars_in.len() > K_IOFB_ACK_NOTIFY_MAX_SCALARS {
                    return Err(KernReturn::IoBadArgument);
                }
                let mask = args.scalars_in.first().copied().unwrap_or(1);
                self.core.state.write().ack_notify_mask |= mask;
                Ok(())
            }
            K_IOFB_EXT_SET_COLOR_CONVERT_TABLE => Err(KernReturn::IoUnsupported),
            K_IOFB_EXT_SET_CLUT_WITH_ENTRIES => self.handle_set_clut(args),
            K_IOFB_EXT_VALIDATE_DETAILED_TIMING => self.handle_validate_detailed_timing(args),
            K_IOFB_EXT_GET_ATTRIBUTE => {
                let attr = args.scalars_in[0] as u32;
                if let Some(val) = self.core.backend.get_attribute(attr) {
                    args.scalars_out.push(val);
                    return Ok(());
                }
                let val = self
                    .core
                    .state
                    .read()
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
                let _ = self.core.backend.set_attribute(attr, val)?;
                self.core.state.write().attributes.insert(attr, val);
                Ok(())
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
            K_IOFB_EXT_END_CONNECTION_CHANGE
            | K_IOFB_EXT_PROCESS_CONNECT_CHANGE
            | K_IOFB_EXT_REQUEST_PROBE
            | K_IOFB_EXT_SET_ATTRIBUTE_FOR_INDEX => Ok(()),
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
                    let mut st = self.core.state.write();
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
            .write()
            .register_notify_port(notify_type, Arc::clone(&port), refcon);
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
            .write()
            .linked_clients
            .push(other.client_class_name().to_string());
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.state.write().apply_properties(props)
    }

    fn client_close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self
                .core
                .open_clients
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                });
            self.core.state.write().notify_ports.clear();
            self.core.ws_started.store(false, Ordering::Release);
            self.core.server_open.store(false, Ordering::Release);
        }
    }
}

/// `IOFramebufferSharedUserClient` (`connect_type = 1` legacy observer & `connect_type = 3` Darwin `StdFBShmem_t`).
pub struct IoFramebufferSharedUserClient {
    pub(crate) core: Arc<FbCore>,
    pub(crate) darwin_v3_rw: bool,
    pub(crate) closed: AtomicBool,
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
                let frames = self.core.state.write().ensure_shmem(hw).phys_frames();
                if self.darwin_v3_rw {
                    self.core.publish_window_server_once();
                }
                Ok(SharedMemGrant::new(frames, self.darwin_v3_rw))
            }
            K_IOFB_SYSTEM_APERTURE if self.darwin_v3_rw => {
                let hw = self.core.backend.supports_hw_cursor();
                let frames = self.core.state.write().ensure_shmem(hw).phys_frames();
                self.core.publish_window_server_once();
                Ok(SharedMemGrant::new(frames, true))
            }
            K_IOFB_VRAM_MEMORY => Ok(SharedMemGrant::new(
                self.core.backend.vram_phys_frames(),
                self.darwin_v3_rw,
            )),
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_attrs(&self, memory_type: u32) -> (MemCacheMode, usize, usize) {
        match memory_type {
            K_IOFB_VRAM_MEMORY => (MemCacheMode::WriteCombining, 0, 0),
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
            .write()
            .register_notify_port(notify_type, port, refcon);
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        self.core.state.write().apply_properties(props)
    }

    fn client_close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self
                .core
                .open_clients
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                });
            self.core
                .state
                .write()
                .notify_ports
                .retain(|(_, p, _)| p.is_active());
        }
    }
}
