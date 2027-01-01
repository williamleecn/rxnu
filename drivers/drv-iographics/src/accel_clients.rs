//! All 8 `IOAcceleratorFamily2` UserClient endpoints (`IOAccelSurface`, `IGAccelGLContext`,
//! `IGAccel2DContext`, `IGAccelCLContext`, `IOAccelDisplayPipeUserClient2`, `IGAccelDevice`,
//! `IGAccelSharedUserClient`, `IGAccelCommandQueue`).

#[path = "accel_shared_cmdq.rs"]
mod accel_shared_cmdq;

pub(crate) use self::accel_shared_cmdq::SharedClientState;
pub use self::accel_shared_cmdq::{IoAccelCommandQueueClient, IoAccelSharedUserClient};

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rio_kit::{CountSpec, MethodArgs, MethodSpec, RegistryEntry, SizeSpec, UserClient};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::accelerator::{AccelCommandSubmission, AccelCore, AccelDisplayPipeFlip};
use crate::consts::*;

const fn any_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    }
}

static SURFACE_METHODS: [MethodSpec; 4] = [
    any_method(K_IOACCEL_SURF_SET_ID_MODE),
    any_method(K_IOACCEL_SURF_SET_SHAPE),
    any_method(K_IOACCEL_SURF_FLUSH),
    any_method(K_IOACCEL_SURF_READ_LOCK_OPTIONS),
];

static CONTEXT_METHODS: [MethodSpec; 3] = [
    any_method(K_IOACCEL_CTX_FINISH),
    any_method(K_IOACCEL_CTX_SUBMIT_DATA_BUFFERS),
    any_method(K_IOACCEL_CTX_RECLAIM_RESOURCES),
];

static DISPLAY_PIPE_METHODS: [MethodSpec; 3] = [
    any_method(K_IOACCEL_PIPE_SET_TRANSACTION),
    any_method(K_IOACCEL_PIPE_GET_CAPABILITY),
    any_method(K_IOACCEL_PIPE_SET_VBL_ENABLE),
];

static DEVICE_METHODS: [MethodSpec; 3] = [
    any_method(K_IOACCEL_DEV_GET_CONFIG),
    any_method(K_IOACCEL_DEV_GET_SURFACE_INFO),
    any_method(K_IOACCEL_DEV_GET_NAME),
];

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[derive(Default)]
pub(crate) struct SurfaceState {
    surface_id: u32,
    mode: u32,
    shape: Vec<u8>,
    flush_count: u64,
}

/// Connect type `0`: `IOAccelSurface`.
pub struct IoAccelSurfaceClient {
    pub(crate) core: Arc<AccelCore>,
    pub(crate) state: IrqRwLock<SurfaceState>,
}

impl UserClient for IoAccelSurfaceClient {
    fn client_class_name(&self) -> &'static str {
        "IOAccelSurface"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &SURFACE_METHODS
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOACCEL_SURF_SET_ID_MODE => {
                let mut st = self.state.write();
                if let Some(&sid) = args.scalars_in.first() {
                    st.surface_id = sid as u32;
                }
                if let Some(&mode) = args.scalars_in.get(1) {
                    st.mode = mode as u32;
                }
                Ok(())
            }
            K_IOACCEL_SURF_SET_SHAPE => {
                self.state.write().shape = args.struct_in.to_vec();
                Ok(())
            }
            K_IOACCEL_SURF_FLUSH => {
                let mut st = self.state.write();
                st.flush_count = st.flush_count.saturating_add(1);
                args.scalars_out.push(st.flush_count);
                Ok(())
            }
            K_IOACCEL_SURF_READ_LOCK_OPTIONS => {
                let st = self.state.read();
                args.scalars_out.push(st.surface_id as u64);
                args.scalars_out.push(st.mode as u64);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Connect types `1` (`IGAccelGLContext`), `2` (`IGAccel2DContext`), `7` (`IGAccelCLContext`).
pub struct IoAccelContextClient {
    pub(crate) core: Arc<AccelCore>,
    pub(crate) class_name: &'static str,
    pub(crate) queue_id: u32,
    pub(crate) submissions: AtomicU64,
}

impl UserClient for IoAccelContextClient {
    fn client_class_name(&self) -> &'static str {
        self.class_name
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &CONTEXT_METHODS
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOACCEL_CTX_FINISH => {
                args.scalars_out
                    .push(self.submissions.load(Ordering::Acquire));
                Ok(())
            }
            K_IOACCEL_CTX_SUBMIT_DATA_BUFFERS => {
                let shmem_id = args.scalars_in.first().copied().unwrap_or(0) as u32;
                let cmd_offset = args.scalars_in.get(1).copied().unwrap_or(0) as u32;
                let cmd_size = args
                    .scalars_in
                    .get(2)
                    .copied()
                    .unwrap_or(args.struct_in.len() as u64) as u32;
                let fence_req = self.core.next_fence.fetch_add(1, Ordering::AcqRel);
                let sub = AccelCommandSubmission {
                    queue_id: self.queue_id,
                    shmem_id,
                    cmd_offset,
                    cmd_size,
                    fence_value: fence_req,
                    payload: args.struct_in.to_vec(),
                };
                let fence = self.core.backend.submit_command_buffer(&sub)?;
                self.submissions.fetch_add(1, Ordering::AcqRel);
                args.scalars_out.push(fence);
                Ok(())
            }
            K_IOACCEL_CTX_RECLAIM_RESOURCES => {
                args.scalars_out.push(0);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Connect type `4`: `IOAccelDisplayPipeUserClient2`.
pub struct IoAccelDisplayPipeClient {
    pub(crate) core: Arc<AccelCore>,
    pub(crate) vbl_enabled: AtomicBool,
    pub(crate) flips: AtomicU64,
}

impl UserClient for IoAccelDisplayPipeClient {
    fn client_class_name(&self) -> &'static str {
        "IOAccelDisplayPipeUserClient2"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &DISPLAY_PIPE_METHODS
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOACCEL_PIPE_SET_TRANSACTION => {
                let (pipe_index, surface_id, swap_interval, options) = if args.struct_in.len() >= 16
                {
                    (
                        read_le_u32(args.struct_in, 0).unwrap_or(0),
                        read_le_u32(args.struct_in, 4).unwrap_or(0),
                        read_le_u32(args.struct_in, 8).unwrap_or(1),
                        read_le_u32(args.struct_in, 12).unwrap_or(0),
                    )
                } else {
                    (
                        args.scalars_in.first().copied().unwrap_or(0) as u32,
                        args.scalars_in.get(1).copied().unwrap_or(0) as u32,
                        args.scalars_in.get(2).copied().unwrap_or(1) as u32,
                        args.scalars_in.get(3).copied().unwrap_or(0) as u32,
                    )
                };
                let flip = AccelDisplayPipeFlip {
                    pipe_index,
                    surface_id,
                    swap_interval,
                    options,
                };
                let stamp = self.core.backend.display_pipe_flip(&flip)?;
                self.flips.fetch_add(1, Ordering::AcqRel);
                args.scalars_out.push(stamp);
                Ok(())
            }
            K_IOACCEL_PIPE_GET_CAPABILITY => {
                let caps = self.core.backend.caps();
                args.scalars_out.push(caps.accel_index as u64);
                args.scalars_out.push(1);
                args.scalars_out
                    .push(u64::from(self.vbl_enabled.load(Ordering::Acquire)));
                Ok(())
            }
            K_IOACCEL_PIPE_SET_VBL_ENABLE => {
                let en = args.scalars_in.first().copied().unwrap_or(0) != 0;
                self.vbl_enabled.store(en, Ordering::Release);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

/// Connect type `5`: `IGAccelDevice`.
pub struct IoAccelDeviceClient {
    pub(crate) core: Arc<AccelCore>,
}

impl UserClient for IoAccelDeviceClient {
    fn client_class_name(&self) -> &'static str {
        "IGAccelDevice"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &DEVICE_METHODS
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let caps = self.core.backend.caps();
        match selector {
            K_IOACCEL_DEV_GET_CONFIG => {
                args.scalars_out.push(caps.vendor_id as u64);
                args.scalars_out.push(caps.device_id as u64);
                args.scalars_out.push(caps.renderer_id as u64);
                args.scalars_out.push(caps.vram_total_mb as u64);
                args.scalars_out.push(caps.max_buffer_length);
                Ok(())
            }
            K_IOACCEL_DEV_GET_SURFACE_INFO => {
                args.scalars_out.push(caps.vram_total_mb as u64);
                args.scalars_out.push(u64::from(caps.supports_metal));
                Ok(())
            }
            K_IOACCEL_DEV_GET_NAME => {
                args.struct_out.extend_from_slice(caps.model_name.as_bytes());
                args.struct_out.push(0);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}
