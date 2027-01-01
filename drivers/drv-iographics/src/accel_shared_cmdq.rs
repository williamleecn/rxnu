#![forbid(unsafe_code)]

//! `IGAccelSharedUserClient` (`connect_type = 6`) and `IGAccelCommandQueue` (`connect_type = 8`)
//! endpoints for `IOAcceleratorFamily2`.

#[path = "accel_shared_cmdq_p63.rs"]
mod accel_shared_cmdq_p63;
pub use self::accel_shared_cmdq_p63::*;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rio_kit::{MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, SharedMemGrant, UserClient};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use super::{any_method, read_le_u32};
use crate::accelerator::{AccelCore, AccelResourceDesc, AccelResourceKind};
use crate::consts::*;
use crate::wire::SharedPageBuffer;

static SHARED_METHODS: [MethodSpec; 25] = [
    any_method(K_IOACCEL_SHARED_NEW_RESOURCE),
    any_method(K_IOACCEL_SHARED_DELETE_RESOURCE),
    any_method(K_IOACCEL_SHARED_PAGE_OFF_RESOURCE),
    any_method(K_IOACCEL_SHARED_GET_STATE),
    any_method(K_IOACCEL_SHARED_CREATE_SHMEM),
    any_method(K_IOACCEL_SHARED_DESTROY_SHMEM),
    any_method(K_IOACCEL_SHARED_CREATE_MTLEVENT),
    any_method(K_IOACCEL_SHARED_DESTROY_MTLEVENT),
    any_method(K_IOACCEL_TGL_EXT_0),
    any_method(K_IOACCEL_TGL_EXT_1),
    any_method(K_IOACCEL_TGL_EXT_2),
    any_method(K_IOACCEL_TGL_EXT_3),
    any_method(K_IOACCEL_TGL_EXT_4),
    any_method(K_IOACCEL_TGL_EXT_5),
    any_method(K_IOACCEL_TGL_EXT_6),
    any_method(K_IOACCEL_TGL_EXT_7),
    any_method(K_IOACCEL_TGL_EXT_8),
    any_method(K_IOACCEL_KBL_EXT_0),
    any_method(K_IOACCEL_KBL_EXT_1),
    any_method(K_IOACCEL_KBL_EXT_2),
    any_method(K_IOACCEL_KBL_EXT_3),
    any_method(K_IOACCEL_KBL_EXT_4),
    any_method(K_IOACCEL_KBL_EXT_5),
    any_method(K_IOACCEL_KBL_EXT_6),
    any_method(K_IOACCEL_KBL_EXT_7),
];

struct StoredResource {
    desc: AccelResourceDesc,
    backing: Option<SharedPageBuffer>,
    paged_off: bool,
}

#[derive(Default)]
pub(crate) struct SharedClientState {
    resources: BTreeMap<u32, StoredResource>,
    shmems: BTreeMap<u32, SharedPageBuffer>,
    mtl_events: BTreeMap<u32, u64>,
    last_ext_selector: u32,
}

/// Connect type `6`: `IGAccelSharedUserClient` (resources, zero-copy `IOSurface` `0x82` import via
/// `IoSurfaceSharedRegistry::surface_phys_frames`, shmem, MTLEvent, KBL `0x100..=0x107`, TGL `0x14..=0x1C`).
pub struct IoAccelSharedUserClient {
    pub(crate) core: Arc<AccelCore>,
    pub(crate) state: IrqRwLock<SharedClientState>,
}

impl IoAccelSharedUserClient {
    fn handle_new_resource(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let (res_type, arg1, mut width, mut height, mut bpr, mut pix_fmt) =
            if args.struct_in.len() >= 16 {
                (
                    read_le_u32(args.struct_in, 0).unwrap_or(0),
                    read_le_u32(args.struct_in, 4).unwrap_or(0) as u64,
                    read_le_u32(args.struct_in, 8).unwrap_or(0),
                    read_le_u32(args.struct_in, 12).unwrap_or(0),
                    read_le_u32(args.struct_in, 16).unwrap_or(0),
                    read_le_u32(args.struct_in, 20).unwrap_or(0),
                )
            } else {
                (
                    args.scalars_in.first().copied().unwrap_or(0) as u32,
                    args.scalars_in.get(1).copied().unwrap_or(PAGE_SIZE as u64),
                    args.scalars_in.get(2).copied().unwrap_or(0) as u32,
                    args.scalars_in.get(3).copied().unwrap_or(0) as u32,
                    args.scalars_in.get(4).copied().unwrap_or(0) as u32,
                    args.scalars_in.get(5).copied().unwrap_or(0) as u32,
                )
            };

        let mut imported_shared_frames: Option<Vec<u64>> = None;
        let (kind, size_bytes) = match res_type {
            K_IOACCEL_RES_TYPE_IOSURFACE => {
                let surface_id = arg1 as u32;
                let mut resolved_sz = 0u64;
                if let Some(reg) = self.core.shared_iosurface_registry() {
                    if let Some(frames) = reg.surface_phys_frames(surface_id) {
                        if let Some(surf) = reg.get_surface(surface_id) {
                            if width == 0 {
                                width = surf.spec.width;
                            }
                            if height == 0 {
                                height = surf.spec.height;
                            }
                            if bpr == 0 {
                                bpr = surf.spec.bytes_per_row;
                            }
                            if pix_fmt == 0 {
                                pix_fmt = surf.spec.pixel_format;
                            }
                            resolved_sz = surf.spec.alloc_size as u64;
                        } else {
                            resolved_sz = (frames.len() * PAGE_SIZE) as u64;
                        }
                        imported_shared_frames = Some(frames);
                    }
                }
                let calc_sz = if resolved_sz > 0 {
                    resolved_sz
                } else if bpr > 0 && height > 0 {
                    (bpr as u64).saturating_mul(height as u64)
                } else if width > 0 && height > 0 {
                    (width as u64).saturating_mul(height as u64).saturating_mul(4)
                } else {
                    PAGE_SIZE as u64
                };
                (AccelResourceKind::IoSurface(surface_id), calc_sz)
            }
            K_IOACCEL_RES_TYPE_BUFFER => (AccelResourceKind::Buffer, arg1.max(PAGE_SIZE as u64)),
            K_IOACCEL_RES_TYPE_TEXTURE => {
                let sz = arg1
                    .max((width as u64) * (height as u64) * 4)
                    .max(PAGE_SIZE as u64);
                (AccelResourceKind::Texture, sz)
            }
            other => (AccelResourceKind::Other(other), arg1.max(PAGE_SIZE as u64)),
        };

        let resource_id = self.core.next_resource_id.fetch_add(1, Ordering::Relaxed);
        let mut desc = match self.core.backend.alloc_resource(
            resource_id,
            kind,
            size_bytes,
            width,
            height,
            bpr,
            pix_fmt,
        ) {
            Ok(mut d) => {
                if let Some(frames) = imported_shared_frames {
                    if d.phys_frames.is_empty() {
                        d.size_bytes = (frames.len() * PAGE_SIZE).max(PAGE_SIZE) as u64;
                        d.phys_frames = frames;
                    }
                }
                d
            }
            Err(KernReturn::IoNotFound) if imported_shared_frames.is_some() => {
                let frames = imported_shared_frames.unwrap();
                let sid = match kind {
                    AccelResourceKind::IoSurface(s) => Some(s),
                    _ => None,
                };
                AccelResourceDesc {
                    resource_id,
                    kind,
                    size_bytes: (frames.len() * PAGE_SIZE).max(PAGE_SIZE) as u64,
                    width,
                    height,
                    bytes_per_row: bpr,
                    pixel_format: pix_fmt,
                    iosurface_id: sid,
                    gpu_va: K_IOACCEL_GPU_VA_BASE + (resource_id as u64) * 0x0010_0000,
                    phys_frames: frames,
                }
            }
            Err(e) => return Err(e),
        };

        let backing = if desc.phys_frames.is_empty() {
            let pages = (((desc.size_bytes as usize).min(K_IOACCEL_MAX_SHMEM_BYTES))
                .max(PAGE_SIZE)
                + PAGE_SIZE
                - 1)
                / PAGE_SIZE;
            let buf = SharedPageBuffer::new(pages);
            desc.phys_frames = buf.phys_frames();
            Some(buf)
        } else {
            None
        };

        let gpu_va = desc.gpu_va;
        let actual_size = desc.size_bytes;
        let iosurf_flag = u32::from(desc.iosurface_id.is_some());
        self.state.write().resources.insert(
            resource_id,
            StoredResource {
                desc,
                backing,
                paged_off: false,
            },
        );

        args.scalars_out.push(resource_id as u64);
        args.scalars_out.push(gpu_va);
        args.struct_out.extend_from_slice(&resource_id.to_le_bytes());
        args.struct_out.extend_from_slice(&iosurf_flag.to_le_bytes());
        args.struct_out.extend_from_slice(&gpu_va.to_le_bytes());
        args.struct_out.extend_from_slice(&actual_size.to_le_bytes());
        Ok(())
    }

    fn handle_create_shmem(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let req_bytes = if let Some(&s) = args.scalars_in.first() {
            s as usize
        } else if let Some(s) = read_le_u32(args.struct_in, 0) {
            s as usize
        } else {
            PAGE_SIZE
        };
        if req_bytes == 0 || req_bytes > K_IOACCEL_MAX_SHMEM_BYTES {
            return Err(KernReturn::IoBadArgument);
        }
        let pages = (req_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        let buf = SharedPageBuffer::new(pages);
        let actual_len = buf.len() as u64;
        let shmem_id = self.core.next_shmem_id.fetch_add(1, Ordering::Relaxed);
        self.state.write().shmems.insert(shmem_id, buf);
        args.scalars_out.push(shmem_id as u64);
        args.scalars_out.push(actual_len);
        args.struct_out.extend_from_slice(&shmem_id.to_le_bytes());
        args.struct_out
            .extend_from_slice(&(actual_len as u32).to_le_bytes());
        Ok(())
    }
}

impl UserClient for IoAccelSharedUserClient {
    fn client_class_name(&self) -> &'static str {
        "IGAccelSharedUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &SHARED_METHODS
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOACCEL_SHARED_NEW_RESOURCE => self.handle_new_resource(args),
            K_IOACCEL_SHARED_DELETE_RESOURCE => {
                let res_id = args
                    .scalars_in
                    .first()
                    .copied()
                    .map(|v| v as u32)
                    .or_else(|| read_le_u32(args.struct_in, 0))
                    .ok_or(KernReturn::IoBadArgument)?;
                if self.state.write().resources.remove(&res_id).is_none() {
                    return Err(KernReturn::IoNotFound);
                }
                self.core.backend.free_resource(res_id)
            }
            K_IOACCEL_SHARED_PAGE_OFF_RESOURCE => {
                let res_id = args
                    .scalars_in
                    .first()
                    .copied()
                    .map(|v| v as u32)
                    .or_else(|| read_le_u32(args.struct_in, 0))
                    .ok_or(KernReturn::IoBadArgument)?;
                let mut st = self.state.write();
                st.resources
                    .get_mut(&res_id)
                    .ok_or(KernReturn::IoNotFound)?
                    .paged_off = true;
                Ok(())
            }
            K_IOACCEL_SHARED_GET_STATE => {
                let st = self.state.read();
                args.scalars_out.push(st.resources.len() as u64);
                args.scalars_out.push(st.shmems.len() as u64);
                args.scalars_out.push(st.mtl_events.len() as u64);
                Ok(())
            }
            K_IOACCEL_SHARED_CREATE_SHMEM => self.handle_create_shmem(args),
            K_IOACCEL_SHARED_DESTROY_SHMEM => {
                let shmem_id = args
                    .scalars_in
                    .first()
                    .copied()
                    .map(|v| v as u32)
                    .or_else(|| read_le_u32(args.struct_in, 0))
                    .ok_or(KernReturn::IoBadArgument)?;
                self.state
                    .write()
                    .shmems
                    .remove(&shmem_id)
                    .ok_or(KernReturn::IoNotFound)?;
                Ok(())
            }
            K_IOACCEL_SHARED_CREATE_MTLEVENT => {
                let event_id = self.core.next_event_id.fetch_add(1, Ordering::Relaxed);
                self.state.write().mtl_events.insert(event_id, 0);
                args.scalars_out.push(event_id as u64);
                args.struct_out.extend_from_slice(&event_id.to_le_bytes());
                Ok(())
            }
            K_IOACCEL_SHARED_DESTROY_MTLEVENT => {
                let event_id = args
                    .scalars_in
                    .first()
                    .copied()
                    .map(|v| v as u32)
                    .or_else(|| read_le_u32(args.struct_in, 0))
                    .ok_or(KernReturn::IoBadArgument)?;
                self.state
                    .write()
                    .mtl_events
                    .remove(&event_id)
                    .ok_or(KernReturn::IoNotFound)?;
                Ok(())
            }
            K_IOACCEL_TGL_EXT_0..=K_IOACCEL_TGL_EXT_8
            | K_IOACCEL_KBL_EXT_0..=K_IOACCEL_KBL_EXT_7 => {
                let caps = self.core.backend.caps();
                self.state.write().last_ext_selector = selector;
                args.scalars_out.push(selector as u64);
                args.scalars_out.push(caps.device_id as u64);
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
        let st = self.state.read();
        if let Some(buf) = st.shmems.get(&memory_type) {
            return Ok(SharedMemGrant::new(buf.phys_frames(), true));
        }
        if let Some(res) = st.resources.get(&memory_type) {
            let frames = if let Some(ref b) = res.backing {
                b.phys_frames()
            } else {
                res.desc.phys_frames.clone()
            };
            return Ok(SharedMemGrant::new(frames, true));
        }
        Err(KernReturn::IoNotFound)
    }

    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteBack, 0, 0)
    }

    fn client_close(&self) {
        let (resources, shmems) = {
            let mut st = self.state.write();
            st.mtl_events.clear();
            (
                core::mem::take(&mut st.resources),
                core::mem::take(&mut st.shmems),
            )
        };
        drop(shmems);
        for (res_id, stored) in resources {
            drop(stored);
            let _ = self.core.backend.free_resource(res_id);
        }
    }
}
