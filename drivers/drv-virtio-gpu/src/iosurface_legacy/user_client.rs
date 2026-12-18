//! `IoSurfaceRootUserClient`, `ServiceInstance` implementation, and `IoRegistry` registration.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

use super::IoSurfaceRootService;
use crate::consts::*;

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
    pub(super) svc: IoSurfaceRootService,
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
