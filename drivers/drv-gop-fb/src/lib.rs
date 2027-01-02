#![no_std]
#![forbid(unsafe_code)]

//! `drv-gop-fb` — 100% `#![forbid(unsafe_code)]` UEFI GOP `AppleGOPFramebuffer` (`IOFramebuffer`)
//! display service AND **8×16 Pixel Bitmap Font ANSI/VT100 Framebuffer Terminal Emulator**
//! (`Vt100FramebufferConsole`) rendering live text, ANSI 16-color SGR attributes, cursor positioning,
//! and scrolling directly into UEFI GOP VRAM (`0xC000_0000`)!

extern crate alloc;

pub mod iographics_bridge;
pub mod iographics_consts;
pub mod consts_spec_w29;
pub use consts_spec_w29::*;
pub mod scanout_mirror;
pub mod vt100_console;
pub use iographics_bridge::{
    register_gop_iographics_framebuffer, register_gop_iographics_framebuffer_with_backend,
    GopCursorSnapshot, GopFramebufferBackend, GopScanoutMirror,
};
pub use vt100_console::{
    glyph_8x16_scanlines, Vt100FramebufferConsole, FONT_GLYPH_H, FONT_GLYPH_W,
};

use alloc::sync::Arc;
use alloc::vec::Vec;

use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SharedMemGrant,
    SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::boot_proto::FramebufferInfo;
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub const K_GOP_FB_GET_MODE_INFO: u32 = 0;
pub const K_GOP_FB_FILL_RECT: u32 = 1;

static GOP_FB_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: K_GOP_FB_GET_MODE_INFO,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(4),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_GOP_FB_FILL_RECT,
        scalar_in: CountSpec::Exact(5), // x, y, w, h, bgrx_color
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1), // pixels_painted
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

struct GopFbHw {
    info: FramebufferInfo,
    vram: Revocable<IoMem>,
    mapped_pages: usize,
    _fallback_frame: Option<PhysFrame>,
}

pub struct AppleGopFramebufferService {
    hw: Arc<GopFbHw>,
}

impl ServiceInstance for AppleGopFramebufferService {
    fn class_name(&self) -> &'static str {
        "AppleGOPFramebuffer"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string("display0"));
        out.insert("FramebufferPhysAddr", OsValue::u64(self.hw.info.phys_addr));
        out.insert("Width", OsValue::u32(self.hw.info.width));
        out.insert("Height", OsValue::u32(self.hw.info.height));
        out.insert(
            "PixelsPerScanline",
            OsValue::u32(self.hw.info.pixels_per_scanline),
        );
        out.insert("BitsPerPixel", OsValue::u32(32));
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(AppleGopUserClient {
            hw: Arc::clone(&self.hw),
        }))
    }
}

struct AppleGopUserClient {
    hw: Arc<GopFbHw>,
}

impl UserClient for AppleGopUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOFramebufferUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &GOP_FB_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_GOP_FB_GET_MODE_INFO => {
                args.scalars_out.push(self.hw.info.width as u64);
                args.scalars_out.push(self.hw.info.height as u64);
                args.scalars_out
                    .push(self.hw.info.pixels_per_scanline as u64);
                args.scalars_out.push(4);
                Ok(())
            }
            K_GOP_FB_FILL_RECT => {
                let x0 = (args.scalars_in[0] as u32).min(self.hw.info.width);
                let y0 = (args.scalars_in[1] as u32).min(self.hw.info.height);
                let w = args.scalars_in[2] as u32;
                let h = args.scalars_in[3] as u32;
                let color = args.scalars_in[4] as u32;

                let x1 = x0.saturating_add(w).min(self.hw.info.width);
                let y1 = y0.saturating_add(h).min(self.hw.info.height);
                let guard = self.hw.vram.try_access().ok_or(KernReturn::IoNoDevice)?;

                let stride = self.hw.info.pixels_per_scanline as usize;
                let mut painted = 0u64;
                for y in y0..y1 {
                    for x in x0..x1 {
                        let byte_off = ((y as usize) * stride + (x as usize)) * 4;
                        if byte_off + 4 <= guard.len() {
                            guard
                                .write_u32(byte_off, color)
                                .map_err(|_| KernReturn::Failure)?;
                            painted += 1;
                        }
                    }
                }
                args.scalars_out.push(painted);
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
        if memory_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let base_pa = self.hw.info.phys_addr & !0xFFFu64;
        let mut phys_frames = Vec::with_capacity(self.hw.mapped_pages);
        for i in 0..self.hw.mapped_pages {
            phys_frames.push(base_pa + (i as u64) * (PAGE_SIZE as u64));
        }
        Ok(SharedMemGrant {
            phys_frames,
            writable: true,
        })
    }
}

/// Registers the UEFI GOP framebuffer into `IoRegistry` as `AppleGOPFramebuffer`.
pub fn register_gop_framebuffer(
    registry: &Arc<IoRegistry>,
    fb_info: FramebufferInfo,
) -> Result<(Arc<RegistryEntry>, u64), KernReturn> {
    let map_window_bytes = if fb_info.is_present() {
        (fb_info.size_bytes as usize).min(16 * PAGE_SIZE).max(PAGE_SIZE)
    } else {
        PAGE_SIZE
    };

    let (effective_info, vram, fallback_frame) = if fb_info.is_present() {
        let io = IoMem::map_mmio(fb_info.phys_addr, map_window_bytes)
            .map_err(|_| KernReturn::IoNoDevice)?;
        (fb_info, Revocable::new(io), None)
    } else {
        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = frame.phys_addr();
        let io = IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::IoNoDevice)?;
        let synth = FramebufferInfo {
            phys_addr: pa,
            size_bytes: PAGE_SIZE as u64,
            width: 320,
            height: 2,
            pixels_per_scanline: 320,
            format: fb_info.format,
        };
        (synth, Revocable::new(io), Some(frame))
    };

    let mapped_pages = (map_window_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
    let phys_base = effective_info.phys_addr;
    let svc = Arc::new(AppleGopFramebufferService {
        hw: Arc::new(GopFbHw {
            info: effective_info,
            vram,
            mapped_pages,
            _fallback_frame: fallback_frame,
        }),
    });

    let node = RegistryEntry::with_service(
        "AppleGOPFramebuffer@0",
        "org.rxnu.driver.AppleGOPFramebuffer",
        svc,
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    Ok((node, phys_base))
}
