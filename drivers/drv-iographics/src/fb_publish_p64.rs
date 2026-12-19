#![forbid(unsafe_code)]

//! `PublishedFramebufferTree` and `publish_framebuffer_tree` registry publication helper.

use alloc::format;
use alloc::sync::Arc;
use rio_kit::{IoRegistry, RegistryEntry, ServiceInstance};

use crate::display::{
    parse_edid_identity, synthesize_default_edid_128, AppleDisplayService, IoDisplayConnectService,
    IoDisplayWranglerService,
};
use crate::framebuffer::{DisplayModeDesc, FramebufferBackend, IoFramebufferService};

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
