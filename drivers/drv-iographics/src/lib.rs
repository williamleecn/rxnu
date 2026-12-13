#![no_std]
#![forbid(unsafe_code)]

//! `drv-iographics` — 100% `#![forbid(unsafe_code)]` macOS 15.2 native graphics stack Layer 2:
//! - `IOGraphicsFamily`: `IOFramebuffer`, `IOFramebufferUserClient` (selectors `0..=25`),
//!   `IOFramebufferSharedUserClient`, `StdFBShmem_t`, WindowServer rendezvous & 60Hz VBL
//!   `OSNotificationHeader64` notifications, `IODisplayConnect`, `AppleDisplay` (EDID),
//!   and `IODisplayWrangler`.
//! - `IOAcceleratorFamily2`: `IOGraphicsAccelerator2` / `IOAccelerator` and all 8 Metal/GL/Pipe
//!   UserClients (`Surface`, `GLContext`, `2DContext`, `DisplayPipe`, `Device`, `SharedUserClient`,
//!   `CLContext`, `CommandQueue`) integrated with `IoSurfaceSharedRegistry`.
//! - `IOSurfaceRoot`: Darwin 24 (`IOSurface-372`) cross-task zero-copy shared pixel backing registry.
//! - `IOHIDSystem`: `EvOffsets` + `EvGlobals` shared event ring, Linux evdev -> `NXEvent` translation,
//!   `IOHIDUserClient` (`type 1`), `IOHIDParamUserClient` (`type 0`), & `IOHIDEventSystem` (`type 3`).

extern crate alloc;

pub mod accel_clients;
pub mod accelerator;
pub mod consts;
pub mod display;
pub mod fb_user_client;
pub mod framebuffer;
pub mod hid_keymap;
pub mod hid_system;
pub mod iosurface_shared_backing;
pub mod shmem_wire;
pub mod wire;

pub use accelerator::*;
pub use consts::*;
pub use display::*;
pub use framebuffer::*;
pub use hid_system::*;
pub use iosurface_shared_backing::*;
pub use wire::*;
