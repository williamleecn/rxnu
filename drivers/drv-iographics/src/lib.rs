#![no_std]
#![forbid(unsafe_code)]

//! `drv-iographics` — 100% `#![forbid(unsafe_code)]` macOS 15.2 native graphics stack Layer 2:
//! - `IOGraphicsFamily`: `IOFramebuffer`, `IOFramebufferUserClient` (selectors `0..=20`),
//!   `IOFramebufferSharedUserClient`, `StdFBShmem_t`, WindowServer rendezvous & VBL notifications,
//!   `IODisplayConnect`, `AppleDisplay` (EDID), and `IODisplayWrangler`.
//! - `IOAcceleratorFamily2`: `IOGraphicsAccelerator2` / `IOAccelerator` and all 8 Metal/GL/Pipe
//!   UserClients (`Surface`, `GLContext`, `2DContext`, `DisplayPipe`, `Device`, `SharedUserClient`,
//!   `CLContext`, `CommandQueue`).
//! - `IOHIDSystem`: `EvGlobals` shared event ring, Linux evdev -> `NXEvent` translation,
//!   `IOHIDUserClient`, and `IOHIDParamUserClient`.

extern crate alloc;

pub mod accel_clients;
pub mod accelerator;
pub mod consts;
pub mod display;
pub mod fb_user_client;
pub mod framebuffer;
pub mod hid_system;
pub mod wire;

pub use accelerator::*;
pub use consts::*;
pub use display::*;
pub use framebuffer::*;
pub use hid_system::*;
pub use wire::*;
