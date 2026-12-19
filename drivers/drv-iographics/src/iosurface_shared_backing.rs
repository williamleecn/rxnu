#![forbid(unsafe_code)]

//! Darwin 24 (`macOS 15.2 x86_64`, `IOSurface-372`) `IOSurfaceRoot` / `IOSurfaceRootUserClient`
//! Cross-Task Zero-Copy Shared Pixel Backing Registry for `WindowServer` (`CARenderServer`) and
//! `Recovery Springboard.app` (`AppKit` / `CoreGraphics` / `CABackingStore`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
pub(crate) use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};

use crate::wire::SharedPageBuffer;

#[path = "iosurface_create_spec.rs"]
mod iosurface_create_spec;
pub use iosurface_create_spec::*;

#[path = "iosurface_backing_entry.rs"]
mod iosurface_backing_entry;
pub use iosurface_backing_entry::SharedIoSurfaceBacking;
pub(crate) use iosurface_backing_entry::{
    approx_osvalue_wire_bytes, put_u32, put_u64, read_le_u32, read_le_u64,
};

static GLOBAL_IOSURFACE_SHARED_REGISTRY: IrqSpinLock<Option<Arc<IoSurfaceSharedRegistry>>> =
    IrqSpinLock::new(None);

pub fn set_global_shared_iosurface_registry(reg: Arc<IoSurfaceSharedRegistry>) {
    *GLOBAL_IOSURFACE_SHARED_REGISTRY.lock() = Some(reg);
}

pub fn global_shared_iosurface_registry() -> Option<Arc<IoSurfaceSharedRegistry>> {
    GLOBAL_IOSURFACE_SHARED_REGISTRY.lock().clone()
}

const MACH_PORT_TOKEN_MAGIC: u64 = 0x494F_5350_0000_0000;

struct RegistryInner {
    surfaces: BTreeMap<u32, Arc<SharedIoSurfaceBacking>>,
    port_tokens: BTreeMap<u64, u32>,
}

pub struct IoSurfaceSharedRegistry {
    next_surface_id: AtomicU32,
    next_token_seq: AtomicU64,
    inner: IrqSpinLock<RegistryInner>,
}

impl Default for IoSurfaceSharedRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl IoSurfaceSharedRegistry {
    pub fn new() -> Self {
        Self {
            next_surface_id: AtomicU32::new(1),
            next_token_seq: AtomicU64::new(1),
            inner: IrqSpinLock::new(RegistryInner {
                surfaces: BTreeMap::new(),
                port_tokens: BTreeMap::new(),
            }),
        }
    }

    pub fn active_surface_count(&self) -> usize {
        self.inner.lock().surfaces.len()
    }
    pub fn port_token_count(&self) -> usize {
        self.inner.lock().port_tokens.len()
    }
    pub fn get_surface(&self, surface_id: u32) -> Option<Arc<SharedIoSurfaceBacking>> {
        self.inner.lock().surfaces.get(&surface_id).cloned()
    }
    pub fn surface_phys_frames(&self, surface_id: u32) -> Option<Vec<u64>> {
        self.get_surface(surface_id).map(|s| s.phys_frames())
    }

    pub fn create_surface(
        &self,
        creator_pid: u32,
        spec: IoSurfaceCreateSpec,
    ) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let mut g = self.inner.lock();
        if g.surfaces.len() >= K_IOSURFACE_MAX_SURFACES {
            return Err(KernReturn::ResourceShortage);
        }
        let sid = self.next_surface_id.fetch_add(1, Ordering::Relaxed).max(1);
        let surf = Arc::new(SharedIoSurfaceBacking::new(
            sid,
            creator_pid,
            spec,
            0x5258_494F_0000_0000u64 | (sid as u64),
        ));
        g.surfaces.insert(sid, Arc::clone(&surf));
        Ok(surf)
    }

    pub fn lookup_surface_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        {
            let mut m = surf.meta.lock();
            let slot = m.per_task_refs.entry(caller_pid).or_insert(0);
            *slot = slot.saturating_add(1);
        }
        Ok(surf)
    }

    pub fn create_mach_port_token(&self, surface_id: u32) -> Result<u64, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g
            .surfaces
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let token = MACH_PORT_TOKEN_MAGIC | self.next_token_seq.fetch_add(1, Ordering::Relaxed);
        g.port_tokens.insert(token, surface_id);
        drop(g);
        {
            let mut m = surf.meta.lock();
            m.mach_port_refs = m.mach_port_refs.saturating_add(1);
        }
        Ok(token)
    }

    pub fn lookup_from_mach_port_token(
        &self,
        caller_pid: u32,
        token: u64,
        consume_token: bool,
    ) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let surf = {
            let mut g = self.inner.lock();
            let sid = if consume_token {
                g.port_tokens.remove(&token)
            } else {
                g.port_tokens.get(&token).copied()
            }
            .ok_or(KernReturn::IoNotFound)?;
            g.surfaces.get(&sid).cloned().ok_or(KernReturn::IoNotFound)?
        };
        {
            let mut m = surf.meta.lock();
            if consume_token && m.mach_port_refs > 0 {
                m.mach_port_refs -= 1;
            }
            let slot = m.per_task_refs.entry(caller_pid).or_insert(0);
            *slot = slot.saturating_add(1);
        }
        Ok(surf)
    }

    pub fn release_port_token(&self, token: u64) {
        let mut g = self.inner.lock();
        let Some(sid) = g.port_tokens.remove(&token) else {
            return;
        };
        let Some(surf) = g.surfaces.get(&sid).cloned() else {
            return;
        };
        let dead = {
            let mut m = surf.meta.lock();
            m.mach_port_refs = m.mach_port_refs.saturating_sub(1);
            m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0
        };
        if dead {
            surf.alive.store(false, Ordering::Release);
            g.surfaces.remove(&sid);
        }
    }

    pub fn release_surface_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<bool, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g
            .surfaces
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let dead = {
            let mut m = surf.meta.lock();
            if let Some(cnt) = m.per_task_refs.get_mut(&caller_pid) {
                if *cnt > 1 {
                    *cnt -= 1;
                } else {
                    m.per_task_refs.remove(&caller_pid);
                }
            }
            m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0
        };
        if dead {
            surf.alive.store(false, Ordering::Release);
            g.surfaces.remove(&surface_id);
        }
        Ok(dead)
    }

    fn send_zero_use_notify(port: &Arc<IpcPort>, refcon: u64, surface_id: u32) {
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&refcon.to_le_bytes());
        payload.extend_from_slice(&(surface_id as u64).to_le_bytes());
        let _ = port.enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_IOSURFACE_USE_ZERO_NOTIFY_MSG_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload,
        });
    }

    pub fn detach_process(&self, pid: u32) -> usize {
        let (count, notifies) = {
            let mut g = self.inner.lock();
            let (mut reaped, mut notifies) = (Vec::new(), Vec::new());
            for (&sid, surf) in g.surfaces.iter() {
                let mut m = surf.meta.lock();
                m.per_task_refs.remove(&pid);
                if let Some(leaked) = m.per_task_use.remove(&pid).filter(|&n| n > 0) {
                    let prev = surf
                        .atomic_use_count
                        .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                            Some(u.saturating_sub(leaked))
                        })
                        .unwrap_or(0);
                    let rem = prev.saturating_sub(leaked);
                    surf.state_page.lock().write_u64(0x18, rem as u64);
                    if rem == 0 {
                        if let Some((p, rc)) = m.zero_use_notify.clone() {
                            notifies.push((p, rc, sid));
                        }
                    }
                }
                if m.zero_use_notify.as_ref().is_some_and(|(p, _)| !p.is_active()) {
                    m.zero_use_notify = None;
                }
                if m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0 {
                    surf.alive.store(false, Ordering::Release);
                    reaped.push(sid);
                }
            }
            let count = reaped.len();
            for sid in reaped {
                g.surfaces.remove(&sid);
            }
            (count, notifies)
        };
        for (port, refcon, sid) in notifies {
            Self::send_zero_use_notify(&port, refcon, sid);
        }
        count
    }

    pub fn lock_surface(&self, surface_id: u32, options: u32) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .lock_fast(options))
    }

    pub fn unlock_surface(&self, surface_id: u32, options: u32) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .unlock_fast(options))
    }

    pub fn increment_use_count(&self, surface_id: u32) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .increment_use_fast())
    }

    pub fn increment_use_count_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<u32, KernReturn> {
        Ok(self
            .get_surface(surface_id)
            .ok_or(KernReturn::IoNotFound)?
            .increment_use_for_task(caller_pid))
    }

    pub fn decrement_use_count(&self, surface_id: u32) -> Result<u32, KernReturn> {
        self.decrement_use_count_for_task(0, surface_id)
    }

    pub fn decrement_use_count_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<u32, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g
            .surfaces
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let (rem_use, notify_opt, destroy_now) = {
            let mut m = surf.meta.lock();
            let key = [caller_pid, surf.creator_pid]
                .into_iter()
                .find(|k| m.per_task_use.contains_key(k))
                .or_else(|| m.per_task_use.keys().next().copied());
            if let Some(k) = key {
                if let Some(c) = m.per_task_use.get_mut(&k) {
                    if *c > 1 {
                        *c -= 1;
                    } else {
                        m.per_task_use.remove(&k);
                    }
                }
            }
            let rem = surf
                .atomic_use_count
                .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                    Some(u.saturating_sub(1))
                })
                .unwrap_or(0)
                .saturating_sub(1);
            surf.state_page.lock().write_u64(0x18, rem as u64);
            let notify = if rem == 0 {
                m.zero_use_notify.clone()
            } else {
                None
            };
            (
                rem,
                notify,
                rem == 0 && m.per_task_refs.is_empty() && m.mach_port_refs == 0,
            )
        };
        if destroy_now {
            surf.alive.store(false, Ordering::Release);
            g.surfaces.remove(&surface_id);
        }
        drop(g);
        if let Some((port, refcon)) = notify_opt {
            Self::send_zero_use_notify(&port, refcon, surface_id);
        }
        Ok(rem_use)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn composite_surface_rect_to_target(
        &self,
        surface_id: u32,
        src_x: u32,
        src_y: u32,
        width: u32,
        height: u32,
        dst_buf: &mut SharedPageBuffer,
        dst_stride_bytes: usize,
        dst_x: u32,
        dst_y: u32,
    ) -> Result<usize, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        if src_x >= surf.spec.width || src_y >= surf.spec.height || width == 0 || height == 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let (copy_w, copy_h) = (
            width.min(surf.spec.width - src_x) as usize,
            height.min(surf.spec.height - src_y) as usize,
        );
        let (row_bytes, src_stride) = (copy_w.saturating_mul(4), surf.spec.bytes_per_row as usize);
        let src_guard = surf.pixel_backing.lock();
        let mut row_buf = vec![0u8; row_bytes];
        let mut copied = 0usize;
        for row in 0..copy_h {
            let s_off = ((src_y as usize) + row)
                .saturating_mul(src_stride)
                .saturating_add((src_x as usize) * 4);
            let d_off = ((dst_y as usize) + row)
                .saturating_mul(dst_stride_bytes)
                .saturating_add((dst_x as usize) * 4);
            if src_guard.read_bytes_into(s_off, &mut row_buf) {
                dst_buf.write_bytes(d_off, &row_buf);
                copied += row_bytes;
            }
        }
        Ok(copied)
    }
}

#[path = "iosurface_user_client.rs"]
mod iosurface_user_client;
pub use iosurface_user_client::*;
