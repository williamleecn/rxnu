#![forbid(unsafe_code)]

//! Darwin 24 (`Darwin 24 x86_64`, `IOSurface-372`) `IOSurfaceRoot` / `IOSurfaceRootUserClient`
//! Cross-Task Zero-Copy Shared Pixel Backing Registry for `WindowServer` (`CARenderServer`) and
//! `Recovery Springboard.app` (`AppKit` / `CoreGraphics` / `CABackingStore`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
pub(crate) use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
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

/// Number of cache-line-aligned `IrqRwLock` shards partitioning `IoSurfaceSharedRegistry`.
pub const IOSURFACE_SHARD_COUNT: usize = 16;

/// Lock-free presence flag for `GLOBAL_IOSURFACE_SHARED_REGISTRY` fast-path checks.
static HAS_GLOBAL_IOSURFACE_REGISTRY: AtomicBool = AtomicBool::new(false);
static GLOBAL_IOSURFACE_SHARED_REGISTRY: IrqRwLock<Option<Arc<IoSurfaceSharedRegistry>>> =
    IrqRwLock::new(None);

pub fn set_global_shared_iosurface_registry(reg: Arc<IoSurfaceSharedRegistry>) {
    *GLOBAL_IOSURFACE_SHARED_REGISTRY.write() = Some(reg);
    HAS_GLOBAL_IOSURFACE_REGISTRY.store(true, Ordering::Release);
}

pub fn global_shared_iosurface_registry() -> Option<Arc<IoSurfaceSharedRegistry>> {
    if !HAS_GLOBAL_IOSURFACE_REGISTRY.load(Ordering::Acquire) {
        return None;
    }
    GLOBAL_IOSURFACE_SHARED_REGISTRY.read().clone()
}

/// Returns whether a global shared `IOSurface` registry has been installed (lock-free).
#[inline]
pub fn has_global_shared_iosurface_registry() -> bool {
    HAS_GLOBAL_IOSURFACE_REGISTRY.load(Ordering::Acquire)
}

const MACH_PORT_TOKEN_MAGIC: u64 = 0x494F_5350_0000_0000;

/// SplitMix64 hash mapping `surface_id` uniformly across the 16 `IrqRwLock` shards.
#[inline]
pub fn iosurface_shard_index(surface_id: u32) -> usize {
    let mut z = (surface_id as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z as usize) & (IOSURFACE_SHARD_COUNT - 1)
}

/// Single 64-byte cache-line-aligned shard protecting a disjoint subset of surfaces.
#[repr(align(64))]
pub(crate) struct SurfaceShard {
    pub(crate) map: IrqRwLock<BTreeMap<u32, Arc<SharedIoSurfaceBacking>>>,
}

impl SurfaceShard {
    fn new() -> Self {
        Self {
            map: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

/// Alignment (bytes) of each `SurfaceShard` for cache-line isolation verification.
#[inline]
pub fn surface_shard_align_bytes() -> usize {
    core::mem::align_of::<SurfaceShard>()
}

/// Size / array stride (bytes) of each `SurfaceShard`.
#[inline]
pub fn surface_shard_stride_bytes() -> usize {
    core::mem::size_of::<SurfaceShard>()
}

/// Compatibility shim keeping `iosurface_shared_backing_p65.rs` (`self.inner.lock()`) operating
/// directly over the 16 sharded `IrqRwLock` maps with zero global spinlock contention.
pub(crate) struct RegistryInnerCompat {
    shards: Arc<[SurfaceShard; IOSURFACE_SHARD_COUNT]>,
    active_surfaces: Arc<AtomicUsize>,
}

impl RegistryInnerCompat {
    pub(crate) fn lock(&self) -> RegistryInnerGuard<'_> {
        let mut surfaces = BTreeMap::new();
        for shard in self.shards.iter() {
            let guard = shard.map.read();
            for (&sid, surf) in guard.iter() {
                surfaces.insert(sid, Arc::clone(surf));
            }
        }
        let snapshot_ids: Vec<u32> = surfaces.keys().copied().collect();
        RegistryInnerGuard {
            compat: self,
            snapshot_ids,
            surfaces,
        }
    }
}

pub(crate) struct RegistryInnerGuard<'a> {
    compat: &'a RegistryInnerCompat,
    snapshot_ids: Vec<u32>,
    pub(crate) surfaces: BTreeMap<u32, Arc<SharedIoSurfaceBacking>>,
}

impl Drop for RegistryInnerGuard<'_> {
    fn drop(&mut self) {
        for &sid in &self.snapshot_ids {
            if !self.surfaces.contains_key(&sid) {
                let mut shard = self.compat.shards[iosurface_shard_index(sid)].map.write();
                let should_remove = shard
                    .get(&sid)
                    .is_some_and(|s| !s.alive.load(Ordering::Acquire));
                if should_remove && shard.remove(&sid).is_some() {
                    self.compat.active_surfaces.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }
}

pub struct IoSurfaceSharedRegistry {
    next_surface_id: AtomicU32,
    next_token_seq: AtomicU64,
    active_surfaces: Arc<AtomicUsize>,
    surface_shards: Arc<[SurfaceShard; IOSURFACE_SHARD_COUNT]>,
    port_tokens: IrqRwLock<BTreeMap<u64, u32>>,
    cv_bridged_keys: IrqRwLock<Vec<String>>,
    pub(crate) inner: RegistryInnerCompat,
}

impl Default for IoSurfaceSharedRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl IoSurfaceSharedRegistry {
    pub fn new() -> Self {
        let active_surfaces = Arc::new(AtomicUsize::new(0));
        let surface_shards: Arc<[SurfaceShard; IOSURFACE_SHARD_COUNT]> =
            Arc::new(core::array::from_fn(|_| SurfaceShard::new()));
        let inner = RegistryInnerCompat {
            shards: Arc::clone(&surface_shards),
            active_surfaces: Arc::clone(&active_surfaces),
        };
        Self {
            next_surface_id: AtomicU32::new(1),
            next_token_seq: AtomicU64::new(1),
            active_surfaces,
            surface_shards,
            port_tokens: IrqRwLock::new(BTreeMap::new()),
            cv_bridged_keys: IrqRwLock::new(Vec::new()),
            inner,
        }
    }

    #[inline]
    fn shard(&self, surface_id: u32) -> &SurfaceShard {
        &self.surface_shards[iosurface_shard_index(surface_id)]
    }

    /// Returns the number of live surfaces currently stored in the given shard index.
    pub fn shard_surface_count(&self, shard_idx: usize) -> usize {
        if shard_idx >= IOSURFACE_SHARD_COUNT {
            return 0;
        }
        self.surface_shards[shard_idx].map.read().len()
    }

    pub fn set_cv_bridged_keys(&self, keys: Vec<String>) {
        *self.cv_bridged_keys.write() = keys;
    }

    pub fn cv_bridged_keys(&self) -> Vec<String> {
        self.cv_bridged_keys.read().clone()
    }

    pub fn active_surface_count(&self) -> usize {
        self.active_surfaces.load(Ordering::Relaxed)
    }

    pub fn port_token_count(&self) -> usize {
        self.port_tokens.read().len()
    }

    pub fn get_surface(&self, surface_id: u32) -> Option<Arc<SharedIoSurfaceBacking>> {
        self.shard(surface_id).map.read().get(&surface_id).cloned()
    }

    pub fn surface_phys_frames(&self, surface_id: u32) -> Option<Vec<u64>> {
        self.get_surface(surface_id).map(|s| s.phys_frames())
    }

    pub fn create_surface(
        &self,
        creator_pid: u32,
        spec: IoSurfaceCreateSpec,
    ) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let prev = self.active_surfaces.fetch_add(1, Ordering::AcqRel);
        if prev >= K_IOSURFACE_MAX_SURFACES {
            self.active_surfaces.fetch_sub(1, Ordering::Relaxed);
            return Err(KernReturn::ResourceShortage);
        }
        let sid = self.next_surface_id.fetch_add(1, Ordering::Relaxed).max(1);
        let surf = Arc::new(SharedIoSurfaceBacking::new(
            sid,
            creator_pid,
            spec,
            0x5258_494F_0000_0000u64 | (sid as u64),
        ));
        self.shard(sid).map.write().insert(sid, Arc::clone(&surf));
        Ok(surf)
    }

    pub fn lookup_surface_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        {
            let mut m = surf.meta.write();
            let slot = m.per_task_refs.entry(caller_pid).or_insert(0);
            *slot = slot.saturating_add(1);
        }
        Ok(surf)
    }

    pub fn create_mach_port_token(&self, surface_id: u32) -> Result<u64, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        let token = MACH_PORT_TOKEN_MAGIC | self.next_token_seq.fetch_add(1, Ordering::Relaxed);
        self.port_tokens.write().insert(token, surface_id);
        {
            let mut m = surf.meta.write();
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
        let sid = if consume_token {
            self.port_tokens.write().remove(&token)
        } else {
            self.port_tokens.read().get(&token).copied()
        }
        .ok_or(KernReturn::IoNotFound)?;
        let surf = self.get_surface(sid).ok_or(KernReturn::IoNotFound)?;
        {
            let mut m = surf.meta.write();
            if consume_token && m.mach_port_refs > 0 {
                m.mach_port_refs -= 1;
            }
            let slot = m.per_task_refs.entry(caller_pid).or_insert(0);
            *slot = slot.saturating_add(1);
        }
        Ok(surf)
    }

    pub fn release_port_token(&self, token: u64) {
        let Some(sid) = self.port_tokens.write().remove(&token) else {
            return;
        };
        let mut shard = self.shard(sid).map.write();
        let Some(surf) = shard.get(&sid).cloned() else {
            return;
        };
        let dead = {
            let mut m = surf.meta.write();
            m.mach_port_refs = m.mach_port_refs.saturating_sub(1);
            m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0
        };
        if dead {
            surf.alive.store(false, Ordering::Release);
            if shard.remove(&sid).is_some() {
                self.active_surfaces.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    pub fn release_surface_for_task(
        &self,
        caller_pid: u32,
        surface_id: u32,
    ) -> Result<bool, KernReturn> {
        let mut shard = self.shard(surface_id).map.write();
        let surf = shard
            .get(&surface_id)
            .cloned()
            .ok_or(KernReturn::IoNotFound)?;
        let dead = {
            let mut m = surf.meta.write();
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
            if shard.remove(&surface_id).is_some() {
                self.active_surfaces.fetch_sub(1, Ordering::Relaxed);
            }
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
}

#[path = "iosurface_user_client.rs"]
mod iosurface_user_client;
pub use iosurface_user_client::*;

#[path = "iosurface_shared_backing_p65.rs"]
mod iosurface_shared_backing_p65;
