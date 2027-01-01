#![forbid(unsafe_code)]

//! 16-Shard 64B-Aligned System/Domain Mach Bootstrap Service Directory
//! (`launchd` XPC / Mach service namespace, Darwin 25 / macOS 26.7.3 Tahoe).

use crate::{IpcPort, KernReturn};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

/// Number of cache-line-aligned shards backing [`BootstrapSpace`].
pub const BOOTSTRAP_SHARD_COUNT: usize = 16;

const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Computes the shard index in `0..BOOTSTRAP_SHARD_COUNT` for `name`
/// using 64-bit FNV-1a followed by SplitMix64 avalanche mixing.
#[inline]
pub const fn bootstrap_shard_index(name: &str) -> usize {
    let bytes = name.as_bytes();
    let mut hash = FNV_OFFSET_BASIS_64;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(FNV_PRIME_64);
        i += 1;
    }
    (splitmix64(hash) as usize) & (BOOTSTRAP_SHARD_COUNT - 1)
}

/// Alignment in bytes of each shard entry (64-byte cache-line isolation).
#[inline]
pub const fn bootstrap_shard_align_bytes() -> usize {
    align_of::<BootstrapShard>()
}

/// Size (and array element stride) in bytes of each shard entry.
#[inline]
pub const fn bootstrap_shard_size_bytes() -> usize {
    size_of::<BootstrapShard>()
}

#[repr(align(64))]
struct BootstrapShard {
    inner: IrqRwLock<BTreeMap<String, Arc<IpcPort>>>,
}

impl BootstrapShard {
    const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
        }
    }
}

/// System/domain Mach Bootstrap service directory (`launchd` XPC / Mach service namespace).
///
/// Partitioned across [`BOOTSTRAP_SHARD_COUNT`] 64-byte cache-line-aligned [`IrqRwLock`] shards
/// to eliminate lock contention across concurrent `launchd` / XPC `bootstrap_look_up`,
/// `bootstrap_check_in`, and `bootstrap_register` calls.
pub struct BootstrapSpace {
    shards: [BootstrapShard; BOOTSTRAP_SHARD_COUNT],
    service_count: AtomicUsize,
}

impl BootstrapSpace {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            shards: [const { BootstrapShard::new() }; BOOTSTRAP_SHARD_COUNT],
            service_count: AtomicUsize::new(0),
        })
    }

    #[inline]
    fn shard_for(&self, name: &str) -> &BootstrapShard {
        &self.shards[bootstrap_shard_index(name)]
    }

    /// Returns the total number of registered service entries in O(1) lock-free time.
    #[inline]
    pub fn len(&self) -> usize {
        self.service_count.load(Ordering::Acquire)
    }

    /// Returns `true` if no services are currently registered (O(1) lock-free).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of service entries stored in shard `idx`, or `0` if out of range.
    pub fn shard_service_count(&self, idx: usize) -> usize {
        if idx >= BOOTSTRAP_SHARD_COUNT {
            return 0;
        }
        self.shards[idx].inner.read().len()
    }

    pub fn register(&self, name: &str, port: Arc<IpcPort>) -> Result<(), KernReturn> {
        self.register_checked(name, port, 0)
    }

    /// Privilege-aware Mach Bootstrap registration (`launchd` / `bootstrap_register` `#404`):
    /// - Rejects unprivileged (`caller_uid != 0`) callers attempting to claim system-reserved
    ///   `com.apple.*` or `org.rxnu.system.*` namespaces;
    /// - Rejects unprivileged (`caller_uid != 0`) callers attempting to overwrite/hijack an
    ///   already-active registered service endpoint!
    pub fn register_checked(
        &self,
        name: &str,
        port: Arc<IpcPort>,
        caller_uid: u32,
    ) -> Result<(), KernReturn> {
        if name.is_empty() || name.len() > 255 || !port.is_active() {
            return Err(KernReturn::InvalidArgument);
        }
        if caller_uid != 0
            && (name.starts_with("com.apple.") || name.starts_with("org.rxnu.system."))
        {
            return Err(KernReturn::BootstrapNotPrivileged);
        }
        let mut g = self.shard_for(name).inner.write();
        if caller_uid != 0 {
            if let Some(existing) = g.get(name) {
                if existing.is_active() {
                    return Err(KernReturn::BootstrapServiceActive);
                }
            }
        }
        if g.insert(String::from(name), port).is_none() {
            self.service_count.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub fn look_up(&self, name: &str) -> Result<Arc<IpcPort>, KernReturn> {
        let port = self
            .shard_for(name)
            .inner
            .read()
            .get(name)
            .cloned()
            .ok_or(KernReturn::BootstrapUnknownService)?;
        if !port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        Ok(port)
    }

    /// Removes `name` from the namespace, returning the previously registered port if present.
    pub fn unregister_service(&self, name: &str) -> Option<Arc<IpcPort>> {
        let mut g = self.shard_for(name).inner.write();
        let removed = g.remove(name);
        if removed.is_some() {
            self.service_count.fetch_sub(1, Ordering::Release);
        }
        removed
    }

    /// Returns `true` if `name` is currently present in the namespace.
    pub fn contains_service(&self, name: &str) -> bool {
        self.shard_for(name).inner.read().contains_key(name)
    }

    /// Snapshots all registered service names in sorted order, locking at most one shard at a time.
    pub fn list_service_names(&self) -> Vec<String> {
        let mut names = Vec::with_capacity(self.len());
        for shard in &self.shards {
            let g = shard.inner.read();
            names.extend(g.keys().cloned());
        }
        names.sort();
        names
    }
}
