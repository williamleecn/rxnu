#![forbid(unsafe_code)]

//! Stage M204 (`v39.4.0`, Phase XLI) — 100% `#![forbid(unsafe_code)]` BSD `/dev/v9p0` OASIS
//! VirtIO 1.2 Plan 9 `9P2000.L` IPC Tag RPC Transport (`virtio-9p-pci`, `1af4:1049`, Secondary
//! PCIe Bus `08:00.0` behind `00:1e.7` `pcie-root-port` `rp8`, Intel VT-d Domain `41`,
//! `IOVA = 0x5200_0000`) Device Introspection & `Tversion` / `Tattach+Tclunk` Virtqueue RPC Probe
//! Character Device Subsystem, Hardware Bridge Hooks, Deterministic Host Fallback, Human-Readable
//! Status `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry (`sysctl [1, 285]`
//! `kern.pci_virtio_9p_summary`).

#[path = "pci_virtio_9p_ext.rs"]
mod pci_virtio_9p_ext;

use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_virtio_9p_consts::*;
use crate::proc::BsdProcess;

/// Type alias matching `&Process` / `&BsdProcess` character device `ioctl` conventions.
pub type Process = BsdProcess;

/// Hardware VirtIO-9P (`1af4:1049`)
/// `(pci_bus, mount_tag_16b, mount_tag_len, negotiated_msize, bar4_len_bytes, dma_iova_base)`
/// device query callback registered by `virtio_9p_boot.rs`.
pub type Virtio9pHwInfoFn = fn() -> Option<(u8, [u8; 16], u8, u32, u64, u64)>;

/// Hardware VirtIO-9P (`1af4:1049`) `9P2000.L` `Tversion` (`op = 1`) & `Tattach + Tclunk`
/// (`op = 2`) Split Virtqueue `0` DMA RPC probe callback
/// `(op, requested_msize, probe_cookie) -> Option<(negotiated_msize, completed_rpcs, digest64)>`
/// registered by `virtio_9p_boot.rs`.
pub type Virtio9pHwRpcProbeFn = fn(u32, u32, u64) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct Virtio9pHwHooks {
    info_fn: Option<Virtio9pHwInfoFn>,
    probe_fn: Option<Virtio9pHwRpcProbeFn>,
}

impl Virtio9pHwHooks {
    const fn empty() -> Self {
        Self {
            info_fn: None,
            probe_fn: None,
        }
    }

    #[inline]
    const fn is_present(&self) -> bool {
        self.info_fn.is_some() || self.probe_fn.is_some()
    }
}

static HAS_PCI_VIRTIO_9P_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_VIRTIO_9P_HW_HOOKS: IrqRwLock<Virtio9pHwHooks> =
    IrqRwLock::new(Virtio9pHwHooks::empty());

/// Global static `/dev/v9p0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_VIRTIO_9P: PciVirtio9pSubsystem = PciVirtio9pSubsystem::new();

/// Registers live PCI `1af4:1049` (`virtio-9p-pci` / `v9p0`) device info and `9P2000.L` Virtqueue
/// RPC probe bridge callbacks from `virtio_9p_boot.rs`.
pub fn register_pci_virtio_9p_hw_hooks(
    info_fn: Option<Virtio9pHwInfoFn>,
    probe_fn: Option<Virtio9pHwRpcProbeFn>,
) {
    let hooks = Virtio9pHwHooks { info_fn, probe_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_VIRTIO_9P_HW_HOOKS.write() = hooks;
    HAS_PCI_VIRTIO_9P_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `virtio-9p-pci` (`1af4:1049`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_virtio_9p() -> bool {
    HAS_PCI_VIRTIO_9P_HW_HOOKS.load(Ordering::Acquire)
}

struct PciVirtio9pMeta {
    hw_attached: bool,
    completed_rpcs: u32,
    last_caller_pid: u32,
    last_op: u32,
    last_requested_msize: u32,
    last_probe_cookie: u64,
    last_negotiated_msize: u32,
    last_completed_rpcs: u32,
    last_reply_digest64: u64,
    snap: PciVirtio9pBsdTelemetrySnapshot,
}

impl PciVirtio9pMeta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            completed_rpcs: 0,
            last_caller_pid: 0,
            last_op: V9P_OP_TVERSION_PROBE,
            last_requested_msize: 0,
            last_probe_cookie: 0,
            last_negotiated_msize: VIRTIO_9P_DEFAULT_MSIZE,
            last_completed_rpcs: 0,
            last_reply_digest64: 0,
            snap: PciVirtio9pBsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciVirtio9pBsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }

    #[inline]
    fn eval_fallback_rpc_probe(
        &mut self,
        op: u32,
        requested_msize: u32,
        probe_cookie: u64,
    ) -> (u32, u32, u64) {
        let negotiated = requested_msize
            .min(self.snap.negotiated_msize.max(VIRTIO_9P_MIN_MSIZE))
            .max(VIRTIO_9P_MIN_MSIZE);
        let rpc_delta = if op == V9P_OP_TATTACH_CLUNK_PROBE { 2 } else { 1 };
        self.completed_rpcs = self.completed_rpcs.saturating_add(rpc_delta);
        let mixed = VIRTIO_9P_FALLBACK_DIGEST_SIG
            ^ probe_cookie.rotate_left(13)
            ^ ((u64::from(op)) << 48)
            ^ (u64::from(negotiated) << 16)
            ^ u64::from(self.completed_rpcs);
        let digest = if mixed == 0 {
            VIRTIO_9P_FALLBACK_DIGEST_SIG
        } else {
            mixed
        };
        (negotiated, self.completed_rpcs, digest)
    }
}

/// Kernel-wide `/dev/v9p0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live VirtIO 1.2 `9P2000.L` (`1af4:1049`) secondary PCIe bus `08:00.0` Modern
/// `BAR4` MMIO & Split Virtqueue `0` RPC probe bridge hooks, deterministic host fallback, and
/// lock-free `SeqLock<PciVirtio9pBsdTelemetrySnapshot>` telemetry.
pub struct PciVirtio9pSubsystem {
    telemetry_seqlock: SeqLock<PciVirtio9pBsdTelemetrySnapshot>,
    meta: IrqRwLock<PciVirtio9pMeta>,
}

impl Default for PciVirtio9pSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciVirtio9pSubsystem {
    /// Const-constructible `/dev/v9p0` subsystem initialized to `virtio-9p-pci` (`1af4:1049`),
    /// secondary PCIe `pci_bus = 8` (`08:00.0` behind `00:1e.7` `rp8`),
    /// `mount_tag = "rxnu_ipc_tag00"` (`tag_len = 14`), `negotiated_msize = 8192`,
    /// `bar4_len_bytes = 16_384`, `dma_iova_base = 0x5200_0000`, and Intel VT-d Domain `41`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciVirtio9pBsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciVirtio9pMeta::new()),
        }
    }

    /// Synchronizes PCI `1af4:1049` (`virtio-9p-pci`) presence, secondary PCIe bus number, 16-byte
    /// IPC mount tag & length, negotiated `9P2000.L` `msize`, Modern MMIO `BAR4` byte span, VT-d
    /// DMA IOVA base, and Intel VT-d domain (`41`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_pci_presence(
        &self,
        present: bool,
        pci_bus: u8,
        mount_tag: [u8; 16],
        tag_len: u8,
        negotiated_msize: u32,
        bar4_len_bytes: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_virtio_9p();
        let (clean_tag, clean_len) = sanitize_virtio_9p_mount_tag(mount_tag, tag_len);
        let mut m = self.meta.write();
        m.hw_attached = present;
        m.snap.pci_bus = if pci_bus == 0 {
            VIRTIO_9P_DEFAULT_BUS
        } else {
            pci_bus
        };
        m.snap.mount_tag = clean_tag;
        m.snap.tag_len = clean_len;
        m.snap.negotiated_msize = if negotiated_msize == 0 {
            VIRTIO_9P_DEFAULT_MSIZE
        } else {
            negotiated_msize.clamp(VIRTIO_9P_MIN_MSIZE, VIRTIO_9P_MAX_MSIZE)
        };
        m.snap.bar4_len_bytes = if bar4_len_bytes == 0 {
            VIRTIO_9P_BAR4_LEN_BYTES_DEFAULT
        } else {
            bar4_len_bytes
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            VIRTIO_9P_DMA_IOVA_BASE
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            VTD_VIRTIO_9P_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `virtio-9p-pci` (`1af4:1049`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_virtio_9p()
    }

    /// Returns cumulative completed `9P2000.L` Virtqueue RPCs tracked by `/dev/v9p0`.
    #[inline]
    pub fn completed_rpcs(&self) -> u32 {
        self.meta.read().completed_rpcs
    }

    /// Returns cumulative `suser` (`euid != 0`) `Eperm` rejections on `V9P_IOC_RPC_PROBE`.
    #[inline]
    pub fn perm_denials(&self) -> u64 {
        self.telemetry_seqlock.read().perm_denials
    }

    /// Alias matching `perm_denials_count()` across Phase XLI BSD subsystems.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.perm_denials()
    }

    /// Samples `(pci_bus, mount_tag_16b, mount_tag_len, negotiated_msize, bar4_len_bytes, dma_iova_base)`
    /// via `Virtio9pHwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `Virtio9pInfoWire`.
    pub fn query_device_info_raw(&self) -> Virtio9pInfoWire {
        let hooks = if HAS_PCI_VIRTIO_9P_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VIRTIO_9P_HW_HOOKS.read()
        } else {
            Virtio9pHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((pci_bus, mount_tag, tag_len, negotiated_msize, bar4_len_bytes, dma_iova_base)) =
            hw_info
        {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if tag_len != 0 && mount_tag != [0u8; 16] {
                let (clean_tag, clean_len) = sanitize_virtio_9p_mount_tag(mount_tag, tag_len);
                m.snap.mount_tag = clean_tag;
                m.snap.tag_len = clean_len;
            }
            if negotiated_msize != 0 {
                m.snap.negotiated_msize =
                    negotiated_msize.clamp(VIRTIO_9P_MIN_MSIZE, VIRTIO_9P_MAX_MSIZE);
            }
            if bar4_len_bytes != 0 {
                m.snap.bar4_len_bytes = bar4_len_bytes;
            }
            if dma_iova_base != 0 {
                m.snap.dma_iova_base = dma_iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        Virtio9pInfoWire::new(
            VIRTIO_9P_VENDOR_ID,
            VIRTIO_9P_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.negotiated_msize,
            u32::from(snap.tag_len),
            snap.mount_tag,
            snap.bar4_len_bytes,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> Virtio9pInfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else increments `perm_denials` & returns `Errno::Eperm`)
    /// `9P2000.L` Virtqueue `0` RPC probe: validates `op` (`1 = TVERSION_PROBE` or
    /// `2 = TATTACH_CLUNK_PROBE`, else `Errno::Einval`) and `requested_msize` (`4096..=65536`,
    /// else `Errno::Einval`), invokes `Virtio9pHwRpcProbeFn` when registered (or deterministic
    /// host fallback), increments `rpc_probes`, and updates `SeqLock`.
    pub fn submit_rpc_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        requested_msize: u32,
        probe_cookie: u64,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            let hw_present = has_hw_pci_virtio_9p();
            let mut m = self.meta.write();
            m.snap.perm_denials = m.snap.perm_denials.saturating_add(1);
            let snap = m.sync_snapshot(hw_present);
            self.telemetry_seqlock.write(snap);
            return Err(Errno::Eperm);
        }
        if op != V9P_OP_TVERSION_PROBE && op != V9P_OP_TATTACH_CLUNK_PROBE {
            return Err(Errno::Einval);
        }
        if !(VIRTIO_9P_MIN_MSIZE..=VIRTIO_9P_MAX_MSIZE).contains(&requested_msize) {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_VIRTIO_9P_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_VIRTIO_9P_HW_HOOKS.read()
        } else {
            Virtio9pHwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_res = hooks
            .probe_fn
            .and_then(|f| f(op, requested_msize, probe_cookie));

        let mut m = self.meta.write();
        let (out_negotiated_msize, out_completed_rpcs, out_reply_digest64) = match hw_res {
            Some((neg_msize, completed, digest)) => {
                let effective_msize = if neg_msize == 0 {
                    m.snap.negotiated_msize
                } else {
                    neg_msize.clamp(VIRTIO_9P_MIN_MSIZE, VIRTIO_9P_MAX_MSIZE)
                };
                if op == V9P_OP_TVERSION_PROBE {
                    m.snap.negotiated_msize = effective_msize;
                }
                m.completed_rpcs = completed;
                let non_zero_digest = if digest == 0 {
                    VIRTIO_9P_FALLBACK_DIGEST_SIG
                } else {
                    digest
                };
                (effective_msize, completed, non_zero_digest)
            }
            None => m.eval_fallback_rpc_probe(op, requested_msize, probe_cookie),
        };
        m.last_caller_pid = caller_pid;
        m.last_op = op;
        m.last_requested_msize = requested_msize;
        m.last_probe_cookie = probe_cookie;
        m.last_negotiated_msize = out_negotiated_msize;
        m.last_completed_rpcs = out_completed_rpcs;
        m.last_reply_digest64 = out_reply_digest64;
        m.snap.rpc_probes = m.snap.rpc_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((out_negotiated_msize, out_completed_rpcs, out_reply_digest64))
    }

    /// Returns `(caller_pid, op, requested_msize, probe_cookie, negotiated_msize, completed_rpcs, reply_digest64)`
    /// recorded by the most recent `/dev/v9p0` RPC probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u32, u32, u64, u32, u32, u64) {
        let m = self.meta.read();
        (
            m.last_caller_pid,
            m.last_op,
            m.last_requested_msize,
            m.last_probe_cookie,
            m.last_negotiated_msize,
            m.last_completed_rpcs,
            m.last_reply_digest64,
        )
    }
}
