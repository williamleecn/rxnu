#![forbid(unsafe_code)]

//! Stage M174 (`v33.4.0`, Phase XXXV) — 100% `#![forbid(unsafe_code)]` BSD `/dev/cxl0` Compute
//! Express Link Type-3 Memory Expander (`cxl-type3`, `8086:0d93`, Secondary PCIe Bus `02:00.0`
//! behind `00:1e.1` `pcie-root-port` `rp2`, Intel VT-d Domain `35`, `IOVA = 0x4C00_0000`) Device
//! Introspection & Primary Mailbox Probe Character Device Subsystem, Hardware Bridge Hooks,
//! Human-Readable Status `read`/`pread` Snapshot, and Lock-Free `SeqLock` Telemetry
//! (`sysctl [1, 255]` `kern.pci_cxl_type3_summary`).

#[path = "pci_cxl_type3_p63.rs"]
mod pci_cxl_type3_p63;

use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::{IrqRwLock, SeqLock};

use crate::errno::{BsdResult, Errno};
pub use crate::pci_cxl_type3_consts::*;

/// Hardware CXL Type-3 (`8086:0d93`)
/// `(pci_bus, total_mem_mb, lsa_size_kb, serial_number, dma_iova_base)` device query callback
/// registered by `cxl_type3_boot.rs`.
pub type CxlType3HwInfoFn = fn() -> Option<(u8, u32, u32, u64, u64)>;

/// Hardware CXL Type-3 (`8086:0d93`) primary mailbox probe callback
/// `(opcode, payload_in_len) -> Some((ret_code, payload_out_len, mem_capacity_bytes))` registered
/// by `cxl_type3_boot.rs`.
pub type CxlType3HwProbeFn = fn(u16, u16) -> Option<(u32, u32, u64)>;

#[derive(Clone, Copy)]
struct CxlType3HwHooks {
    info_fn: Option<CxlType3HwInfoFn>,
    probe_fn: Option<CxlType3HwProbeFn>,
}

impl CxlType3HwHooks {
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

static HAS_PCI_CXL_TYPE3_HW_HOOKS: AtomicBool = AtomicBool::new(false);
static GLOBAL_PCI_CXL_TYPE3_HW_HOOKS: IrqRwLock<CxlType3HwHooks> =
    IrqRwLock::new(CxlType3HwHooks::empty());

/// Global static `/dev/cxl0` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_PCI_CXL_TYPE3: PciCxlType3Subsystem = PciCxlType3Subsystem::new();

/// Registers live PCI `8086:0d93` (`cxl-type3`) device info and primary mailbox probe bridge
/// callbacks from `cxl_type3_boot.rs`.
pub fn register_pci_cxl_type3_hw_hooks(
    info_fn: Option<CxlType3HwInfoFn>,
    probe_fn: Option<CxlType3HwProbeFn>,
) {
    let hooks = CxlType3HwHooks { info_fn, probe_fn };
    let present = hooks.is_present();
    *GLOBAL_PCI_CXL_TYPE3_HW_HOOKS.write() = hooks;
    HAS_PCI_CXL_TYPE3_HW_HOOKS.store(present, Ordering::Release);
}

/// Returns `true` when live PCI `cxl-type3` (`8086:0d93`) hardware callbacks are registered.
#[inline]
pub fn has_hw_pci_cxl_type3() -> bool {
    HAS_PCI_CXL_TYPE3_HW_HOOKS.load(Ordering::Acquire)
}

struct PciCxlType3Meta {
    hw_attached: bool,
    last_caller_pid: u32,
    last_opcode: u16,
    last_payload_in_len: u16,
    last_flags: u32,
    last_ret_code: u32,
    last_payload_out_len: u32,
    last_mem_capacity_bytes: u64,
    snap: PciCxlType3BsdTelemetrySnapshot,
}

impl PciCxlType3Meta {
    const fn new() -> Self {
        Self {
            hw_attached: false,
            last_caller_pid: 0,
            last_opcode: 0,
            last_payload_in_len: 0,
            last_flags: 0,
            last_ret_code: CXL_MBOX_RET_SUCCESS,
            last_payload_out_len: 0,
            last_mem_capacity_bytes: 0,
            snap: PciCxlType3BsdTelemetrySnapshot::initial(),
        }
    }

    #[inline]
    fn sync_snapshot(&mut self, hw_hook_present: bool) -> PciCxlType3BsdTelemetrySnapshot {
        self.snap.hw_pci = self.hw_attached || hw_hook_present;
        self.snap
    }
}

/// Kernel-wide `/dev/cxl0` character device subsystem backed by `IrqRwLock` writer
/// serialization, live CXL Type-3 (`8086:0d93`) secondary PCIe bus MMIO & primary mailbox probe
/// bridge hooks, deterministic fallback, and lock-free
/// `SeqLock<PciCxlType3BsdTelemetrySnapshot>` telemetry.
pub struct PciCxlType3Subsystem {
    telemetry_seqlock: SeqLock<PciCxlType3BsdTelemetrySnapshot>,
    meta: IrqRwLock<PciCxlType3Meta>,
}

impl Default for PciCxlType3Subsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl PciCxlType3Subsystem {
    /// Const-constructible `/dev/cxl0` subsystem initialized to Intel CXL Type-3 `8086:0d93`,
    /// secondary PCIe `pci_bus = 2` (`02:00.0` behind `00:1e.1` `rp2`), `total_mem_mb = 256`,
    /// `lsa_size_kb = 256`, `serial_number = 0x5258_4E55_0000_0035`,
    /// `dma_iova_base = 0x4C00_0000`, and Intel VT-d Domain `35`.
    pub const fn new() -> Self {
        Self {
            telemetry_seqlock: SeqLock::new(PciCxlType3BsdTelemetrySnapshot::initial()),
            meta: IrqRwLock::new(PciCxlType3Meta::new()),
        }
    }

    /// Synchronizes PCI `8086:0d93` (`cxl-type3`) presence, secondary PCIe bus number, total CXL
    /// memory in MiB, Label Storage Area in KiB, 64-bit PCIe device serial number, VT-d DMA IOVA
    /// base, and Intel VT-d domain (`35`).
    #[allow(clippy::too_many_arguments)]
    pub fn attach_pci_presence(
        &self,
        online: bool,
        pci_bus: u8,
        total_mem_mb: u32,
        lsa_size_kb: u32,
        serial_number: u64,
        dma_iova_base: u64,
        vtd_domain: u16,
    ) {
        let hw_hook_present = has_hw_pci_cxl_type3();
        let mut m = self.meta.write();
        m.hw_attached = online;
        m.snap.pci_bus = if pci_bus == 0 {
            CXL3_SECONDARY_BUS_DEFAULT
        } else {
            pci_bus
        };
        m.snap.total_mem_mb = if total_mem_mb == 0 {
            CXL3_TOTAL_MEM_MB_DEFAULT
        } else {
            total_mem_mb
        };
        m.snap.lsa_size_kb = if lsa_size_kb == 0 {
            CXL3_LSA_SIZE_KB_DEFAULT
        } else {
            lsa_size_kb
        };
        m.snap.serial_number = if serial_number == 0 {
            CXL3_SERIAL_DEFAULT
        } else {
            serial_number
        };
        m.snap.dma_iova_base = if dma_iova_base == 0 {
            CXL3_DMA_IOVA_BASE_DEFAULT
        } else {
            dma_iova_base
        };
        m.snap.vtd_domain = if vtd_domain == 0 {
            CXL3_VTD_DOMAIN_ID
        } else {
            vtd_domain
        };
        let snap = m.sync_snapshot(hw_hook_present);
        self.telemetry_seqlock.write(snap);
    }

    /// Returns `true` when PCI `cxl-type3` (`8086:0d93`) hardware is attached or registered.
    #[inline]
    pub fn hw_attached(&self) -> bool {
        self.meta.read().hw_attached || has_hw_pci_cxl_type3()
    }

    /// Samples `(pci_bus, total_mem_mb, lsa_size_kb, serial_number, dma_iova_base)` via
    /// `CxlType3HwInfoFn` when registered, increments `info_queries` in `SeqLock`, and returns
    /// `CxlType3InfoWire`.
    pub fn query_device_info_raw(&self) -> CxlType3InfoWire {
        let hooks = if HAS_PCI_CXL_TYPE3_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_CXL_TYPE3_HW_HOOKS.read()
        } else {
            CxlType3HwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let hw_info = hooks.info_fn.and_then(|f| f());

        let mut m = self.meta.write();
        if let Some((pci_bus, total_mem_mb, lsa_size_kb, serial_number, dma_iova_base)) = hw_info {
            if pci_bus != 0 {
                m.snap.pci_bus = pci_bus;
            }
            if total_mem_mb != 0 {
                m.snap.total_mem_mb = total_mem_mb;
            }
            if lsa_size_kb != 0 {
                m.snap.lsa_size_kb = lsa_size_kb;
            }
            if serial_number != 0 {
                m.snap.serial_number = serial_number;
            }
            if dma_iova_base != 0 {
                m.snap.dma_iova_base = dma_iova_base;
            }
        }
        m.snap.info_queries = m.snap.info_queries.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);

        CxlType3InfoWire::new(
            CXL3_BSD_VENDOR_ID,
            CXL3_BSD_DEVICE_ID,
            snap.vtd_domain,
            snap.pci_bus,
            u8::from(snap.hw_pci),
            snap.total_mem_mb,
            snap.lsa_size_kb,
            snap.serial_number,
            snap.dma_iova_base,
        )
    }

    /// Alias matching `query_controller_info_raw()` across BSD PCI character device subsystems.
    #[inline]
    pub fn query_controller_info_raw(&self) -> CxlType3InfoWire {
        self.query_device_info_raw()
    }

    /// Superuser-gated (`caller_euid == 0`, else `Errno::Eperm`) CXL Type-3 primary mailbox probe:
    /// validates `opcode != 0` and `payload_in_len <= 2048` (`Errno::Einval` otherwise), invokes
    /// `CxlType3HwProbeFn` when registered (or deterministic `(0, 67, 268_435_456)` fallback),
    /// increments `mbox_probes`, and updates `SeqLock`.
    pub fn submit_mbox_probe_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        opcode: u16,
        payload_in_len: u16,
        flags: u32,
    ) -> BsdResult<(u32, u32, u64)> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if opcode == 0 {
            return Err(Errno::Einval);
        }
        if payload_in_len > CXL_MBOX_MAX_PAYLOAD_IN_LEN {
            return Err(Errno::Einval);
        }

        let hooks = if HAS_PCI_CXL_TYPE3_HW_HOOKS.load(Ordering::Acquire) {
            *GLOBAL_PCI_CXL_TYPE3_HW_HOOKS.read()
        } else {
            CxlType3HwHooks::empty()
        };
        let hw_present = hooks.is_present();
        let (ret_code, payload_out_len, mem_capacity_bytes) = hooks
            .probe_fn
            .and_then(|f| f(opcode, payload_in_len))
            .unwrap_or((
                CXL_MBOX_RET_SUCCESS,
                CXL_IDENTIFY_PAYLOAD_LEN,
                CXL3_TOTAL_MEM_BYTES_DEFAULT,
            ));

        let mut m = self.meta.write();
        m.last_caller_pid = caller_pid;
        m.last_opcode = opcode;
        m.last_payload_in_len = payload_in_len;
        m.last_flags = flags;
        m.last_ret_code = ret_code;
        m.last_payload_out_len = payload_out_len;
        m.last_mem_capacity_bytes = mem_capacity_bytes;
        m.snap.mbox_probes = m.snap.mbox_probes.saturating_add(1);
        let snap = m.sync_snapshot(hw_present);
        self.telemetry_seqlock.write(snap);
        Ok((ret_code, payload_out_len, mem_capacity_bytes))
    }

    /// Returns `(caller_pid, opcode, payload_in_len, ret_code, payload_out_len, mem_capacity_bytes)`
    /// recorded by the most recent CXL Type-3 mailbox probe.
    #[inline]
    pub fn last_probe_record(&self) -> (u32, u16, u16, u32, u32, u64) {
        let m = self.meta.read();
        (
            m.last_caller_pid,
            m.last_opcode,
            m.last_payload_in_len,
            m.last_ret_code,
            m.last_payload_out_len,
            m.last_mem_capacity_bytes,
        )
    }

    /// Returns the `flags` field recorded by the most recent CXL Type-3 mailbox probe.
    #[inline]
    pub fn last_probe_flags(&self) -> u32 {
        self.meta.read().last_flags
    }
}
