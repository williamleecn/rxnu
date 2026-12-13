#![no_std]
#![forbid(unsafe_code)]

//! `drv-pvpanic-pci` — 100% `#![forbid(unsafe_code)]` PCIe QEMU `pvpanic-pci` (`1b36:0011`)
//! Hardware Crash/Panic Telemetry Controller & Intel VT-d IOMMU Domain `21` (`IOVA = 0x3E00_0000`)
//! Driver (`PVPANIC_CRASH_LOADED` Non-Fatal Handshake, Lock-Free `SeqLock<PvPanicTelemetry>`,
//! and `AppleQemuPvPanicController` `IORegistry` Service, Stage M104 — `v19.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// PCI match rule table binding `REDHAT_QEMU_VENDOR_ID (0x1b36)` : `PVPANIC_PCI_DEV_ID (0x0011)`.
pub static PVPANIC_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(REDHAT_QEMU_VENDOR_ID, PVPANIC_PCI_DEV_ID)];

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleQemuPvPanicController`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PvPanicTelemetry {
    pub host_caps: u8,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub crash_loaded_handshakes: u64,
    pub fatal_panics_signaled: u64,
    pub online: bool,
}

impl Default for PvPanicTelemetry {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl PvPanicTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            host_caps: 0,
            vtd_domain_id: VTD_PVPANIC_DOMAIN_ID,
            iova_base: PVPANIC_DMA_IOVA_BASE,
            crash_loaded_handshakes: 0,
            fatal_panics_signaled: 0,
            online: false,
        }
    }
}

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

fn mirror_scratch_dma_page(
    scratch_io: &IoMem,
    snap: PvPanicTelemetry,
    last_vtd_fsts: u32,
) -> Result<(), KernReturn> {
    let wire = PvPanicDmaScratchRecord::new(
        snap.vtd_domain_id,
        snap.host_caps,
        snap.online,
        last_vtd_fsts,
        snap.iova_base,
        snap.crash_loaded_handshakes,
        snap.fatal_panics_signaled,
    )
    .encode();
    for chunk_idx in 0..(PvPanicDmaScratchRecord::SIZE / 8) {
        let off = chunk_idx * 8;
        let word = u64::from_le_bytes([
            wire[off],
            wire[off + 1],
            wire[off + 2],
            wire[off + 3],
            wire[off + 4],
            wire[off + 5],
            wire[off + 6],
            wire[off + 7],
        ]);
        kfail(scratch_io.write_u64(off, word))?;
    }
    Ok(())
}

struct PvPanicHwState {
    bar0_mmio: Revocable<IoMem>,
    _scratch_dma: Option<DmaCoherent<[u8; PVPANIC_DMA_SCRATCH_BYTES]>>,
    scratch_io: Option<IoMem>,
    _vtd_domain: Option<VtdDomain>,
    last_vtd_fsts: u32,
    snap: PvPanicTelemetry,
}

/// Hardware controller for QEMU PCIe `pvpanic-pci` (`1b36:0011`) isolated in Intel VT-d Domain `21`.
pub struct PvPanicPciController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<PvPanicTelemetry>,
    state: IrqSpinLock<PvPanicHwState>,
}

impl PvPanicPciController {
    /// Registers `PvPanicPciDriver` against `pci_mgr`, probing `1b36:0011` in Intel VT-d Domain `21`
    /// (`IOVA = 0x3E00_0000`), verifying `FSTS == 0`, publishing `AppleQemuPvPanicController` into
    /// `IORegistry`, and returning the bound controller if present on the bus.
    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = PvPanicPciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Probes a concrete `PciDevice` (`1b36:0011`), mapping BAR0, binding a 4 KiB DMA scratch page
    /// in Intel VT-d Domain `21` (`IOVA = 0x3E00_0000`), verifying `FSTS == 0`, reading `host_caps`,
    /// and issuing the initial non-fatal `arm_crash_loaded()` (`0x02`) handshake when supported.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(PVPANIC_BAR0_INDEX))?;

        let scratch_dma = DmaCoherent::<[u8; PVPANIC_DMA_SCRATCH_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let scratch_io = kfail(IoMem::from_phys_range(
            scratch_dma.iova(),
            PVPANIC_DMA_SCRATCH_BYTES,
        ))?;

        let domain = kfail(vtd.create_domain(VTD_PVPANIC_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(PVPANIC_DMA_IOVA_BASE, scratch_dma.iova(), true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;

        let init_fsts = kfail(vtd.fault_status())?;
        if init_fsts != 0 {
            return Err(KernReturn::Failure);
        }
        let vtd_iova_active = !vtd.is_passthrough()
            && domain.translate_iova(PVPANIC_DMA_IOVA_BASE) == Some(scratch_dma.iova());

        let host_caps = {
            let mmio = bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            if mmio.len() < PVPANIC_BAR0_MIN_BYTES {
                return Err(KernReturn::NotSupported);
            }
            kfail(mmio.read_u8(PVPANIC_REG_EVENTS))?
        };

        let snap_init = PvPanicTelemetry {
            host_caps,
            vtd_domain_id: VTD_PVPANIC_DOMAIN_ID,
            iova_base: PVPANIC_DMA_IOVA_BASE,
            crash_loaded_handshakes: 0,
            fatal_panics_signaled: 0,
            online: true,
        };
        mirror_scratch_dma_page(&scratch_io, snap_init, init_fsts)?;

        let ctrl = Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(PvPanicHwState {
                bar0_mmio,
                _scratch_dma: Some(scratch_dma),
                scratch_io: Some(scratch_io),
                _vtd_domain: Some(domain),
                last_vtd_fsts: init_fsts,
                snap: snap_init,
            }),
        });

        if (host_caps & PVPANIC_CRASH_LOADED) != 0 {
            let _ = ctrl.arm_crash_loaded()?;
        }
        Ok(ctrl)
    }

    /// Constructs a `PvPanicPciController` directly from an injected `IoMem` aperture so host and
    /// kernel verification suites can validate BAR0 `host_caps` probing and `PVPANIC_CRASH_LOADED`
    /// masking without physical PCIe ECAM hardware.
    pub fn from_mmio_for_test(mmio: IoMem) -> Result<Arc<Self>, KernReturn> {
        if mmio.len() < PVPANIC_BAR0_MIN_BYTES {
            return Err(KernReturn::NotSupported);
        }
        let host_caps = kfail(mmio.read_u8(PVPANIC_REG_EVENTS))?;
        let snap_init = PvPanicTelemetry {
            host_caps,
            vtd_domain_id: VTD_PVPANIC_DOMAIN_ID,
            iova_base: PVPANIC_DMA_IOVA_BASE,
            crash_loaded_handshakes: 0,
            fatal_panics_signaled: 0,
            online: true,
        };
        let ctrl = Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(PvPanicHwState {
                bar0_mmio: Revocable::new(mmio),
                _scratch_dma: None,
                scratch_io: None,
                _vtd_domain: None,
                last_vtd_fsts: 0,
                snap: snap_init,
            }),
        });
        if (host_caps & PVPANIC_CRASH_LOADED) != 0 {
            let _ = ctrl.arm_crash_loaded()?;
        }
        Ok(ctrl)
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    #[inline]
    pub fn host_caps(&self) -> u8 {
        self.telemetry_seqlock.read().host_caps
    }

    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 {
        self.state.lock().last_vtd_fsts
    }

    /// Reads the raw 1-byte `PVPANIC_REG_EVENTS` (`offset 0x00`) value from BAR0 MMIO.
    pub fn read_events_reg(&self) -> Result<u8, KernReturn> {
        let st = self.state.lock();
        let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
        kfail(mmio.read_u8(PVPANIC_REG_EVENTS))
    }

    /// Writes a non-fatal event byte to BAR0 `PVPANIC_REG_EVENTS`, strictly masking out
    /// `PVPANIC_PANICKED (0x01)` (`val & !PVPANIC_PANICKED`) so QEMU is NEVER paused or halted.
    pub fn write_nonfatal_events(&self, requested_events: u8) -> Result<u8, KernReturn> {
        let mut st = self.state.lock();
        let safe_val = sanitize_nonfatal_pvpanic_write(requested_events) & st.snap.host_caps;
        if (safe_val & PVPANIC_CRASH_LOADED) == 0 {
            return Ok(0);
        }
        {
            let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            kfail(mmio.write_u8(PVPANIC_REG_EVENTS, PVPANIC_CRASH_LOADED))?;
        }
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        st.snap.crash_loaded_handshakes = st.snap.crash_loaded_handshakes.saturating_add(1);
        let snap = st.snap;
        let fsts = st.last_vtd_fsts;
        if let Some(ref scratch_io) = st.scratch_io {
            let _ = mirror_scratch_dma_page(scratch_io, snap, fsts);
        }
        self.telemetry_seqlock.write(snap);
        Ok(PVPANIC_CRASH_LOADED)
    }

    /// Signals QEMU `GUEST_PVPANIC_CRASHLOADED` (`0x02`) WITHOUT setting `PVPANIC_PANICKED (0x01)`
    /// and WITHOUT pausing or halting the VM.
    #[inline]
    pub fn arm_crash_loaded(&self) -> Result<u8, KernReturn> {
        self.write_nonfatal_events(PVPANIC_CRASH_LOADED)
    }

    /// Terminal kernel panic notification (`PVPANIC_PANICKED = 0x01`).
    ///
    /// WARNING: Writing `PVPANIC_PANICKED` immediately pauses/halts QEMU! Reserved strictly for
    /// unrecoverable terminal kernel panics; NEVER invoked by `probe`, `arm_crash_loaded`,
    /// `/dev/pvpanic0` ioctls, `#185 sys_panic_with_data`, or `pvpanicctl`.
    pub fn trigger_fatal_panic_mmio(&self) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        if (st.snap.host_caps & PVPANIC_PANICKED) == 0 {
            return Err(KernReturn::NotSupported);
        }
        st.snap.fatal_panics_signaled = st.snap.fatal_panics_signaled.saturating_add(1);
        let snap = st.snap;
        let fsts = st.last_vtd_fsts;
        if let Some(ref scratch_io) = st.scratch_io {
            let _ = mirror_scratch_dma_page(scratch_io, snap, fsts);
        }
        self.telemetry_seqlock.write(snap);
        let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
        kfail(mmio.write_u8(PVPANIC_REG_EVENTS, PVPANIC_PANICKED))
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> PvPanicTelemetry {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} host_caps=0x{:x} crash_loaded={} fatal_panics={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.host_caps,
            t.crash_loaded_handshakes,
            t.fatal_panics_signaled,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for PvPanicPciController {
    fn class_name(&self) -> &'static str {
        IOREG_PVPANIC_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_PVPANIC_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_PVPANIC_CLASS));
        out.insert("Transport", OsValue::string(IOREG_PVPANIC_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("HostCaps", OsValue::u64(t.host_caps as u64));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert(
            "CrashLoadedHandshakes",
            OsValue::u64(t.crash_loaded_handshakes),
        );
        out.insert("FatalPanicsSignaled", OsValue::u64(t.fatal_panics_signaled));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding QEMU `pvpanic-pci` (`1b36:0011`).
pub struct PvPanicPciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PvPanicPciController>>>,
}

impl PvPanicPciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<PvPanicPciController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PvPanicPciDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_PVPANIC_DRIVER_NAME
    }

    fn bundle_id(&self) -> &'static str {
        IOREG_PVPANIC_BUNDLE_ID
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &PVPANIC_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PvPanicPciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
