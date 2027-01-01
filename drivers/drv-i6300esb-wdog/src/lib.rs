#![no_std]
#![forbid(unsafe_code)]

//! `drv-i6300esb-wdog` — 100% `#![forbid(unsafe_code)]` PCIe Intel `6300ESB` Hardware Watchdog Timer
//! & Intel VT-d IOMMU Domain `20` Supervisor (`-device i6300esb`, PCI `8086:25ab`,
//! `IOVA = 0x3D00_0000`, BAR0 MMIO `0x0080 -> 0x0086` Two-Step Unlock Sequence, Lock-Free
//! `SeqLock<I6300EsbWdogTelemetry>`, and `AppleIntel6300ESBWatchdog` `IORegistry` Service,
//! `Stage M99` — `v18.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static I6300ESB_WDOG_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(INTEL_VENDOR_ID, I6300ESB_WDOG_DEV_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

#[inline]
fn unlock_esb_bar0(mmio: &IoMem) -> Result<(), KernReturn> {
    for (reg, magic) in esb_unlock_mmio_sequence() {
        kfail(mmio.write_u16(reg, magic))?;
    }
    Ok(())
}

#[inline]
fn reload_esb_bar0(mmio: &IoMem) -> Result<(), KernReturn> {
    for (reg, word) in esb_keepalive_mmio_sequence() {
        kfail(mmio.write_u16(reg, word))?;
    }
    Ok(())
}

fn program_esb_preload_and_reload(mmio: &IoMem, preload: u32) -> Result<(), KernReturn> {
    let masked = preload & ESB_TIMER_PRELOAD_MASK;
    unlock_esb_bar0(mmio)?;
    kfail(mmio.write_u32(ESB_TIMER1_REG, masked))?;
    unlock_esb_bar0(mmio)?;
    kfail(mmio.write_u32(ESB_TIMER2_REG, masked))?;
    reload_esb_bar0(mmio)
}

fn write_supervisor_heartbeat_page(
    hb_io: &IoMem,
    snap: I6300EsbWdogTelemetry,
) -> Result<(), KernReturn> {
    let wire = EsbSupervisorHeartbeatRecord::from_telemetry(snap).encode();
    for chunk_idx in 0..(EsbSupervisorHeartbeatRecord::SIZE / 8) {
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
        kfail(hb_io.write_u64(off, word))?;
    }
    Ok(())
}

struct I6300EsbWdogHwState {
    bar0_mmio: Revocable<IoMem>,
    _heartbeat_dma: DmaCoherent<[u8; I6300ESB_HEARTBEAT_PAGE_BYTES]>,
    heartbeat_io: IoMem,
    _vtd_domain: VtdDomain,
    snap: I6300EsbWdogTelemetry,
}

pub struct I6300EsbWatchdogController {
    pci_dev: Arc<PciDevice>,
    vtd: Arc<IntelVtdEngine>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    config_reg: u16,
    armed_atomic: AtomicBool,
    telemetry_seqlock: SeqLock<I6300EsbWdogTelemetry>,
    state: IrqSpinLock<I6300EsbWdogHwState>,
}

impl I6300EsbWatchdogController {
    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    #[inline]
    pub fn pci_config_word(&self) -> u16 {
        self.config_reg
    }

    #[inline]
    pub fn is_armed(&self) -> bool {
        self.armed_atomic.load(Ordering::Acquire)
    }

    /// Programs Stage-1 (`ESB_TIMER1_REG`) and Stage-2 (`ESB_TIMER2_REG`) 20-bit preload registers
    /// via the Intel `6300ESB` BAR0 MMIO `0x0080 -> 0x0086` two-step unlock sequence, reloads the
    /// countdown stage, updates the VT-d Domain `20` heartbeat page and `SeqLock`, and returns `preload`.
    pub fn set_timeout_secs(&self, secs: u32) -> Result<u32, KernReturn> {
        let preload = seconds_to_esb_preload(secs).ok_or(KernReturn::InvalidArgument)?;
        let mut st = self.state.lock();
        {
            let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            program_esb_preload_and_reload(&mmio, preload)?;
        }
        if let Ok(lr) = self.pci_dev.read_cfg_u8(ESB_LOCK_REG) {
            st.snap.lock_reg = lr;
        }
        st.snap.timeout_secs = secs;
        st.snap.preload_ticks = preload;
        st.snap.timeout_updates = st.snap.timeout_updates.saturating_add(1);
        let _ = write_supervisor_heartbeat_page(&st.heartbeat_io, st.snap);
        self.telemetry_seqlock.write(st.snap);
        Ok(preload)
    }

    /// Issues a hardware BAR0 MMIO `0x0080 -> 0x0086` unlock + `ESB_WDT_RELOAD` keepalive ping,
    /// audits Intel VT-d `FSTS_REG`, updates the VT-d Domain `20` heartbeat page and `SeqLock`,
    /// and returns `Ok(fsts)`.
    pub fn ping_keepalive(&self) -> Result<u32, KernReturn> {
        let mut st = self.state.lock();
        {
            let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            reload_esb_bar0(&mmio)?;
        }
        let fsts = self.vtd.fault_status().unwrap_or(0);
        st.snap.keepalive_pings = st.snap.keepalive_pings.saturating_add(1);
        st.snap.vtd_fault_checks = st.snap.vtd_fault_checks.saturating_add(1);
        st.snap.last_vtd_fsts = fsts;
        let _ = write_supervisor_heartbeat_page(&st.heartbeat_io, st.snap);
        self.telemetry_seqlock.write(st.snap);
        Ok(fsts)
    }

    /// Updates supervisor armed state (`armed`) and refreshes the BAR0 countdown reload stage
    /// without setting PCI config `0x68` `ESB_WDT_ENABLE` (preventing unintended VM hard-resets).
    pub fn set_armed(&self, armed: bool) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        {
            let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            reload_esb_bar0(&mmio)?;
        }
        if let Ok(lr) = self.pci_dev.read_cfg_u8(ESB_LOCK_REG) {
            st.snap.lock_reg = lr;
        }
        st.snap.armed = u8::from(armed);
        self.armed_atomic.store(armed, Ordering::Release);
        let _ = write_supervisor_heartbeat_page(&st.heartbeat_io, st.snap);
        self.telemetry_seqlock.write(st.snap);
        Ok(())
    }

    /// Reads back `(ESB_TIMER1_REG, ESB_TIMER2_REG)` 20-bit preload latches from BAR0 MMIO.
    pub fn read_timer_preloads(&self) -> Result<(u32, u32), KernReturn> {
        let st = self.state.lock();
        let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
        let t1 = kfail(mmio.read_u32(ESB_TIMER1_REG))? & ESB_TIMER_PRELOAD_MASK;
        let t2 = kfail(mmio.read_u32(ESB_TIMER2_REG))? & ESB_TIMER_PRELOAD_MASK;
        Ok((t1, t2))
    }

    /// Reads `ESB_GINTSR_REG (0x08)` from BAR0 MMIO.
    pub fn read_gintsr(&self) -> Result<u32, KernReturn> {
        let st = self.state.lock();
        let mmio = st.bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
        kfail(mmio.read_u32(ESB_GINTSR_REG))
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> I6300EsbWdogTelemetry {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online=1 vtd_domain={} iova_active={} lock_reg=0x{:02x} armed={} timeout_secs={} preload={} pings={} updates={} vtd_checks={} fsts=0x{:x} seqlock_seq={}",
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.lock_reg,
            t.armed,
            t.timeout_secs,
            t.preload_ticks,
            t.keepalive_pings,
            t.timeout_updates,
            t.vtd_fault_checks,
            t.last_vtd_fsts,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for I6300EsbWatchdogController {
    fn class_name(&self) -> &'static str {
        "AppleIntel6300ESBWatchdog"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert(
            "CFBundleIdentifier",
            OsValue::string("org.rxnu.driver.Intel6300ESBWatchdog"),
        );
        out.insert("IOClass", OsValue::string("AppleIntel6300ESBWatchdog"));
        out.insert("Transport", OsValue::string("PCIe-MMIO-Watchdog"));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(I6300ESB_IOVA_BASE));
        out.insert("EsbConfigReg", OsValue::u64(self.config_reg as u64));
        out.insert("EsbLockReg", OsValue::u64(t.lock_reg as u64));
        out.insert("Armed", OsValue::Bool(t.armed != 0));
        out.insert("TimeoutSecs", OsValue::u64(t.timeout_secs as u64));
        out.insert("PreloadTicks", OsValue::u64(t.preload_ticks as u64));
        out.insert("KeepalivePings", OsValue::u64(t.keepalive_pings));
        out.insert("TimeoutUpdates", OsValue::u64(t.timeout_updates));
        out.insert("VtdFaultChecks", OsValue::u64(t.vtd_fault_checks));
        out.insert("LastVtdFsts", OsValue::u64(t.last_vtd_fsts as u64));
    }
}

pub struct I6300EsbWatchdogDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_wdog: IrqRwLock<Option<Arc<I6300EsbWatchdogController>>>,
}

impl I6300EsbWatchdogDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_wdog: IrqRwLock::new(None),
        })
    }

    #[inline]
    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn controller(&self) -> Option<Arc<I6300EsbWatchdogController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_wdog.read().clone()
    }
}

impl Driver<PciBus> for I6300EsbWatchdogDriver {
    fn driver_name(&self) -> &'static str {
        "AppleIntel6300ESBWatchdogDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.Intel6300ESBWatchdog"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &I6300ESB_WDOG_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(0))?;

        let heartbeat_dma =
            DmaCoherent::<[u8; I6300ESB_HEARTBEAT_PAGE_BYTES]>::alloc_zeroed()
                .map_err(|_| KernReturn::NoSpace)?;
        let heartbeat_io = kfail(IoMem::from_phys_range(
            heartbeat_dma.iova(),
            I6300ESB_HEARTBEAT_PAGE_BYTES,
        ))?;

        let domain = kfail(self.vtd.create_domain(I6300ESB_VTD_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(I6300ESB_IOVA_BASE, heartbeat_dma.iova(), true, true))?;
        kfail(self.vtd.attach_pci_device(
            dev.bdf.bus,
            dev.bdf.device,
            dev.bdf.function,
            &domain,
        ))?;
        let vtd_iova_active = !self.vtd.is_passthrough()
            && domain.translate_iova(I6300ESB_IOVA_BASE) == Some(heartbeat_dma.iova());

        let config_reg = (kfail(dev.read_cfg_u32(ESB_CONFIG_REG))? & 0xFFFF) as u16;
        let lock_reg = kfail(dev.read_cfg_u8(ESB_LOCK_REG))?;
        let default_preload =
            seconds_to_esb_preload(DEFAULT_WDOG_TIMEOUT_SECS).unwrap_or(30_000);

        {
            let mmio = bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            if mmio.len() < ESB_BAR0_MIN_BYTES {
                return Err(KernReturn::NotSupported);
            }
            let _gintsr = kfail(mmio.read_u32(ESB_GINTSR_REG))?;
            program_esb_preload_and_reload(&mmio, default_preload)?;
        }

        let init_fsts = self.vtd.fault_status().unwrap_or(0);
        let snap_init = I6300EsbWdogTelemetry {
            vtd_domain_id: I6300ESB_VTD_DOMAIN_ID,
            lock_reg,
            armed: u8::from((lock_reg & ESB_WDT_ENABLE) != 0),
            timeout_secs: DEFAULT_WDOG_TIMEOUT_SECS,
            preload_ticks: default_preload,
            keepalive_pings: 0,
            timeout_updates: 0,
            vtd_fault_checks: 0,
            last_vtd_fsts: init_fsts,
        };
        write_supervisor_heartbeat_page(&heartbeat_io, snap_init)?;

        let hw_state = I6300EsbWdogHwState {
            bar0_mmio,
            _heartbeat_dma: heartbeat_dma,
            heartbeat_io,
            _vtd_domain: domain,
            snap: snap_init,
        };
        let ctrl = Arc::new(I6300EsbWatchdogController {
            pci_dev: Arc::clone(dev),
            vtd: Arc::clone(&self.vtd),
            bdf: dev.bdf,
            vtd_iova_active,
            config_reg,
            armed_atomic: AtomicBool::new(snap_init.armed != 0),
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(hw_state),
        });
        {
            let mut guard = self.bound_wdog.write();
            *guard = Some(Arc::clone(&ctrl));
            self.bound_count.store(1, Ordering::Release);
        }
        Ok(ctrl)
    }
}
