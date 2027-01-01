#![forbid(unsafe_code)]
#![cfg_attr(
    any(feature = "ktest", feature = "interactive-shell"),
    allow(dead_code)
)]

//! Stage M99 (`v18.4.0`) — Production PCIe Intel `6300ESB` Hardware Watchdog Timer
//! (`-device i6300esb`, PCI `8086:25ab`) Bootstrap under Intel VT-d IOMMU (`Domain 20`,
//! `IOVA 0x3D00_0000`), `AppleIntel6300ESBWatchdog` `IORegistry` Attachment, `/dev/watchdog0`
//! (`root_vfs.phase20.hw_watchdog`) Provisioning, and Hardware Bridge Hook.

use alloc::sync::Arc;
use bus_pcie::PciBus;
use drv_i6300esb_wdog::{
    I6300EsbWatchdogController, I6300EsbWatchdogDriver, I6300ESB_IOVA_BASE,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::hw_watchdog::{
    register_hw_watchdog_hook, WDOG_HW_CMD_PING_KEEPALIVE, WDOG_HW_CMD_SET_ARMED,
    WDOG_HW_CMD_SET_TIMEOUT,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_WDOG_STATE: AtomicBool = AtomicBool::new(false);
static PROD_WDOG_STATE: IrqRwLock<Option<Arc<I6300EsbWatchdogController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_wdog_state() -> Option<Arc<I6300EsbWatchdogController>> {
    if !HAS_PROD_WDOG_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_WDOG_STATE.read().clone()
}

fn prod_hw_watchdog_hook(cmd: u32, arg: u32) -> Option<u32> {
    let ctrl = get_prod_wdog_state()?;
    match cmd {
        WDOG_HW_CMD_SET_TIMEOUT => ctrl.set_timeout_secs(arg).ok(),
        WDOG_HW_CMD_PING_KEEPALIVE => ctrl.ping_keepalive().ok(),
        WDOG_HW_CMD_SET_ARMED => ctrl.set_armed(arg != 0).ok().map(|()| 0),
        _ => None,
    }
}

#[allow(dead_code)]
pub(crate) fn init_i6300esb_watchdog_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let wdog_drv = I6300EsbWatchdogDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(wdog_drv.clone()) > 0 {
        if let Some(ctrl) = wdog_drv.controller() {
            let fsts = vtd.fault_status().unwrap_or(0);
            {
                let mut g = PROD_WDOG_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_WDOG_STATE.store(true, Ordering::Release);
            }
            register_hw_watchdog_hook(Some(prod_hw_watchdog_hook));
            root_vfs.phase20.hw_watchdog.set_hw_attached(true, fsts);
            kprintln!(
                "[pid 0: kernel_task] Intel-6300ESB-Watchdog 8086:25ab online: DID=20 IOVA=0x{:x} timeout=30s VT-d FSTS=0x{:x}",
                I6300ESB_IOVA_BASE,
                fsts
            );
        }
    }
}

#[allow(dead_code)]
#[inline]
pub(crate) fn init_hw_watchdog_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    init_i6300esb_watchdog_subsystem(vtd, registry, pci_mgr, root_vfs);
}

#[allow(dead_code)]
#[inline]
pub(crate) fn init_watchdog_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    init_i6300esb_watchdog_subsystem(vtd, registry, pci_mgr, root_vfs);
}
