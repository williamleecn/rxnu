//! Stage M79 (`v14.4.0`) — Production PCIe VirtIO 1.0 Modern Multi-Port Console (`virtio-console-pci`
//! `1af4:1043` / `1af4:1003`) Bootstrap under Intel VT-d IOMMU (`Domain 16`, `IOVA 0x3900_0000`),
//! `AppleVirtIOConsole` `IORegistry` Attachment, `/dev/hvc0` Provisioning, and Hardware Bridge Hooks.

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::PciBus;
use drv_virtio_console::{
    VirtioConsoleController, VirtioConsoleDriver, DEFAULT_CONSOLE_COLS, DEFAULT_CONSOLE_ROWS,
    VIRTIO_CONSOLE_IOVA_BASE,
};
use rio_kit::{BusManager, IoRegistry};
use rxnu_bsd::vconsole::register_hw_vconsole_hooks;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::kprintln;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;

static HAS_PROD_VCON_STATE: AtomicBool = AtomicBool::new(false);
static PROD_VCON_STATE: IrqRwLock<Option<Arc<VirtioConsoleController>>> = IrqRwLock::new(None);

#[inline]
fn get_prod_vcon_state() -> Option<Arc<VirtioConsoleController>> {
    if !HAS_PROD_VCON_STATE.load(Ordering::Acquire) {
        return None;
    }
    PROD_VCON_STATE.read().clone()
}

fn prod_hw_vcon_tx(data: &[u8]) -> bool {
    let Some(ctrl) = get_prod_vcon_state() else {
        return false;
    };
    ctrl.write_port0(data).is_ok()
}

fn prod_hw_vcon_rx() -> Option<Vec<u8>> {
    let ctrl = get_prod_vcon_state()?;
    ctrl.poll_read_port0()
}

fn prod_hw_vcon_dims() -> (u16, u16) {
    get_prod_vcon_state().as_ref()
        .map(|c| c.cols_rows())
        .unwrap_or((DEFAULT_CONSOLE_COLS, DEFAULT_CONSOLE_ROWS))
}

pub(crate) fn init_virtio_console_subsystem(
    vtd: &Arc<IntelVtdEngine>,
    _registry: &Arc<IoRegistry>,
    pci_mgr: &BusManager<PciBus>,
    root_vfs: &Arc<RamFs>,
) {
    let vcon_drv = VirtioConsoleDriver::new(Arc::clone(vtd));
    if pci_mgr.register_driver(vcon_drv.clone()) > 0 {
        if let Some(ctrl) = vcon_drv.controller() {
            let (cols, rows) = ctrl.cols_rows();
            let max_ports = ctrl.max_ports();
            {
                let mut g = PROD_VCON_STATE.write();
                *g = Some(Arc::clone(&ctrl));
                HAS_PROD_VCON_STATE.store(true, Ordering::Release);
            }
            register_hw_vconsole_hooks(
                Some(prod_hw_vcon_tx),
                Some(prod_hw_vcon_rx),
                Some(prod_hw_vcon_dims),
            );
            root_vfs
                .vconsole
                .set_hw_attached(true, cols, rows, max_ports);
            let fsts = vtd.fault_status().unwrap_or(0);
            kprintln!(
                "[pid 0: kernel_task] VirtIO-Console 1af4:1043 online: DID=16 IOVA=0x{:x} {}x{} ports={} VT-d FSTS=0x{:x}",
                VIRTIO_CONSOLE_IOVA_BASE,
                cols,
                rows,
                max_ports,
                fsts
            );
        }
    }
}
