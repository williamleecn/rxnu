#![no_std]
#![forbid(unsafe_code)]

//! `bus-xhci` — 100% `#![forbid(unsafe_code)]` USB 3.x eXtensible Host Controller Interface (`xHCI`)
//! Driver (`Class 0C:03:30`) with Intel VT-d IOMMU (`DID=4`, `IOVA = 0xD030_0000`), MSI-X (`Vector 0x33`),
//! Link-TRB Command/Transfer Rings, Multi-Port Root-Hub Enumeration, `SET_CONFIGURATION`,
//! `Configure Endpoint` (`TRB Type 12`), and Bulk IN/OUT DMA Transfers (`8 KiB` window)!

extern crate alloc;

pub mod bulk;
pub mod consts;

mod ring_state;

use alloc::sync::Arc;
use alloc::vec::Vec;
use bulk::TrbRingCursor;
pub use consts::{XHCI_BULK_BUF_BYTES, XHCI_IOVA_BASE, XHCI_MSIX_VECTOR, XHCI_VTD_DOMAIN_ID};
use consts::*;
use ring_state::XhciRingState;

use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

static GLOBAL_ACTIVE_XHCI_COUNT: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_ACTIVE_XHCI: IrqRwLock<Option<Arc<XhciController>>> = IrqRwLock::new(None);

/// Returns the active probed `XhciController` instance if one is bound on PCIe.
pub fn active_xhci_controller() -> Option<Arc<XhciController>> {
    if GLOBAL_ACTIVE_XHCI_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    GLOBAL_ACTIVE_XHCI.read().clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumeratedUsbDevice {
    pub root_port: u8,
    pub slot_id: u8,
    pub port_speed: u8,
    pub usb_bcd: u16,
    pub vendor_id: u16,
    pub product_id: u16,
    pub config_value: u8,
    pub interface_num: u8,
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
    pub bulk_in_ep: u8,
    pub bulk_in_dci: u8,
    pub bulk_in_max_pkt: u16,
    pub bulk_out_ep: u8,
    pub bulk_out_dci: u8,
    pub bulk_out_max_pkt: u16,
}

impl EnumeratedUsbDevice {
    pub const fn is_hid_boot_keyboard(&self) -> bool {
        self.interface_class == USB_CLASS_HID
            && self.interface_subclass == 0x01
            && self.interface_protocol == 0x01
    }

    pub const fn is_usb_mass_storage_bot(&self) -> bool {
        self.interface_class == USB_CLASS_MASS_STORAGE
            && self.interface_subclass == USB_SUBCLASS_SCSI_TRANSPARENT
            && self.interface_protocol == USB_PROTO_BULK_ONLY
            && self.bulk_in_dci != 0
            && self.bulk_out_dci != 0
    }
}

#[inline]
fn write_mmio_u64_split(mmio: &IoMem, off: usize, val: u64) -> Result<(), KernReturn> {
    mmio.write_u32(off, val as u32)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u32(off + 4, (val >> 32) as u32)
        .map_err(|_| KernReturn::Failure)
}

pub struct XhciController {
    bdf: PciBdf,
    hci_version: u16,
    max_slots: u8,
    max_ports: u8,
    enumerated_devices: Vec<EnumeratedUsbDevice>,
    rings: IrqSpinLock<XhciRingState>,
}

impl XhciController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn hci_version(&self) -> u16 {
        self.hci_version
    }

    pub fn max_slots(&self) -> u8 {
        self.max_slots
    }

    pub fn max_ports(&self) -> u8 {
        self.max_ports
    }

    pub fn enumerated_devices(&self) -> &[EnumeratedUsbDevice] {
        &self.enumerated_devices
    }

    pub fn first_mass_storage_device(&self) -> Option<EnumeratedUsbDevice> {
        self.enumerated_devices
            .iter()
            .copied()
            .find(|d| d.is_usb_mass_storage_bot())
    }

    pub fn bulk_out(&self, slot_id: u8, data: &[u8]) -> Result<usize, KernReturn> {
        self.rings.lock().bulk_out(slot_id, data)
    }

    pub fn bulk_in(&self, slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.rings.lock().bulk_in(slot_id, dst)
    }

    pub fn reset_bulk_mass_storage(&self, slot_id: u8) -> Result<(), KernReturn> {
        self.rings.lock().reset_bulk_mass_storage(slot_id)
    }
}

impl ServiceInstance for XhciController {
    fn class_name(&self) -> &'static str {
        "AppleUSBXHCI"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("HCIVersion", OsValue::u32(self.hci_version as u32));
        out.insert("MaxSlots", OsValue::u32(self.max_slots as u32));
        out.insert("MaxPorts", OsValue::u32(self.max_ports as u32));
        out.insert(
            "EnumeratedDeviceCount",
            OsValue::u32(self.enumerated_devices.len() as u32),
        );
        out.insert("VtdDomainId", OsValue::u64(XHCI_VTD_DOMAIN_ID as u64));
    }
}

pub struct XhciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    bound_ctrl: IrqRwLock<Option<Arc<XhciController>>>,
}

impl XhciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            bound_ctrl: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<XhciController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.bound_ctrl.read().clone()
    }
}

static XHCI_MATCH_RULES: [PciMatchRule; 1] = [PciMatchRule::class(0x0C, 0x03, 0x30)];

fn alloc_mapped_page(
    domain: &VtdDomain,
    dma_pages: &mut Vec<DmaCoherent<[u8; 4096]>>,
    iova: u64,
) -> Result<IoMem, KernReturn> {
    let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
    let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
    domain
        .map_iova_4k(iova, p.iova(), true, true)
        .map_err(|_| KernReturn::Failure)?;
    dma_pages.push(p);
    Ok(io)
}

impl Driver<PciBus> for XhciDriver {
    fn driver_name(&self) -> &'static str {
        "AppleUSBXHCIPCI"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.USBXHCI"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &XHCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(XHCI_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        let mut dma_pages = Vec::with_capacity(24);

        let dcbaa_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_DCBAA)?;
        let cmd_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_CMD_RING)?;
        let evt_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_EVT_RING)?;
        let erst_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_ERST)?;
        let in_ctx_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_IN_CTX)?;
        let ctrl_buf_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_CTRL_BUF)?;

        let mut slot_out_ctx_ios = Vec::with_capacity(MAX_ENUM_USB_SLOTS);
        let mut slot_ep0_pool = Vec::with_capacity(MAX_ENUM_USB_SLOTS);
        for s in 0..MAX_ENUM_USB_SLOTS {
            let out_iova = IOVA_SLOT_CTX_BASE + (s as u64) * 0x2000;
            let ep0_iova = out_iova + 0x1000;
            let out_io = alloc_mapped_page(&domain, &mut dma_pages, out_iova)?;
            let ep0_io = alloc_mapped_page(&domain, &mut dma_pages, ep0_iova)?;
            slot_out_ctx_ios.push((out_iova, out_io));
            slot_ep0_pool.push((ep0_iova, ep0_io));
        }

        let bulk_out_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_BULK_OUT_RING)?;
        let bulk_in_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_BULK_IN_RING)?;
        let bulk_buf0 = alloc_mapped_page(&domain, &mut dma_pages, IOVA_BULK_DATA_BUF)?;
        let bulk_buf1 = alloc_mapped_page(&domain, &mut dma_pages, IOVA_BULK_DATA_BUF + 0x1000)?;

        let (hci_version, max_slots, max_ports, op_off, rt_off, db_off, ctx_size, max_scratch) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            let cap0 = mmio.read_u32(0x00).map_err(|_| KernReturn::Failure)?;
            let cap_len = (cap0 & 0xFF) as usize;
            let hci_ver = (cap0 >> 16) as u16;
            let hcsp1 = mmio.read_u32(0x04).map_err(|_| KernReturn::Failure)?;
            let hcsp2 = mmio.read_u32(0x08).map_err(|_| KernReturn::Failure)?;
            let hccp1 = mmio.read_u32(0x10).map_err(|_| KernReturn::Failure)?;
            let dboff = (mmio.read_u32(0x14).map_err(|_| KernReturn::Failure)? & !0x3) as usize;
            let rtsoff = (mmio.read_u32(0x18).map_err(|_| KernReturn::Failure)? & !0x1F) as usize;

            let m_slots = (hcsp1 & 0xFF) as u8;
            let m_ports = ((hcsp1 >> 24) & 0xFF) as u8;
            let csz = if (hccp1 & (1 << 2)) != 0 { 64usize } else { 32usize };
            let scratch = ((((hcsp2 >> 21) & 0x1F) << 5) | ((hcsp2 >> 27) & 0x1F)) as usize;
            (hci_ver, m_slots, m_ports, cap_len, rtsoff, dboff, csz, scratch)
        };

        if max_scratch > 0 {
            let sp_arr_io = alloc_mapped_page(&domain, &mut dma_pages, IOVA_SCRATCH_ARR)?;
            for i in 0..max_scratch.min(32) {
                let sp_iova = IOVA_SCRATCH_PAGES_BASE + (i as u64) * 0x1000;
                let _ = alloc_mapped_page(&domain, &mut dma_pages, sp_iova)?;
                sp_arr_io
                    .write_u64(i * 8, sp_iova)
                    .map_err(|_| KernReturn::Failure)?;
            }
            dcbaa_io
                .write_u64(0, IOVA_SCRATCH_ARR)
                .map_err(|_| KernReturn::Failure)?;
        }

        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        if dev.enable_msix_entry(0, 0, XHCI_MSIX_VECTOR).is_err() {
            let _ = dev.enable_msi(0, XHCI_MSIX_VECTOR);
        }

        erst_io
            .write_u64(0, IOVA_EVT_RING)
            .map_err(|_| KernReturn::Failure)?;
        erst_io
            .write_u32(8, RING_TRBS as u32)
            .map_err(|_| KernReturn::Failure)?;

        {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            let cmd0 = mmio.read_u32(op_off).map_err(|_| KernReturn::Failure)?;
            if (cmd0 & 1) != 0 {
                mmio.write_u32(op_off, cmd0 & !1)
                    .map_err(|_| KernReturn::Failure)?;
                for _ in 0..200_000 {
                    if (mmio.read_u32(op_off + 4).map_err(|_| KernReturn::Failure)? & 1) != 0 {
                        break;
                    }
                }
            }
            mmio.write_u32(op_off, 1 << 1)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..500_000 {
                let c = mmio.read_u32(op_off).map_err(|_| KernReturn::Failure)?;
                let s = mmio.read_u32(op_off + 4).map_err(|_| KernReturn::Failure)?;
                if (c & (1 << 1)) == 0 && (s & (1 << 11)) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            let slots_en = max_slots.min(16).max(1) as u32;
            mmio.write_u32(op_off + 0x38, slots_en)
                .map_err(|_| KernReturn::Failure)?;
            write_mmio_u64_split(&mmio, op_off + 0x30, IOVA_DCBAA)?;
            write_mmio_u64_split(&mmio, op_off + 0x18, IOVA_CMD_RING | 1)?;

            let ir0 = rt_off + 0x20;
            mmio.write_u32(ir0 + 0x04, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(ir0 + 0x08, 1)
                .map_err(|_| KernReturn::Failure)?;
            write_mmio_u64_split(&mmio, ir0 + 0x18, IOVA_EVT_RING | (1 << 3))?;
            write_mmio_u64_split(&mmio, ir0 + 0x10, IOVA_ERST)?;
            mmio.write_u32(ir0, 0x3)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(op_off, (1 << 0) | (1 << 2))
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..200_000 {
                if (mmio.read_u32(op_off + 4).map_err(|_| KernReturn::Failure)? & 1) == 0 {
                    break;
                }
            }
        }

        let mut rings = XhciRingState {
            bar0,
            op_off,
            rt_off,
            db_off,
            ctx_size,
            _dma_pages: dma_pages,
            dcbaa_io,
            cmd_io,
            evt_io,
            in_ctx_io,
            ctrl_buf_io,
            slot_out_ctx_ios,
            slot_ep0_pool,
            active_slots: Vec::with_capacity(MAX_ENUM_USB_SLOTS),
            bulk_out_io,
            bulk_out_cur: TrbRingCursor::new(IOVA_BULK_OUT_RING),
            bulk_in_io,
            bulk_in_cur: TrbRingCursor::new(IOVA_BULK_IN_RING),
            bulk_buf_ios: [bulk_buf0, bulk_buf1],
            bulk_pipe: None,
            _vtd_domain: domain,
            cmd_cur: TrbRingCursor::new(IOVA_CMD_RING),
            evt_deq: 0,
            evt_ccs: 1,
        };

        let enumerated_devices = rings.enumerate_all_usb_devices(max_ports)?;

        let ctrl = Arc::new(XhciController {
            bdf: dev.bdf,
            hci_version,
            max_slots,
            max_ports,
            enumerated_devices,
            rings: IrqSpinLock::new(rings),
        });
        *self.bound_ctrl.write() = Some(Arc::clone(&ctrl));
        self.bound_count.store(1, Ordering::Release);
        *GLOBAL_ACTIVE_XHCI.write() = Some(Arc::clone(&ctrl));
        GLOBAL_ACTIVE_XHCI_COUNT.store(1, Ordering::Release);
        Ok(ctrl)
    }
}
