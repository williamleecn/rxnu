#![no_std]
#![forbid(unsafe_code)]

//! `drv-hid-input` — 100% `#![forbid(unsafe_code)]` PCIe VirtIO 1.0 HID Keyboard/Mouse Driver
//! (`1af4:1052`) with Intel VT-d IOMMU `IOVA = 0xD010_0000` DMA ring & `IOHIDSystem` event queue.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
pub const VIRTIO_KEYBOARD_MODERN_DEV_ID: u16 = 0x1052;
pub const VIRTIO_HID_VTD_DOMAIN_ID: u16 = 2;
pub const VIRTIO_HID_IOVA_BASE: u64 = 0x0000_0000_D010_0000;

pub const HID_EV_SYN: u16 = 0x00;
pub const HID_EV_KEY: u16 = 0x01;
pub const HID_EV_REL: u16 = 0x02;

pub const KEY_R: u16 = 19;
pub const KEY_X: u16 = 45;
pub const REL_X: u16 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidEventWire {
    pub timestamp_ns: u64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

impl HidEventWire {
    pub const SIZE: usize = 16;

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out[8..10].copy_from_slice(&self.ev_type.to_le_bytes());
        out[10..12].copy_from_slice(&self.code.to_le_bytes());
        out[12..16].copy_from_slice(&self.value.to_le_bytes());
        out
    }
}

pub struct HidEventQueue {
    events: IrqSpinLock<VecDeque<HidEventWire>>,
}

impl HidEventQueue {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: IrqSpinLock::new(VecDeque::new()),
        })
    }

    pub fn push_event(&self, ev_type: u16, code: u16, value: i32) {
        let mut g = self.events.lock();
        if g.len() < 256 {
            g.push_back(HidEventWire {
                timestamp_ns: monotonic_ns(),
                ev_type,
                code,
                value,
            });
        }
    }

    pub fn readable_bytes(&self) -> usize {
        self.events.lock().len() * HidEventWire::SIZE
    }

    pub fn read_wire_bytes(&self, dst: &mut [u8]) -> usize {
        let mut g = self.events.lock();
        let mut written = 0usize;
        while written + HidEventWire::SIZE <= dst.len() {
            let Some(ev) = g.pop_front() else {
                break;
            };
            dst[written..written + HidEventWire::SIZE].copy_from_slice(&ev.encode());
            written += HidEventWire::SIZE;
        }
        written
    }
}

struct VirtioHidHw {
    bar_mmio: Revocable<IoMem>,
    notify_off_bytes: usize,
    _ring_dma: DmaCoherent<[u8; 4096]>,
    ring_io: IoMem,
    _buf_dma: DmaCoherent<[u8; 4096]>,
    buf_io: IoMem,
    _vtd_domain: VtdDomain,
    last_used_idx: u16,
    avail_idx: u16,
}

pub struct VirtioHidDevice {
    bdf: PciBdf,
    device_name: String,
    queue: Arc<HidEventQueue>,
    hw: IrqSpinLock<VirtioHidHw>,
}

impl VirtioHidDevice {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn poll_hardware_events(&self) -> usize {
        let mut hw = self.hw.lock();
        let mut count = 0usize;
        while let Ok(used_idx) = hw.ring_io.read_u16(0x802) {
            if used_idx == hw.last_used_idx {
                break;
            }
            let slot = (hw.last_used_idx % 8) as usize;
            let desc_id = hw.ring_io.read_u32(0x804 + slot * 8).unwrap_or(0) as usize;
            hw.last_used_idx = hw.last_used_idx.wrapping_add(1);

            let boff = (desc_id % 8) * 8;
            let ev_type = hw.buf_io.read_u16(boff).unwrap_or(0);
            let code = hw.buf_io.read_u16(boff + 2).unwrap_or(0);
            let value = hw.buf_io.read_u32(boff + 4).unwrap_or(0) as i32;
            self.queue.push_event(ev_type, code, value);
            count += 1;

            let rslot = (hw.avail_idx % 8) as usize;
            let _ = hw.ring_io.write_u16(0x404 + rslot * 2, desc_id as u16);
            hw.avail_idx = hw.avail_idx.wrapping_add(1);
            let next_av = hw.avail_idx;
            let _ = hw.ring_io.write_u16(0x402, next_av);
            if let Some(mmio) = hw.bar_mmio.try_access() {
                let _ = mmio.write_u16(hw.notify_off_bytes, 0);
            }
        }
        count
    }
}

impl ServiceInstance for VirtioHidDevice {
    fn class_name(&self) -> &'static str {
        "IOHIDSystem"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("Product", OsValue::string(&self.device_name));
        out.insert("VtdDomainId", OsValue::u64(VIRTIO_HID_VTD_DOMAIN_ID as u64));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_HID_IOVA_BASE));
    }
}

pub struct VirtioHidDriver {
    vtd: Arc<IntelVtdEngine>,
    hid_queue: Arc<HidEventQueue>,
    bound_dev: IrqSpinLock<Option<Arc<VirtioHidDevice>>>,
}

impl VirtioHidDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>, hid_queue: Arc<HidEventQueue>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            hid_queue,
            bound_dev: IrqSpinLock::new(None),
        })
    }

    pub fn device(&self) -> Option<Arc<VirtioHidDevice>> {
        self.bound_dev.lock().clone()
    }
}

static VIRTIO_HID_RULES: [PciMatchRule; 1] = [PciMatchRule::vendor_device(
    VIRTIO_VENDOR_ID,
    VIRTIO_KEYBOARD_MODERN_DEV_ID,
)];

impl Driver<PciBus> for VirtioHidDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOHIDDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioHID"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_HID_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;

        let common_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;
        let notify_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;
        let dev_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;

        let bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;
        let d_off = dev_cap.offset as usize;

        let ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let buf_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let ring_io =
            IoMem::from_phys_range(ring_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let buf_io =
            IoMem::from_phys_range(buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_HID_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_HID_IOVA_BASE, ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_HID_IOVA_BASE + 0x1000, buf_dma.iova(), false, true)
            .map_err(|_| KernReturn::Failure)?;
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (dev_name, q_notify_off) = {
            let mmio = bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 3).map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, feat_hi & 0x3)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 11).map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(d_off, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(d_off + 1, 0).map_err(|_| KernReturn::Failure)?;
            let name_len =
                (mmio.read_u8(d_off + 2).map_err(|_| KernReturn::Failure)? as usize).min(64);
            let mut raw_name = alloc::vec::Vec::with_capacity(name_len);
            for i in 0..name_len {
                let ch = mmio.read_u8(d_off + 8 + i).map_err(|_| KernReturn::Failure)?;
                if ch != 0 {
                    raw_name.push(ch);
                }
            }
            let name_str = String::from(core::str::from_utf8(&raw_name).unwrap_or("VirtioHID"));

            mmio.write_u16(c_off + 0x16, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x18, 8).map_err(|_| KernReturn::Failure)?;
            let noff = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x20, VIRTIO_HID_IOVA_BASE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, VIRTIO_HID_IOVA_BASE + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, VIRTIO_HID_IOVA_BASE + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;

            for slot in 0..8usize {
                let d = slot * 16;
                ring_io
                    .write_u64(d, VIRTIO_HID_IOVA_BASE + 0x1000 + (slot as u64) * 8)
                    .map_err(|_| KernReturn::Failure)?;
                ring_io.write_u32(d + 8, 8).map_err(|_| KernReturn::Failure)?;
                ring_io.write_u16(d + 12, 2).map_err(|_| KernReturn::Failure)?;
                ring_io.write_u16(d + 14, 0).map_err(|_| KernReturn::Failure)?;
                ring_io
                    .write_u16(0x404 + slot * 2, slot as u16)
                    .map_err(|_| KernReturn::Failure)?;
            }
            ring_io.write_u16(0x402, 8).map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(c_off + 0x14, 15).map_err(|_| KernReturn::Failure)?;
            let notify_bytes = (notify_cap.offset as usize)
                + (noff as usize) * (notify_cap.notify_off_multiplier as usize);
            let _ = mmio.write_u16(notify_bytes, 0);

            (name_str, notify_bytes)
        };

        let hid = Arc::new(VirtioHidDevice {
            bdf: dev.bdf,
            device_name: dev_name,
            queue: Arc::clone(&self.hid_queue),
            hw: IrqSpinLock::new(VirtioHidHw {
                bar_mmio,
                notify_off_bytes: q_notify_off,
                _ring_dma: ring_dma,
                ring_io,
                _buf_dma: buf_dma,
                buf_io,
                _vtd_domain: domain,
                last_used_idx: 0,
                avail_idx: 8,
            }),
        });
        *self.bound_dev.lock() = Some(Arc::clone(&hid));
        Ok(hid)
    }
}
