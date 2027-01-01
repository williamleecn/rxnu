#![forbid(unsafe_code)]

//! `VirtioHidDriver` (`Driver<PciBus>`) PCIe capability discovery, Intel VT-d DMA setup,
//! and `virtio-input-pci` configuration space interrogation.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::PropMap;

use crate::{
    consts::*, HidEventQueue, VirtioHidDevice, VirtioHidHw, VirtioHidKind,
};

pub struct VirtioHidDriver {
    vtd: Arc<IntelVtdEngine>,
    hid_queue: Arc<HidEventQueue>,
    device_count: AtomicUsize,
    devices: IrqRwLock<Vec<Arc<VirtioHidDevice>>>,
}

impl VirtioHidDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>, hid_queue: Arc<HidEventQueue>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            hid_queue,
            device_count: AtomicUsize::new(0),
            devices: IrqRwLock::new(Vec::new()),
        })
    }

    #[inline]
    pub fn device_count(&self) -> usize {
        self.device_count.load(Ordering::Acquire)
    }

    pub fn device(&self) -> Option<Arc<VirtioHidDevice>> {
        if self.device_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.devices.read().first().cloned()
    }

    pub fn devices(&self) -> Vec<Arc<VirtioHidDevice>> {
        if self.device_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.devices.read().clone()
    }

    pub fn poll_all_devices(&self) -> usize {
        let mut total = 0usize;
        if self.device_count.load(Ordering::Acquire) != 0 {
            let list = self.devices.read();
            for dev in list.iter() {
                total += dev.try_poll_hardware_events();
            }
        }
        if self.hid_queue.flush_deferred_hid_notify() && total == 0 {
            total = 1;
        }
        total
    }
}

static VIRTIO_HID_RULES: [PciMatchRule; 1] = [PciMatchRule::vendor_device(
    VIRTIO_VENDOR_ID,
    VIRTIO_KEYBOARD_MODERN_DEV_ID,
)];

fn query_virtio_input_cfg_len(d_mmio: &IoMem, d_off: usize, select: u8, subsel: u8) -> usize {
    let _ = d_mmio.write_u8(d_off, select);
    let _ = d_mmio.write_u8(d_off + 1, subsel);
    d_mmio.read_u8(d_off + 2).unwrap_or(0) as usize
}

fn query_virtio_input_abs_max(d_mmio: &IoMem, d_off: usize, axis: u8) -> u32 {
    let sz = query_virtio_input_cfg_len(d_mmio, d_off, VIRTIO_INPUT_CFG_ABS_INFO, axis);
    if sz >= 8 {
        let max_val = d_mmio.read_u32(d_off + 12).unwrap_or(0);
        if max_val > 0 {
            return max_val;
        }
    }
    VIRTIO_TABLET_DEFAULT_ABS_MAX as u32
}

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

        let common_bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let notify_bar_mmio = dev
            .map_bar_mmio(notify_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let dev_bar_mmio = dev
            .map_bar_mmio(dev_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;
        let d_off = dev_cap.offset as usize;

        let slot_idx = self.device_count.load(Ordering::Acquire);
        let domain_id = if slot_idx == 0 {
            VIRTIO_HID_VTD_DOMAIN_ID
        } else {
            VIRTIO_HID_EXTRA_VTD_DOMAIN_BASE + ((slot_idx - 1) as u16)
        };
        let iova_base = VIRTIO_HID_IOVA_BASE + (slot_idx as u64) * VIRTIO_HID_IOVA_STRIDE;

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
            .create_domain(domain_id)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(iova_base, ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(iova_base + 0x1000, buf_dma.iova(), false, true)
            .map_err(|_| KernReturn::Failure)?;
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (
            dev_name,
            supports_ev_key,
            supports_ev_rel,
            supports_ev_abs,
            abs_max_x,
            abs_max_y,
            q_notify_off,
            use_vtd_iova,
            configured_qsz,
        ) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 3).map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + 0x08, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_hi)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 11).map_err(|_| KernReturn::Failure)?;
            if (mmio.read_u8(c_off + 0x14).map_err(|_| KernReturn::Failure)? & 0x08) == 0 {
                return Err(KernReturn::Failure);
            }

            let d_mmio = dev_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            let name_len =
                query_virtio_input_cfg_len(&d_mmio, d_off, VIRTIO_INPUT_CFG_ID_NAME, 0).min(64);
            let mut raw_name = Vec::with_capacity(name_len);
            for i in 0..name_len {
                let ch = d_mmio.read_u8(d_off + 8 + i).map_err(|_| KernReturn::Failure)?;
                if ch != 0 {
                    raw_name.push(ch);
                }
            }
            let name_str = String::from(core::str::from_utf8(&raw_name).unwrap_or("VirtioHID"));

            let ev_key =
                query_virtio_input_cfg_len(&d_mmio, d_off, VIRTIO_INPUT_CFG_EV_BITS, HID_EV_KEY as u8)
                    > 0;
            let ev_rel =
                query_virtio_input_cfg_len(&d_mmio, d_off, VIRTIO_INPUT_CFG_EV_BITS, HID_EV_REL as u8)
                    > 0;
            let ev_abs =
                query_virtio_input_cfg_len(&d_mmio, d_off, VIRTIO_INPUT_CFG_EV_BITS, HID_EV_ABS as u8)
                    > 0;
            let (mx, my) = if ev_abs {
                (
                    query_virtio_input_abs_max(&d_mmio, d_off, ABS_X as u8),
                    query_virtio_input_abs_max(&d_mmio, d_off, ABS_Y as u8),
                )
            } else {
                (0, 0)
            };
            let _ = d_mmio.write_u8(d_off, VIRTIO_INPUT_CFG_UNSET);

            mmio.write_u16(c_off + 0x16, 0).map_err(|_| KernReturn::Failure)?;
            let max_qsz = mmio.read_u16(c_off + 0x18).map_err(|_| KernReturn::Failure)?;
            if max_qsz == 0 {
                return Err(KernReturn::NotSupported);
            }
            let qsz = max_qsz.clamp(8, 64);
            mmio.write_u16(c_off + 0x18, qsz).map_err(|_| KernReturn::Failure)?;
            let noff = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
            let ring_addr = if iova_active {
                iova_base
            } else {
                ring_dma.iova()
            };
            let buf_addr = if iova_active {
                iova_base + 0x1000
            } else {
                buf_dma.iova()
            };
            mmio.write_u64(c_off + 0x20, ring_addr)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, ring_addr + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, ring_addr + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;

            for slot in 0..(qsz as usize) {
                let d = slot * 16;
                ring_io
                    .write_u64(d, buf_addr + (slot as u64) * 8)
                    .map_err(|_| KernReturn::Failure)?;
                ring_io.write_u32(d + 8, 8).map_err(|_| KernReturn::Failure)?;
                ring_io.write_u16(d + 12, 2).map_err(|_| KernReturn::Failure)?;
                ring_io.write_u16(d + 14, 0).map_err(|_| KernReturn::Failure)?;
                ring_io
                    .write_u16(0x404 + slot * 2, slot as u16)
                    .map_err(|_| KernReturn::Failure)?;
            }
            ring_io.write_u16(0x402, qsz).map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(c_off + 0x14, 15).map_err(|_| KernReturn::Failure)?;
            let notify_bytes = (notify_cap.offset as usize)
                + (noff as usize) * (notify_cap.notify_off_multiplier as usize);
            if let Some(n_mmio) = notify_bar_mmio.try_access() {
                let _ = n_mmio.write_u16(notify_bytes, 0);
            }

            (
                name_str,
                ev_key,
                ev_rel,
                ev_abs,
                mx,
                my,
                notify_bytes,
                iova_active,
                qsz,
            )
        };

        if supports_ev_abs {
            self.hid_queue.configure_tablet_abs_max(abs_max_x, abs_max_y);
        }
        let kind = if supports_ev_abs || dev_name.contains("Tablet") {
            VirtioHidKind::Tablet
        } else if supports_ev_rel || dev_name.contains("Mouse") {
            VirtioHidKind::Mouse
        } else {
            VirtioHidKind::Keyboard
        };

        let hid = Arc::new(VirtioHidDevice {
            bdf: dev.bdf,
            device_name: dev_name,
            kind,
            supports_ev_key,
            supports_ev_rel,
            supports_ev_abs,
            abs_max_x,
            abs_max_y,
            vtd_domain_id: domain_id,
            vtd_iova_base: iova_base,
            use_vtd_iova,
            events_delivered: AtomicU64::new(0),
            queue: Arc::clone(&self.hid_queue),
            extra_props: Arc::new(IrqRwLock::new(PropMap::new())),
            extra_prop_count: Arc::new(AtomicUsize::new(0)),
            hw: IrqRwLock::new(VirtioHidHw {
                notify_bar_mmio,
                notify_off_bytes: q_notify_off,
                _ring_dma: ring_dma,
                ring_io,
                _buf_dma: buf_dma,
                buf_io,
                _vtd_domain: domain,
                queue_size: configured_qsz,
                last_used_idx: 0,
                avail_idx: configured_qsz,
            }),
        });
        {
            let mut list = self.devices.write();
            list.push(Arc::clone(&hid));
            self.device_count.store(list.len(), Ordering::Release);
        }
        Ok(hid)
    }
}
