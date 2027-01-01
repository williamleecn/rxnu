#![no_std]
#![forbid(unsafe_code)]

//! `drv-hid-input` — 100% `#![forbid(unsafe_code)]` Multi-Device PCIe `virtio-input-pci`
//! (`1af4:1052`: `virtio-keyboard-pci`, `virtio-tablet-pci`, `virtio-mouse-pci`) Driver with
//! Isolated Intel VT-d IOMMU DMA Rings, `EV_KEY`/`EV_REL`/`EV_ABS` Coordinate Scaling,
//! Hardware Cursor Tracking Hook, & Shared Darwin `IOHIDSystem` Event Queue (`Stage M10..M49`).

extern crate alloc;

pub mod consts;
mod driver_p64;
pub mod event_queue;
pub mod event_service_uc;

pub use consts::*;
pub use driver_p64::VirtioHidDriver;
pub use event_queue::*;
pub use event_service_uc::*;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use bus_pcie::PciBdf;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rio_kit::{ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::{IrqRwLock, IrqRwWriteGuard, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioHidKind {
    Keyboard,
    Tablet,
    Mouse,
}

impl VirtioHidKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Keyboard => "Keyboard",
            Self::Tablet => "Tablet",
            Self::Mouse => "Mouse",
        }
    }
}

pub(crate) struct VirtioHidHw {
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_off_bytes: usize,
    pub(crate) _ring_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) ring_io: IoMem,
    pub(crate) _buf_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) buf_io: IoMem,
    pub(crate) _vtd_domain: VtdDomain,
    pub(crate) queue_size: u16,
    pub(crate) last_used_idx: u16,
    pub(crate) avail_idx: u16,
}

pub struct VirtioHidDevice {
    pub(crate) bdf: PciBdf,
    pub(crate) device_name: String,
    pub(crate) kind: VirtioHidKind,
    pub(crate) supports_ev_key: bool,
    pub(crate) supports_ev_rel: bool,
    pub(crate) supports_ev_abs: bool,
    pub(crate) abs_max_x: u32,
    pub(crate) abs_max_y: u32,
    pub(crate) vtd_domain_id: u16,
    pub(crate) vtd_iova_base: u64,
    pub(crate) use_vtd_iova: bool,
    pub(crate) events_delivered: AtomicU64,
    pub(crate) queue: Arc<HidEventQueue>,
    pub(crate) extra_props: Arc<IrqRwLock<PropMap>>,
    pub(crate) extra_prop_count: Arc<AtomicUsize>,
    pub(crate) hw: IrqRwLock<VirtioHidHw>,
}

impl VirtioHidDevice {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn kind(&self) -> VirtioHidKind {
        self.kind
    }

    pub fn vtd_domain_id(&self) -> u16 {
        self.vtd_domain_id
    }

    pub fn vtd_iova_base(&self) -> u64 {
        self.vtd_iova_base
    }

    pub fn supports_ev_abs(&self) -> bool {
        self.supports_ev_abs
    }

    pub fn poll_hardware_events(&self) -> usize {
        self.poll_hardware_events_locked(self.hw.write())
    }

    /// Non-blocking VirtIO-Input IRQ poll: returns `0` immediately if another core already holds
    /// this device's virtqueue lock so two cores never spin-wait on the same `eventq`.
    pub fn try_poll_hardware_events(&self) -> usize {
        let Some(hw) = self.hw.try_write() else {
            return 0;
        };
        self.poll_hardware_events_locked(hw)
    }

    /// Non-blocking alias for `try_poll_hardware_events` using `self.hw.try_write()`.
    #[inline]
    pub fn try_poll_events(&self) -> usize {
        self.try_poll_hardware_events()
    }

    fn poll_hardware_events_locked(&self, mut hw: IrqRwWriteGuard<'_, VirtioHidHw>) -> usize {
        let mut count = 0usize;
        let mut pending_abs_x: Option<i32> = None;
        let mut pending_abs_y: Option<i32> = None;
        let qsz = hw.queue_size.max(8) as usize;
        for _ in 0..qsz {
            let Ok(used_idx) = hw.ring_io.read_u16(0x802) else { break };
            if used_idx == hw.last_used_idx {
                break;
            }
            let slot = (hw.last_used_idx as usize) % qsz;
            let desc_id = hw.ring_io.read_u32(0x804 + slot * 8).unwrap_or(0) as usize;
            hw.last_used_idx = hw.last_used_idx.wrapping_add(1);

            let boff = (desc_id % qsz) * 8;
            let ev_type = hw.buf_io.read_u16(boff).unwrap_or(0);
            let code = hw.buf_io.read_u16(boff + 2).unwrap_or(0);
            let value = hw.buf_io.read_u32(boff + 4).unwrap_or(0) as i32;
            self.events_delivered.fetch_add(1, Ordering::Relaxed);
            count += 1;

            match (ev_type, code) {
                (HID_EV_ABS, ABS_X) => pending_abs_x = Some(value),
                (HID_EV_ABS, ABS_Y) => pending_abs_y = Some(value),
                (HID_EV_SYN, 0) => {}
                _ => {
                    if pending_abs_x.is_some() || pending_abs_y.is_some() {
                        self.queue
                            .push_coalesced_abs_move(pending_abs_x.take(), pending_abs_y.take());
                    }
                    self.queue.push_event(ev_type, code, value);
                }
            }

            let rslot = (hw.avail_idx as usize) % qsz;
            let _ = hw.ring_io.write_u16(0x404 + rslot * 2, desc_id as u16);
            hw.avail_idx = hw.avail_idx.wrapping_add(1);
        }
        if count > 0 {
            let next_av = hw.avail_idx;
            let _ = hw.ring_io.write_u16(0x402, next_av);
            if let Some(mmio) = hw.notify_bar_mmio.try_access() {
                let _ = mmio.write_u16(hw.notify_off_bytes, 0);
            }
        }
        drop(hw);
        if pending_abs_x.is_some() || pending_abs_y.is_some() {
            self.queue
                .push_coalesced_abs_move(pending_abs_x, pending_abs_y);
        }
        count
    }
}

impl ServiceInstance for VirtioHidDevice {
    fn class_name(&self) -> &'static str {
        "IOHIDEventDriver"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("HIDServiceSupport", OsValue::Bool(true));
        out.insert("Built-In", OsValue::Bool(false));
        out.insert("VendorID", OsValue::u64(VIRTIO_VENDOR_ID as u64));
        out.insert(
            "ProductID",
            OsValue::u64(VIRTIO_KEYBOARD_MODERN_DEV_ID as u64),
        );
        out.insert("Product", OsValue::string(&self.device_name));
        out.insert("HIDKind", OsValue::string(self.kind.as_str()));
        out.insert("Transport", OsValue::string("PCIe-VirtIO"));
        out.insert("QueueSize", OsValue::u64(HID_EVENT_SERVICE_QUEUE_BYTES as u64));
        match self.kind {
            VirtioHidKind::Tablet | VirtioHidKind::Mouse => {
                out.insert("PrimaryUsagePage", OsValue::u64(1));
                out.insert("PrimaryUsage", OsValue::u64(2));
                out.insert(
                    "DeviceUsagePairs",
                    OsValue::Array(vec![
                        OsValue::Dict(vec![
                            ("DeviceUsagePage".to_string(), OsValue::u64(1)),
                            ("DeviceUsage".to_string(), OsValue::u64(2)),
                        ]),
                        OsValue::Dict(vec![
                            ("DeviceUsagePage".to_string(), OsValue::u64(1)),
                            ("DeviceUsage".to_string(), OsValue::u64(1)),
                        ]),
                    ]),
                );
                out.insert(
                    "HIDPointerAccelerationType",
                    OsValue::string("HIDMouseAcceleration"),
                );
                out.insert(
                    "HIDScrollAccelerationType",
                    OsValue::string("HIDMouseScrollAcceleration"),
                );
                out.insert("HIDPointerButtonCount", OsValue::u64(5));
                out.insert("HIDPointerButtonMode", OsValue::u64(2));
                out.insert("HIDPointerResolution", OsValue::u64(26_214_400));
                out.insert("HIDScrollResolution", OsValue::u64(65_536));
            }
            VirtioHidKind::Keyboard => {
                out.insert("PrimaryUsagePage", OsValue::u64(1));
                out.insert("PrimaryUsage", OsValue::u64(6));
                out.insert(
                    "DeviceUsagePairs",
                    OsValue::Array(vec![OsValue::Dict(vec![
                        ("DeviceUsagePage".to_string(), OsValue::u64(1)),
                        ("DeviceUsage".to_string(), OsValue::u64(6)),
                    ])]),
                );
            }
        }
        out.insert("SupportsEvKey", OsValue::Bool(self.supports_ev_key));
        out.insert("SupportsEvRel", OsValue::Bool(self.supports_ev_rel));
        out.insert("SupportsEvAbs", OsValue::Bool(self.supports_ev_abs));
        if self.supports_ev_abs {
            out.insert("AbsMaxX", OsValue::u64(self.abs_max_x as u64));
            out.insert("AbsMaxY", OsValue::u64(self.abs_max_y as u64));
        }
        out.insert("VtdIovaActive", OsValue::Bool(self.use_vtd_iova));
        out.insert("VtdDomainId", OsValue::u64(self.vtd_domain_id as u64));
        out.insert("VtdIovaBase", OsValue::u64(self.vtd_iova_base));
        out.insert(
            "EventsDelivered",
            OsValue::u64(self.events_delivered.load(Ordering::Acquire)),
        );
        if self.extra_prop_count.load(Ordering::Acquire) != 0 {
            for (k, v) in self.extra_props.read().entries() {
                out.insert(k.as_str(), v.clone());
            }
        }
    }

    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        apply_hid_service_properties(
            &self.extra_props,
            Some(&self.extra_prop_count),
            &self.queue,
            creds,
            props,
        )
    }

    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type == K_IOHID_EVENT_SERVICE_USER_CLIENT_TYPE {
            return Ok(Arc::new(IoHidEventServiceUserClient::new_with_prop_count(
                Arc::clone(&self.queue),
                Arc::clone(&self.extra_props),
                Arc::clone(&self.extra_prop_count),
            )));
        }
        let Some(svc) = self.queue.attached_hid_system() else {
            return Err(KernReturn::IoUnsupported);
        };
        svc.new_user_client(creds, connect_type, init_props)
    }
}
