#![no_std]
#![forbid(unsafe_code)]

//! `drv-hid-input` — 100% `#![forbid(unsafe_code)]` Multi-Device PCIe `virtio-input-pci`
//! (`1af4:1052`: `virtio-keyboard-pci`, `virtio-tablet-pci`, `virtio-mouse-pci`) Driver with
//! Isolated Intel VT-d IOMMU DMA Rings, `EV_KEY`/`EV_REL`/`EV_ABS` Coordinate Scaling,
//! Hardware Cursor Tracking Hook, & Shared Darwin `IOHIDSystem` Event Queue (`Stage M10..M49`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use drv_iographics::{IoGBounds, IoHidSystemService};
use rio_kit::{Driver, ServiceInstance, TaskCredentials, UserClient};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Scales a raw `EV_ABS` tablet coordinate in `[abs_min, abs_max]` onto `[0, screen_extent - 1]`.
pub fn scale_tablet_abs_to_screen(
    abs_val: i32,
    abs_min: i32,
    abs_max: i32,
    screen_extent: u32,
) -> u32 {
    if screen_extent <= 1 || abs_max <= abs_min {
        return 0;
    }
    let clamped = abs_val.clamp(abs_min, abs_max);
    let num = ((clamped - abs_min) as u64) * ((screen_extent - 1) as u64);
    let den = (abs_max - abs_min) as u64;
    ((num + den / 2) / den) as u32
}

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

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            timestamp_ns: u64::from_le_bytes(b[0..8].try_into().ok()?),
            ev_type: u16::from_le_bytes(b[8..10].try_into().ok()?),
            code: u16::from_le_bytes(b[10..12].try_into().ok()?),
            value: i32::from_le_bytes(b[12..16].try_into().ok()?),
        })
    }
}

type CursorMoveCallback = Box<dyn Fn(u32, u32) + Send + Sync>;

pub struct HidEventQueue {
    events: IrqSpinLock<VecDeque<HidEventWire>>,
    total_events: AtomicU64,
    screen_w: AtomicU32,
    screen_h: AtomicU32,
    pointer_x: AtomicU32,
    pointer_y: AtomicU32,
    abs_max_x: AtomicU32,
    abs_max_y: AtomicU32,
    cursor_hook: IrqSpinLock<Option<CursorMoveCallback>>,
    hid_system: IrqSpinLock<Option<Arc<IoHidSystemService>>>,
}

impl HidEventQueue {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            events: IrqSpinLock::new(VecDeque::new()),
            total_events: AtomicU64::new(0),
            screen_w: AtomicU32::new(HID_DEFAULT_SCREEN_WIDTH),
            screen_h: AtomicU32::new(HID_DEFAULT_SCREEN_HEIGHT),
            pointer_x: AtomicU32::new(HID_DEFAULT_SCREEN_WIDTH / 2),
            pointer_y: AtomicU32::new(HID_DEFAULT_SCREEN_HEIGHT / 2),
            abs_max_x: AtomicU32::new(VIRTIO_TABLET_DEFAULT_ABS_MAX as u32),
            abs_max_y: AtomicU32::new(VIRTIO_TABLET_DEFAULT_ABS_MAX as u32),
            cursor_hook: IrqSpinLock::new(None),
            hid_system: IrqSpinLock::new(None),
        })
    }

    /// Attaches the canonical `drv_iographics::IoHidSystemService` so all VirtIO evdev events,
    /// screen bounds, and tablet axis ranges mirror into `EvGlobals` and `IOHIDUserClient`.
    pub fn attach_hid_system(&self, svc: Arc<IoHidSystemService>) {
        let w = self.screen_w.load(Ordering::Acquire).min(i16::MAX as u32) as i16;
        let h = self.screen_h.load(Ordering::Acquire).min(i16::MAX as u32) as i16;
        let abs_x = self.abs_max_x.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
        let abs_y = self.abs_max_y.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
        svc.set_cursor_bounds(IoGBounds {
            minx: 0,
            maxx: w,
            miny: 0,
            maxy: h,
        });
        svc.set_abs_range(abs_x, abs_y);
        *self.hid_system.lock() = Some(svc);
    }

    pub fn attached_hid_system(&self) -> Option<Arc<IoHidSystemService>> {
        self.hid_system.lock().clone()
    }

    pub fn configure_screen_bounds(&self, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        self.screen_w.store(w, Ordering::Release);
        self.screen_h.store(h, Ordering::Release);
        if let Some(svc) = self.hid_system.lock().clone() {
            svc.set_cursor_bounds(IoGBounds {
                minx: 0,
                maxx: w.min(i16::MAX as u32) as i16,
                miny: 0,
                maxy: h.min(i16::MAX as u32) as i16,
            });
        }
    }

    pub fn configure_tablet_abs_max(&self, max_x: u32, max_y: u32) {
        if max_x > 0 {
            self.abs_max_x.store(max_x, Ordering::Release);
        }
        if max_y > 0 {
            self.abs_max_y.store(max_y, Ordering::Release);
        }
        if let Some(svc) = self.hid_system.lock().clone() {
            let cur_x = self.abs_max_x.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
            let cur_y = self.abs_max_y.load(Ordering::Acquire).min(i32::MAX as u32) as i32;
            svc.set_abs_range(cur_x, cur_y);
        }
    }

    pub fn set_cursor_move_hook<F>(&self, hook: F)
    where
        F: Fn(u32, u32) + Send + Sync + 'static,
    {
        *self.cursor_hook.lock() = Some(Box::new(hook));
    }

    pub fn pointer_position(&self) -> (u32, u32) {
        (
            self.pointer_x.load(Ordering::Acquire),
            self.pointer_y.load(Ordering::Acquire),
        )
    }

    pub fn total_events_pushed(&self) -> u64 {
        self.total_events.load(Ordering::Acquire)
    }

    pub fn push_event(&self, ev_type: u16, code: u16, value: i32) {
        self.total_events.fetch_add(1, Ordering::Relaxed);
        let mut moved = false;
        let sw = self.screen_w.load(Ordering::Acquire).max(1);
        let sh = self.screen_h.load(Ordering::Acquire).max(1);

        match (ev_type, code) {
            (HID_EV_ABS, ABS_X) => {
                let max_x = self.abs_max_x.load(Ordering::Acquire) as i32;
                let nx = scale_tablet_abs_to_screen(value, 0, max_x.max(1), sw);
                self.pointer_x.store(nx, Ordering::Release);
                moved = true;
            }
            (HID_EV_ABS, ABS_Y) => {
                let max_y = self.abs_max_y.load(Ordering::Acquire) as i32;
                let ny = scale_tablet_abs_to_screen(value, 0, max_y.max(1), sh);
                self.pointer_y.store(ny, Ordering::Release);
                moved = true;
            }
            (HID_EV_REL, REL_X) => {
                let cur = self.pointer_x.load(Ordering::Acquire) as i64;
                let nx = (cur + (value as i64)).clamp(0, (sw - 1) as i64) as u32;
                self.pointer_x.store(nx, Ordering::Release);
                moved = true;
            }
            (HID_EV_REL, REL_Y) => {
                let cur = self.pointer_y.load(Ordering::Acquire) as i64;
                let ny = (cur + (value as i64)).clamp(0, (sh - 1) as i64) as u32;
                self.pointer_y.store(ny, Ordering::Release);
                moved = true;
            }
            _ => {}
        }

        let ts = monotonic_ns();
        {
            let mut g = self.events.lock();
            if g.len() < 256 {
                g.push_back(HidEventWire {
                    timestamp_ns: ts,
                    ev_type,
                    code,
                    value,
                });
            }
        }

        if let Some(svc) = self.hid_system.lock().clone() {
            svc.post_evdev_event(ev_type, code, value, ts);
        }

        if moved || (ev_type == HID_EV_SYN && code == 0) {
            let (px, py) = self.pointer_position();
            if let Some(ref cb) = *self.cursor_hook.lock() {
                cb(px, py);
            }
        }
    }

    /// Delivers a coalesced `(abs_x, abs_y)` hardware tablet movement as a single atomic pointer
    /// update (1 `IOHIDSystem` `NX_MOUSEMOVED` + 1 cursor callback) instead of staircase X/Y splits.
    pub fn push_coalesced_abs_move(&self, abs_x: Option<i32>, abs_y: Option<i32>) {
        if abs_x.is_none() && abs_y.is_none() {
            return;
        }
        let sw = self.screen_w.load(Ordering::Acquire).max(1);
        let sh = self.screen_h.load(Ordering::Acquire).max(1);
        let ts = monotonic_ns();
        if let Some(vx) = abs_x {
            let max_x = self.abs_max_x.load(Ordering::Acquire) as i32;
            let nx = scale_tablet_abs_to_screen(vx, 0, max_x.max(1), sw);
            self.pointer_x.store(nx, Ordering::Release);
            self.total_events.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(vy) = abs_y {
            let max_y = self.abs_max_y.load(Ordering::Acquire) as i32;
            let ny = scale_tablet_abs_to_screen(vy, 0, max_y.max(1), sh);
            self.pointer_y.store(ny, Ordering::Release);
            self.total_events.fetch_add(1, Ordering::Relaxed);
        }
        {
            let mut g = self.events.lock();
            if let Some(vx) = abs_x {
                if g.len() < 256 {
                    g.push_back(HidEventWire {
                        timestamp_ns: ts,
                        ev_type: HID_EV_ABS,
                        code: ABS_X,
                        value: vx,
                    });
                }
            }
            if let Some(vy) = abs_y {
                if g.len() < 256 {
                    g.push_back(HidEventWire {
                        timestamp_ns: ts,
                        ev_type: HID_EV_ABS,
                        code: ABS_Y,
                        value: vy,
                    });
                }
            }
        }
        if let Some(svc) = self.hid_system.lock().clone() {
            svc.post_evdev_abs_xy(abs_x, abs_y, ts);
        }
        let (px, py) = self.pointer_position();
        if let Some(ref cb) = *self.cursor_hook.lock() {
            cb(px, py);
        }
    }

    /// Flushes any deferred coalesced pointer-motion wakeup in `IOHIDSystem` once its pacing
    /// window elapses so resting pointer coordinates at the end of a sweep are never stuck.
    pub fn flush_deferred_hid_notify(&self) -> bool {
        if let Some(svc) = self.hid_system.lock().clone() {
            return svc.flush_deferred_move_notify(monotonic_ns());
        }
        false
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

struct VirtioHidHw {
    notify_bar_mmio: Revocable<IoMem>,
    notify_off_bytes: usize,
    _ring_dma: DmaCoherent<[u8; 4096]>,
    ring_io: IoMem,
    _buf_dma: DmaCoherent<[u8; 4096]>,
    buf_io: IoMem,
    _vtd_domain: VtdDomain,
    queue_size: u16,
    last_used_idx: u16,
    avail_idx: u16,
}

pub struct VirtioHidDevice {
    bdf: PciBdf,
    device_name: String,
    kind: VirtioHidKind,
    supports_ev_key: bool,
    supports_ev_rel: bool,
    supports_ev_abs: bool,
    abs_max_x: u32,
    abs_max_y: u32,
    vtd_domain_id: u16,
    vtd_iova_base: u64,
    use_vtd_iova: bool,
    events_delivered: AtomicU64,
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
        let mut hw = self.hw.lock();
        let mut count = 0usize;
        let mut pending_abs_x: Option<i32> = None;
        let mut pending_abs_y: Option<i32> = None;
        let qsz = hw.queue_size.max(8) as usize;
        while let Ok(used_idx) = hw.ring_io.read_u16(0x802) {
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
        "IOHIDSystem"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("Product", OsValue::string(&self.device_name));
        out.insert("HIDKind", OsValue::string(self.kind.as_str()));
        out.insert("Transport", OsValue::string("PCIe-VirtIO"));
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
    }

    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let Some(svc) = self.queue.attached_hid_system() else {
            return Err(KernReturn::IoUnsupported);
        };
        svc.set_properties(creds, props)
    }

    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        let Some(svc) = self.queue.attached_hid_system() else {
            return Err(KernReturn::IoUnsupported);
        };
        svc.new_user_client(creds, connect_type, init_props)
    }
}

pub struct VirtioHidDriver {
    vtd: Arc<IntelVtdEngine>,
    hid_queue: Arc<HidEventQueue>,
    devices: IrqSpinLock<Vec<Arc<VirtioHidDevice>>>,
}

impl VirtioHidDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>, hid_queue: Arc<HidEventQueue>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            hid_queue,
            devices: IrqSpinLock::new(Vec::new()),
        })
    }

    pub fn device(&self) -> Option<Arc<VirtioHidDevice>> {
        self.devices.lock().first().cloned()
    }

    pub fn devices(&self) -> Vec<Arc<VirtioHidDevice>> {
        self.devices.lock().clone()
    }

    pub fn poll_all_devices(&self) -> usize {
        let list = self.devices();
        let mut total = 0usize;
        for dev in list {
            total += dev.poll_hardware_events();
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

        let slot_idx = self.devices.lock().len();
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
            let max_qsz = mmio.read_u16(c_off + 0x18).unwrap_or(64);
            let qsz = if max_qsz == 0 { 64 } else { max_qsz.clamp(8, 64) };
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
            hw: IrqSpinLock::new(VirtioHidHw {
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
        self.devices.lock().push(Arc::clone(&hid));
        Ok(hid)
    }
}
