#![no_std]
#![forbid(unsafe_code)]

//! `bus-xhci` — 100% `#![forbid(unsafe_code)]` USB 3.0 eXtensible Host Controller Interface (`xHCI`)
//! Driver (`Class 0C:03:30`) with Intel VT-d IOMMU (`DID=4`, `IOVA = 0xD030_0000`), MSI-X (`Vector 0x33`),
//! Command/Event Ring TRB engine, Root-Hub Port Enumeration, `Enable Slot`, `Address Device`,
//! and `EP0` Control Transfer USB Device & HID Boot Keyboard Descriptor Inspection!

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub const XHCI_VTD_DOMAIN_ID: u16 = 4;
pub const XHCI_IOVA_BASE: u64 = 0x0000_0000_D030_0000;
pub const XHCI_MSIX_VECTOR: u8 = 0x33;

const IOVA_DCBAA: u64 = XHCI_IOVA_BASE;
const IOVA_CMD_RING: u64 = XHCI_IOVA_BASE + 0x1000;
const IOVA_EVT_RING: u64 = XHCI_IOVA_BASE + 0x2000;
const IOVA_ERST: u64 = XHCI_IOVA_BASE + 0x3000;
const IOVA_OUT_CTX: u64 = XHCI_IOVA_BASE + 0x4000;
const IOVA_IN_CTX: u64 = XHCI_IOVA_BASE + 0x5000;
const IOVA_EP0_RING: u64 = XHCI_IOVA_BASE + 0x6000;
const IOVA_CTRL_BUF: u64 = XHCI_IOVA_BASE + 0x7000;

const RING_TRBS: usize = 64;

const TRB_TYPE_SETUP_STAGE: u32 = 2;
const TRB_TYPE_DATA_STAGE: u32 = 3;
const TRB_TYPE_STATUS_STAGE: u32 = 4;
const TRB_TYPE_ENABLE_SLOT: u32 = 9;
const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
const TRB_TYPE_CMD_COMPLETION: u32 = 33;

const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_RW1C_MASK: u32 = 0x00FE_0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnumeratedUsbDevice {
    pub root_port: u8,
    pub slot_id: u8,
    pub port_speed: u8,
    pub usb_bcd: u16,
    pub vendor_id: u16,
    pub product_id: u16,
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
}

impl EnumeratedUsbDevice {
    pub const fn is_hid_boot_keyboard(&self) -> bool {
        self.interface_class == 0x03
            && self.interface_subclass == 0x01
            && self.interface_protocol == 0x01
    }
}

struct XhciRingState {
    bar0: Revocable<IoMem>,
    op_off: usize,
    rt_off: usize,
    db_off: usize,
    ctx_size: usize,
    _dma_pages: Vec<DmaCoherent<[u8; 4096]>>,
    dcbaa_io: IoMem,
    cmd_io: IoMem,
    evt_io: IoMem,
    _erst_io: IoMem,
    _out_ctx_io: IoMem,
    in_ctx_io: IoMem,
    ep0_io: IoMem,
    ctrl_buf_io: IoMem,
    _vtd_domain: VtdDomain,
    cmd_enq: usize,
    cmd_ccs: u32,
    evt_deq: usize,
    evt_ccs: u32,
    ep0_enq: usize,
    ep0_ccs: u32,
}

#[inline]
fn write_mmio_u64_split(mmio: &IoMem, off: usize, val: u64) -> Result<(), KernReturn> {
    mmio.write_u32(off, val as u32)
        .map_err(|_| KernReturn::Failure)?;
    mmio.write_u32(off + 4, (val >> 32) as u32)
        .map_err(|_| KernReturn::Failure)
}

impl XhciRingState {
    fn poll_next_matching_event(&mut self, wanted_trb_type: u32) -> Result<(u8, u8), KernReturn> {
        let ir0 = self.rt_off + 0x20;
        for _ in 0..600_000 {
            let e_off = self.evt_deq * 16;
            let dw2 = self
                .evt_io
                .read_u32(e_off + 8)
                .map_err(|_| KernReturn::Failure)?;
            let dw3 = self
                .evt_io
                .read_u32(e_off + 12)
                .map_err(|_| KernReturn::Failure)?;
            if (dw3 & 1) == self.evt_ccs {
                let trb_type = (dw3 >> 10) & 0x3F;
                let comp_code = ((dw2 >> 24) & 0xFF) as u8;
                let slot_id = ((dw3 >> 24) & 0xFF) as u8;

                self.evt_deq += 1;
                if self.evt_deq >= RING_TRBS {
                    self.evt_deq = 0;
                    self.evt_ccs ^= 1;
                }
                let erdp = IOVA_EVT_RING + ((self.evt_deq as u64) * 16) | (1 << 3);
                {
                    let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
                    let iman = mmio.read_u32(ir0).map_err(|_| KernReturn::Failure)?;
                    mmio.write_u32(ir0, iman | 1)
                        .map_err(|_| KernReturn::Failure)?;
                    let st = mmio
                        .read_u32(self.op_off + 0x04)
                        .map_err(|_| KernReturn::Failure)?;
                    if (st & (1 << 3)) != 0 {
                        mmio.write_u32(self.op_off + 0x04, 1 << 3)
                            .map_err(|_| KernReturn::Failure)?;
                    }
                    write_mmio_u64_split(&mmio, ir0 + 0x18, erdp)?;
                }

                if trb_type == wanted_trb_type {
                    return Ok((comp_code, slot_id));
                }
                continue;
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    fn submit_command_trb(&mut self, param: u64, status: u32, control_no_cycle: u32) -> Result<(u8, u8), KernReturn> {
        let off = self.cmd_enq * 16;
        self.cmd_io
            .write_u64(off, param)
            .map_err(|_| KernReturn::Failure)?;
        self.cmd_io
            .write_u32(off + 8, status)
            .map_err(|_| KernReturn::Failure)?;
        self.cmd_io
            .write_u32(off + 12, (control_no_cycle & !1u32) | self.cmd_ccs)
            .map_err(|_| KernReturn::Failure)?;
        self.cmd_enq = (self.cmd_enq + 1) % (RING_TRBS - 1);

        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off, 0)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.poll_next_matching_event(TRB_TYPE_CMD_COMPLETION)
    }

    fn push_ep0_trb(&mut self, param: u64, status: u32, control_no_cycle: u32) -> Result<(), KernReturn> {
        let off = self.ep0_enq * 16;
        self.ep0_io
            .write_u64(off, param)
            .map_err(|_| KernReturn::Failure)?;
        self.ep0_io
            .write_u32(off + 8, status)
            .map_err(|_| KernReturn::Failure)?;
        self.ep0_io
            .write_u32(off + 12, (control_no_cycle & !1u32) | self.ep0_ccs)
            .map_err(|_| KernReturn::Failure)?;
        self.ep0_enq = (self.ep0_enq + 1) % (RING_TRBS - 1);
        Ok(())
    }

    fn control_get_descriptor(
        &mut self,
        slot_id: u8,
        desc_type: u8,
        desc_index: u8,
        buf_off: usize,
        length: u16,
    ) -> Result<(), KernReturn> {
        // 8-byte USB Setup Packet (`bmRequestType=0x80`, `bRequest=0x06 GET_DESCRIPTOR`)
        let w_value: u16 = ((desc_type as u16) << 8) | (desc_index as u16);
        let setup_lo: u32 = 0x80 | (0x06 << 8) | ((w_value as u32) << 16);
        let setup_hi: u32 = (length as u32) << 16;
        let setup_param: u64 = (setup_lo as u64) | ((setup_hi as u64) << 32);

        // 1. Setup Stage (`IDT = 1<<6`, `TRT = 3<<16` IN Data Stage)
        self.push_ep0_trb(
            setup_param,
            8,
            (3 << 16) | (TRB_TYPE_SETUP_STAGE << 10) | (1 << 6),
        )?;
        // 2. Data Stage (`DIR = 1<<16` IN)
        self.push_ep0_trb(
            IOVA_CTRL_BUF + (buf_off as u64),
            length as u32,
            (1 << 16) | (TRB_TYPE_DATA_STAGE << 10),
        )?;
        // 3. Status Stage (`DIR = 0` OUT, `IOC = 1<<5`)
        self.push_ep0_trb(0, 0, (TRB_TYPE_STATUS_STAGE << 10) | (1 << 5))?;

        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off + (slot_id as usize) * 4, 1)
                .map_err(|_| KernReturn::Failure)?;
        }
        let (cc, _) = self.poll_next_matching_event(TRB_TYPE_TRANSFER_EVENT)?;
        if cc != 1 && cc != 13 {
            return Err(KernReturn::Failure);
        }
        Ok(())
    }

    fn enumerate_first_usb_device(&mut self, max_ports: u8) -> Result<Option<EnumeratedUsbDevice>, KernReturn> {
        let mut connected_port: Option<(u8, u8)> = None;
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            for p in 0..max_ports {
                let p_off = self.op_off + 0x400 + (p as usize) * 0x10;
                let portsc = mmio.read_u32(p_off).map_err(|_| KernReturn::Failure)?;
                if (portsc & PORTSC_CCS) != 0 {
                    if (portsc & PORTSC_PED) == 0 {
                        let reset_cmd = (portsc & !PORTSC_RW1C_MASK) | PORTSC_PR;
                        mmio.write_u32(p_off, reset_cmd)
                            .map_err(|_| KernReturn::Failure)?;
                        for _ in 0..300_000 {
                            let cur = mmio.read_u32(p_off).map_err(|_| KernReturn::Failure)?;
                            if (cur & PORTSC_PR) == 0 && (cur & PORTSC_PED) != 0 {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    let final_sc = mmio.read_u32(p_off).map_err(|_| KernReturn::Failure)?;
                    let speed = ((final_sc >> 10) & 0xF) as u8;
                    connected_port = Some((p + 1, speed));
                    break;
                }
            }
        }

        let Some((port_num, port_speed)) = connected_port else {
            return Ok(None);
        };

        // 1. Enable Slot (`TRB Type 9`)
        let (cc_slot, slot_id) = self.submit_command_trb(0, 0, TRB_TYPE_ENABLE_SLOT << 10)?;
        if cc_slot != 1 || slot_id == 0 {
            return Err(KernReturn::Failure);
        }

        // 2. Program DCBAA[slot_id] -> Output Context & build Input Context (`A0 | A1 = 0x3`)
        self.dcbaa_io
            .write_u64((slot_id as usize) * 8, IOVA_OUT_CTX)
            .map_err(|_| KernReturn::Failure)?;

        for z in (0..4096).step_by(8) {
            self.in_ctx_io
                .write_u64(z, 0)
                .map_err(|_| KernReturn::Failure)?;
        }
        // Input Control Context (`Add Context Flags = 0x3`)
        self.in_ctx_io
            .write_u32(0x04, 0x0000_0003)
            .map_err(|_| KernReturn::Failure)?;

        // Slot Context (`offset = 1 * ctx_size`)
        let slot_off = self.ctx_size;
        let slot_dw0: u32 = (1u32 << 27) | ((port_speed as u32) << 20);
        let slot_dw1: u32 = (port_num as u32) << 16;
        self.in_ctx_io
            .write_u32(slot_off, slot_dw0)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u32(slot_off + 4, slot_dw1)
            .map_err(|_| KernReturn::Failure)?;

        // Endpoint 0 Context (`offset = 2 * ctx_size`)
        let ep0_off = 2 * self.ctx_size;
        let max_pkt: u32 = match port_speed {
            2 => 8,       // Low-Speed
            4 | 5 => 512, // SuperSpeed
            _ => 64,      // Full-Speed / High-Speed
        };
        let ep0_dw1: u32 = (max_pkt << 16) | (4 << 3) | (3 << 1); // EP Type = 4 (Control BiDir), CErr = 3
        self.in_ctx_io
            .write_u32(ep0_off + 4, ep0_dw1)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u64(ep0_off + 8, IOVA_EP0_RING | 1)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u32(ep0_off + 16, 8)
            .map_err(|_| KernReturn::Failure)?;

        // 3. Address Device (`TRB Type 11`, `Slot ID = slot_id << 24`)
        let (cc_addr, _) = self.submit_command_trb(
            IOVA_IN_CTX,
            0,
            ((slot_id as u32) << 24) | (TRB_TYPE_ADDRESS_DEVICE << 10),
        )?;
        if cc_addr != 1 {
            return Err(KernReturn::Failure);
        }

        // 4. Read 18-byte USB Device Descriptor (`Type 1`) & 34-byte Configuration Descriptor (`Type 2`)
        self.control_get_descriptor(slot_id, 1, 0, 0, 18)?;
        let desc_len = self
            .ctrl_buf_io
            .read_u8(0)
            .map_err(|_| KernReturn::Failure)?;
        let desc_type = self
            .ctrl_buf_io
            .read_u8(1)
            .map_err(|_| KernReturn::Failure)?;
        if desc_len < 18 || desc_type != 1 {
            return Err(KernReturn::Failure);
        }
        let usb_bcd = self
            .ctrl_buf_io
            .read_u16(2)
            .map_err(|_| KernReturn::Failure)?;
        let vendor_id = self
            .ctrl_buf_io
            .read_u16(8)
            .map_err(|_| KernReturn::Failure)?;
        let product_id = self
            .ctrl_buf_io
            .read_u16(10)
            .map_err(|_| KernReturn::Failure)?;

        self.control_get_descriptor(slot_id, 2, 0, 64, 34)?;
        let mut iface_class = 0u8;
        let mut iface_sub = 0u8;
        let mut iface_proto = 0u8;
        let mut pos = 64usize;
        while pos + 9 <= 64 + 34 {
            let blen = self.ctrl_buf_io.read_u8(pos).unwrap_or(0) as usize;
            let btype = self.ctrl_buf_io.read_u8(pos + 1).unwrap_or(0);
            if blen < 2 {
                break;
            }
            if btype == 4 && pos + 9 <= 64 + 34 {
                iface_class = self.ctrl_buf_io.read_u8(pos + 5).unwrap_or(0);
                iface_sub = self.ctrl_buf_io.read_u8(pos + 6).unwrap_or(0);
                iface_proto = self.ctrl_buf_io.read_u8(pos + 7).unwrap_or(0);
                break;
            }
            pos += blen;
        }

        Ok(Some(EnumeratedUsbDevice {
            root_port: port_num,
            slot_id,
            port_speed,
            usb_bcd,
            vendor_id,
            product_id,
            interface_class: iface_class,
            interface_subclass: iface_sub,
            interface_protocol: iface_proto,
        }))
    }
}

pub struct XhciController {
    bdf: PciBdf,
    hci_version: u16,
    max_slots: u8,
    max_ports: u8,
    enumerated_devices: Vec<EnumeratedUsbDevice>,
    _rings: IrqSpinLock<XhciRingState>,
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
    bound_ctrl: IrqSpinLock<Option<Arc<XhciController>>>,
}

impl XhciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<XhciController>> {
        self.bound_ctrl.lock().clone()
    }
}

static XHCI_MATCH_RULES: [PciMatchRule; 1] = [PciMatchRule::class(0x0C, 0x03, 0x30)];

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

        let mut dma_pages = Vec::with_capacity(8);
        let mut ios = Vec::with_capacity(8);
        for _ in 0..8 {
            let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            dma_pages.push(p);
            ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(XHCI_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in dma_pages.iter().enumerate() {
            domain
                .map_iova_4k(XHCI_IOVA_BASE + (idx as u64) * 0x1000, p.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
        }

        let mut ios_iter = ios.into_iter();
        let dcbaa_io = ios_iter.next().unwrap();
        let cmd_io = ios_iter.next().unwrap();
        let evt_io = ios_iter.next().unwrap();
        let erst_io = ios_iter.next().unwrap();
        let out_ctx_io = ios_iter.next().unwrap();
        let in_ctx_io = ios_iter.next().unwrap();
        let ep0_io = ios_iter.next().unwrap();
        let ctrl_buf_io = ios_iter.next().unwrap();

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
            let sp_arr = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let sp_arr_io =
                IoMem::from_phys_range(sp_arr.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            let sp_arr_iova = XHCI_IOVA_BASE + 0x8000;
            domain
                .map_iova_4k(sp_arr_iova, sp_arr.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
            dma_pages.push(sp_arr);
            for i in 0..max_scratch.min(32) {
                let sp = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
                let sp_iova = XHCI_IOVA_BASE + 0x9000 + (i as u64) * 0x1000;
                domain
                    .map_iova_4k(sp_iova, sp.iova(), true, true)
                    .map_err(|_| KernReturn::Failure)?;
                sp_arr_io
                    .write_u64(i * 8, sp_iova)
                    .map_err(|_| KernReturn::Failure)?;
                dma_pages.push(sp);
            }
            dcbaa_io
                .write_u64(0, sp_arr_iova)
                .map_err(|_| KernReturn::Failure)?;
        }

        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        if dev.enable_msix_entry(0, 0, XHCI_MSIX_VECTOR).is_err() {
            let _ = dev.enable_msi(0, XHCI_MSIX_VECTOR);
        }

        // Program ERST Entry #0 -> Event Ring Segment 0 (`IOVA_EVT_RING`, `64` TRBs)
        erst_io
            .write_u64(0, IOVA_EVT_RING)
            .map_err(|_| KernReturn::Failure)?;
        erst_io
            .write_u32(8, RING_TRBS as u32)
            .map_err(|_| KernReturn::Failure)?;

        {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            // Stop & Reset xHCI Controller (`USBCMD.R/S = 0`, then `USBCMD.HCRST = 1`)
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

            // Start controller (`USBCMD = R/S (bit 0) | INTE (bit 2)`)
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
            _erst_io: erst_io,
            _out_ctx_io: out_ctx_io,
            in_ctx_io,
            ep0_io,
            ctrl_buf_io,
            _vtd_domain: domain,
            cmd_enq: 0,
            cmd_ccs: 1,
            evt_deq: 0,
            evt_ccs: 1,
            ep0_enq: 0,
            ep0_ccs: 1,
        };

        let mut enumerated_devices = Vec::new();
        if let Some(usb_dev) = rings.enumerate_first_usb_device(max_ports)? {
            enumerated_devices.push(usb_dev);
        }

        let ctrl = Arc::new(XhciController {
            bdf: dev.bdf,
            hci_version,
            max_slots,
            max_ports,
            enumerated_devices,
            _rings: IrqSpinLock::new(rings),
        });
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
