#![forbid(unsafe_code)]

//! Secondary EHCI (`8086:293c`) Periodic/Isoch DMA schedule programmer, hardware init, & `Ehci2HwState`.

use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_mach::KernReturn;

use super::{pause_for_hw_poll, read_iomem_bytes, write_iomem_bytes, BarAperture};
use crate::consts::*;

fn write_dma_page_bytes(
    bar0: &mut BarAperture,
    dma_ios: Option<&[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    page_idx: usize,
    offset: usize,
    src: &[u8],
) -> Result<(), KernReturn> {
    if page_idx >= EHCI2_DMA_PAGE_COUNT || offset + src.len() > EHCI2_DMA_PAGE_BYTES {
        return Err(KernReturn::InvalidArgument);
    }
    if let Some(ios) = dma_ios {
        write_iomem_bytes(&ios[page_idx], offset, src)?;
    } else if let BarAperture::Simulated(ref mut sim) = *bar0 {
        let start = page_idx * EHCI2_DMA_PAGE_BYTES + offset;
        sim.dma_buf[start..start + src.len()].copy_from_slice(src);
    }
    Ok(())
}

fn program_dma_schedules(
    bar0: &mut BarAperture,
    dma_ios: Option<&[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    page_bus_addrs: &[u32; EHCI2_DMA_PAGE_COUNT],
) -> Result<(u32, u32), KernReturn> {
    let periodic_base = page_bus_addrs[EHCI2_DMA_PAGE_PERIODIC_LIST];
    let desc_base = page_bus_addrs[EHCI2_DMA_PAGE_DESCRIPTORS];
    let hid_base = page_bus_addrs[EHCI2_DMA_PAGE_HID_BUFS];
    let isoch_base = page_bus_addrs[EHCI2_DMA_PAGE_ISOCH_BUF];

    let async_head_iova = desc_base.wrapping_add(EHCI2_DESC_ASYNC_HEAD_QH_OFF as u32);
    let mouse_qh_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_MOUSE_QH_OFF as u32);
    let kbd_qh_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_KBD_QH_OFF as u32);
    let mouse_qtd_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_MOUSE_QTD_OFF as u32);
    let kbd_qtd_iova = desc_base.wrapping_add(EHCI2_DESC_INTR_KBD_QTD_OFF as u32);
    let isoch_itd_iova = desc_base.wrapping_add(EHCI2_DESC_ISOCH_ITD_OFF as u32);

    let mouse_buf_iova = hid_base.wrapping_add(EHCI2_HID_MOUSE_BUF_OFF as u32);
    let kbd_buf_iova = hid_base.wrapping_add(EHCI2_HID_KBD_BUF_OFF as u32);
    let isoch_buf_iova = isoch_base.wrapping_add(EHCI2_ISOCH_BUF_OFF as u32);

    let async_head = Ehci2QhWire::reclamation_head(async_head_iova);
    let mouse_qtd =
        Ehci2QtdWire::new_interrupt_in(mouse_buf_iova, EHCI2_HID_REPORT_MAX_BYTES, false, false);
    let kbd_qtd =
        Ehci2QtdWire::new_interrupt_in(kbd_buf_iova, EHCI2_HID_REPORT_MAX_BYTES, false, false);
    let mouse_qh = Ehci2QhWire::interrupt_ep(
        (kbd_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH,
        1,
        1,
        EHCI2_HID_REPORT_MAX_BYTES,
        0x01,
        mouse_qtd_iova,
    );
    let kbd_qh = Ehci2QhWire::interrupt_ep(
        FL_T_BIT,
        2,
        1,
        EHCI2_HID_REPORT_MAX_BYTES,
        0x02,
        kbd_qtd_iova,
    );
    let isoch_itd = Ehci2ItdWire::new_high_speed_isoch(
        (mouse_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH,
        3,
        2,
        true,
        EHCI2_ISOCH_DEFAULT_PKT_BYTES,
        1,
        isoch_buf_iova,
        EHCI2_ISOCH_DEFAULT_PKT_BYTES,
        false,
    );

    let pg = EHCI2_DMA_PAGE_DESCRIPTORS;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_ASYNC_HEAD_QH_OFF, &async_head.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_MOUSE_QH_OFF, &mouse_qh.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_KBD_QH_OFF, &kbd_qh.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_MOUSE_QTD_OFF, &mouse_qtd.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_INTR_KBD_QTD_OFF, &kbd_qtd.encode())?;
    write_dma_page_bytes(bar0, dma_ios, pg, EHCI2_DESC_ISOCH_ITD_OFF, &isoch_itd.encode())?;

    let even_entry = ((isoch_itd_iova & FL_ADDR_MASK) | FL_TYPE_ITD).to_le_bytes();
    let odd_entry = ((mouse_qh_iova & FL_ADDR_MASK) | FL_TYPE_QH).to_le_bytes();
    for slot in 0..EHCI2_PERIODIC_FRAME_COUNT {
        let entry = if (slot & 1) == 0 { &even_entry } else { &odd_entry };
        write_dma_page_bytes(bar0, dma_ios, EHCI2_DMA_PAGE_PERIODIC_LIST, slot * 4, entry)?;
    }

    Ok((periodic_base, async_head_iova))
}

pub(crate) fn init_ehci2_hardware(
    bar0: &mut BarAperture,
    dma_ios: Option<&[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    page_bus_addrs: &[u32; EHCI2_DMA_PAGE_COUNT],
    use_hw_delay: bool,
) -> Result<(usize, u16, u8, u32), KernReturn> {
    let cap_ver = bar0.read_u32(EHCI2_CAP_CAPLENGTH_HCIVER)?;
    let cap_len = ((cap_ver & 0xFF) as usize).clamp(0x20, 0x40);
    let raw_ver = ((cap_ver >> 16) & 0xFFFF) as u16;
    let hci_version = if raw_ver == 0 { EHCI2_HCI_VERSION_1_0 } else { raw_ver };
    let raw_ports = (bar0.read_u32(EHCI2_CAP_HCSPARAMS)? & EHCI2_HCS_N_PORTS_MASK) as u8;
    let num_ports = if raw_ports == 0 {
        EHCI2_DEFAULT_NUM_PORTS
    } else {
        raw_ports.min(EHCI2_MAX_PORTS)
    };

    bar0.write_u32(cap_len + EHCI2_OP_USBINTR, 0)?;
    let pre_cmd = bar0.read_u32(cap_len + EHCI2_OP_USBCMD)?;
    if (pre_cmd & EHCI2_CMD_RS) != 0 {
        bar0.write_u32(cap_len + EHCI2_OP_USBCMD, pre_cmd & !EHCI2_CMD_RS)?;
    }

    bar0.write_u32(cap_len + EHCI2_OP_USBCMD, EHCI2_CMD_HCRESET)?;
    for _ in 0..EHCI2_HCRESET_POLL_LIMIT {
        if (bar0.read_u32(cap_len + EHCI2_OP_USBCMD)? & EHCI2_CMD_HCRESET) == 0 {
            break;
        }
        pause_for_hw_poll(use_hw_delay, 250_000);
    }

    let (periodic_base_iova, async_head_iova) =
        program_dma_schedules(bar0, dma_ios, page_bus_addrs)?;

    bar0.write_u32(cap_len + EHCI2_OP_CTRLDSSEGMENT, 0)?;
    bar0.write_u32(cap_len + EHCI2_OP_USBINTR, 0)?;
    bar0.write_u32(cap_len + EHCI2_OP_USBSTS, EHCI2_STS_W1C_MASK)?;
    bar0.write_u32(cap_len + EHCI2_OP_PERIODICLISTBASE, periodic_base_iova)?;
    bar0.write_u32(cap_len + EHCI2_OP_ASYNCLISTADDR, async_head_iova)?;
    bar0.write_u32(cap_len + EHCI2_OP_CONFIGFLAG, EHCI2_CF_ROUTE_EHCI)?;
    bar0.write_u32(
        cap_len + EHCI2_OP_USBCMD,
        EHCI2_CMD_ITC_1MF | EHCI2_CMD_FLS_1024 | EHCI2_CMD_RS | EHCI2_CMD_PSE | EHCI2_CMD_ASE,
    )?;

    let mut connected_mask = 0u32;
    for i in 0..num_ports {
        let port_off = cap_len + EHCI2_OP_PORTSC0 + (i as usize) * 4;
        let cur = bar0.read_u32(port_off)?;
        bar0.write_u32(port_off, (cur & !EHCI2_PORTSC_W1C_MASK) | EHCI2_PORTSC_PP)?;
        if use_hw_delay {
            pause_for_hw_poll(true, 100_000);
        }
        if (bar0.read_u32(port_off)? & EHCI2_PORTSC_CCS) != 0 {
            connected_mask |= 1u32 << (i as u32);
        }
    }

    Ok((cap_len, hci_version, num_ports, connected_mask))
}

pub(crate) struct Ehci2HwState {
    pub(crate) bar0: BarAperture,
    pub(crate) cap_len: usize,
    pub(crate) _dma_pages: Option<[DmaCoherent<[u8; EHCI2_DMA_PAGE_BYTES]>; EHCI2_DMA_PAGE_COUNT]>,
    pub(crate) dma_ios: Option<[IoMem; EHCI2_DMA_PAGE_COUNT]>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: Ehci2Telemetry,
}

impl Ehci2HwState {
    pub(crate) fn read_dma_page(
        &self,
        page_idx: usize,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<(), KernReturn> {
        if page_idx >= EHCI2_DMA_PAGE_COUNT || offset + dst.len() > EHCI2_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            read_iomem_bytes(&ios[page_idx], offset, dst)?;
        } else if let BarAperture::Simulated(ref sim) = self.bar0 {
            let start = page_idx * EHCI2_DMA_PAGE_BYTES + offset;
            dst.copy_from_slice(&sim.dma_buf[start..start + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }
}

impl Drop for Ehci2HwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar0.write_u32(self.cap_len + EHCI2_OP_USBCMD, 0);
        }
    }
}
