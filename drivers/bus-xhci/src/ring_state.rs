#![forbid(unsafe_code)]

//! xHCI Command/Event/Transfer Ring State Machine, USB Control/Enumeration
//! Engine, Stall Recovery, and Bulk IN/OUT DMA Transfers.

use super::{write_mmio_u64_split, EnumeratedUsbDevice};
use crate::bulk::{self, parse_usb_config_descriptor, usb_ep_addr_to_dci, TrbRingCursor};
use crate::consts::*;
use alloc::vec::Vec;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

pub(super) struct UsbSlotRing {
    slot_id: u8,
    ep0_io: IoMem,
    ep0_cur: TrbRingCursor,
}

pub(super) struct ActiveBulkPipe {
    slot_id: u8,
    interface_num: u8,
    bulk_out_ep: u8,
    bulk_out_dci: u8,
    bulk_in_ep: u8,
    bulk_in_dci: u8,
}

pub(super) struct XhciRingState {
    pub(super) bar0: Revocable<IoMem>,
    pub(super) op_off: usize,
    pub(super) rt_off: usize,
    pub(super) db_off: usize,
    pub(super) ctx_size: usize,
    pub(super) _dma_pages: Vec<DmaCoherent<[u8; 4096]>>,
    pub(super) dcbaa_io: IoMem,
    pub(super) cmd_io: IoMem,
    pub(super) evt_io: IoMem,
    pub(super) in_ctx_io: IoMem,
    pub(super) ctrl_buf_io: IoMem,
    pub(super) slot_out_ctx_ios: Vec<(u64, IoMem)>,
    pub(super) slot_ep0_pool: Vec<(u64, IoMem)>,
    pub(super) active_slots: Vec<UsbSlotRing>,
    pub(super) bulk_out_io: IoMem,
    pub(super) bulk_out_cur: TrbRingCursor,
    pub(super) bulk_in_io: IoMem,
    pub(super) bulk_in_cur: TrbRingCursor,
    pub(super) bulk_buf_ios: [IoMem; 2],
    pub(super) bulk_pipe: Option<ActiveBulkPipe>,
    pub(super) _vtd_domain: VtdDomain,
    pub(super) cmd_cur: TrbRingCursor,
    pub(super) evt_deq: usize,
    pub(super) evt_ccs: u32,
}


impl XhciRingState {
    fn poll_next_matching_event(&mut self, wanted_trb_type: u32) -> Result<(u8, u8, u32), KernReturn> {
        let ir0 = self.rt_off + 0x20;
        for iter in 0..8_000_000u32 {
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
                let residual = dw2 & 0x00FF_FFFF;
                let slot_id = ((dw3 >> 24) & 0xFF) as u8;

                self.evt_deq += 1;
                if self.evt_deq >= RING_TRBS {
                    self.evt_deq = 0;
                    self.evt_ccs ^= 1;
                }
                let erdp = (IOVA_EVT_RING + ((self.evt_deq as u64) * 16)) | (1 << 3);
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
                    return Ok((comp_code, slot_id, residual));
                }
                continue;
            }
            if (iter & 0x3FF) == 0x3FF {
                if let Some(mmio) = self.bar0.try_access() {
                    let _ = mmio.read_u32(self.op_off + 0x04);
                }
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::Failure)
    }

    fn submit_command_trb(
        &mut self,
        param: u64,
        status: u32,
        control_no_cycle: u32,
    ) -> Result<(u8, u8), KernReturn> {
        self.cmd_cur
            .enqueue_trb(&self.cmd_io, param, status, control_no_cycle)?;
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off, 0)
                .map_err(|_| KernReturn::Failure)?;
        }
        let (cc, slot_id, _) = self.poll_next_matching_event(TRB_TYPE_CMD_COMPLETION)?;
        Ok((cc, slot_id))
    }

    fn slot_ep0_mut(&mut self, slot_id: u8) -> Result<&mut UsbSlotRing, KernReturn> {
        self.active_slots
            .iter_mut()
            .find(|s| s.slot_id == slot_id)
            .ok_or(KernReturn::InvalidArgument)
    }

    fn control_no_data(
        &mut self,
        slot_id: u8,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
    ) -> Result<(), KernReturn> {
        let setup_lo: u32 =
            (bm_request_type as u32) | ((b_request as u32) << 8) | ((w_value as u32) << 16);
        let setup_hi: u32 = w_index as u32;
        let setup_param: u64 = (setup_lo as u64) | ((setup_hi as u64) << 32);

        {
            let sr = self.slot_ep0_mut(slot_id)?;
            sr.ep0_cur.enqueue_trb(
                &sr.ep0_io,
                setup_param,
                8,
                (TRB_TYPE_SETUP_STAGE << 10) | (1 << 6),
            )?;
            sr.ep0_cur.enqueue_trb(
                &sr.ep0_io,
                0,
                0,
                (1 << 16) | (TRB_TYPE_STATUS_STAGE << 10) | (1 << 5),
            )?;
        }
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off + (slot_id as usize) * 4, 1)
                .map_err(|_| KernReturn::Failure)?;
        }
        let (cc, _, _) = self.poll_next_matching_event(TRB_TYPE_TRANSFER_EVENT)?;
        if cc != COMP_SUCCESS && cc != COMP_SHORT_PACKET {
            return Err(KernReturn::Failure);
        }
        Ok(())
    }

    fn control_get_descriptor(
        &mut self,
        slot_id: u8,
        desc_type: u8,
        desc_index: u8,
        buf_off: usize,
        length: u16,
    ) -> Result<usize, KernReturn> {
        let w_value: u16 = ((desc_type as u16) << 8) | (desc_index as u16);
        let setup_lo: u32 = 0x80 | (0x06 << 8) | ((w_value as u32) << 16);
        let setup_hi: u32 = (length as u32) << 16;
        let setup_param: u64 = (setup_lo as u64) | ((setup_hi as u64) << 32);

        {
            let sr = self.slot_ep0_mut(slot_id)?;
            sr.ep0_cur.enqueue_trb(
                &sr.ep0_io,
                setup_param,
                8,
                (3 << 16) | (TRB_TYPE_SETUP_STAGE << 10) | (1 << 6),
            )?;
            sr.ep0_cur.enqueue_trb(
                &sr.ep0_io,
                IOVA_CTRL_BUF + (buf_off as u64),
                length as u32,
                (1 << 16) | (TRB_TYPE_DATA_STAGE << 10) | (1 << 2),
            )?;
            sr.ep0_cur
                .enqueue_trb(&sr.ep0_io, 0, 0, (TRB_TYPE_STATUS_STAGE << 10) | (1 << 5))?;
        }
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off + (slot_id as usize) * 4, 1)
                .map_err(|_| KernReturn::Failure)?;
        }
        let (cc, _, residual) = self.poll_next_matching_event(TRB_TYPE_TRANSFER_EVENT)?;
        if cc != COMP_SUCCESS && cc != COMP_SHORT_PACKET {
            return Err(KernReturn::Failure);
        }
        Ok((length as usize).saturating_sub(residual as usize))
    }

    fn configure_bulk_endpoints_for_device(
        &mut self,
        slot_id: u8,
        port_num: u8,
        port_speed: u8,
        cfg: &bulk::ParsedUsbConfig,
    ) -> Result<(u8, u8), KernReturn> {
        let dci_out = usb_ep_addr_to_dci(cfg.bulk_out_ep);
        let dci_in = usb_ep_addr_to_dci(cfg.bulk_in_ep);
        let max_dci = dci_out.max(dci_in);

        self.control_no_data(slot_id, 0x00, 0x09, cfg.config_value as u16, 0)?;

        for z in (0..4096).step_by(8) {
            self.in_ctx_io
                .write_u64(z, 0)
                .map_err(|_| KernReturn::Failure)?;
        }
        let add_flags: u32 = (1u32 << 0) | (1u32 << dci_out) | (1u32 << dci_in);
        self.in_ctx_io
            .write_u32(0x04, add_flags)
            .map_err(|_| KernReturn::Failure)?;

        let slot_off = self.ctx_size;
        let slot_dw0: u32 = ((max_dci as u32) << 27) | ((port_speed as u32) << 20);
        let slot_dw1: u32 = (port_num as u32) << 16;
        self.in_ctx_io
            .write_u32(slot_off, slot_dw0)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u32(slot_off + 4, slot_dw1)
            .map_err(|_| KernReturn::Failure)?;

        let out_off = ((dci_out as usize) + 1) * self.ctx_size;
        let out_dw1: u32 = ((cfg.bulk_out_max_pkt as u32) << 16)
            | ((cfg.bulk_out_max_burst as u32) << 8)
            | (2 << 3)
            | (3 << 1);
        self.in_ctx_io
            .write_u32(out_off + 4, out_dw1)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u64(out_off + 8, IOVA_BULK_OUT_RING | 1)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u32(out_off + 16, 512)
            .map_err(|_| KernReturn::Failure)?;

        let in_off = ((dci_in as usize) + 1) * self.ctx_size;
        let in_dw1: u32 = ((cfg.bulk_in_max_pkt as u32) << 16)
            | ((cfg.bulk_in_max_burst as u32) << 8)
            | (6 << 3)
            | (3 << 1);
        self.in_ctx_io
            .write_u32(in_off + 4, in_dw1)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u64(in_off + 8, IOVA_BULK_IN_RING | 1)
            .map_err(|_| KernReturn::Failure)?;
        self.in_ctx_io
            .write_u32(in_off + 16, 512)
            .map_err(|_| KernReturn::Failure)?;

        let (cc_cfg, _) = self.submit_command_trb(
            IOVA_IN_CTX,
            0,
            ((slot_id as u32) << 24) | (TRB_TYPE_CONFIGURE_ENDPOINT << 10),
        )?;
        if cc_cfg != COMP_SUCCESS {
            return Err(KernReturn::Failure);
        }

        self.bulk_pipe = Some(ActiveBulkPipe {
            slot_id,
            interface_num: cfg.interface_num,
            bulk_out_ep: cfg.bulk_out_ep,
            bulk_out_dci: dci_out,
            bulk_in_ep: cfg.bulk_in_ep,
            bulk_in_dci: dci_in,
        });
        Ok((dci_in, dci_out))
    }

    pub(super) fn enumerate_all_usb_devices(&mut self, max_ports: u8) -> Result<Vec<EnumeratedUsbDevice>, KernReturn> {
        let mut connected_ports = Vec::new();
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
                        for _ in 0..350_000 {
                            let cur = mmio.read_u32(p_off).map_err(|_| KernReturn::Failure)?;
                            if (cur & PORTSC_PR) == 0 && (cur & PORTSC_PED) != 0 {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    let final_sc = mmio.read_u32(p_off).map_err(|_| KernReturn::Failure)?;
                    let speed = ((final_sc >> 10) & 0xF) as u8;
                    connected_ports.push((p + 1, speed));
                    if connected_ports.len() >= MAX_ENUM_USB_SLOTS {
                        break;
                    }
                }
            }
        }

        let mut devices = Vec::new();
        for (idx, (port_num, port_speed)) in connected_ports.into_iter().enumerate() {
            if idx >= self.slot_out_ctx_ios.len() || self.slot_ep0_pool.is_empty() {
                break;
            }
            let (cc_slot, slot_id) = self.submit_command_trb(0, 0, TRB_TYPE_ENABLE_SLOT << 10)?;
            if cc_slot != COMP_SUCCESS || slot_id == 0 {
                continue;
            }

            let out_ctx_iova = self.slot_out_ctx_ios[idx].0;
            let (ep0_iova, ep0_io) = self.slot_ep0_pool.remove(0);

            self.dcbaa_io
                .write_u64((slot_id as usize) * 8, out_ctx_iova)
                .map_err(|_| KernReturn::Failure)?;

            for z in (0..4096).step_by(8) {
                self.in_ctx_io
                    .write_u64(z, 0)
                    .map_err(|_| KernReturn::Failure)?;
            }
            self.in_ctx_io
                .write_u32(0x04, 0x0000_0003)
                .map_err(|_| KernReturn::Failure)?;

            let slot_off = self.ctx_size;
            let slot_dw0: u32 = (1u32 << 27) | ((port_speed as u32) << 20);
            let slot_dw1: u32 = (port_num as u32) << 16;
            self.in_ctx_io
                .write_u32(slot_off, slot_dw0)
                .map_err(|_| KernReturn::Failure)?;
            self.in_ctx_io
                .write_u32(slot_off + 4, slot_dw1)
                .map_err(|_| KernReturn::Failure)?;

            let ep0_off = 2 * self.ctx_size;
            let max_pkt: u32 = match port_speed {
                2 => 8,
                4 | 5 => 512,
                _ => 64,
            };
            let ep0_dw1: u32 = (max_pkt << 16) | (4 << 3) | (3 << 1);
            self.in_ctx_io
                .write_u32(ep0_off + 4, ep0_dw1)
                .map_err(|_| KernReturn::Failure)?;
            self.in_ctx_io
                .write_u64(ep0_off + 8, ep0_iova | 1)
                .map_err(|_| KernReturn::Failure)?;
            self.in_ctx_io
                .write_u32(ep0_off + 16, 8)
                .map_err(|_| KernReturn::Failure)?;

            let (cc_addr, _) = self.submit_command_trb(
                IOVA_IN_CTX,
                0,
                ((slot_id as u32) << 24) | (TRB_TYPE_ADDRESS_DEVICE << 10),
            )?;
            if cc_addr != COMP_SUCCESS {
                continue;
            }
            self.active_slots.push(UsbSlotRing {
                slot_id,
                ep0_io,
                ep0_cur: TrbRingCursor::new(ep0_iova),
            });

            self.control_get_descriptor(slot_id, USB_DESC_DEVICE, 0, 0, 18)?;
            let desc_len = self.ctrl_buf_io.read_u8(0).unwrap_or(0);
            let desc_type = self.ctrl_buf_io.read_u8(1).unwrap_or(0);
            if desc_len < 18 || desc_type != USB_DESC_DEVICE {
                continue;
            }
            let usb_bcd = self.ctrl_buf_io.read_u16(2).unwrap_or(0);
            let vendor_id = self.ctrl_buf_io.read_u16(8).unwrap_or(0);
            let product_id = self.ctrl_buf_io.read_u16(10).unwrap_or(0);

            self.control_get_descriptor(slot_id, USB_DESC_CONFIG, 0, 64, 9)?;
            let cfg_total = self
                .ctrl_buf_io
                .read_u16(64 + 2)
                .unwrap_or(34)
                .clamp(9, 256);
            self.control_get_descriptor(slot_id, USB_DESC_CONFIG, 0, 64, cfg_total)?;
            let mut raw_cfg = [0u8; 256];
            for i in 0..(cfg_total as usize) {
                raw_cfg[i] = self.ctrl_buf_io.read_u8(64 + i).unwrap_or(0);
            }
            let parsed = parse_usb_config_descriptor(&raw_cfg[..cfg_total as usize])
                .unwrap_or_default();

            let mut bulk_in_dci = 0u8;
            let mut bulk_out_dci = 0u8;
            if self.bulk_pipe.is_none()
                && parsed.interface_class == USB_CLASS_MASS_STORAGE
                && parsed.interface_subclass == USB_SUBCLASS_SCSI_TRANSPARENT
                && parsed.interface_protocol == USB_PROTO_BULK_ONLY
                && parsed.bulk_in_ep != 0
                && parsed.bulk_out_ep != 0
            {
                if let Ok((d_in, d_out)) =
                    self.configure_bulk_endpoints_for_device(slot_id, port_num, port_speed, &parsed)
                {
                    bulk_in_dci = d_in;
                    bulk_out_dci = d_out;
                }
            }

            devices.push(EnumeratedUsbDevice {
                root_port: port_num,
                slot_id,
                port_speed,
                usb_bcd,
                vendor_id,
                product_id,
                config_value: parsed.config_value,
                interface_num: parsed.interface_num,
                interface_class: parsed.interface_class,
                interface_subclass: parsed.interface_subclass,
                interface_protocol: parsed.interface_protocol,
                bulk_in_ep: parsed.bulk_in_ep,
                bulk_in_dci,
                bulk_in_max_pkt: parsed.bulk_in_max_pkt,
                bulk_out_ep: parsed.bulk_out_ep,
                bulk_out_dci,
                bulk_out_max_pkt: parsed.bulk_out_max_pkt,
            });
        }
        Ok(devices)
    }

    fn recover_stalled_bulk_endpoint(&mut self, slot_id: u8, is_in: bool) -> Result<(), KernReturn> {
        let pipe = self.bulk_pipe.as_ref().ok_or(KernReturn::InvalidArgument)?;
        if pipe.slot_id != slot_id {
            return Err(KernReturn::InvalidArgument);
        }
        let (dci, ep_addr, new_deq_iova) = if is_in {
            (
                pipe.bulk_in_dci,
                pipe.bulk_in_ep,
                self.bulk_in_cur.ring_iova + ((self.bulk_in_cur.enq as u64) * 16)
                    | (self.bulk_in_cur.pcs as u64),
            )
        } else {
            (
                pipe.bulk_out_dci,
                pipe.bulk_out_ep,
                self.bulk_out_cur.ring_iova + ((self.bulk_out_cur.enq as u64) * 16)
                    | (self.bulk_out_cur.pcs as u64),
            )
        };
        let _ = self.submit_command_trb(
            0,
            0,
            ((slot_id as u32) << 24) | ((dci as u32) << 16) | (TRB_TYPE_RESET_ENDPOINT << 10),
        );
        let _ = self.control_no_data(slot_id, 0x02, 0x01, 0, ep_addr as u16);
        let _ = self.submit_command_trb(
            new_deq_iova,
            0,
            ((slot_id as u32) << 24) | ((dci as u32) << 16) | (TRB_TYPE_SET_TR_DEQUEUE << 10),
        );
        Ok(())
    }

    pub(super) fn bulk_out(&mut self, slot_id: u8, data: &[u8]) -> Result<usize, KernReturn> {
        if data.is_empty() || data.len() > XHCI_BULK_BUF_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let dci = match self.bulk_pipe.as_ref() {
            Some(p) if p.slot_id == slot_id => p.bulk_out_dci,
            _ => return Err(KernReturn::InvalidArgument),
        };

        let mut off = 0usize;
        while off < data.len() {
            let page_idx = off / 4096;
            let page_off = off % 4096;
            let chunk = (data.len() - off).min(4096 - page_off);
            let pio = &self.bulk_buf_ios[page_idx];
            let mut i = 0usize;
            while i + 8 <= chunk {
                let mut w = [0u8; 8];
                w.copy_from_slice(&data[off + i..off + i + 8]);
                pio.write_u64(page_off + i, u64::from_le_bytes(w))
                    .map_err(|_| KernReturn::Failure)?;
                i += 8;
            }
            while i < chunk {
                pio.write_u8(page_off + i, data[off + i])
                    .map_err(|_| KernReturn::Failure)?;
                i += 1;
            }
            off += chunk;
        }

        self.bulk_out_cur.enqueue_trb(
            &self.bulk_out_io,
            IOVA_BULK_DATA_BUF,
            data.len() as u32,
            (TRB_TYPE_NORMAL << 10) | (1 << 5),
        )?;
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off + (slot_id as usize) * 4, dci as u32)
                .map_err(|_| KernReturn::Failure)?;
        }
        let (cc, _, residual) = self.poll_next_matching_event(TRB_TYPE_TRANSFER_EVENT)?;
        if cc == COMP_STALL_ERROR {
            let _ = self.recover_stalled_bulk_endpoint(slot_id, false);
            return Err(KernReturn::Failure);
        }
        if cc != COMP_SUCCESS && cc != COMP_SHORT_PACKET {
            return Err(KernReturn::Failure);
        }
        Ok(data.len().saturating_sub(residual as usize))
    }

    pub(super) fn bulk_in(&mut self, slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() || dst.len() > XHCI_BULK_BUF_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let dci = match self.bulk_pipe.as_ref() {
            Some(p) if p.slot_id == slot_id => p.bulk_in_dci,
            _ => return Err(KernReturn::InvalidArgument),
        };

        self.bulk_in_cur.enqueue_trb(
            &self.bulk_in_io,
            IOVA_BULK_DATA_BUF,
            dst.len() as u32,
            (TRB_TYPE_NORMAL << 10) | (1 << 5) | (1 << 2),
        )?;
        {
            let mmio = self.bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(self.db_off + (slot_id as usize) * 4, dci as u32)
                .map_err(|_| KernReturn::Failure)?;
        }
        let (cc, _, residual) = self.poll_next_matching_event(TRB_TYPE_TRANSFER_EVENT)?;
        if cc == COMP_STALL_ERROR {
            let _ = self.recover_stalled_bulk_endpoint(slot_id, true);
            return Err(KernReturn::Failure);
        }
        if cc != COMP_SUCCESS && cc != COMP_SHORT_PACKET {
            return Err(KernReturn::Failure);
        }
        let xfer_len = dst.len().saturating_sub(residual as usize);

        let mut off = 0usize;
        while off < xfer_len {
            let page_idx = off / 4096;
            let page_off = off % 4096;
            let chunk = (xfer_len - off).min(4096 - page_off);
            let pio = &self.bulk_buf_ios[page_idx];
            let mut i = 0usize;
            while i + 8 <= chunk {
                let word = pio
                    .read_u64(page_off + i)
                    .map_err(|_| KernReturn::Failure)?;
                dst[off + i..off + i + 8].copy_from_slice(&word.to_le_bytes());
                i += 8;
            }
            while i < chunk {
                dst[off + i] = pio.read_u8(page_off + i).map_err(|_| KernReturn::Failure)?;
                i += 1;
            }
            off += chunk;
        }
        Ok(xfer_len)
    }

    pub(super) fn reset_bulk_mass_storage(&mut self, slot_id: u8) -> Result<(), KernReturn> {
        let iface = match self.bulk_pipe.as_ref() {
            Some(p) if p.slot_id == slot_id => p.interface_num,
            _ => return Err(KernReturn::InvalidArgument),
        };
        let _ = self.control_no_data(slot_id, 0x21, 0xFF, 0, iface as u16);
        let _ = self.recover_stalled_bulk_endpoint(slot_id, true);
        let _ = self.recover_stalled_bulk_endpoint(slot_id, false);
        Ok(())
    }
}
