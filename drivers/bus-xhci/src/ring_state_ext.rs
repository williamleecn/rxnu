#![forbid(unsafe_code)]

//! xHCI Multi-Port USB Root-Hub Enumeration, Stall Recovery, and Bulk IN/OUT DMA Transfers.

use alloc::vec::Vec;
use rxnu_mach::KernReturn;

use super::{UsbSlotRing, XhciRingState};
use crate::bulk::{parse_usb_config_descriptor, TrbRingCursor};
use crate::consts::*;
use crate::EnumeratedUsbDevice;

impl XhciRingState {
    pub(crate) fn enumerate_all_usb_devices(
        &mut self,
        max_ports: u8,
    ) -> Result<Vec<EnumeratedUsbDevice>, KernReturn> {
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

    pub(crate) fn bulk_out(&mut self, slot_id: u8, data: &[u8]) -> Result<usize, KernReturn> {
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

    pub(crate) fn bulk_in(&mut self, slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn> {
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

    pub(crate) fn reset_bulk_mass_storage(&mut self, slot_id: u8) -> Result<(), KernReturn> {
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
