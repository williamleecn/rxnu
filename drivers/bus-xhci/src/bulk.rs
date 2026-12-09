//! xHCI 1.2 Multi-Port Descriptor Parsing, Link-TRB Ring Producer, `Configure Endpoint`,
//! and Bulk IN/OUT Transfer Engine (`#![forbid(unsafe_code)]`).

use crate::consts::*;
use rxnu_hal::io::IoMem;
use rxnu_mach::KernReturn;

/// Parsed USB Configuration, primary Interface, and optional Bulk IN/OUT Endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParsedUsbConfig {
    pub config_value: u8,
    pub interface_num: u8,
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
    pub bulk_in_ep: u8,
    pub bulk_in_max_pkt: u16,
    pub bulk_in_max_burst: u8,
    pub bulk_out_ep: u8,
    pub bulk_out_max_pkt: u16,
    pub bulk_out_max_burst: u8,
}

/// Computes the xHCI Device Context Index (`DCI`, `1..=31`) from a USB `bEndpointAddress`
/// per xHCI 1.2 Specification Section 4.5.1 (`DCI = 2 * ep_num + is_in`, or `1` for EP0).
#[inline]
pub const fn usb_ep_addr_to_dci(ep_addr: u8) -> u8 {
    let ep_num = ep_addr & 0x0F;
    if ep_num == 0 {
        1
    } else if (ep_addr & 0x80) != 0 {
        ep_num * 2 + 1
    } else {
        ep_num * 2
    }
}

/// Pure-safe parser for a raw USB Configuration Descriptor blob (`Type 2` + Interfaces + Endpoints + SS Companions).
pub fn parse_usb_config_descriptor(raw: &[u8]) -> Option<ParsedUsbConfig> {
    if raw.len() < 9 || raw[0] < 9 || raw[1] != USB_DESC_CONFIG {
        return None;
    }
    let total_len = (u16::from_le_bytes([raw[2], raw[3]]) as usize).min(raw.len());
    let mut cfg = ParsedUsbConfig {
        config_value: raw[5],
        ..ParsedUsbConfig::default()
    };

    let mut have_iface = false;
    let mut in_primary_iface = false;
    let mut last_bulk_dir: Option<bool> = None; // Some(true) = IN, Some(false) = OUT
    let mut pos = 0usize;

    while pos + 2 <= total_len {
        let blen = raw[pos] as usize;
        let btype = raw[pos + 1];
        if blen < 2 || pos + blen > total_len {
            break;
        }
        match btype {
            USB_DESC_INTERFACE if blen >= 9 => {
                let alt_setting = raw[pos + 3];
                let iclass = raw[pos + 5];
                let isub = raw[pos + 6];
                let iproto = raw[pos + 7];
                // Prefer Mass Storage BOT (`08:06:50`) if a composite device exposes one, else first alt=0 interface.
                let is_msc_bot = iclass == USB_CLASS_MASS_STORAGE
                    && isub == USB_SUBCLASS_SCSI_TRANSPARENT
                    && iproto == USB_PROTO_BULK_ONLY;
                if alt_setting == 0 && (!have_iface || is_msc_bot) {
                    have_iface = true;
                    in_primary_iface = true;
                    cfg.interface_num = raw[pos + 2];
                    cfg.interface_class = iclass;
                    cfg.interface_subclass = isub;
                    cfg.interface_protocol = iproto;
                    cfg.bulk_in_ep = 0;
                    cfg.bulk_out_ep = 0;
                } else {
                    in_primary_iface = false;
                }
                last_bulk_dir = None;
            }
            USB_DESC_ENDPOINT if in_primary_iface && blen >= 7 => {
                let ep_addr = raw[pos + 2];
                let bm_attr = raw[pos + 3];
                let max_pkt = u16::from_le_bytes([raw[pos + 4], raw[pos + 5]]) & 0x07FF;
                if (bm_attr & 0x03) == 0x02 {
                    // Bulk Endpoint
                    if (ep_addr & 0x80) != 0 {
                        if cfg.bulk_in_ep == 0 {
                            cfg.bulk_in_ep = ep_addr;
                            cfg.bulk_in_max_pkt = max_pkt.max(64);
                            last_bulk_dir = Some(true);
                        }
                    } else if cfg.bulk_out_ep == 0 {
                        cfg.bulk_out_ep = ep_addr;
                        cfg.bulk_out_max_pkt = max_pkt.max(64);
                        last_bulk_dir = Some(false);
                    }
                } else {
                    last_bulk_dir = None;
                }
            }
            USB_DESC_SS_EP_COMPANION if in_primary_iface && blen >= 4 => {
                let max_burst = raw[pos + 2];
                if let Some(is_in) = last_bulk_dir {
                    if is_in {
                        cfg.bulk_in_max_burst = max_burst;
                    } else {
                        cfg.bulk_out_max_burst = max_burst;
                    }
                }
            }
            _ => {}
        }
        pos += blen;
    }

    if have_iface {
        Some(cfg)
    } else {
        None
    }
}

/// Software producer state for a 64-entry xHCI TRB ring with automatic `Link TRB` (`TC=1`) wrap-around.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrbRingCursor {
    pub ring_iova: u64,
    pub enq: usize,
    pub pcs: u32,
}

impl TrbRingCursor {
    pub const fn new(ring_iova: u64) -> Self {
        Self {
            ring_iova,
            enq: 0,
            pcs: 1,
        }
    }

    /// Advances `(enq, pcs)` and emits a `Link TRB` specs tuple `Some((link_slot, link_param, link_ctrl))`
    /// whenever the next slot reaches `RING_TRBS - 1` (`63`).
    pub fn next_slot_and_optional_link(&mut self) -> (usize, u32, Option<(usize, u64, u32)>) {
        let slot = self.enq;
        let slot_pcs = self.pcs;
        self.enq += 1;
        if self.enq == RING_TRBS - 1 {
            let link_slot = self.enq;
            let link_ctrl = (TRB_TYPE_LINK << 10) | (1 << 1) | self.pcs;
            self.enq = 0;
            self.pcs ^= 1;
            (slot, slot_pcs, Some((link_slot, self.ring_iova, link_ctrl)))
        } else {
            (slot, slot_pcs, None)
        }
    }

    /// Writes a single 16-byte TRB into `ring_io` and automatically writes the `Link TRB` (`TC=1`) when wrapping.
    pub fn enqueue_trb(
        &mut self,
        ring_io: &IoMem,
        param: u64,
        status: u32,
        control_no_cycle: u32,
    ) -> Result<(), KernReturn> {
        let (slot, pcs, link_opt) = self.next_slot_and_optional_link();
        let off = slot * 16;
        ring_io
            .write_u64(off, param)
            .map_err(|_| KernReturn::Failure)?;
        ring_io
            .write_u32(off + 8, status)
            .map_err(|_| KernReturn::Failure)?;
        ring_io
            .write_u32(off + 12, (control_no_cycle & !1u32) | pcs)
            .map_err(|_| KernReturn::Failure)?;

        if let Some((l_slot, l_param, l_ctrl)) = link_opt {
            let l_off = l_slot * 16;
            ring_io
                .write_u64(l_off, l_param)
                .map_err(|_| KernReturn::Failure)?;
            ring_io
                .write_u32(l_off + 8, 0)
                .map_err(|_| KernReturn::Failure)?;
            ring_io
                .write_u32(l_off + 12, l_ctrl)
                .map_err(|_| KernReturn::Failure)?;
        }
        Ok(())
    }
}
