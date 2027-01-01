#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

/// Acquires PCH `EXTCNF_CTRL.SWFLAG` (`bit 5`) before resetting/configuring Intel `I217`/`I218`/`I219`.
fn pch_acquire_swflag(mmio: &IoMem) {
    for _ in 0..50_000 {
        let cur = mmio.read_u32(REG_EXTCNF_CTRL).unwrap_or(0);
        let _ = mmio.write_u32(REG_EXTCNF_CTRL, cur | EXTCNF_CTRL_SWFLAG);
        if (mmio.read_u32(REG_EXTCNF_CTRL).unwrap_or(0) & EXTCNF_CTRL_SWFLAG) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

fn pch_release_swflag(mmio: &IoMem) {
    let cur = mmio.read_u32(REG_EXTCNF_CTRL).unwrap_or(0);
    let _ = mmio.write_u32(REG_EXTCNF_CTRL, cur & !EXTCNF_CTRL_SWFLAG);
}

impl Driver<PciBus> for E1000eDriver {
    fn driver_name(&self) -> &'static str {
        "AppleIntel82574LEthernet"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.IntelE1000e"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &E1000E_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        let total_pages = 2 + RX_BUF_PAGES + TX_BUF_PAGES;
        let mut dma_pages = Vec::with_capacity(total_pages);
        let mut ios = Vec::with_capacity(total_pages);
        for _ in 0..total_pages {
            let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            dma_pages.push(p);
            ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(E1000E_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in dma_pages.iter().enumerate() {
            domain
                .map_iova_4k(E1000E_IOVA_BASE + (idx as u64) * 0x1000, p.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        if dev.enable_msix_entry(0, 0, E1000E_MSIX_VECTOR).is_err() {
            let _ = dev.enable_msi(0, E1000E_MSIX_VECTOR);
        }

        let mut ios_iter = ios.into_iter();
        let rx_ring_io = ios_iter.next().unwrap();
        let tx_ring_io = ios_iter.next().unwrap();
        let mut rx_buf_ios = Vec::with_capacity(RX_BUF_PAGES);
        for _ in 0..RX_BUF_PAGES {
            rx_buf_ios.push(ios_iter.next().unwrap());
        }
        let mut tx_buf_ios = Vec::with_capacity(TX_BUF_PAGES);
        for _ in 0..TX_BUF_PAGES {
            tx_buf_ios.push(ios_iter.next().unwrap());
        }

        let passthrough = self.vtd.is_passthrough();
        let rx_ring_dma_addr = if passthrough { dma_pages[0].iova() } else { IOVA_RX_RING };
        let tx_ring_dma_addr = if passthrough { dma_pages[1].iova() } else { IOVA_TX_RING };
        let mut tx_buf_dma_addrs = Vec::with_capacity(TX_BUF_SLOTS);
        for bslot in 0..TX_BUF_SLOTS {
            let addr = if passthrough {
                dma_pages[2 + RX_BUF_PAGES + (bslot / 2)].iova() + ((bslot % 2) as u64) * 2048
            } else {
                IOVA_TX_BUFS_BASE + (bslot as u64) * 2048
            };
            tx_buf_dma_addrs.push(addr);
        }

        for slot in 0..RING_LEN {
            let d_off = slot * 16;
            let buf_iova = if passthrough {
                dma_pages[2 + (slot / 2)].iova() + ((slot % 2) as u64) * 2048
            } else {
                IOVA_RX_BUFS_BASE + (slot as u64) * 2048
            };
            rx_ring_io
                .write_u64(d_off, buf_iova)
                .map_err(|_| KernReturn::Failure)?;
            rx_ring_io
                .write_u64(d_off + 8, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        let is_pch = is_intel_pch_lpt_i219(dev.device_id);
        let (mac, link_speed_mbps) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(REG_IMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;

            if is_pch {
                pch_acquire_swflag(&mmio);
            }
            let ctrl0 = mmio.read_u32(REG_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_CTRL, ctrl0 | CTRL_RST)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..50_000 {
                core::hint::spin_loop();
            }
            for _ in 0..200_000 {
                if (mmio.read_u32(REG_CTRL).map_err(|_| KernReturn::Failure)? & CTRL_RST) == 0 {
                    break;
                }
            }
            if is_pch {
                pch_release_swflag(&mmio);
            }

            mmio.write_u32(REG_IMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;
            let _ = mmio.read_u32(REG_ICR);

            let ctrl1 = mmio.read_u32(REG_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_CTRL, ctrl1 | CTRL_SLU)
                .map_err(|_| KernReturn::Failure)?;

            let ral = mmio.read_u32(REG_RAL0).map_err(|_| KernReturn::Failure)?;
            let rah = mmio.read_u32(REG_RAH0).map_err(|_| KernReturn::Failure)?;
            let mac = [
                (ral & 0xFF) as u8,
                ((ral >> 8) & 0xFF) as u8,
                ((ral >> 16) & 0xFF) as u8,
                ((ral >> 24) & 0xFF) as u8,
                (rah & 0xFF) as u8,
                ((rah >> 8) & 0xFF) as u8,
            ];

            for moff in (0x5200..0x5400).step_by(4) {
                let _ = mmio.write_u32(moff, 0);
            }

            mmio.write_u32(REG_RDBAL, rx_ring_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDBAH, (rx_ring_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDLEN, (RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDH, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_RDT, (RING_LEN - 1) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                REG_RCTL,
                RCTL_EN | RCTL_SBP | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC,
            )
            .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(REG_TDBAL, tx_ring_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDBAH, (tx_ring_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDLEN, (RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDH, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TDT, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TIPG, 0x0060_200A)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_TCTL, TCTL_EN | TCTL_PSP | (0x10 << 4) | (0x40 << 12))
                .map_err(|_| KernReturn::Failure)?;

            // Notify firmware (`DRV_LOAD = bit 28` on PCH/82574L) & route MSI-X Entry 0 (`0x34`)!
            let cext = mmio.read_u32(REG_CTRL_EXT).unwrap_or(0);
            let _ = mmio.write_u32(
                REG_CTRL_EXT,
                cext | (1 << 31) | (1 << 28) | (1 << 27) | (1 << 24),
            );
            let _ = mmio.write_u32(REG_IVAR, 0x8008_0808);
            mmio.write_u32(REG_IMS, 0x01F0_009D)
                .map_err(|_| KernReturn::Failure)?;

            let status = mmio.read_u32(REG_STATUS).map_err(|_| KernReturn::Failure)?;
            let speed_mbps = match (status >> 6) & 0x3 {
                0 => 10,
                1 => 100,
                _ => 1000,
            };
            (mac, speed_mbps)
        };

        let ctrl = Arc::new(E1000eController {
            bdf: dev.bdf,
            device_id: dev.device_id,
            mac,
            link_speed_mbps,
            tx_packets_atomic: AtomicU64::new(0),
            rx_packets_atomic: AtomicU64::new(0),
            state: IrqSpinLock::new(E1000eHwState {
                bar0,
                _dma_pages: dma_pages,
                rx_ring_io,
                tx_ring_io,
                rx_buf_ios,
                tx_buf_ios,
                tx_buf_dma_addrs,
                _vtd_domain: domain,
                rx_cur: 0,
                tx_tail: 0,
                tx_packets: 0,
                rx_packets: 0,
            }),
        });
        {
            let mut guard = self.bound_ctrl.write();
            *guard = Some(Arc::clone(&ctrl));
            self.bound_count.store(1, Ordering::Release);
        }
        Ok(ctrl)
    }
}
