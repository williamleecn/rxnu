#![forbid(unsafe_code)]
//! Phase LXV (`M325`) modularity split extracted from `lib.rs`.

use super::*;

pub static IGC_MATCH_RULES: [PciMatchRule; 7] = [
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_LM),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_V),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_I),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I225_K),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I226_LM),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I226_V),
    PciMatchRule::vendor_device(INTEL_VENDOR_ID, IGC_DEV_ID_I226_IT),
];

impl Driver<PciBus> for IgcDriver {
    fn driver_name(&self) -> &'static str {
        "AppleIntelI225Ethernet"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.IntelIgc"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &IGC_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        let mut dma_pages = Vec::with_capacity(11);
        let mut ios = Vec::with_capacity(11);
        for _ in 0..11 {
            let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            dma_pages.push(p);
            ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(IGC_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in dma_pages.iter().enumerate() {
            domain
                .map_iova_4k(IGC_IOVA_BASE + (idx as u64) * 0x1000, p.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        if dev.enable_msix_entry(0, 0, IGC_MSIX_VECTOR).is_err() {
            let _ = dev.enable_msi(0, IGC_MSIX_VECTOR);
        }

        let mut ios_iter = ios.into_iter();
        let rx_ring_io = ios_iter.next().unwrap();
        let tx_ring_io = ios_iter.next().unwrap();
        let mut rx_buf_ios = Vec::with_capacity(8);
        for _ in 0..8 {
            rx_buf_ios.push(ios_iter.next().unwrap());
        }
        let tx_buf_io = ios_iter.next().unwrap();

        for slot in 0..IGC_RING_LEN {
            let d_off = slot * 16;
            let buf_iova = IOVA_IGC_RX_BUFS_BASE + (slot as u64) * 2048;
            rx_ring_io
                .write_u64(d_off, buf_iova)
                .map_err(|_| KernReturn::Failure)?;
            rx_ring_io
                .write_u64(d_off + 8, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        let (mac, link_speed_mbps) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(IGC_EIMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;

            let ctrl0 = mmio.read_u32(IGC_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_CTRL, ctrl0 | IGC_CTRL_RST)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..80_000 {
                core::hint::spin_loop();
            }
            for _ in 0..250_000 {
                if (mmio.read_u32(IGC_CTRL).map_err(|_| KernReturn::Failure)? & IGC_CTRL_RST) == 0 {
                    break;
                }
            }

            mmio.write_u32(IGC_EIMC, 0xFFFF_FFFF)
                .map_err(|_| KernReturn::Failure)?;
            let _ = mmio.read_u32(IGC_EICR);

            let ctrl1 = mmio.read_u32(IGC_CTRL).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_CTRL, ctrl1 | IGC_CTRL_SLU)
                .map_err(|_| KernReturn::Failure)?;

            let ral = mmio.read_u32(IGC_RAL0).map_err(|_| KernReturn::Failure)?;
            let rah = mmio.read_u32(IGC_RAH0).map_err(|_| KernReturn::Failure)?;
            let mac = [
                (ral & 0xFF) as u8,
                ((ral >> 8) & 0xFF) as u8,
                ((ral >> 16) & 0xFF) as u8,
                ((ral >> 24) & 0xFF) as u8,
                (rah & 0xFF) as u8,
                ((rah >> 8) & 0xFF) as u8,
            ];

            // Configure Queue 0 Advanced One-Buffer RX Ring (`0x0C000`)
            mmio.write_u32(IGC_RDBAL0, IOVA_IGC_RX_RING as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDBAH0, (IOVA_IGC_RX_RING >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDLEN0, (IGC_RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                IGC_SRRCTL0,
                IGC_SRRCTL_BSIZEPKT_2K | IGC_SRRCTL_DESCTYPE_ADV_ONEBUF,
            )
            .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDH0, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RXDCTL0, IGC_QUEUE_ENABLE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_RDT0, (IGC_RING_LEN - 1) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                IGC_RCTL,
                IGC_RCTL_EN
                    | IGC_RCTL_SBP
                    | IGC_RCTL_UPE
                    | IGC_RCTL_MPE
                    | IGC_RCTL_BAM
                    | IGC_RCTL_SECRC,
            )
            .map_err(|_| KernReturn::Failure)?;

            // Configure Queue 0 Advanced TX Ring (`0x0E000`)
            mmio.write_u32(IGC_TDBAL0, IOVA_IGC_TX_RING as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDBAH0, (IOVA_IGC_TX_RING >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDLEN0, (IGC_RING_LEN * 16) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDH0, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TDT0, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TXDCTL0, IGC_QUEUE_ENABLE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_TCTL, IGC_TCTL_EN | IGC_TCTL_PSP | (0x10 << 4) | (0x3F << 12))
                .map_err(|_| KernReturn::Failure)?;

            // Enable Multiple MSI-X (`GPIE`), route RXQ0/TXQ0/Misc -> MSI-X Entry 0 (`0x35`), set `DRV_LOAD`!
            mmio.write_u32(
                IGC_GPIE,
                IGC_GPIE_NSICR | IGC_GPIE_MULTIPLE_MSIX | IGC_GPIE_EIAME | IGC_GPIE_PBA,
            )
            .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_IVAR0, 0x0000_8080)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(IGC_IVAR_MISC, 0x0000_8080)
                .map_err(|_| KernReturn::Failure)?;
            let cext = mmio.read_u32(IGC_CTRL_EXT).unwrap_or(0);
            let _ = mmio.write_u32(IGC_CTRL_EXT, cext | IGC_CTRL_EXT_DRV_LOAD);
            mmio.write_u32(IGC_EIMS, 0x8000_0001)
                .map_err(|_| KernReturn::Failure)?;

            let status = mmio.read_u32(IGC_STATUS).map_err(|_| KernReturn::Failure)?;
            (mac, decode_igc_link_speed_mbps(status))
        };

        let ctrl = Arc::new(IgcController {
            bdf: dev.bdf,
            device_id: dev.device_id,
            mac,
            link_speed_mbps,
            tx_packets_atomic: AtomicU64::new(0),
            rx_packets_atomic: AtomicU64::new(0),
            state: IrqSpinLock::new(IgcHwState {
                bar0,
                _dma_pages: dma_pages,
                rx_ring_io,
                tx_ring_io,
                rx_buf_ios,
                tx_buf_io,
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
