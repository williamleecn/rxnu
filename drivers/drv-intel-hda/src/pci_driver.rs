//! PCIe `Driver<PciBus>` probe, Intel VT-d IOMMU domain setup (`Domain 13`, `IOVA 0x3600_0000`),
//! CORB/RIRB initialization, and HDA codec Audio Function Group / DAC / Pin widget discovery.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use bus_pcie::{PciBus, PciDevice, PciMatchRule};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::{
    pack_bdl_entry_bytes, synthesize_stereo_s16le_test_tone, IntelHdaController, IntelHdaHw,
    INTEL_HDA_PCI_MATCH_RULES,
};

pub struct IntelHdaDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    controller: IrqRwLock<Option<Arc<IntelHdaController>>>,
}

impl IntelHdaDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            controller: IrqRwLock::new(None),
        })
    }

    #[inline]
    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn controller(&self) -> Option<Arc<IntelHdaController>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.controller.read().clone()
    }
}

fn select_ring_entries(size_reg: u8) -> (u8, u16) {
    if (size_reg & RING_SIZE_CAP_256) != 0 {
        (RING_SIZE_SEL_256, 256)
    } else if (size_reg & RING_SIZE_CAP_16) != 0 {
        (RING_SIZE_SEL_16, 16)
    } else {
        (RING_SIZE_SEL_2, 2)
    }
}

impl Driver<PciBus> for IntelHdaDriver {
    fn driver_name(&self) -> &'static str {
        "AppleHDAController"
    }

    fn bundle_id(&self) -> &'static str {
        "com.apple.driver.AppleHDAController"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &INTEL_HDA_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;
        let bar0 = dev.map_bar_mmio(0).map_err(|_| KernReturn::Failure)?;

        let ctrl_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let ctrl_io =
            IoMem::from_phys_range(ctrl_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let mut pcm_dmas = Vec::with_capacity(HDA_BDL_ENTRIES);
        let mut pcm_ios = Vec::with_capacity(HDA_BDL_ENTRIES);
        for _ in 0..HDA_BDL_ENTRIES {
            let p = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(p.iova(), 4096).map_err(|_| KernReturn::Failure)?;
            pcm_dmas.push(p);
            pcm_ios.push(io);
        }

        let domain = self
            .vtd
            .create_domain(INTEL_HDA_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(INTEL_HDA_IOVA_BASE, ctrl_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        for (idx, p) in pcm_dmas.iter().enumerate() {
            domain
                .map_iova_4k(
                    INTEL_HDA_IOVA_BASE + ((idx + 1) as u64) * 0x1000,
                    p.iova(),
                    true,
                    true,
                )
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let passthrough = self.vtd.is_passthrough();
        let ctrl_base_dma = if passthrough {
            ctrl_dma.iova()
        } else {
            INTEL_HDA_IOVA_BASE
        };
        let corb_dma_addr = ctrl_base_dma + (HDA_CORB_PAGE_OFFSET as u64);
        let rirb_dma_addr = ctrl_base_dma + (HDA_RIRB_PAGE_OFFSET as u64);
        let bdl_dma_addr = ctrl_base_dma + (HDA_BDL_PAGE_OFFSET as u64);

        for idx in 0..HDA_BDL_ENTRIES {
            let page_dma = if passthrough {
                pcm_dmas[idx].iova()
            } else {
                INTEL_HDA_IOVA_BASE + ((idx + 1) as u64) * 0x1000
            };
            let entry_bytes = pack_bdl_entry_bytes(page_dma, HDA_PCM_PAGE_BYTES as u32, true);
            let bdl_off = HDA_BDL_PAGE_OFFSET + idx * 16;
            for (b_i, &b_val) in entry_bytes.iter().enumerate() {
                ctrl_io
                    .write_u8(bdl_off + b_i, b_val)
                    .map_err(|_| KernReturn::Failure)?;
            }
        }

        let (gcap, vmaj, vmin, out_sd_base, codec_addr, corb_entries, rirb_entries) = {
            let mmio = bar0.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_GCTL, 0)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(REG_HDA_GCTL).map_err(|_| KernReturn::Failure)? & GCTL_CRST) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio.write_u32(REG_HDA_GCTL, GCTL_CRST)
                .map_err(|_| KernReturn::Failure)?;
            let mut crst_up = false;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(REG_HDA_GCTL).map_err(|_| KernReturn::Failure)? & GCTL_CRST) != 0 {
                    crst_up = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !crst_up {
                return Err(KernReturn::Failure);
            }

            let gcap_val = mmio.read_u16(REG_HDA_GCAP).map_err(|_| KernReturn::Failure)?;
            let vmin_val = mmio.read_u8(REG_HDA_VMIN).map_err(|_| KernReturn::Failure)?;
            let vmaj_val = mmio.read_u8(REG_HDA_VMAJ).map_err(|_| KernReturn::Failure)?;
            let oss = ((gcap_val >> 12) & 0x0F) as usize;
            let iss = ((gcap_val >> 8) & 0x0F) as usize;
            if oss == 0 {
                return Err(KernReturn::NotSupported);
            }
            let sd_base = REG_HDA_SD_BASE + iss * REG_HDA_SD_STRIDE;

            let mut statests = 0u16;
            for _ in 0..HDA_RESET_POLL_SPINS {
                statests = mmio
                    .read_u16(REG_HDA_STATESTS)
                    .map_err(|_| KernReturn::Failure)?
                    & 0x7FFF;
                if statests != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if statests == 0 {
                return Err(KernReturn::NotSupported);
            }
            let cad = statests.trailing_zeros() as u8;
            let _ = mmio.write_u16(REG_HDA_STATESTS, statests);

            mmio.write_u8(REG_HDA_CORBCTL, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(REG_HDA_RIRBCTL, 0)
                .map_err(|_| KernReturn::Failure)?;
            let _ = mmio.write_u32(REG_HDA_DPLBASE, 0);
            let _ = mmio.write_u32(REG_HDA_DPUBASE, 0);

            let (corb_sel, c_entries) = select_ring_entries(
                mmio.read_u8(REG_HDA_CORBSIZE)
                    .map_err(|_| KernReturn::Failure)?,
            );
            mmio.write_u8(REG_HDA_CORBSIZE, corb_sel)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_CORBLBASE, corb_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_CORBUBASE, (corb_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_CORBRP, CORBRP_RST)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_CORBRP, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_CORBWP, 0)
                .map_err(|_| KernReturn::Failure)?;

            let (rirb_sel, r_entries) = select_ring_entries(
                mmio.read_u8(REG_HDA_RIRBSIZE)
                    .map_err(|_| KernReturn::Failure)?,
            );
            mmio.write_u8(REG_HDA_RIRBSIZE, rirb_sel)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_RIRBLBASE, rirb_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(REG_HDA_RIRBUBASE, (rirb_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_RIRBWP, RIRBWP_RST)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(REG_HDA_RINTCNT, 1)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(REG_HDA_INTCTL, INTCTL_GIE | INTCTL_CIE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(REG_HDA_CORBCTL, CORBCTL_RUN)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(REG_HDA_RIRBCTL, RIRBCTL_DMA_EN | RIRBCTL_IRQ_EN)
                .map_err(|_| KernReturn::Failure)?;

            // Reset & program Output Stream #0 BDL + format registers
            mmio.write_u32(sd_base + SD_OFF_CTL_STS, SD_CTL_SRST)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(sd_base + SD_OFF_CTL_STS).map_err(|_| KernReturn::Failure)?
                    & SD_CTL_SRST)
                    != 0
                {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio.write_u32(sd_base + SD_OFF_CTL_STS, 0)
                .map_err(|_| KernReturn::Failure)?;
            for _ in 0..HDA_RESET_POLL_SPINS {
                if (mmio.read_u32(sd_base + SD_OFF_CTL_STS).map_err(|_| KernReturn::Failure)?
                    & SD_CTL_SRST)
                    == 0
                {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio.write_u32(sd_base + SD_OFF_BDLPL, bdl_dma_addr as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(sd_base + SD_OFF_BDLPU, (bdl_dma_addr >> 32) as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(sd_base + SD_OFF_CBL, HDA_PCM_RING_BYTES as u32)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(sd_base + SD_OFF_LVI, (HDA_BDL_ENTRIES - 1) as u16)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(sd_base + SD_OFF_FMT, HDA_DEFAULT_FMT_48K_16B_STEREO)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(
                sd_base + SD_OFF_CTL_STS,
                ((HDA_DEFAULT_STREAM_TAG as u32) << SD_CTL_STRM_SHIFT) | SD_STS_W1C_MASK,
            )
            .map_err(|_| KernReturn::Failure)?;

            (gcap_val, vmaj_val, vmin_val, sd_base, cad, c_entries, r_entries)
        };

        let mut hw = IntelHdaHw {
            bar0,
            _ctrl_dma: ctrl_dma,
            ctrl_io,
            _pcm_dmas: pcm_dmas,
            pcm_ios,
            _vtd_domain: domain,
            out_sd_base,
            corb_entries,
            rirb_entries,
            corb_wp: 0,
            rirb_rp: 0,
            ring_write_cursor: 0,
            codec_addr,
            dac_nid: 0,
            pin_nid: 0,
        };

        let mut verb_cnt: u64 = 0;
        let codec_vendor_id =
            hw.send_verb12(AC_NODE_ROOT, AC_VERB_GET_PARAMETER, AC_PAR_VENDOR_ID)?;
        verb_cnt += 1;
        let root_nodes = hw.send_verb12(AC_NODE_ROOT, AC_VERB_GET_PARAMETER, AC_PAR_NODE_COUNT)?;
        verb_cnt += 1;
        let fn_start = ((root_nodes >> 16) & 0x7F) as u8;
        let fn_count = (root_nodes & 0x7F) as u8;

        let mut afg_nid = fn_start.max(1);
        for cand in fn_start..fn_start.saturating_add(fn_count) {
            let ftype =
                (hw.send_verb12(cand, AC_VERB_GET_PARAMETER, AC_PAR_FUNCTION_TYPE)? & 0xFF) as u8;
            verb_cnt += 1;
            if ftype == AC_GRP_AUDIO_FUNCTION {
                afg_nid = cand;
                break;
            }
        }
        let _ = hw.send_verb12(afg_nid, AC_VERB_SET_POWER_STATE, 0x00)?;
        verb_cnt += 1;

        let afg_nodes = hw.send_verb12(afg_nid, AC_VERB_GET_PARAMETER, AC_PAR_NODE_COUNT)?;
        verb_cnt += 1;
        let w_start = ((afg_nodes >> 16) & 0x7F) as u8;
        let w_count = (afg_nodes & 0x7F) as u8;

        let mut dac_nid: Option<u8> = None;
        let mut pin_nid: Option<u8> = None;
        for nid in w_start..w_start.saturating_add(w_count) {
            let wcap = hw.send_verb12(nid, AC_VERB_GET_PARAMETER, AC_PAR_AUDIO_WIDGET_CAP)?;
            verb_cnt += 1;
            let wtype = ((wcap >> 20) & 0x0F) as u8;
            if wtype == AC_WID_AUD_OUT && dac_nid.is_none() {
                dac_nid = Some(nid);
            } else if wtype == AC_WID_PIN && pin_nid.is_none() {
                let pincap = hw.send_verb12(nid, AC_VERB_GET_PARAMETER, AC_PAR_PIN_CAP)?;
                verb_cnt += 1;
                if (pincap & AC_PINCAP_OUT) != 0 {
                    pin_nid = Some(nid);
                }
            }
        }

        let dac = dac_nid.unwrap_or(2);
        let pin = pin_nid.unwrap_or(3);
        hw.dac_nid = dac;
        hw.pin_nid = pin;

        let _ = hw.send_verb12(dac, AC_VERB_SET_POWER_STATE, 0x00)?;
        let _ = hw.send_verb12(dac, AC_VERB_SET_CHANNEL_STREAMID, HDA_DEFAULT_STREAM_TAG << 4)?;
        let _ = hw.send_verb4_16(dac, AC_VERB4_SET_STREAM_FORMAT, HDA_DEFAULT_FMT_48K_16B_STEREO)?;
        let dac_amp = hw.send_verb12(dac, AC_VERB_GET_PARAMETER, AC_PAR_OUT_AMP_CAP)?;
        let dac_0db = ((dac_amp & 0x7F) as u16).max(0x4A).min(0x7F);
        let _ = hw.send_verb4_16(dac, AC_VERB4_SET_AMP_GAIN_MUTE, AC_AMP_SET_OUTPUT_LR | dac_0db)?;
        verb_cnt += 5;

        let _ = hw.send_verb12(pin, AC_VERB_SET_POWER_STATE, 0x00)?;
        let _ = hw.send_verb12(pin, AC_VERB_SET_CONNECT_SEL, 0x00)?;
        let _ = hw.send_verb12(
            pin,
            AC_VERB_SET_PIN_WIDGET_CONTROL,
            AC_PINCTL_OUT_EN | AC_PINCTL_HP_EN,
        )?;
        let _ = hw.send_verb12(pin, AC_VERB_SET_EAPD_BTLENABLE, 0x02)?;
        let pin_amp = hw.send_verb12(pin, AC_VERB_GET_PARAMETER, AC_PAR_OUT_AMP_CAP)?;
        let pin_0db = (pin_amp & 0x7F) as u16;
        let _ = hw.send_verb4_16(pin, AC_VERB4_SET_AMP_GAIN_MUTE, AC_AMP_SET_OUTPUT_LR | pin_0db)?;
        verb_cnt += 6;

        let ctrl = Arc::new(IntelHdaController {
            bdf: dev.bdf,
            vtd_domain_id: INTEL_HDA_VTD_DOMAIN_ID,
            vtd_iova_base: INTEL_HDA_IOVA_BASE,
            vtd_iova_active: !passthrough,
            gcap,
            vmaj,
            vmin,
            codec_addr,
            codec_vendor_id,
            afg_nid,
            dac_nid: dac,
            pin_nid: pin,
            stream_format_reg: AtomicU16::new(HDA_DEFAULT_FMT_48K_16B_STEREO),
            verbs_completed: AtomicU64::new(verb_cnt),
            pcm_writes: AtomicU64::new(0),
            dma_bytes_submitted: AtomicU64::new(0),
            last_hw_lpib: AtomicU32::new(0),
            hw: IrqSpinLock::new(hw),
        });

        // Submit an initial 4 KiB 48 kHz stereo PCM calibration burst to verify VT-d BDL DMA & LPIB!
        let mut boot_pcm = [0u8; 4096];
        synthesize_stereo_s16le_test_tone(&mut boot_pcm, 108, 12_000);
        let _ = ctrl.write_pcm_samples(&boot_pcm);

        {
            let mut guard = self.controller.write();
            *guard = Some(Arc::clone(&ctrl));
            self.bound_count.store(1, Ordering::Release);
        }
        Ok(ctrl)
    }
}
