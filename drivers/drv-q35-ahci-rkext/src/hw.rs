//! `drv-q35-ahci-rkext` internal AHCI `ABAR` port rebase and 16-entry `64 KiB` Multi-PRDT
//! Scatter-Gather SATA H2D FIS DMA engine (`AhciDmaRing` & `AhciHwState`).

use crate::consts::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::smp_tlb::{
    any_tlb_shootdown_pending, current_cpu_slot, service_local_tlb_shootdown_if_pending,
};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;

pub(crate) struct AhciDmaRing {
    /// `[0..1024]`: Command List (`PxCLB`), `[1024..1280]`: Received FIS (`PxFB`),
    /// `[2048..2176]`: Command Table 0 `CFIS`, `[2176..2432]`: `PRDT[0..16]` (`64 KiB` SG-DMA).
    pub(crate) cmd_fis_page: DmaCoherent<[u8; 4096]>,
    pub(crate) data_pages: Vec<DmaCoherent<[u8; 4096]>>,
    pub(crate) initialized_ports_mask: u32,
}

pub(crate) struct AhciHwState {
    pub(crate) abar_phys: u64,
    pub(crate) abar: Revocable<IoMem>,
    pub(crate) cap: u32,
    pub(crate) ghc: u32,
    pub(crate) pi: u32,
    pub(crate) vs: u32,
    pub(crate) dma_iova: u64,
    pub(crate) data_page_iovas: Vec<u64>,
    pub(crate) dma_ring: IrqSpinLock<AhciDmaRing>,
    pub(crate) shared_telemetry_page: IrqSpinLock<DmaCoherent<[u64; 8]>>,
    pub(crate) shared_telemetry_phys: u64,
    pub(crate) sync_calls: AtomicU64,
    pub(crate) closed_sessions: AtomicU32,
}

impl AhciHwState {
    pub(crate) fn sync_telemetry_page(&self) {
        let count = self.sync_calls.load(Ordering::Acquire);
        self.shared_telemetry_page.lock().write([
            AHCI_SHARED_MEM_MAGIC,
            self.vs as u64,
            self.cap as u64,
            self.pi as u64,
            self.abar_phys,
            self.dma_iova,
            count,
            0x5258_4E55_4D36_0010,
        ]);
    }

    fn ensure_port_rebased(
        &self,
        abar_io: &IoMem,
        ring: &mut AhciDmaRing,
        port: usize,
    ) -> Result<(), KernReturn> {
        if port >= 6 || (self.pi & (1 << port)) == 0 {
            return Err(KernReturn::IoNoDevice);
        }
        let pbase = 0x100 + port * 0x80;
        let ssts = abar_io
            .read_u32(pbase + PX_SSTS)
            .map_err(|_| KernReturn::IoNoDevice)?;
        if (ssts & 0x0F) != 0x03 {
            return Err(KernReturn::IoNoDevice);
        }
        if (ring.initialized_ports_mask & (1 << port)) != 0 {
            return Ok(());
        }

        let mut cmd = abar_io
            .read_u32(pbase + PX_CMD)
            .map_err(|_| KernReturn::Failure)?;
        cmd &= !(PX_CMD_ST | PX_CMD_FRE);
        abar_io
            .write_u32(pbase + PX_CMD, cmd)
            .map_err(|_| KernReturn::Failure)?;
        for poll_iter in 0..200_000u32 {
            let c = abar_io
                .read_u32(pbase + PX_CMD)
                .map_err(|_| KernReturn::Failure)?;
            if (c & (PX_CMD_CR | PX_CMD_FR)) == 0 {
                break;
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            core::hint::spin_loop();
        }

        let clb_pa = ring.cmd_fis_page.iova();
        let fb_pa = clb_pa + 1024;
        abar_io
            .write_u32(pbase + PX_CLB, clb_pa as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_CLBU, (clb_pa >> 32) as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_FB, fb_pa as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_FBU, (fb_pa >> 32) as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_SERR, 0xFFFF_FFFF)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_IS, 0xFFFF_FFFF)
            .map_err(|_| KernReturn::Failure)?;

        let new_cmd = abar_io
            .read_u32(pbase + PX_CMD)
            .map_err(|_| KernReturn::Failure)?
            | PX_CMD_FRE
            | PX_CMD_ST;
        abar_io
            .write_u32(pbase + PX_CMD, new_cmd)
            .map_err(|_| KernReturn::Failure)?;
        ring.initialized_ports_mask |= 1 << port;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exec_sata_dma_cmd(
        &self,
        port: usize,
        ata_cmd: u8,
        lba: u64,
        sector_count: u16,
        is_write: bool,
        byte_len: usize,
        write_payload: Option<&[u8]>,
        read_out: Option<&mut Vec<u8>>,
    ) -> Result<(), KernReturn> {
        if byte_len > AHCI_SG_MAX_BYTES {
            return Err(KernReturn::IoBadArgument);
        }
        let abar_io = self.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
        let mut ring = self.dma_ring.lock();
        self.ensure_port_rebased(&abar_io, &mut ring, port)?;

        let pbase = 0x100 + port * 0x80;
        let mut ready = false;
        for poll_iter in 0..500_000u32 {
            let tfd = abar_io
                .read_u32(pbase + PX_TFD)
                .map_err(|_| KernReturn::Failure)?;
            if (tfd & 0x88) == 0 {
                ready = true;
                break;
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            core::hint::spin_loop();
        }
        if !ready {
            return Err(KernReturn::OperationTimedOut);
        }

        let num_prdt = if byte_len == 0 {
            0
        } else {
            (byte_len + AHCI_SG_PAGE_BYTES - 1) / AHCI_SG_PAGE_BYTES
        };

        if let Some(src) = write_payload {
            let mut rem = src.len();
            let mut off = 0usize;
            for pg_idx in 0..num_prdt {
                let take = rem.min(AHCI_SG_PAGE_BYTES);
                let mut dpage = [0u8; AHCI_SG_PAGE_BYTES];
                dpage[..take].copy_from_slice(&src[off..off + take]);
                ring.data_pages[pg_idx].write(dpage);
                off += take;
                rem -= take;
            }
        }

        let clb_pa = ring.cmd_fis_page.iova();
        let ctba_pa = clb_pa + 2048;

        let mut cpage = [0u8; 4096];
        let prdtl = num_prdt as u32;
        let w_bit: u32 = if is_write { 1 << 6 } else { 0 };
        let hdr_dw0: u32 = 5u32 | w_bit | (prdtl << 16);
        cpage[0..4].copy_from_slice(&hdr_dw0.to_le_bytes());
        cpage[4..8].copy_from_slice(&0u32.to_le_bytes());
        cpage[8..16].copy_from_slice(&ctba_pa.to_le_bytes());

        let cfis = &mut cpage[2048..2068];
        cfis[0] = FIS_TYPE_REG_H2D;
        cfis[1] = 0x80;
        cfis[2] = ata_cmd;
        cfis[3] = 0;
        cfis[4] = (lba & 0xFF) as u8;
        cfis[5] = ((lba >> 8) & 0xFF) as u8;
        cfis[6] = ((lba >> 16) & 0xFF) as u8;
        cfis[7] = 1 << 6;
        cfis[8] = ((lba >> 24) & 0xFF) as u8;
        cfis[9] = ((lba >> 32) & 0xFF) as u8;
        cfis[10] = ((lba >> 40) & 0xFF) as u8;
        cfis[11] = 0;
        cfis[12] = (sector_count & 0xFF) as u8;
        cfis[13] = ((sector_count >> 8) & 0xFF) as u8;

        let mut rem_bytes = byte_len;
        for pg_idx in 0..num_prdt {
            let seg_len = rem_bytes.min(AHCI_SG_PAGE_BYTES);
            let data_pa = ring.data_pages[pg_idx].iova();
            let p_off = 2048 + 0x80 + pg_idx * 16;
            let prdt_e = &mut cpage[p_off..p_off + 16];
            prdt_e[0..8].copy_from_slice(&data_pa.to_le_bytes());
            prdt_e[8..12].copy_from_slice(&0u32.to_le_bytes());
            prdt_e[12..16].copy_from_slice(&((seg_len - 1) as u32).to_le_bytes());
            rem_bytes -= seg_len;
        }
        ring.cmd_fis_page.write(cpage);

        abar_io
            .write_u32(pbase + PX_IS, 0xFFFF_FFFF)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_CI, 1)
            .map_err(|_| KernReturn::Failure)?;

        // Poll `PX_CI` first (1 MMIO VMEXIT instead of 2) with progressive pause backoff so
        // QEMU's host AIO/I/O thread is never starved of the BQL while completing the DMA transfer.
        let mut completed = false;
        for poll_iter in 0..5_000_000u32 {
            let ci = abar_io
                .read_u32(pbase + PX_CI)
                .map_err(|_| KernReturn::Failure)?;
            if (ci & 1) == 0 {
                let is = abar_io
                    .read_u32(pbase + PX_IS)
                    .map_err(|_| KernReturn::Failure)?;
                if (is & PX_IS_TFES) != 0 {
                    return Err(KernReturn::Failure);
                }
                completed = true;
                break;
            }
            if (poll_iter & 15) == 15 {
                let is = abar_io
                    .read_u32(pbase + PX_IS)
                    .map_err(|_| KernReturn::Failure)?;
                if (is & PX_IS_TFES) != 0 {
                    return Err(KernReturn::Failure);
                }
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            let pauses = if poll_iter < 4 {
                16
            } else if poll_iter < 16 {
                64
            } else {
                160
            };
            for _ in 0..pauses {
                core::hint::spin_loop();
            }
        }
        if !completed {
            return Err(KernReturn::Failure);
        }

        if let Some(out_vec) = read_out {
            out_vec.reserve(byte_len);
            let mut rem = byte_len;
            for pg_idx in 0..num_prdt {
                let take = rem.min(AHCI_SG_PAGE_BYTES);
                let dpage = ring.data_pages[pg_idx].read();
                out_vec.extend_from_slice(&dpage[..take]);
                rem -= take;
            }
        }

        Ok(())
    }
}
