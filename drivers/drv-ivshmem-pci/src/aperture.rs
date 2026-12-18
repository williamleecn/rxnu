#![forbid(unsafe_code)]

//! BAR0/BAR2 MMIO & Simulated Aperture Helpers and Scratch DMA Mirror for `drv-ivshmem-pci`.

use alloc::vec::Vec;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;

#[inline]
pub(crate) fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

pub(crate) fn mirror_scratch_dma_page(
    scratch_io: &IoMem,
    snap: IvshmemTelemetry,
) -> Result<(), KernReturn> {
    let wire = IvshmemDmaScratchRecord::from_telemetry(snap).encode();
    for chunk_idx in 0..(IvshmemDmaScratchRecord::SIZE / 8) {
        let off = chunk_idx * 8;
        let word = u64::from_le_bytes([
            wire[off],
            wire[off + 1],
            wire[off + 2],
            wire[off + 3],
            wire[off + 4],
            wire[off + 5],
            wire[off + 6],
            wire[off + 7],
        ]);
        kfail(scratch_io.write_u64(off, word))?;
    }
    Ok(())
}

fn read_iomem_bytes(mmio: &IoMem, offset: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
    let total = dst.len();
    let mut done = 0usize;
    while done < total && (((offset + done) & 7) != 0 || (total - done) < 8) {
        dst[done] = kfail(mmio.read_u8(offset + done))?;
        done += 1;
    }
    while (total - done) >= 8 {
        let word = kfail(mmio.read_u64(offset + done))?;
        dst[done..done + 8].copy_from_slice(&word.to_le_bytes());
        done += 8;
    }
    while done < total {
        dst[done] = kfail(mmio.read_u8(offset + done))?;
        done += 1;
    }
    Ok(())
}

fn write_iomem_bytes(mmio: &IoMem, offset: usize, src: &[u8]) -> Result<(), KernReturn> {
    let total = src.len();
    let mut done = 0usize;
    while done < total && (((offset + done) & 7) != 0 || (total - done) < 8) {
        kfail(mmio.write_u8(offset + done, src[done]))?;
        done += 1;
    }
    while (total - done) >= 8 {
        let word = u64::from_le_bytes([
            src[done],
            src[done + 1],
            src[done + 2],
            src[done + 3],
            src[done + 4],
            src[done + 5],
            src[done + 6],
            src[done + 7],
        ]);
        kfail(mmio.write_u64(offset + done, word))?;
        done += 8;
    }
    while done < total {
        kfail(mmio.write_u8(offset + done, src[done]))?;
        done += 1;
    }
    Ok(())
}

pub(crate) enum BarAperture {
    Mmio(Revocable<IoMem>),
    Simulated(Vec<u8>),
}

impl BarAperture {
    fn len(&self) -> Result<usize, KernReturn> {
        match self {
            Self::Mmio(rev) => {
                let mmio = rev.try_access().ok_or(KernReturn::Failure)?;
                Ok(mmio.len())
            }
            Self::Simulated(buf) => Ok(buf.len()),
        }
    }

    pub(crate) fn read_u32_le(&self, offset: usize) -> Result<u32, KernReturn> {
        match self {
            Self::Mmio(rev) => {
                let mmio = rev.try_access().ok_or(KernReturn::Failure)?;
                kfail(mmio.read_u32(offset))
            }
            Self::Simulated(buf) => {
                if (offset & 3) != 0 {
                    return Err(KernReturn::InvalidArgument);
                }
                let end = offset.checked_add(4).ok_or(KernReturn::InvalidArgument)?;
                if end > buf.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                Ok(u32::from_le_bytes([
                    buf[offset],
                    buf[offset + 1],
                    buf[offset + 2],
                    buf[offset + 3],
                ]))
            }
        }
    }

    pub(crate) fn write_u32_le(&mut self, offset: usize, val: u32) -> Result<(), KernReturn> {
        match self {
            Self::Mmio(rev) => {
                let mmio = rev.try_access().ok_or(KernReturn::Failure)?;
                kfail(mmio.write_u32(offset, val))
            }
            Self::Simulated(buf) => {
                if (offset & 3) != 0 {
                    return Err(KernReturn::InvalidArgument);
                }
                let end = offset.checked_add(4).ok_or(KernReturn::InvalidArgument)?;
                if end > buf.len() {
                    return Err(KernReturn::InvalidArgument);
                }
                buf[offset..end].copy_from_slice(&val.to_le_bytes());
                Ok(())
            }
        }
    }

    pub(crate) fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let len = self.len()?;
        let end = offset
            .checked_add(dst.len())
            .ok_or(KernReturn::InvalidArgument)?;
        if end > len {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(rev) => {
                let mmio = rev.try_access().ok_or(KernReturn::Failure)?;
                read_iomem_bytes(&mmio, offset, dst)?;
            }
            Self::Simulated(buf) => {
                dst.copy_from_slice(&buf[offset..end]);
            }
        }
        Ok(dst.len())
    }

    pub(crate) fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<usize, KernReturn> {
        let len = self.len()?;
        let end = offset
            .checked_add(src.len())
            .ok_or(KernReturn::InvalidArgument)?;
        if end > len {
            return Err(KernReturn::InvalidArgument);
        }
        match self {
            Self::Mmio(rev) => {
                let mmio = rev.try_access().ok_or(KernReturn::Failure)?;
                write_iomem_bytes(&mmio, offset, src)?;
            }
            Self::Simulated(buf) => {
                buf[offset..end].copy_from_slice(src);
            }
        }
        Ok(src.len())
    }
}

pub(crate) struct IvshmemHwState {
    pub(crate) bar0: BarAperture,
    pub(crate) bar2: BarAperture,
    pub(crate) _scratch_dma: Option<DmaCoherent<[u8; IVSHMEM_DMA_SCRATCH_BYTES]>>,
    pub(crate) scratch_io: Option<IoMem>,
    pub(crate) _vtd_domain: Option<VtdDomain>,
    pub(crate) last_vtd_fsts: u32,
    pub(crate) snap: IvshmemTelemetry,
}
