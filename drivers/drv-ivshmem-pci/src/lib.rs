#![no_std]
#![forbid(unsafe_code)]

//! `drv-ivshmem-pci` — 100% `#![forbid(unsafe_code)]` QEMU PCIe Inter-VM Shared Memory Controller
//! (`ivshmem-plain`, PCI `1af4:1110`, BAR0 Control/Doorbell MMIO + BAR2 64-Bit Prefetchable Shared
//! Memory Aperture) & Intel VT-d IOMMU Domain `22` (`IOVA = 0x3F00_0000`) Driver with Lock-Free
//! `SeqLock<IvshmemTelemetry>` and `AppleQemuIvshmem` `IORegistry` Service (Stage M109 — `v20.4.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// PCI match rule table binding `IVSHMEM_PCI_VENDOR_ID (0x1AF4)` : `IVSHMEM_PCI_DEVICE_ID (0x1110)`.
pub static IVSHMEM_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(IVSHMEM_PCI_VENDOR_ID, IVSHMEM_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

fn mirror_scratch_dma_page(scratch_io: &IoMem, snap: IvshmemTelemetry) -> Result<(), KernReturn> {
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

enum BarAperture {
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

    fn read_u32_le(&self, offset: usize) -> Result<u32, KernReturn> {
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

    fn write_u32_le(&mut self, offset: usize, val: u32) -> Result<(), KernReturn> {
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

    fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<usize, KernReturn> {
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

    fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<usize, KernReturn> {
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

struct IvshmemHwState {
    bar0: BarAperture,
    bar2: BarAperture,
    _scratch_dma: Option<DmaCoherent<[u8; IVSHMEM_DMA_SCRATCH_BYTES]>>,
    scratch_io: Option<IoMem>,
    _vtd_domain: Option<VtdDomain>,
    last_vtd_fsts: u32,
    snap: IvshmemTelemetry,
}

/// Hardware controller for QEMU PCIe `ivshmem-plain` (`1af4:1110`) isolated in Intel VT-d Domain `22`.
pub struct IvshmemPciController {
    _pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<IvshmemTelemetry>,
    state: IrqSpinLock<IvshmemHwState>,
}

impl IvshmemPciController {
    /// Registers `IvshmemPciDriver` against `pci_mgr`, probing `1af4:1110` in Intel VT-d Domain `22`
    /// (`IOVA = 0x3F00_0000`), verifying `FSTS == 0`, publishing `AppleQemuIvshmem` into `IORegistry`,
    /// and returning the bound controller if present on the PCIe bus.
    pub fn probe_on_pci_bus(
        pci_mgr: &BusManager<PciBus>,
        vtd: Arc<IntelVtdEngine>,
    ) -> Option<Arc<Self>> {
        let drv = IvshmemPciDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    /// Probes a concrete `PciDevice` (`1af4:1110`), enabling Bus Master + Memory Space, mapping
    /// BAR0 (`256B` control/doorbell MMIO) and BAR2 (64-bit prefetchable shared RAM MMIO capped cleanly
    /// to `bar2_size.min(1 MiB)`), binding a 4 KiB `DmaCoherent` control/scratch page in Intel VT-d
    /// Domain `22` (`IOVA = 0x3F00_0000`), auditing `FSTS == 0`, and reading `IVPosition`.
    pub fn probe_pci_device(
        dev: &Arc<PciDevice>,
        vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        kfail(dev.enable_bus_master_and_mem())?;
        let bar0_mmio = kfail(dev.map_bar_mmio(IVSHMEM_BAR0_INDEX))?;
        let ivposition = {
            let mmio0 = bar0_mmio.try_access().ok_or(KernReturn::Failure)?;
            if mmio0.len() < IVSHMEM_BAR0_MIN_BYTES {
                return Err(KernReturn::NotSupported);
            }
            kfail(mmio0.read_u32(IVSHMEM_REG_IVPOSITION))?
        };

        let bar2_desc = dev
            .bars
            .get(IVSHMEM_BAR2_INDEX)
            .and_then(|b| *b)
            .ok_or(KernReturn::IoNoDevice)?;
        if bar2_desc.phys_addr == 0 || bar2_desc.size_bytes < (IVSHMEM_SHM_MIN_BYTES as u64) {
            return Err(KernReturn::NotSupported);
        }
        let mapped_shm_bytes =
            (bar2_desc.size_bytes.min(IVSHMEM_SHM_MAX_MAP_BYTES as u64)) as usize;
        let bar2_io = kfail(IoMem::map_mmio(bar2_desc.phys_addr, mapped_shm_bytes))?;
        let bar2_mmio = Revocable::new(bar2_io);

        let scratch_dma = DmaCoherent::<[u8; IVSHMEM_DMA_SCRATCH_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let scratch_io = kfail(IoMem::from_phys_range(
            scratch_dma.iova(),
            IVSHMEM_DMA_SCRATCH_BYTES,
        ))?;

        let domain = kfail(vtd.create_domain(VTD_IVSHMEM_DOMAIN_ID))?;
        kfail(domain.map_iova_4k(IVSHMEM_DMA_IOVA_BASE, scratch_dma.iova(), true, true))?;
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;

        let init_fsts = kfail(vtd.fault_status())?;
        if init_fsts != 0 {
            return Err(KernReturn::Failure);
        }
        let vtd_iova_active = !vtd.is_passthrough()
            && domain.translate_iova(IVSHMEM_DMA_IOVA_BASE) == Some(scratch_dma.iova());

        let snap_init = IvshmemTelemetry {
            online: true,
            vtd_domain_id: VTD_IVSHMEM_DOMAIN_ID,
            iova_base: IVSHMEM_DMA_IOVA_BASE,
            ivposition,
            shm_size_bytes: mapped_shm_bytes as u64,
            doorbells_rung: 0,
            shm_reads: 0,
            shm_writes: 0,
            bytes_transferred: 0,
        };
        mirror_scratch_dma_page(&scratch_io, snap_init)?;

        Ok(Arc::new(Self {
            _pci_dev: Some(Arc::clone(dev)),
            vtd: Some(Arc::clone(vtd)),
            bdf: dev.bdf,
            vtd_iova_active,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(IvshmemHwState {
                bar0: BarAperture::Mmio(bar0_mmio),
                bar2: BarAperture::Mmio(bar2_mmio),
                _scratch_dma: Some(scratch_dma),
                scratch_io: Some(scratch_io),
                _vtd_domain: Some(domain),
                last_vtd_fsts: init_fsts,
                snap: snap_init,
            }),
        }))
    }

    /// Constructs an `IvshmemPciController` directly from injected BAR0 & BAR2 `IoMem` windows
    /// for kernel/host verification without physical PCIe ECAM hardware.
    pub fn from_mmio_for_test(bar0: IoMem, bar2: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar0.len() < IVSHMEM_BAR0_MIN_BYTES || bar2.is_empty() {
            return Err(KernReturn::NotSupported);
        }
        let ivposition = kfail(bar0.read_u32(IVSHMEM_REG_IVPOSITION))?;
        let shm_size_bytes = bar2.len() as u64;
        let snap_init = IvshmemTelemetry {
            online: true,
            vtd_domain_id: VTD_IVSHMEM_DOMAIN_ID,
            iova_base: IVSHMEM_DMA_IOVA_BASE,
            ivposition,
            shm_size_bytes,
            doorbells_rung: 0,
            shm_reads: 0,
            shm_writes: 0,
            bytes_transferred: 0,
        };
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(IvshmemHwState {
                bar0: BarAperture::Mmio(Revocable::new(bar0)),
                bar2: BarAperture::Mmio(Revocable::new(bar2)),
                _scratch_dma: None,
                scratch_io: None,
                _vtd_domain: None,
                last_vtd_fsts: 0,
                snap: snap_init,
            }),
        }))
    }

    /// Constructs an `IvshmemPciController` backed by safe RAM-simulated BAR0 (`256B`) and BAR2
    /// (`shm_size`) apertures so host verification suites run full BAR0/BAR2 & `SeqLock` paths
    /// even when bare-metal `init_mm` physical frame tables are inactive.
    pub fn from_simulated_for_test(
        ivposition: u32,
        shm_size: usize,
    ) -> Result<Arc<Self>, KernReturn> {
        if shm_size == 0 || shm_size > IVSHMEM_SHM_MAX_MAP_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let mut bar0_buf = vec![0u8; IVSHMEM_BAR0_QEMU_BYTES];
        bar0_buf[IVSHMEM_REG_IVPOSITION..IVSHMEM_REG_IVPOSITION + 4]
            .copy_from_slice(&ivposition.to_le_bytes());
        let bar2_buf = vec![0u8; shm_size];
        let snap_init = IvshmemTelemetry {
            online: true,
            vtd_domain_id: VTD_IVSHMEM_DOMAIN_ID,
            iova_base: IVSHMEM_DMA_IOVA_BASE,
            ivposition,
            shm_size_bytes: shm_size as u64,
            doorbells_rung: 0,
            shm_reads: 0,
            shm_writes: 0,
            bytes_transferred: 0,
        };
        Ok(Arc::new(Self {
            _pci_dev: None,
            vtd: None,
            bdf: PciBdf {
                bus: 0,
                device: 0,
                function: 0,
            },
            vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap_init),
            state: IrqSpinLock::new(IvshmemHwState {
                bar0: BarAperture::Simulated(bar0_buf),
                bar2: BarAperture::Simulated(bar2_buf),
                _scratch_dma: None,
                scratch_io: None,
                _vtd_domain: None,
                last_vtd_fsts: 0,
                snap: snap_init,
            }),
        }))
    }

    #[inline]
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    #[inline]
    pub fn is_vtd_iova_active(&self) -> bool {
        self.vtd_iova_active
    }

    #[inline]
    pub fn ivposition(&self) -> u32 {
        self.telemetry_seqlock.read().ivposition
    }

    #[inline]
    pub fn shm_size_bytes(&self) -> u64 {
        self.telemetry_seqlock.read().shm_size_bytes
    }

    #[inline]
    pub fn last_vtd_fsts(&self) -> u32 {
        self.state.lock().last_vtd_fsts
    }

    /// Reads BAR0 `IVSHMEM_REG_INTRMASK` (`offset 0x00`).
    pub fn read_intr_mask(&self) -> Result<u32, KernReturn> {
        self.state.lock().bar0.read_u32_le(IVSHMEM_REG_INTRMASK)
    }

    /// Writes BAR0 `IVSHMEM_REG_INTRMASK` (`offset 0x00`).
    pub fn write_intr_mask(&self, mask: u32) -> Result<(), KernReturn> {
        self.state
            .lock()
            .bar0
            .write_u32_le(IVSHMEM_REG_INTRMASK, mask)
    }

    /// Reads BAR0 `IVSHMEM_REG_INTRSTATUS` (`offset 0x04`).
    pub fn read_intr_status(&self) -> Result<u32, KernReturn> {
        self.state.lock().bar0.read_u32_le(IVSHMEM_REG_INTRSTATUS)
    }

    /// Reads back the last 32-bit word latched at BAR0 `IVSHMEM_REG_DOORBELL` (`offset 0x0C`).
    pub fn read_doorbell_latch(&self) -> Result<u32, KernReturn> {
        self.state.lock().bar0.read_u32_le(IVSHMEM_REG_DOORBELL)
    }

    /// Writes `encode_doorbell_reg(peer_id, vector)` (`((peer_id << 16) | vector)`) to BAR0
    /// `IVSHMEM_REG_DOORBELL` (`0x0C`), updates `SeqLock<IvshmemTelemetry>`, and returns the written `u32`.
    pub fn ring_doorbell(&self, peer_id: u16, vector: u16) -> Result<u32, KernReturn> {
        let reg_val = encode_doorbell_reg(peer_id, vector);
        let mut st = self.state.lock();
        st.bar0.write_u32_le(IVSHMEM_REG_DOORBELL, reg_val)?;
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        st.snap.doorbells_rung = st.snap.doorbells_rung.saturating_add(1);
        let snap = st.snap;
        if let Some(ref scratch_io) = st.scratch_io {
            let _ = mirror_scratch_dma_page(scratch_io, snap);
        }
        self.telemetry_seqlock.write(snap);
        Ok(reg_val)
    }

    /// Bounds-checks `offset + dst.len() <= bar2.len()` (`KernReturn::InvalidArgument` if out of range),
    /// reads bytes from BAR2 shared memory via 64-bit/8-bit MMIO accesses, updates `shm_reads` and
    /// `bytes_transferred` in `SeqLock<IvshmemTelemetry>`, and returns `Ok(bytes_read)`.
    pub fn read_shm_at(&self, offset: usize, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let mut st = self.state.lock();
        let bytes_read = st.bar2.read_bytes(offset, dst)?;
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        st.snap.shm_reads = st.snap.shm_reads.saturating_add(1);
        st.snap.bytes_transferred = st.snap.bytes_transferred.saturating_add(bytes_read as u64);
        let snap = st.snap;
        if let Some(ref scratch_io) = st.scratch_io {
            let _ = mirror_scratch_dma_page(scratch_io, snap);
        }
        self.telemetry_seqlock.write(snap);
        Ok(bytes_read)
    }

    /// Bounds-checks `offset + src.len() <= bar2.len()` (`KernReturn::InvalidArgument` if out of range),
    /// writes `src` into BAR2 shared memory via 64-bit/8-bit MMIO accesses, updates `shm_writes` and
    /// `bytes_transferred` in `SeqLock<IvshmemTelemetry>`, and returns `Ok(src.len())`.
    pub fn write_shm_at(&self, offset: usize, src: &[u8]) -> Result<usize, KernReturn> {
        let mut st = self.state.lock();
        let bytes_written = st.bar2.write_bytes(offset, src)?;
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 {
                return Err(KernReturn::Failure);
            }
        }
        st.snap.shm_writes = st.snap.shm_writes.saturating_add(1);
        st.snap.bytes_transferred = st
            .snap
            .bytes_transferred
            .saturating_add(bytes_written as u64);
        let snap = st.snap;
        if let Some(ref scratch_io) = st.scratch_io {
            let _ = mirror_scratch_dma_page(scratch_io, snap);
        }
        self.telemetry_seqlock.write(snap);
        Ok(bytes_written)
    }

    #[inline]
    pub fn telemetry_snapshot(&self) -> IvshmemTelemetry {
        self.telemetry_seqlock.read()
    }

    #[inline]
    pub fn telemetry_sequence(&self) -> u64 {
        self.telemetry_seqlock.sequence()
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} iova_base=0x{:x} ivpos={} shm_bytes={} doorbells={} reads={} writes={} bytes={} seqlock_seq={}",
            u8::from(t.online),
            t.vtd_domain_id,
            u8::from(self.vtd_iova_active),
            t.iova_base,
            t.ivposition,
            t.shm_size_bytes,
            t.doorbells_rung,
            t.shm_reads,
            t.shm_writes,
            t.bytes_transferred,
            self.telemetry_sequence(),
        )
    }
}

impl ServiceInstance for IvshmemPciController {
    fn class_name(&self) -> &'static str {
        IOREG_IVSHMEM_CLASS
    }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_IVSHMEM_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_IVSHMEM_CLASS));
        out.insert("Transport", OsValue::string(IOREG_IVSHMEM_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("IVPosition", OsValue::u64(t.ivposition as u64));
        out.insert("ShmSizeBytes", OsValue::u64(t.shm_size_bytes));
        out.insert("DoorbellsRung", OsValue::u64(t.doorbells_rung));
        out.insert("ShmReads", OsValue::u64(t.shm_reads));
        out.insert("ShmWrites", OsValue::u64(t.shm_writes));
        out.insert("BytesTransferred", OsValue::u64(t.bytes_transferred));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding QEMU `ivshmem-plain` (`1af4:1110`).
pub struct IvshmemPciDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<IvshmemPciController>>>,
}

impl IvshmemPciDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_ctrl: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<IvshmemPciController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for IvshmemPciDriver {
    fn driver_name(&self) -> &'static str {
        IOREG_IVSHMEM_DRIVER_NAME
    }

    fn bundle_id(&self) -> &'static str {
        IOREG_IVSHMEM_BUNDLE_ID
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &IVSHMEM_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = IvshmemPciController::probe_pci_device(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
