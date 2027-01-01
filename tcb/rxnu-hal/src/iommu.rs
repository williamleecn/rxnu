#![cfg_attr(
    not(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "rkext-guest")
    )),
    allow(dead_code, unused_imports, unused_variables)
)]
//! ACPI `DMAR` (`"DMAR"`) parser & Intel VT-d (`intel-iommu`, `0xFED9_0000`) Second-Level
//! DMA Remapping engine enforcing per-device `IOVA -> Phys` hardware DMA isolation.

#[path = "iommu_dmar.rs"]
mod iommu_dmar;
pub use iommu_dmar::{parse_dmar_bytes, probe_acpi_dmar, AcpiDmarInfo, DmarDrhdUnit, VtdDomain};

use crate::io::IoMem;
use crate::mm::{alloc_frame, PhysFrame};
use crate::sync::IrqRwLock;
use crate::HalError;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use iommu_dmar::PTE_ADDR_MASK;
use rxnu_boot_proto::PHYS_DIRECT_MAP_BASE;

pub const DEFAULT_VTD_REG_PHYS: u64 = 0xFED9_0000;

const VTD_VER_REG: usize = 0x000;
const VTD_CAP_REG: usize = 0x008;
const VTD_ECAP_REG: usize = 0x010;
const VTD_GCMD_REG: usize = 0x018;
const VTD_GSTS_REG: usize = 0x01C;
const VTD_RTADDR_REG: usize = 0x020;
const VTD_CCMD_REG: usize = 0x028;
const VTD_FSTS_REG: usize = 0x034;

const GCMD_TE: u32 = 1 << 31;
const GCMD_SRTP: u32 = 1 << 30;
const GSTS_TES: u32 = 1 << 31;
const GSTS_RTPS: u32 = 1 << 30;

struct BusContextTable {
    bus: u8,
    frame: PhysFrame,
}

/// Hardware Intel VT-d Remapping Controller (`DRHD` MMIO + Root/Context Tables).
pub struct IntelVtdEngine {
    mmio: Option<IoMem>,
    reg_base_phys: u64,
    version: u32,
    #[allow(dead_code)]
    cap: u64,
    ecap: u64,
    slpt_levels: usize,
    root_table: PhysFrame,
    context_table_count: AtomicUsize,
    attached_domain_count: AtomicUsize,
    ctx_tables: IrqRwLock<Vec<BusContextTable>>,
    #[allow(clippy::type_complexity)]
    attached_domains: IrqRwLock<Vec<((u8, u8, u8), Arc<IrqRwLock<Vec<PhysFrame>>>)>>,
}

impl IntelVtdEngine {
    pub fn init_from_drhd(reg_base_phys: u64) -> Result<Self, HalError> {
        let mmio = IoMem::map_mmio(reg_base_phys, 4096)?;
        let version = mmio.read_u32(VTD_VER_REG)?;
        let cap = mmio.read_u64(VTD_CAP_REG)?;
        let ecap = mmio.read_u64(VTD_ECAP_REG)?;
        let sagaw = (cap >> 8) & 0x1F;
        // Prefer 48-bit 4-level (`SAGAW bit 2`) if supported, else 39-bit 3-level (`SAGAW bit 1`)!
        let slpt_levels = if (sagaw & (1 << 2)) != 0 {
            4
        } else if (sagaw & (1 << 1)) != 0 {
            3
        } else {
            return Err(HalError::NotInitialized);
        };

        let root_table = alloc_frame()?;
        Ok(Self {
            mmio: Some(mmio),
            reg_base_phys,
            version,
            cap,
            ecap,
            slpt_levels,
            root_table,
            context_table_count: AtomicUsize::new(0),
            attached_domain_count: AtomicUsize::new(0),
            ctx_tables: IrqRwLock::new(Vec::new()),
            attached_domains: IrqRwLock::new(Vec::new()),
        })
    }

    /// Creates a 1:1 physical DMA passthrough handle when hardware VT-d DMAR is absent (e.g. macOS `-accel hvf`).
    pub fn init_passthrough() -> Result<Self, HalError> {
        let root_table = alloc_frame()?;
        Ok(Self {
            mmio: None,
            reg_base_phys: 0,
            version: 0x10,
            cap: 1 << 10,
            ecap: 0,
            slpt_levels: 4,
            root_table,
            context_table_count: AtomicUsize::new(0),
            attached_domain_count: AtomicUsize::new(0),
            ctx_tables: IrqRwLock::new(Vec::new()),
            attached_domains: IrqRwLock::new(Vec::new()),
        })
    }

    #[inline]
    pub const fn is_passthrough(&self) -> bool {
        self.reg_base_phys == 0
    }

    #[inline]
    pub fn slpt_levels(&self) -> usize {
        self.slpt_levels
    }

    #[inline]
    pub fn version_major_minor(&self) -> (u8, u8) {
        (((self.version >> 4) & 0xF) as u8, (self.version & 0xF) as u8)
    }

    #[inline]
    pub fn register_base_phys(&self) -> u64 {
        self.reg_base_phys
    }

    #[inline]
    pub fn domain_count(&self) -> usize {
        self.attached_domain_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn context_table_count(&self) -> usize {
        self.context_table_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn is_device_attached(&self, bus: u8, device: u8, function: u8) -> bool {
        if self.attached_domain_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.attached_domains
            .read()
            .iter()
            .any(|(bdf, _)| *bdf == (bus, device, function))
    }

    #[inline]
    pub fn has_context_table(&self, bus: u8) -> bool {
        if self.context_table_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.ctx_tables.read().iter().any(|c| c.bus == bus)
    }

    /// Returns owned SLPT frame count for `(bus, device, function)` (0-lock when empty, shared `.read()` when populated).
    #[inline]
    pub fn lookup_domain(&self, bus: u8, device: u8, function: u8) -> Option<usize> {
        if self.attached_domain_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let attached = self.attached_domains.read();
        let (_, frames) = attached.iter().find(|(bdf, _)| *bdf == (bus, device, function))?;
        let count = frames.read().len();
        Some(count)
    }

    /// Snapshots attached PCIe `(bus, device, function)` tuples (0-lock when empty, shared `.read()` when populated).
    pub fn attached_devices(&self) -> Vec<(u8, u8, u8)> {
        if self.attached_domain_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.attached_domains
            .read()
            .iter()
            .map(|(bdf, _)| *bdf)
            .collect()
    }

    pub fn create_domain(&self, domain_id: u16) -> Result<VtdDomain, HalError> {
        VtdDomain::new(domain_id, self.slpt_levels)
    }

    /// Attaches PCIe `(bus, device, function)` to `domain` in the VT-d Root & Context Tables!
    pub fn attach_pci_device(
        &self,
        bus: u8,
        device: u8,
        function: u8,
        domain: &VtdDomain,
    ) -> Result<(), HalError> {
        if self.is_passthrough() {
            return Ok(());
        }
        if device >= 32 || function >= 8 {
            return Err(HalError::InvalidArgument);
        }
        let mut ctx_list = self.ctx_tables.write();
        let ctx_pa = if let Some(existing) = ctx_list.iter().find(|c| c.bus == bus) {
            existing.frame.phys_addr()
        } else {
            let cf = alloc_frame()?;
            let cpa = cf.phys_addr();
            ctx_list.push(BusContextTable { bus, frame: cf });
            self.context_table_count
                .store(ctx_list.len(), Ordering::Release);

            let root_entry_va =
                PHYS_DIRECT_MAP_BASE + self.root_table.phys_addr() + (bus as u64) * 16;
            unsafe {
                core::ptr::write_volatile(root_entry_va as *mut u64, (cpa & PTE_ADDR_MASK) | 1);
                core::ptr::write_volatile((root_entry_va + 8) as *mut u64, 0);
            }
            cpa
        };

        let devfn = ((device as usize) << 3) | (function as usize);
        let ctx_entry_va = PHYS_DIRECT_MAP_BASE + ctx_pa + (devfn as u64) * 16;
        let ctx_lo = (domain.slpt_root_phys() & PTE_ADDR_MASK) | 0x1; // Present=1, TT=00b (SLPT)
        let ctx_hi = ((domain.domain_id() as u64) << 8) | (domain.agaw_code() as u64);
        unsafe {
            core::ptr::write_volatile((ctx_entry_va + 8) as *mut u64, ctx_hi);
            core::ptr::write_volatile(ctx_entry_va as *mut u64, ctx_lo);
        }
        drop(ctx_list);
        {
            let mut attached = self.attached_domains.write();
            if let Some(slot) = attached.iter_mut().find(|(bdf, _)| *bdf == (bus, device, function)) {
                slot.1 = Arc::clone(&domain.owned_frames);
            } else {
                attached.push(((bus, device, function), Arc::clone(&domain.owned_frames)));
                self.attached_domain_count
                    .store(attached.len(), Ordering::Release);
            }
        }
        if self.is_translation_enabled().unwrap_or(false) {
            self.flush_caches()?;
        }
        Ok(())
    }

    pub fn flush_caches(&self) -> Result<(), HalError> {
        let Some(ref mmio) = self.mmio else {
            return Ok(());
        };
        mmio.write_u64(VTD_CCMD_REG, (1u64 << 63) | (1u64 << 61))?;
        for _ in 0..100_000 {
            if (mmio.read_u64(VTD_CCMD_REG)? & (1u64 << 63)) == 0 {
                break;
            }
        }
        let iro_off = (((self.ecap >> 8) & 0x3FF) as usize) * 16 + 8;
        if iro_off + 8 <= 4096 {
            mmio.write_u64(iro_off, (1u64 << 63) | (1u64 << 60))?;
            for _ in 0..100_000 {
                if (mmio.read_u64(iro_off)? & (1u64 << 63)) == 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Programs `RTADDR_REG`, flushes Context Cache & IOTLB, enables `GCMD.TE`, and waits for `GSTS.TES`!
    pub fn enable_translation(&self) -> Result<(), HalError> {
        let Some(ref mmio) = self.mmio else {
            return Ok(());
        };
        mmio.write_u64(VTD_RTADDR_REG, self.root_table.phys_addr())?;
        let cur_gsts = mmio.read_u32(VTD_GSTS_REG)? & 0x96FF_FFFF;
        mmio.write_u32(VTD_GCMD_REG, cur_gsts | GCMD_SRTP)?;
        for _ in 0..100_000 {
            if (mmio.read_u32(VTD_GSTS_REG)? & GSTS_RTPS) != 0 {
                break;
            }
        }
        if (mmio.read_u32(VTD_GSTS_REG)? & GSTS_RTPS) == 0 {
            return Err(HalError::NotInitialized);
        }

        // Global Context-Cache Invalidation (`ICC = bit 63`, `CIRG = 01b` at bits 61..62)
        mmio.write_u64(VTD_CCMD_REG, (1u64 << 63) | (1u64 << 61))?;
        for _ in 0..100_000 {
            if (mmio.read_u64(VTD_CCMD_REG)? & (1u64 << 63)) == 0 {
                break;
            }
        }

        // Global IOTLB Invalidation (`IRO` offset in `ECAP` bits 8..17 * 16 + 8)
        let iro_off = (((self.ecap >> 8) & 0x3FF) as usize) * 16 + 8;
        if iro_off + 8 <= 4096 {
            mmio.write_u64(iro_off, (1u64 << 63) | (1u64 << 60))?;
            for _ in 0..100_000 {
                if (mmio.read_u64(iro_off)? & (1u64 << 63)) == 0 {
                    break;
                }
            }
        }

        let gsts2 = mmio.read_u32(VTD_GSTS_REG)? & 0x96FF_FFFF;
        mmio.write_u32(VTD_GCMD_REG, gsts2 | GCMD_TE)?;
        for _ in 0..100_000 {
            if (mmio.read_u32(VTD_GSTS_REG)? & GSTS_TES) != 0 {
                return Ok(());
            }
        }
        Err(HalError::NotInitialized)
    }

    pub fn is_translation_enabled(&self) -> Result<bool, HalError> {
        let Some(ref mmio) = self.mmio else {
            return Ok(false);
        };
        Ok((mmio.read_u32(VTD_GSTS_REG)? & GSTS_TES) != 0)
    }

    pub fn fault_status(&self) -> Result<u32, HalError> {
        let Some(ref mmio) = self.mmio else {
            return Ok(0);
        };
        mmio.read_u32(VTD_FSTS_REG)
    }
}
