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

use crate::io::IoMem;
use crate::mm::{alloc_frame, direct_map_limit, PhysFrame};
use crate::sync::IrqSpinLock;
use crate::HalError;
use alloc::sync::Arc;
use alloc::vec::Vec;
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

const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmarDrhdUnit {
    pub flags: u8,
    pub segment: u16,
    pub register_base_phys: u64,
}

#[derive(Debug, Clone)]
pub struct AcpiDmarInfo {
    pub host_addr_width: u8,
    pub flags: u8,
    pub drhd_units: Vec<DmarDrhdUnit>,
}

/// Parses raw ACPI `"DMAR"` table bytes in 100% safe bounds-checked code (unit-tested on host).
pub fn parse_dmar_bytes(table: &[u8]) -> Option<AcpiDmarInfo> {
    if table.len() < 48 || &table[0..4] != b"DMAR" {
        return None;
    }
    let total_len = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    let len = total_len.min(table.len());
    if len < 48 {
        return None;
    }
    let host_addr_width = table[36];
    let flags = table[37];
    let mut drhd_units = Vec::new();

    let mut off = 48usize;
    while off + 4 <= len {
        let rem_type = u16::from_le_bytes([table[off], table[off + 1]]);
        let rem_len = u16::from_le_bytes([table[off + 2], table[off + 3]]) as usize;
        if rem_len < 4 || off + rem_len > len {
            break;
        }
        if rem_type == 0 && rem_len >= 16 {
            let d_flags = table[off + 4];
            let segment = u16::from_le_bytes([table[off + 6], table[off + 7]]);
            let reg_base = u64::from_le_bytes([
                table[off + 8],
                table[off + 9],
                table[off + 10],
                table[off + 11],
                table[off + 12],
                table[off + 13],
                table[off + 14],
                table[off + 15],
            ]);
            drhd_units.push(DmarDrhdUnit {
                flags: d_flags,
                segment,
                register_base_phys: reg_base,
            });
        }
        off += rem_len;
    }

    Some(AcpiDmarInfo {
        host_addr_width,
        flags,
        drhd_units,
    })
}

/// Walks ACPI RSDP -> XSDT/RSDT to locate and parse `"DMAR"`.
pub fn probe_acpi_dmar(rsdp_phys: u64) -> Option<AcpiDmarInfo> {
    if rsdp_phys == 0 || rsdp_phys + 36 > direct_map_limit() {
        return None;
    }
    let rsdp =
        unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdp_phys) as *const u8, 36) };
    if &rsdp[0..8] != b"RSD PTR " {
        return None;
    }
    let rev = rsdp[15];
    let rsdt_pa = u32::from_le_bytes([rsdp[16], rsdp[17], rsdp[18], rsdp[19]]) as u64;
    let xsdt_pa = u64::from_le_bytes([
        rsdp[24], rsdp[25], rsdp[26], rsdp[27], rsdp[28], rsdp[29], rsdp[30], rsdp[31],
    ]);

    let inspect = |pa: u64| -> Option<AcpiDmarInfo> {
        if pa == 0 || pa + 48 > direct_map_limit() {
            return None;
        }
        let hdr = unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, 8) };
        if &hdr[0..4] != b"DMAR" {
            return None;
        }
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len < 48 || pa + (len as u64) > direct_map_limit() {
            return None;
        }
        let full =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + pa) as *const u8, len) };
        parse_dmar_bytes(full)
    };

    if rev >= 2 && xsdt_pa != 0 && xsdt_pa + 36 <= direct_map_limit() {
        let hdr =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, 8) };
        if &hdr[0..4] == b"XSDT" {
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len >= 36 && xsdt_pa + (len as u64) <= direct_map_limit() {
                let bytes = unsafe {
                    core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + xsdt_pa) as *const u8, len)
                };
                for chunk in bytes[36..].chunks_exact(8) {
                    let pa = u64::from_le_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]);
                    if let Some(d) = inspect(pa) {
                        return Some(d);
                    }
                }
            }
        }
    }

    if rsdt_pa != 0 && rsdt_pa + 36 <= direct_map_limit() {
        let hdr =
            unsafe { core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, 8) };
        if &hdr[0..4] == b"RSDT" {
            let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if len >= 36 && rsdt_pa + (len as u64) <= direct_map_limit() {
                let bytes = unsafe {
                    core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + rsdt_pa) as *const u8, len)
                };
                for chunk in bytes[36..].chunks_exact(4) {
                    let pa = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) as u64;
                    if let Some(d) = inspect(pa) {
                        return Some(d);
                    }
                }
            }
        }
    }
    None
}

/// Isolated Intel VT-d Second-Level DMA translation domain (`DID >= 1`) owning its SLPT hierarchy.
pub struct VtdDomain {
    domain_id: u16,
    levels: usize, // 3 (39-bit, AW=1) or 4 (48-bit, AW=2)
    root_slpt_pa: u64,
    owned_frames: Arc<IrqSpinLock<Vec<PhysFrame>>>,
}

impl VtdDomain {
    pub fn new(domain_id: u16, levels: usize) -> Result<Self, HalError> {
        if domain_id == 0 || (levels != 3 && levels != 4) {
            return Err(HalError::InvalidArgument);
        }
        let root_frame = alloc_frame()?;
        let root_pa = root_frame.phys_addr();
        let mut owned = Vec::new();
        owned.push(root_frame);
        Ok(Self {
            domain_id,
            levels,
            root_slpt_pa: root_pa,
            owned_frames: Arc::new(IrqSpinLock::new(owned)),
        })
    }

    #[inline]
    pub fn domain_id(&self) -> u16 {
        self.domain_id
    }

    #[inline]
    pub fn agaw_code(&self) -> u8 {
        if self.levels == 4 {
            2 // 48-bit 4-level
        } else {
            1 // 39-bit 3-level
        }
    }

    #[inline]
    pub fn slpt_root_phys(&self) -> u64 {
        self.root_slpt_pa
    }

    /// Maps a 4KiB `iova` -> `phys_addr` inside this domain's VT-d Second-Level Page Table!
    pub fn map_iova_4k(
        &self,
        iova: u64,
        phys_addr: u64,
        readable: bool,
        writable: bool,
    ) -> Result<(), HalError> {
        if (iova & 0xFFF) != 0 || (phys_addr & 0xFFF) != 0 || (!readable && !writable) {
            return Err(HalError::InvalidArgument);
        }
        let mut owned = self.owned_frames.lock();
        let mut table_pa = self.root_slpt_pa;

        let top_level = self.levels; // 4 or 3
        for lvl in (2..=top_level).rev() {
            let shift = 12 + (lvl - 1) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *mut u64;
            let entry = unsafe { core::ptr::read_volatile(entry_ptr) };
            if (entry & 0x3) != 0 {
                table_pa = entry & PTE_ADDR_MASK;
            } else {
                let next_f = alloc_frame()?;
                let next_pa = next_f.phys_addr();
                owned.push(next_f);
                unsafe {
                    core::ptr::write_volatile(entry_ptr, (next_pa & PTE_ADDR_MASK) | 0x3);
                }
                table_pa = next_pa;
            }
        }

        let pt_idx = ((iova >> 12) & 0x1FF) as usize;
        let pte_ptr = (PHYS_DIRECT_MAP_BASE + table_pa + (pt_idx as u64) * 8) as *mut u64;
        let perm_bits = (if readable { 1u64 } else { 0 }) | (if writable { 2u64 } else { 0 });
        unsafe {
            core::ptr::write_volatile(pte_ptr, (phys_addr & PTE_ADDR_MASK) | perm_bits);
        }
        Ok(())
    }

    /// Translates `iova` by walking this domain's Second-Level Page Table in software for audit.
    pub fn translate_iova(&self, iova: u64) -> Option<u64> {
        let mut table_pa = self.root_slpt_pa;
        for lvl in (1..=self.levels).rev() {
            let shift = 12 + (lvl - 1) * 9;
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry = unsafe {
                core::ptr::read_volatile(
                    (PHYS_DIRECT_MAP_BASE + table_pa + (idx as u64) * 8) as *const u64,
                )
            };
            if (entry & 0x3) == 0 {
                return None;
            }
            table_pa = entry & PTE_ADDR_MASK;
        }
        Some(table_pa | (iova & 0xFFF))
    }
}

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
    ctx_tables: IrqSpinLock<Vec<BusContextTable>>,
    #[allow(clippy::type_complexity)]
    attached_domains: IrqSpinLock<Vec<((u8, u8, u8), Arc<IrqSpinLock<Vec<PhysFrame>>>)>>,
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
            ctx_tables: IrqSpinLock::new(Vec::new()),
            attached_domains: IrqSpinLock::new(Vec::new()),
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
            ctx_tables: IrqSpinLock::new(Vec::new()),
            attached_domains: IrqSpinLock::new(Vec::new()),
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
        let mut ctx_list = self.ctx_tables.lock();
        let ctx_pa = if let Some(existing) = ctx_list.iter().find(|c| c.bus == bus) {
            existing.frame.phys_addr()
        } else {
            let cf = alloc_frame()?;
            let cpa = cf.phys_addr();
            ctx_list.push(BusContextTable { bus, frame: cf });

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
            let mut attached = self.attached_domains.lock();
            if let Some(slot) = attached.iter_mut().find(|(bdf, _)| *bdf == (bus, device, function)) {
                slot.1 = Arc::clone(&domain.owned_frames);
            } else {
                attached.push(((bus, device, function), Arc::clone(&domain.owned_frames)));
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
