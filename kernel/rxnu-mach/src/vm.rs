//! Per-Task Virtual Memory Space (`TaskVmSpace`) supporting:
//! 1. Independent per-process 4-level `CR3` hardware page tables (`UserPmap`) OR shared kernel `Pmap`.
//! 2. Fixed-address `Mach-O` segment (`LC_SEGMENT_64`), `execve` stack, `mmap`, and `dyld` Shared Region mappings.
//! 3. Zero-copy Out-of-Line (`OOL`) Mach VM buffers (`> 4096B` payloads) and `IOConnectMapMemory64` shared grants.

use crate::KernReturn;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::arch::USER_CANONICAL_LIMIT;
use rxnu_hal::mm::{
    alloc_frame, dealloc_frame, PagePerms, PhysFrame, UserPmap, KERNEL_PMAP, PAGE_SIZE,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::HalError;

/// User-space dynamic VM allocation base (`8 GiB`, cleanly above 4GiB `__PAGEZERO` and executable segment).
pub const USER_TASK_VM_ALLOC_BASE: u64 = 0x0000_0002_0000_0000;

/// Mach / POSIX VM protection flags (`VM_PROT_READ = 1`, `VM_PROT_WRITE = 2`, `VM_PROT_EXECUTE = 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmProt {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl VmProt {
    pub const RO: Self = Self {
        readable: true,
        writable: false,
        executable: false,
    };
    pub const RW: Self = Self {
        readable: true,
        writable: true,
        executable: false,
    };
    pub const RX: Self = Self {
        readable: true,
        writable: false,
        executable: true,
    };

    pub const fn from_mach_prot(prot: i32) -> Result<Self, KernReturn> {
        let readable = (prot & 0x01) != 0;
        let writable = (prot & 0x02) != 0;
        let executable = (prot & 0x04) != 0;
        if writable && executable {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(Self {
            readable,
            writable,
            executable,
        })
    }

    pub const fn to_page_perms(self) -> Result<PagePerms, KernReturn> {
        if self.writable && self.executable {
            return Err(KernReturn::ProtectionFailure);
        }
        Ok(PagePerms {
            writable: self.writable,
            executable: self.executable,
            user: true,
            uncacheable: false,
        })
    }
}

#[derive(Clone)]
pub enum VmPmapMode {
    HostSimulated,
    SharedKernelPmap,
    IsolatedCr3(Arc<UserPmap>),
}

impl VmPmapMode {
    #[inline]
    pub const fn is_hardware_backed(&self) -> bool {
        !matches!(self, Self::HostSimulated)
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        match self {
            Self::HostSimulated => 0,
            Self::SharedKernelPmap => KERNEL_PMAP.pml4_phys(),
            Self::IsolatedCr3(up) => up.cr3_phys(),
        }
    }

    fn map_4k(&self, vaddr: u64, phys_addr: u64, perms: PagePerms) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Ok(()),
            Self::SharedKernelPmap => KERNEL_PMAP.map_4k(vaddr, phys_addr, perms),
            Self::IsolatedCr3(up) => up.map_4k(vaddr, phys_addr, perms),
        }
    }

    fn unmap_4k(&self, vaddr: u64) -> Result<u64, HalError> {
        match self {
            Self::HostSimulated => Ok(0),
            Self::SharedKernelPmap => KERNEL_PMAP.unmap_4k(vaddr),
            Self::IsolatedCr3(up) => up.unmap_4k(vaddr),
        }
    }

    pub fn translate(&self, vaddr: u64) -> Option<u64> {
        match self {
            Self::HostSimulated => None,
            Self::SharedKernelPmap => KERNEL_PMAP.translate(vaddr),
            Self::IsolatedCr3(up) => up.translate(vaddr),
        }
    }

    fn copy_from_mapped_vaddr(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_from_mapped_vaddr(vaddr, dst),
            Self::IsolatedCr3(up) => up.copy_from_mapped_vaddr(vaddr, dst),
        }
    }

    fn copy_to_mapped_vaddr(&self, vaddr: u64, src: &[u8]) -> Result<(), HalError> {
        match self {
            Self::HostSimulated => Err(HalError::NotInitialized),
            Self::SharedKernelPmap => KERNEL_PMAP.copy_to_mapped_vaddr(vaddr, src),
            Self::IsolatedCr3(up) => up.copy_to_mapped_vaddr(vaddr, src),
        }
    }
}

/// Reference-counted physical frame shared read-only across Copy-on-Write (`CoW`) VM regions.
pub struct SharedCowFrame {
    frame: Option<PhysFrame>,
}

impl SharedCowFrame {
    pub fn alloc_with_data(init_bytes: &[u8]) -> Result<Arc<Self>, KernReturn> {
        if init_bytes.len() > PAGE_SIZE {
            return Err(KernReturn::InvalidArgument);
        }
        let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
        let pa = frame.phys_addr();
        // Copy via direct-mapped KERNEL_PMAP (`PHYS_DIRECT_MAP_BASE` covers all `alloc_frame` RAM!)
        let mut page = [0u8; PAGE_SIZE];
        page[..init_bytes.len()].copy_from_slice(init_bytes);
        KERNEL_PMAP
            .copy_to_mapped_vaddr(rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + pa, &page)
            .map_err(|_| KernReturn::Failure)?;
        Ok(Arc::new(Self { frame: Some(frame) }))
    }

    #[inline]
    pub fn phys_addr(&self) -> u64 {
        self.frame.as_ref().map(|f| f.phys_addr()).unwrap_or(0)
    }
}

impl Drop for SharedCowFrame {
    fn drop(&mut self) {
        if let Some(f) = self.frame.take() {
            dealloc_frame(f);
        }
    }
}

enum VmBacking {
    CowBuffer(Arc<Vec<u8>>),
    MutableBuffer(Vec<u8>),
    SharedDriverPhys {
        phys_addrs: Vec<u64>,
        writable: bool,
        mapped_in_pmap: bool,
    },
    DemandZero,
    HardwareCow {
        template_pages: Vec<Arc<SharedCowFrame>>,
        split_pages: BTreeMap<usize, bool>,
    },
}

struct VmRegion {
    start_vaddr: u64,
    size_bytes: usize,
    perms: PagePerms,
    backing: VmBacking,
    owned_ool_frames: Vec<PhysFrame>,
}

/// Manages a user task's Mach VM allocations, `Mach-O` segments, `dyld` shared cache, OOL slices, and shared driver pages.
pub struct TaskVmSpace {
    next_vaddr: u64,
    pmap_mode: VmPmapMode,
    regions: BTreeMap<u64, VmRegion>,
    pub demand_faults_resolved: u64,
    pub cow_faults_resolved: u64,
}

impl TaskVmSpace {
    pub fn new(use_hardware_pmap: bool) -> Self {
        Self::with_slot(use_hardware_pmap, 0)
    }

    pub fn with_slot(use_hardware_pmap: bool, slot: u64) -> Self {
        Self {
            next_vaddr: USER_TASK_VM_ALLOC_BASE + slot * 0x0100_0000,
            pmap_mode: if use_hardware_pmap {
                VmPmapMode::SharedKernelPmap
            } else {
                VmPmapMode::HostSimulated
            },
            regions: BTreeMap::new(),
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
        }
    }

    /// Creates a `TaskVmSpace` backed by its own dedicated hardware `CR3` 4-level page table (`UserPmap`)!
    pub fn new_isolated_cr3() -> Result<Self, KernReturn> {
        let up = UserPmap::new().map_err(|_| KernReturn::ResourceShortage)?;
        Ok(Self {
            next_vaddr: USER_TASK_VM_ALLOC_BASE,
            pmap_mode: VmPmapMode::IsolatedCr3(Arc::new(up)),
            regions: BTreeMap::new(),
            demand_faults_resolved: 0,
            cow_faults_resolved: 0,
        })
    }

    pub fn set_use_hardware_pmap(&mut self, enabled: bool) {
        if enabled {
            if matches!(self.pmap_mode, VmPmapMode::HostSimulated) {
                self.pmap_mode = VmPmapMode::SharedKernelPmap;
            }
        } else {
            self.pmap_mode = VmPmapMode::HostSimulated;
        }
    }

    #[inline]
    pub const fn uses_hardware_pmap(&self) -> bool {
        self.pmap_mode.is_hardware_backed()
    }

    #[inline]
    pub const fn is_isolated_cr3(&self) -> bool {
        matches!(self.pmap_mode, VmPmapMode::IsolatedCr3(_))
    }

    #[inline]
    pub fn cr3_phys(&self) -> u64 {
        self.pmap_mode.cr3_phys()
    }

    #[inline]
    pub fn translate_vaddr(&self, vaddr: u64) -> Option<u64> {
        self.pmap_mode.translate(vaddr)
    }

    /// Exports `(vaddr, phys_addr, perms)` of all hardware-mapped pages in this `TaskVmSpace`
    /// (used to mirror slid `dyld_shared_cache` pages into isolated `CR3` processes without copying!).
    pub fn export_physical_mappings(&self) -> Vec<(u64, u64, PagePerms)> {
        let mut out = Vec::new();
        if !self.uses_hardware_pmap() {
            return out;
        }
        for reg in self.regions.values() {
            let pages = (reg.size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
            for i in 0..pages {
                let va = reg.start_vaddr + (i as u64) * (PAGE_SIZE as u64);
                if let Some(pa) = self.pmap_mode.translate(va) {
                    out.push((va, pa & !0xFFFu64, reg.perms));
                }
            }
        }
        out
    }

    /// Mirrors shared physical pages (such as `dyld_shared_cache` at `0x7FF8_0020_0000`) into this `TaskVmSpace`!
    pub fn mirror_shared_phys_mappings(
        &mut self,
        pages: &[(u64, u64, PagePerms)],
    ) -> Result<(), KernReturn> {
        if !self.is_isolated_cr3() {
            return Ok(());
        }
        for &(va, pa, perms) in pages {
            if self.regions.contains_key(&va) {
                continue;
            }
            self.pmap_mode
                .map_4k(va, pa, perms)
                .map_err(|_| KernReturn::ResourceShortage)?;
            self.regions.insert(
                va,
                VmRegion {
                    start_vaddr: va,
                    size_bytes: PAGE_SIZE,
                    perms,
                    backing: VmBacking::SharedDriverPhys {
                        phys_addrs: vec![pa],
                        writable: perms.writable,
                        mapped_in_pmap: true,
                    },
                    owned_ool_frames: Vec::new(),
                },
            );
        }
        Ok(())
    }

    fn reserve_va_range(&mut self, size_bytes: usize) -> u64 {
        let pages = ((size_bytes.max(1)) + PAGE_SIZE - 1) / PAGE_SIZE;
        let vaddr = self.next_vaddr;
        self.next_vaddr += ((pages + 1) as u64) * (PAGE_SIZE as u64);
        vaddr
    }

    fn check_no_overlap(&self, vaddr: u64, aligned_size: usize) -> Result<(), KernReturn> {
        let end = vaddr
            .checked_add(aligned_size as u64)
            .ok_or(KernReturn::InvalidAddress)?;
        if end > USER_CANONICAL_LIMIT {
            return Err(KernReturn::InvalidAddress);
        }
        if let Some((_, prev)) = self.regions.range(..end).next_back() {
            let prev_end = prev.start_vaddr + (prev.size_bytes as u64);
            if prev_end > vaddr {
                return Err(KernReturn::NoSpace);
            }
        }
        Ok(())
    }

    pub fn map_fixed_range(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 || init_data.len() > size_bytes {
            return Err(KernReturn::InvalidArgument);
        }
        let perms = prot.to_page_perms()?;
        let pages = (size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        let aligned_size = pages * PAGE_SIZE;
        self.check_no_overlap(vaddr, aligned_size)?;

        let mut buf = vec![0u8; aligned_size];
        buf[..init_data.len()].copy_from_slice(init_data);

        let mut owned_ool_frames = Vec::new();
        if self.uses_hardware_pmap() {
            for i in 0..pages {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, frame.phys_addr(), perms)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                let start = i * PAGE_SIZE;
                self.pmap_mode
                    .copy_to_mapped_vaddr(va, &buf[start..start + PAGE_SIZE])
                    .map_err(|_| KernReturn::Failure)?;
                owned_ool_frames.push(frame);
            }
        }

        let backing = if prot.writable {
            VmBacking::MutableBuffer(buf)
        } else {
            VmBacking::CowBuffer(Arc::new(buf))
        };

        self.regions.insert(
            vaddr,
            VmRegion {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                perms,
                backing,
                owned_ool_frames,
            },
        );
        Ok(aligned_size)
    }

    pub fn map_anonymous_or_file(
        &mut self,
        hint_vaddr: u64,
        size_bytes: usize,
        init_data: &[u8],
        prot: VmProt,
    ) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let target_va = if hint_vaddr == 0 {
            self.reserve_va_range(size_bytes)
        } else {
            hint_vaddr
        };
        self.map_fixed_range(target_va, size_bytes, init_data, prot)?;
        Ok(target_va)
    }

    pub fn map_ool_readonly(&mut self, data: Arc<Vec<u8>>) -> Result<u64, KernReturn> {
        if data.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size = data.len();
        let vaddr = self.reserve_va_range(size);
        let mut owned_ool_frames = Vec::new();

        if self.uses_hardware_pmap() {
            let pages = (size + PAGE_SIZE - 1) / PAGE_SIZE;
            for i in 0..pages {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, frame.phys_addr(), PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                let chunk_start = i * PAGE_SIZE;
                let chunk_end = (chunk_start + PAGE_SIZE).min(size);
                self.pmap_mode
                    .copy_to_mapped_vaddr(va, &data[chunk_start..chunk_end])
                    .map_err(|_| KernReturn::Failure)?;
                owned_ool_frames.push(frame);
            }
        }

        self.regions.insert(
            vaddr,
            VmRegion {
                start_vaddr: vaddr,
                size_bytes: size,
                perms: PagePerms::USER_RO,
                backing: VmBacking::CowBuffer(data),
                owned_ool_frames,
            },
        );
        Ok(vaddr)
    }

    pub fn alloc_user_rw_buffer(&mut self, size_bytes: usize) -> Result<u64, KernReturn> {
        if size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let vaddr = self.reserve_va_range(size_bytes);
        let mut owned_ool_frames = Vec::new();

        if self.uses_hardware_pmap() {
            let pages = (size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
            for i in 0..pages {
                let frame = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, frame.phys_addr(), PagePerms::USER_RW)
                    .map_err(|_| KernReturn::ResourceShortage)?;
                owned_ool_frames.push(frame);
            }
        }

        self.regions.insert(
            vaddr,
            VmRegion {
                start_vaddr: vaddr,
                size_bytes,
                perms: PagePerms::USER_RW,
                backing: VmBacking::MutableBuffer(vec![0u8; size_bytes]),
                owned_ool_frames,
            },
        );
        Ok(vaddr)
    }

    pub fn acquire_ool_input(
        &self,
        vaddr: u64,
        size_bytes: usize,
    ) -> Result<Arc<Vec<u8>>, KernReturn> {
        let Some((_, reg)) = self.regions.range(..=vaddr).next_back() else {
            return Err(KernReturn::InvalidAddress);
        };
        let offset = (vaddr - reg.start_vaddr) as usize;
        if offset.saturating_add(size_bytes) > reg.size_bytes {
            return Err(KernReturn::InvalidArgument);
        }
        match &reg.backing {
            VmBacking::CowBuffer(arc_buf) if offset == 0 && size_bytes == arc_buf.len() => {
                Ok(Arc::clone(arc_buf))
            }
            VmBacking::CowBuffer(arc_buf) => {
                Ok(Arc::new(arc_buf[offset..offset + size_bytes].to_vec()))
            }
            VmBacking::MutableBuffer(buf) => {
                if self.uses_hardware_pmap() {
                    let mut tmp = vec![0u8; size_bytes];
                    self.pmap_mode
                        .copy_from_mapped_vaddr(vaddr, &mut tmp)
                        .map_err(|_| KernReturn::InvalidAddress)?;
                    Ok(Arc::new(tmp))
                } else {
                    Ok(Arc::new(buf[offset..offset + size_bytes].to_vec()))
                }
            }
            VmBacking::SharedDriverPhys { .. } => {
                if self.uses_hardware_pmap() {
                    let mut tmp = vec![0u8; size_bytes];
                    self.pmap_mode
                        .copy_from_mapped_vaddr(vaddr, &mut tmp)
                        .map_err(|_| KernReturn::InvalidAddress)?;
                    Ok(Arc::new(tmp))
                } else {
                    Err(KernReturn::InvalidAddress)
                }
            }
            VmBacking::DemandZero | VmBacking::HardwareCow { .. } => {
                if self.uses_hardware_pmap() {
                    let mut tmp = vec![0u8; size_bytes];
                    self.pmap_mode
                        .copy_from_mapped_vaddr(vaddr, &mut tmp)
                        .map_err(|_| KernReturn::InvalidAddress)?;
                    Ok(Arc::new(tmp))
                } else {
                    Err(KernReturn::InvalidAddress)
                }
            }
        }
    }

    pub fn write_user_bytes(&mut self, vaddr: u64, data: &[u8]) -> Result<(), KernReturn> {
        let pmap_mode = self.pmap_mode.clone();
        let is_hw = pmap_mode.is_hardware_backed();
        let Some((_, reg)) = self.regions.range_mut(..=vaddr).next_back() else {
            return Err(KernReturn::InvalidAddress);
        };
        let offset = (vaddr - reg.start_vaddr) as usize;
        if offset.saturating_add(data.len()) > reg.size_bytes {
            return Err(KernReturn::NoSpace);
        }
        match &mut reg.backing {
            VmBacking::MutableBuffer(buf) => {
                buf[offset..offset + data.len()].copy_from_slice(data);
                if is_hw {
                    pmap_mode
                        .copy_to_mapped_vaddr(vaddr, data)
                        .map_err(|_| KernReturn::ProtectionFailure)?;
                }
                Ok(())
            }
            VmBacking::SharedDriverPhys { writable: true, .. } if is_hw => {
                pmap_mode
                    .copy_to_mapped_vaddr(vaddr, data)
                    .map_err(|_| KernReturn::ProtectionFailure)?;
                Ok(())
            }
            VmBacking::HardwareCow { split_pages, .. } if is_hw && reg.perms.writable => {
                if !data.is_empty() {
                    let first_page = offset / PAGE_SIZE;
                    let last_page = (offset + data.len() - 1) / PAGE_SIZE;
                    for pidx in first_page..=last_page {
                        if !split_pages.contains_key(&pidx) {
                            let p_va = reg.start_vaddr + (pidx as u64) * (PAGE_SIZE as u64);
                            let mut orig = [0u8; PAGE_SIZE];
                            pmap_mode
                                .copy_from_mapped_vaddr(p_va, &mut orig)
                                .map_err(|_| KernReturn::ProtectionFailure)?;
                            let priv_f = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                            if pmap_mode
                                .map_4k(p_va, priv_f.phys_addr(), PagePerms::USER_RW)
                                .is_err()
                            {
                                dealloc_frame(priv_f);
                                return Err(KernReturn::ResourceShortage);
                            }
                            pmap_mode
                                .copy_to_mapped_vaddr(p_va, &orig)
                                .map_err(|_| KernReturn::ProtectionFailure)?;
                            reg.owned_ool_frames.push(priv_f);
                            split_pages.insert(pidx, true);
                            self.cow_faults_resolved += 1;
                        }
                    }
                    pmap_mode
                        .copy_to_mapped_vaddr(vaddr, data)
                        .map_err(|_| KernReturn::ProtectionFailure)?;
                }
                Ok(())
            }
            _ => Err(KernReturn::ProtectionFailure),
        }
    }

    pub fn read_user_bytes(&self, vaddr: u64, len: usize) -> Result<Vec<u8>, KernReturn> {
        let Some((_, reg)) = self.regions.range(..=vaddr).next_back() else {
            return Err(KernReturn::InvalidAddress);
        };
        let offset = (vaddr - reg.start_vaddr) as usize;
        if offset.saturating_add(len) > reg.size_bytes {
            return Err(KernReturn::InvalidAddress);
        }
        if self.uses_hardware_pmap() {
            let mut out = vec![0u8; len];
            self.pmap_mode
                .copy_from_mapped_vaddr(vaddr, &mut out)
                .map_err(|_| KernReturn::InvalidAddress)?;
            return Ok(out);
        }
        match &reg.backing {
            VmBacking::CowBuffer(b) => Ok(b[offset..offset + len].to_vec()),
            VmBacking::MutableBuffer(b) => Ok(b[offset..offset + len].to_vec()),
            VmBacking::SharedDriverPhys { .. } | VmBacking::DemandZero | VmBacking::HardwareCow { .. } => Err(KernReturn::NotSupported),
        }
    }

    pub fn read_user_cstring(&self, vaddr: u64, max_len: usize) -> Result<String, KernReturn> {
        let Some((_, reg)) = self.regions.range(..=vaddr).next_back() else {
            return Err(KernReturn::InvalidAddress);
        };
        if vaddr < reg.start_vaddr {
            return Err(KernReturn::InvalidAddress);
        }
        let offset = (vaddr - reg.start_vaddr) as usize;
        if offset >= reg.size_bytes {
            return Err(KernReturn::InvalidAddress);
        }
        let avail = (reg.size_bytes - offset).min(max_len);
        let raw = self.read_user_bytes(vaddr, avail)?;
        let nul_pos = raw
            .iter()
            .position(|&b| b == 0)
            .ok_or(KernReturn::InvalidArgument)?;
        let s = core::str::from_utf8(&raw[..nul_pos]).map_err(|_| KernReturn::InvalidArgument)?;
        Ok(String::from(s))
    }

    pub fn map_driver_shared_pages(
        &mut self,
        phys_addrs: Vec<u64>,
        writable: bool,
    ) -> Result<(u64, usize), KernReturn> {
        if phys_addrs.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let size_bytes = phys_addrs.len() * PAGE_SIZE;
        let vaddr = self.reserve_va_range(size_bytes);
        let perms = if writable {
            PagePerms::USER_RW
        } else {
            PagePerms::USER_RO
        };

        if self.uses_hardware_pmap() {
            for (i, &pa) in phys_addrs.iter().enumerate() {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, pa, perms)
                    .map_err(|_| KernReturn::ProtectionFailure)?;
            }
        }

        self.regions.insert(
            vaddr,
            VmRegion {
                start_vaddr: vaddr,
                size_bytes,
                perms,
                backing: VmBacking::SharedDriverPhys {
                    phys_addrs,
                    writable,
                    mapped_in_pmap: self.uses_hardware_pmap(),
                },
                owned_ool_frames: Vec::new(),
            },
        );
        Ok((vaddr, size_bytes))
    }

    pub fn shared_region_info(&self, vaddr: u64) -> Option<(&[u64], bool, bool)> {
        let reg = self.regions.get(&vaddr)?;
        match &reg.backing {
            VmBacking::SharedDriverPhys {
                phys_addrs,
                writable,
                mapped_in_pmap,
            } => Some((phys_addrs.as_slice(), *writable, *mapped_in_pmap)),
            _ => None,
        }
    }


    /// Reserves `[vaddr .. vaddr + size_bytes]` as a lazy Demand-Paged Zero region (`0` physical frames up front!).
    pub fn map_lazy_demand_zero(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let perms = prot.to_page_perms()?;
        let pages = (size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
        let aligned_size = pages * PAGE_SIZE;
        self.check_no_overlap(vaddr, aligned_size)?;
        self.regions.insert(
            vaddr,
            VmRegion {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                perms,
                backing: VmBacking::DemandZero,
                owned_ool_frames: Vec::new(),
            },
        );
        Ok(aligned_size)
    }

    /// Maps `template_pages` at `vaddr` initially with hardware `PagePerms::USER_RO` (`writable = false`),
    /// while marking logical `reg.perms = PagePerms::USER_RW` so a CPL=3 write triggers a `#PF` CoW split!
    pub fn map_hardware_cow(
        &mut self,
        vaddr: u64,
        template_pages: Vec<Arc<SharedCowFrame>>,
    ) -> Result<usize, KernReturn> {
        if (vaddr & 0xFFF) != 0 || template_pages.is_empty() {
            return Err(KernReturn::InvalidArgument);
        }
        let aligned_size = template_pages.len() * PAGE_SIZE;
        self.check_no_overlap(vaddr, aligned_size)?;
        if self.uses_hardware_pmap() {
            for (i, sh) in template_pages.iter().enumerate() {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                self.pmap_mode
                    .map_4k(va, sh.phys_addr(), PagePerms::USER_RO)
                    .map_err(|_| KernReturn::ResourceShortage)?;
            }
        }
        self.regions.insert(
            vaddr,
            VmRegion {
                start_vaddr: vaddr,
                size_bytes: aligned_size,
                perms: PagePerms::USER_RW,
                backing: VmBacking::HardwareCow {
                    template_pages,
                    split_pages: BTreeMap::new(),
                },
                owned_ool_frames: Vec::new(),
            },
        );
        Ok(aligned_size)
    }

    /// Resolves live `#PF` (`Vector 14`) hardware page faults for `DemandZero` and `HardwareCow` regions!
    pub fn handle_page_fault(&mut self, fault_va: u64, error_code: u64) -> bool {
        if !self.uses_hardware_pmap() {
            return false;
        }
        let pmap_mode = self.pmap_mode.clone();
        let page_va = fault_va & !0xFFFu64;
        let Some((_, reg)) = self.regions.range_mut(..=page_va).next_back() else {
            return false;
        };
        if page_va >= reg.start_vaddr + (reg.size_bytes as u64) {
            return false;
        }
        let page_idx = ((page_va - reg.start_vaddr) as usize) / PAGE_SIZE;
        let is_present = (error_code & 0x1) != 0;
        let is_write = (error_code & 0x2) != 0;

        match &mut reg.backing {
            VmBacking::DemandZero if !is_present => {
                let Ok(frame) = alloc_frame() else {
                    return false;
                };
                if pmap_mode.map_4k(page_va, frame.phys_addr(), reg.perms).is_err() {
                    dealloc_frame(frame);
                    return false;
                }
                reg.owned_ool_frames.push(frame);
                self.demand_faults_resolved += 1;
                true
            }
            VmBacking::HardwareCow { template_pages, split_pages } if is_present && is_write && reg.perms.writable => {
                let Some(_tmpl) = template_pages.get(page_idx) else {
                    return false;
                };
                let mut orig_bytes = [0u8; PAGE_SIZE];
                if pmap_mode.copy_from_mapped_vaddr(page_va, &mut orig_bytes).is_err() {
                    return false;
                }
                let Ok(priv_frame) = alloc_frame() else {
                    return false;
                };
                if pmap_mode
                    .map_4k(page_va, priv_frame.phys_addr(), PagePerms::USER_RW)
                    .is_err()
                {
                    dealloc_frame(priv_frame);
                    return false;
                }
                let _ = pmap_mode.copy_to_mapped_vaddr(page_va, &orig_bytes);
                reg.owned_ool_frames.push(priv_frame);
                split_pages.insert(page_idx, true);
                self.cow_faults_resolved += 1;
                true
            }
            _ => false,
        }
    }


    /// Clones this `TaskVmSpace` into a brand-new isolated `CR3` (`UserPmap`), converting all
    /// writable `MutableBuffer` / `HardwareCow` pages into shared hardware read-only `SharedCowFrame`s
    /// across BOTH parent and child `CR3` page tables!
    pub fn fork_cow_isolated_cr3(&mut self) -> Result<Self, KernReturn> {
        if !self.uses_hardware_pmap() {
            return Err(KernReturn::NotSupported);
        }
        let mut child = Self::new_isolated_cr3()?;
        child.next_vaddr = self.next_vaddr;
        let parent_pmap = self.pmap_mode.clone();

        let keys: Vec<u64> = self.regions.keys().copied().collect();
        for start_va in keys {
            let reg = self.regions.get_mut(&start_va).unwrap();
            let pages = (reg.size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
            match &mut reg.backing {
                VmBacking::CowBuffer(arc_buf) => {
                    let arc_clone = Arc::clone(arc_buf);
                    let mut c_frames = Vec::new();
                    for i in 0..pages {
                        let f = alloc_frame().map_err(|_| KernReturn::ResourceShortage)?;
                        let va = start_va + (i as u64) * (PAGE_SIZE as u64);
                        child
                            .pmap_mode
                            .map_4k(va, f.phys_addr(), reg.perms)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        let mut page_bytes = [0u8; PAGE_SIZE];
                        parent_pmap
                            .copy_from_mapped_vaddr(va, &mut page_bytes)
                            .map_err(|_| KernReturn::Failure)?;
                        child
                            .pmap_mode
                            .copy_to_mapped_vaddr(va, &page_bytes)
                            .map_err(|_| KernReturn::Failure)?;
                        c_frames.push(f);
                    }
                    child.regions.insert(
                        start_va,
                        VmRegion {
                            start_vaddr: start_va,
                            size_bytes: reg.size_bytes,
                            perms: reg.perms,
                            backing: VmBacking::CowBuffer(arc_clone),
                            owned_ool_frames: c_frames,
                        },
                    );
                }
                VmBacking::MutableBuffer(_) => {
                    let mut templates = Vec::with_capacity(pages);
                    for i in 0..pages {
                        let va = start_va + (i as u64) * (PAGE_SIZE as u64);
                        let mut page_bytes = [0u8; PAGE_SIZE];
                        parent_pmap
                            .copy_from_mapped_vaddr(va, &mut page_bytes)
                            .map_err(|_| KernReturn::Failure)?;
                        let sh = SharedCowFrame::alloc_with_data(&page_bytes)?;
                        parent_pmap
                            .map_4k(va, sh.phys_addr(), PagePerms::USER_RO)
                            .map_err(|_| KernReturn::ResourceShortage)?;
                        templates.push(sh);
                    }
                    while let Some(old_f) = reg.owned_ool_frames.pop() {
                        dealloc_frame(old_f);
                    }
                    reg.backing = VmBacking::HardwareCow {
                        template_pages: templates.clone(),
                        split_pages: BTreeMap::new(),
                    };
                    child.map_hardware_cow(start_va, templates)?;
                }
                VmBacking::HardwareCow {
                    template_pages,
                    split_pages,
                } => {
                    let mut new_templates = Vec::with_capacity(pages);
                    for i in 0..pages {
                        let va = start_va + (i as u64) * (PAGE_SIZE as u64);
                        if split_pages.contains_key(&i) {
                            let mut page_bytes = [0u8; PAGE_SIZE];
                            parent_pmap
                                .copy_from_mapped_vaddr(va, &mut page_bytes)
                                .map_err(|_| KernReturn::Failure)?;
                            let sh = SharedCowFrame::alloc_with_data(&page_bytes)?;
                            parent_pmap
                                .map_4k(va, sh.phys_addr(), PagePerms::USER_RO)
                                .map_err(|_| KernReturn::ResourceShortage)?;
                            new_templates.push(sh);
                        } else {
                            new_templates.push(Arc::clone(&template_pages[i]));
                        }
                    }
                    while let Some(old_f) = reg.owned_ool_frames.pop() {
                        dealloc_frame(old_f);
                    }
                    *template_pages = new_templates.clone();
                    split_pages.clear();
                    child.map_hardware_cow(start_va, new_templates)?;
                }
                VmBacking::SharedDriverPhys {
                    phys_addrs,
                    writable,
                    mapped_in_pmap,
                } => {
                    let pas = phys_addrs.clone();
                    let w = *writable;
                    let m = *mapped_in_pmap;
                    if m {
                        for (i, &pa) in pas.iter().enumerate() {
                            let va = start_va + (i as u64) * (PAGE_SIZE as u64);
                            child
                                .pmap_mode
                                .map_4k(va, pa, reg.perms)
                                .map_err(|_| KernReturn::ResourceShortage)?;
                        }
                    }
                    child.regions.insert(
                        start_va,
                        VmRegion {
                            start_vaddr: start_va,
                            size_bytes: reg.size_bytes,
                            perms: reg.perms,
                            backing: VmBacking::SharedDriverPhys {
                                phys_addrs: pas,
                                writable: w,
                                mapped_in_pmap: m,
                            },
                            owned_ool_frames: Vec::new(),
                        },
                    );
                }
                VmBacking::DemandZero => {
                    let prot = VmProt {
                        readable: true,
                        writable: reg.perms.writable,
                        executable: reg.perms.executable,
                    };
                    child.map_lazy_demand_zero(start_va, reg.size_bytes, prot)?;
                }
            }
        }
        Ok(child)
    }


    /// Clears all user-space regions and PTE mappings in place for `execve` (`#59`),
    /// preserving the `TaskVmSpace` and its hardware `CR3` `UserPmap` root!
    pub fn reset_for_execve(&mut self) {
        let keys: Vec<u64> = self.regions.keys().copied().collect();
        for k in keys {
            if let Some(mut reg) = self.regions.remove(&k) {
                self.cleanup_region_mappings(&mut reg);
            }
        }
        self.next_vaddr = USER_TASK_VM_ALLOC_BASE;
        self.demand_faults_resolved = 0;
        self.cow_faults_resolved = 0;
    }

    /// Updates hardware PTE & logical permissions of `[vaddr .. vaddr + size_bytes]` (`mprotect` `#74`),
    /// strictly enforcing `W^X`!
    pub fn mprotect_region(
        &mut self,
        vaddr: u64,
        size_bytes: usize,
        prot: VmProt,
    ) -> Result<(), KernReturn> {
        if (vaddr & 0xFFF) != 0 || size_bytes == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let new_perms = prot.to_page_perms()?;
        let pmap = self.pmap_mode.clone();
        let is_hw = pmap.is_hardware_backed();
        let reg = self
            .regions
            .get_mut(&vaddr)
            .ok_or(KernReturn::InvalidAddress)?;
        let pages = ((size_bytes + PAGE_SIZE - 1) / PAGE_SIZE).min(reg.size_bytes / PAGE_SIZE);
        if is_hw {
            for i in 0..pages {
                let va = vaddr + (i as u64) * (PAGE_SIZE as u64);
                if let Some(pa) = pmap.translate(va) {
                    pmap.map_4k(va, pa & !0xFFFu64, new_perms)
                        .map_err(|_| KernReturn::ProtectionFailure)?;
                }
            }
        }
        reg.perms = new_perms;
        if prot.writable {
            if let VmBacking::CowBuffer(ref arc_b) = reg.backing {
                reg.backing = VmBacking::MutableBuffer((**arc_b).clone());
            }
        }
        Ok(())
    }

    pub fn unmap_region(&mut self, vaddr: u64) -> Result<(), KernReturn> {
        let mut reg = self
            .regions
            .remove(&vaddr)
            .ok_or(KernReturn::InvalidAddress)?;
        self.cleanup_region_mappings(&mut reg);
        Ok(())
    }

    fn cleanup_region_mappings(&self, reg: &mut VmRegion) {
        if self.uses_hardware_pmap() {
            let pages = (reg.size_bytes + PAGE_SIZE - 1) / PAGE_SIZE;
            for i in 0..pages {
                let _ = self
                    .pmap_mode
                    .unmap_4k(reg.start_vaddr + (i as u64) * (PAGE_SIZE as u64));
            }
        }
        while let Some(f) = reg.owned_ool_frames.pop() {
            dealloc_frame(f);
        }
    }
}

impl Drop for TaskVmSpace {
    fn drop(&mut self) {
        let keys: Vec<u64> = self.regions.keys().copied().collect();
        for k in keys {
            if let Some(mut reg) = self.regions.remove(&k) {
                self.cleanup_region_mappings(&mut reg);
            }
        }
    }
}

/// Bundled user/kernel `MachTask` context combining `IpcSpace` + `TaskVmSpace` + credentials.
pub struct MachTaskContext {
    pub pid: u32,
    pub uid: u32,
    pub ipc: IrqSpinLock<crate::IpcSpace>,
    pub vm: IrqSpinLock<TaskVmSpace>,
}

impl MachTaskContext {
    pub fn new(pid: u32, uid: u32, use_hardware_pmap: bool) -> Arc<Self> {
        Self::new_with_slot(pid, uid, use_hardware_pmap, 0)
    }

    pub fn new_with_slot(pid: u32, uid: u32, use_hardware_pmap: bool, slot: u64) -> Arc<Self> {
        Arc::new(Self {
            pid,
            uid,
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(TaskVmSpace::with_slot(use_hardware_pmap, slot)),
        })
    }

    pub fn new_isolated_cr3(pid: u32, uid: u32) -> Result<Arc<Self>, KernReturn> {
        let vm = TaskVmSpace::new_isolated_cr3()?;
        Ok(Arc::new(Self {
            pid,
            uid,
            ipc: IrqSpinLock::new(crate::IpcSpace::new(pid)),
            vm: IrqSpinLock::new(vm),
        }))
    }

    pub fn fork_cow_from(&self, child_pid: u32) -> Result<Arc<Self>, KernReturn> {
        let child_vm = self.vm.lock().fork_cow_isolated_cr3()?;
        Ok(Arc::new(Self {
            pid: child_pid,
            uid: self.uid,
            ipc: IrqSpinLock::new(crate::IpcSpace::new(child_pid)),
            vm: IrqSpinLock::new(child_vm),
        }))
    }

}
