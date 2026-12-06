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

#[derive(Clone)]
enum VmBacking {
    CowBuffer(Arc<Vec<u8>>),
    MutableBuffer(Vec<u8>),
    SharedDriverPhys {
        phys_addrs: Vec<u64>,
        writable: bool,
        mapped_in_pmap: bool,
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
        }
    }

    /// Creates a `TaskVmSpace` backed by its own dedicated hardware `CR3` 4-level page table (`UserPmap`)!
    pub fn new_isolated_cr3() -> Result<Self, KernReturn> {
        let up = UserPmap::new().map_err(|_| KernReturn::ResourceShortage)?;
        Ok(Self {
            next_vaddr: USER_TASK_VM_ALLOC_BASE,
            pmap_mode: VmPmapMode::IsolatedCr3(Arc::new(up)),
            regions: BTreeMap::new(),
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
            VmBacking::SharedDriverPhys { .. } => Err(KernReturn::NotSupported),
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
}
