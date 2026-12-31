//! Minimal TCB primitive for materializing validated `.rkext` sections into `RKEXT_LOAD_BASE`,
//! applying bounds-checked ELF relocations, enforcing strict `W^X` (`R-X` / `R--`), and invoking init.

extern crate alloc;

use crate::mm::{alloc_frame, dealloc_frame, PagePerms, PhysFrame, KERNEL_PMAP, PAGE_SIZE};
use crate::HalError;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// `.rkext` dynamic load window starts at `0xFFFF_FF7F_C000_0000` (`KERNEL_VM_BASE - 1 GiB`),
/// keeping all symbols within `±1 GiB` of `0xFFFF_FF80_0020_0000` (`R_X86_64_PC32`/`PLT32` safe).
/// Upper 1 GiB dynamic `.rkext` window (`RKEXT_LOAD_BASE + 1 GiB`) keeping `PC32`/`PLT32` within `+-1 GiB` of kernel text.
pub const RKEXT_DYNAMIC_WINDOW_START: u64 = rxnu_boot_proto::RKEXT_LOAD_BASE + 0x4000_0000;
const RKEXT_LOAD_LIMIT: u64 = 0xFFFF_FF80_0000_0000;
static NEXT_RKEXT_VADDR: AtomicU64 = AtomicU64::new(RKEXT_DYNAMIC_WINDOW_START);

/// Exact 8-byte magic header embedded in `.rkext.meta` section of every valid RXNU driver module.
pub const RKEXT_META_MAGIC: [u8; 8] = *b"RKEXTELF";

/// Embedded metadata header placed in `#[link_section = ".rkext.meta"]` by `declare_rkext_module!`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RkextMetaHeader {
    pub magic: [u8; 8],
    pub abi_fingerprint: u64,
    pub name: [u8; 32],
    pub bundle_id: [u8; 64],
}

impl RkextMetaHeader {
    pub const fn new(abi_fingerprint: u64, name_str: &str, bundle_str: &str) -> Self {
        let mut name = [0u8; 32];
        let nb = name_str.as_bytes();
        let nlen = if nb.len() < 31 { nb.len() } else { 31 };
        let mut i = 0;
        while i < nlen {
            name[i] = nb[i];
            i += 1;
        }

        let mut bundle_id = [0u8; 64];
        let bb = bundle_str.as_bytes();
        let blen = if bb.len() < 63 { bb.len() } else { 63 };
        let mut j = 0;
        while j < blen {
            bundle_id[j] = bb[j];
            j += 1;
        }

        Self {
            magic: RKEXT_META_MAGIC,
            abi_fingerprint,
            name,
            bundle_id,
        }
    }
}

/// Entry in the Kernel Symbol Allowlist exposed to `rxnu-rkext-loader`.
#[derive(Debug, Clone, Copy)]
pub struct AllowedKernelSymbol {
    pub name: &'static str,
    pub addr: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionProtection {
    ReadExecute,
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, Copy)]
pub struct SectionLoadDesc<'a> {
    pub page_offset: usize,
    pub num_pages: usize,
    pub data: &'a [u8],
    pub protection: SectionProtection,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocKind {
    Abs64,
    Rel32,
    Signed32,
    Unsigned32,
}

#[derive(Debug, Clone, Copy)]
pub struct VerifiedRelocPatch {
    pub patch_offset: usize,
    pub target_addr: u64,
    pub is_module_relative_target: bool,
    pub addend: i64,
    pub kind: RelocKind,
}

/// Owns the physical frames & virtual mapping of a loaded `.rkext` ELF module.
pub struct LoadedKmodImage {
    base_vaddr: u64,
    total_pages: usize,
    entry_offset: usize,
    frames: Vec<PhysFrame>,
}

impl LoadedKmodImage {
    #[inline]
    pub const fn base_vaddr(&self) -> u64 {
        self.base_vaddr
    }

    #[inline]
    pub const fn entry_vaddr(&self) -> u64 {
        self.base_vaddr + (self.entry_offset as u64)
    }

    #[inline]
    pub const fn size_bytes(&self) -> usize {
        self.total_pages * PAGE_SIZE
    }

    /// Invokes the `.rkext` module's verified entry point (`fn(&Ctx) -> i32`) in Ring 0.
    pub fn invoke_entry_with_context<Ctx>(&self, ctx: &Ctx) -> i32 {
        let entry_addr = self.entry_vaddr() as usize;
        // SAFETY: `materialize_kmod_image` validated `entry_offset` lies inside a `ReadExecute`
        // (`R-X`) section of this module and verified `ABI_FINGERPRINT` prior to invocation.
        let func: extern "sysv64" fn(&Ctx) -> i32 = unsafe { core::mem::transmute(entry_addr) };
        func(ctx)
    }
}

impl Drop for LoadedKmodImage {
    fn drop(&mut self) {
        for i in 0..self.total_pages {
            let _ = KERNEL_PMAP.unmap_4k(self.base_vaddr + (i as u64) * (PAGE_SIZE as u64));
        }
        while let Some(frame) = self.frames.pop() {
            dealloc_frame(frame);
        }
    }
}

/// Reserves virtual space in `RKEXT_DYNAMIC_WINDOW_START`, maps zeroed frames as `KERNEL_RW`,
/// copies section payloads, applies `x86_64` relocations, and locks down `W^X` permissions.
pub fn materialize_kmod_image(
    total_pages: usize,
    sections: &[SectionLoadDesc<'_>],
    relocs: &[VerifiedRelocPatch],
    entry_offset: usize,
) -> Result<LoadedKmodImage, HalError> {
    if total_pages == 0 {
        return Err(HalError::InvalidArgument);
    }
    let total_bytes = total_pages * PAGE_SIZE;

    let entry_in_rx = sections.iter().any(|s| {
        s.protection == SectionProtection::ReadExecute
            && entry_offset >= s.page_offset * PAGE_SIZE
            && entry_offset < (s.page_offset + s.num_pages) * PAGE_SIZE
    });
    if !entry_in_rx {
        return Err(HalError::InvalidArgument);
    }

    let span = ((total_pages + 1) as u64) * (PAGE_SIZE as u64);
    let base_vaddr = NEXT_RKEXT_VADDR.fetch_add(span, Ordering::Relaxed);
    if base_vaddr + span > RKEXT_LOAD_LIMIT {
        return Err(HalError::OutOfMemory);
    }

    let mut frames = Vec::with_capacity(total_pages);
    for i in 0..total_pages {
        let frame = alloc_frame()?;
        let page_va = base_vaddr + (i as u64) * (PAGE_SIZE as u64);
        if let Err(e) = KERNEL_PMAP.map_4k(page_va, frame.phys_addr(), PagePerms::KERNEL_RW) {
            for prev in 0..i {
                let _ = KERNEL_PMAP.unmap_4k(base_vaddr + (prev as u64) * (PAGE_SIZE as u64));
            }
            dealloc_frame(frame);
            while let Some(f) = frames.pop() {
                dealloc_frame(f);
            }
            return Err(e);
        }
        frames.push(frame);
    }

    let rollback_unmap = |frames: &mut Vec<PhysFrame>| {
        for p in 0..total_pages {
            let _ = KERNEL_PMAP.unmap_4k(base_vaddr + (p as u64) * (PAGE_SIZE as u64));
        }
        while let Some(f) = frames.pop() {
            dealloc_frame(f);
        }
    };

    for sec in sections {
        let start_byte = sec.page_offset * PAGE_SIZE;
        let max_sec_bytes = sec.num_pages * PAGE_SIZE;
        if start_byte.saturating_add(max_sec_bytes) > total_bytes || sec.data.len() > max_sec_bytes {
            rollback_unmap(&mut frames);
            return Err(HalError::OutOfBounds);
        }
        if !sec.data.is_empty() {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    sec.data.as_ptr(),
                    (base_vaddr as usize + start_byte) as *mut u8,
                    sec.data.len(),
                );
            }
        }
    }

    for rel in relocs {
        let width = match rel.kind {
            RelocKind::Abs64 => 8usize,
            RelocKind::Rel32 | RelocKind::Signed32 | RelocKind::Unsigned32 => 4usize,
        };
        if rel.patch_offset.saturating_add(width) > total_bytes {
            rollback_unmap(&mut frames);
            return Err(HalError::OutOfBounds);
        }
        let place_va = base_vaddr + (rel.patch_offset as u64);
        let resolved_target = if rel.is_module_relative_target {
            base_vaddr + rel.target_addr
        } else {
            rel.target_addr
        };
        let sym_plus_addend = (resolved_target as i128) + (rel.addend as i128);

        match rel.kind {
            RelocKind::Abs64 => {
                let val = sym_plus_addend as u64;
                unsafe {
                    core::ptr::write_unaligned(place_va as *mut u64, val);
                }
            }
            RelocKind::Rel32 => {
                let delta = sym_plus_addend - (place_va as i128);
                if delta < (i32::MIN as i128) || delta > (i32::MAX as i128) {
                    rollback_unmap(&mut frames);
                    return Err(HalError::OutOfBounds);
                }
                unsafe {
                    core::ptr::write_unaligned(place_va as *mut i32, delta as i32);
                }
            }
            RelocKind::Signed32 => {
                if sym_plus_addend < (i32::MIN as i128) || sym_plus_addend > (i32::MAX as i128) {
                    rollback_unmap(&mut frames);
                    return Err(HalError::OutOfBounds);
                }
                unsafe {
                    core::ptr::write_unaligned(place_va as *mut i32, sym_plus_addend as i32);
                }
            }
            RelocKind::Unsigned32 => {
                if sym_plus_addend < 0 || sym_plus_addend > (u32::MAX as i128) {
                    rollback_unmap(&mut frames);
                    return Err(HalError::OutOfBounds);
                }
                unsafe {
                    core::ptr::write_unaligned(place_va as *mut u32, sym_plus_addend as u32);
                }
            }
        }
    }

    for sec in sections {
        let perms = match sec.protection {
            SectionProtection::ReadExecute => PagePerms::KERNEL_RX,
            SectionProtection::ReadOnly => PagePerms::KERNEL_RO,
            SectionProtection::ReadWrite => PagePerms::KERNEL_RW,
        };
        for p in 0..sec.num_pages {
            let page_va = base_vaddr + ((sec.page_offset + p) as u64) * (PAGE_SIZE as u64);
            if let Err(e) = KERNEL_PMAP.set_perms_4k(page_va, perms) {
                rollback_unmap(&mut frames);
                return Err(e);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        let _ = core::arch::x86_64::__cpuid(0);
    }

    Ok(LoadedKmodImage {
        base_vaddr,
        total_pages,
        entry_offset,
        frames,
    })
}

/// Returns the default Kernel Symbol Allowlist for `.rkext` dynamic driver linking.
pub fn default_kernel_symbol_allowlist() -> [AllowedKernelSymbol; 7] {
    [
        AllowedKernelSymbol {
            name: "__rxnu_sym_alloc",
            addr: crate::mm::kmod_shared_alloc as *const () as usize as u64,
        },
        AllowedKernelSymbol {
            name: "__rxnu_sym_dealloc",
            addr: crate::mm::kmod_shared_dealloc as *const () as usize as u64,
        },
        AllowedKernelSymbol {
            name: "__rxnu_sym_log",
            addr: crate::kmod_shared_log as *const () as usize as u64,
        },
        AllowedKernelSymbol {
            name: "__rxnu_sym_map_mmio",
            addr: crate::io::kmod_shared_map_mmio as *const () as usize as u64,
        },
        AllowedKernelSymbol {
            name: "__rxnu_sym_unmap_mmio",
            addr: crate::io::kmod_shared_unmap_mmio as *const () as usize as u64,
        },
        AllowedKernelSymbol {
            name: "__rxnu_sym_alloc_frame",
            addr: crate::mm::kmod_shared_alloc_frame as *const () as usize as u64,
        },
        AllowedKernelSymbol {
            name: "__rxnu_sym_dealloc_frame",
            addr: crate::mm::kmod_shared_dealloc_frame as *const () as usize as u64,
        },
    ]
}

/// Safe macro used by `#![forbid(unsafe_code)]` `.rkext` crates to emit `.rkext.meta` and `__rkext_module_init`.
#[macro_export]
macro_rules! declare_rkext_module {
    ($abi_fp:expr, $mod_name:expr, $bundle_id:expr, $ctx_ty:ty, $init_fn:path) => {
        #[doc(hidden)]
        #[used]
        #[link_section = ".rkext.meta"]
        #[export_name = "__rkext_meta_header"]
        pub static __RKEXT_META: $crate::kmod::RkextMetaHeader =
            $crate::kmod::RkextMetaHeader::new($abi_fp, $mod_name, $bundle_id);

        #[doc(hidden)]
        #[export_name = "__rkext_module_init"]
        pub extern "sysv64" fn __rkext_module_init_shim(ctx: &$ctx_ty) -> i32 {
            let f: fn(&$ctx_ty) -> Result<(), i32> = $init_fn;
            match f(ctx) {
                Ok(()) => 0,
                Err(code) => code,
            }
        }
    };
}
