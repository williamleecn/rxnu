#![cfg_attr(all(target_arch = "x86_64", target_os = "none"), no_std)]

//! `rxnu-hal` — Minimal Trusted Computing Base (Framekernel OSTD layer) for RXNU (`x86_64`, `v13.0.0` GA M70).

extern crate alloc;

pub mod acpi_hpet_mcfg_ioapic_spec;
pub mod apic;
pub mod arch;
pub mod circle_queue_arith128_filter_darwin25;
pub mod console;
pub mod csprng;
pub mod ecc_counter_lockstat_memtag_darwin25;
pub mod executor;
pub mod heap;
pub mod hv_pexpert_hypercall_darwin25;
pub mod io;
pub mod iommu;
pub mod kmod;
pub mod mm;
pub mod mpsc_ring_ticket_timerq_darwin25;
pub mod smp_tlb;
pub mod smr_epoch_pqueue_remotetime_darwin25;
pub mod sparse_mm;
pub mod sync;
pub mod sync_consts;
pub mod time;
pub mod x86_lbr_ucode_iopb_mp_events_darwin25;
pub mod x86_mtrr_pcid_mca_vmx_darwin25;
pub mod x86_seg_fpu_msr_darwin25;
pub mod x86_topology_caps_hibernate_ldt_darwin25;
pub mod x86_affinity_entropy_vidconsole_darwin25;
pub mod x86_lowmem_serial_smrhash_darwin25;
pub mod x86_acpi_apic_hpet_machdep_darwin25;

pub use rxnu_boot_proto as boot_proto;

use console::{halt_or_qemu_exit, QemuExitCode};
use rxnu_boot_proto::{RustBootInfo, PHYS_DIRECT_MAP_BASE};

/// Unified error type returned by safe `rxnu-hal` hardware abstractions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalError {
    InvalidArgument,
    OutOfMemory,
    OutOfBounds,
    MisalignedAccess,
    WxViolation,
    AlreadyMappedHugePage,
    NotMapped,
    NotInitialized,
    Revoked,
}

/// Safe, immutable capability context handed to `rxnu-kernel` after TCB bootstrap completes.
pub struct HalContext {
    boot_info: &'static RustBootInfo,
}

impl HalContext {
    #[inline]
    pub const fn boot_info(&self) -> &'static RustBootInfo {
        self.boot_info
    }

    #[inline]
    pub fn pmap(&self) -> &'static mm::Pmap {
        &mm::KERNEL_PMAP
    }

    /// Returns a safe read-only byte slice of the preloaded `\EFI\RXNU\INITRD.RKX` boot archive if present.
    pub fn boot_archive_bytes(&self) -> Option<&'static [u8]> {
        let ba = self.boot_info.boot_archive;
        if ba.phys_addr == 0 || ba.size_bytes == 0 {
            return None;
        }
        let end = ba.phys_addr.checked_add(ba.size_bytes)?;
        if end > self.boot_info.phys_direct_map_limit {
            return None;
        }
        Some(unsafe {
            core::slice::from_raw_parts(
                (PHYS_DIRECT_MAP_BASE + ba.phys_addr) as *const u8,
                ba.size_bytes as usize,
            )
        })
    }

    /// Returns a safe read-only byte slice of the UEFI-harvested `RXNV` NVRAM / Apple DeviceTree blob if present.
    pub fn apple_device_tree_bytes(&self) -> Option<&'static [u8]> {
        let phys = self.boot_info.platform.apple_device_tree_phys;
        let sz = self.boot_info.platform.apple_device_tree_size as u64;
        if phys == 0 || sz == 0 {
            return None;
        }
        let end = phys.checked_add(sz)?;
        if end > self.boot_info.phys_direct_map_limit {
            return None;
        }
        Some(unsafe {
            core::slice::from_raw_parts((PHYS_DIRECT_MAP_BASE + phys) as *const u8, sz as usize)
        })
    }
}

/// Helper logger exported to dynamically loaded `.rkext` modules via the symbol allowlist.
pub extern "sysv64" fn kmod_shared_log(ptr: *const u8, len: usize) {
    if ptr.is_null() || len == 0 || len > 4096 {
        return;
    }
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    if let Ok(s) = core::str::from_utf8(bytes) {
        kprintln!("[rkext] {}", s);
    }
}

/// Bootstraps the minimal TCB (`rxnu-hal`) from `RustBootInfo` and transfers control
/// to the 100% safe Rust kernel entry function.
pub fn bootstrap_and_enter(
    boot_info: &'static RustBootInfo,
    kernel_main: fn(&HalContext) -> !,
) -> ! {
    console::init_serial();
    kprintln!("================================================================");
    kprintln!(" RXNU (x86_64) Framekernel -- v15.0.0 GA (M80) TCB Bootstrap (`rxnu-hal`)");
    kprintln!("================================================================");

    if !boot_info.is_valid() {
        kprintln!("[rxnu-hal] FATAL: Invalid RustBootInfo magic/version!");
        halt_or_qemu_exit(QemuExitCode::Failed);
    }

    let need_clear = boot_info.source != boot_proto::BootSource::NativeUefi;
    console::paint_early_boot_splash(
        &boot_info.framebuffer,
        boot_info.phys_direct_map_limit,
        need_clear,
        35,
    );

    arch::init_arch();
    kprintln!(
        "[rxnu-hal] GDT, 64-bit TSS, Preemptive IRQ IDT (XNU SIDT ABI), FPU/SSE4.2 FXSAVE64 & SYSCALL MSRs initialized."
    );

    if let Err(e) = mm::init_mm(boot_info) {
        kprintln!("[rxnu-hal] FATAL: Memory subsystem bootstrap failed: {:?}", e);
        halt_or_qemu_exit(QemuExitCode::Failed);
    }
    kprintln!(
        "[rxnu-hal] FrameAllocator ({} frames / {} MiB usable), W^X Pmap/UserPmap (PML4=0x{:x}) & Full-Reclamation Heap initialized.",
        mm::total_managed_frame_count(),
        (mm::total_managed_frame_count() * mm::PAGE_SIZE) / (1024 * 1024),
        boot_info.pml4_phys_addr
    );

    time::register_boot_acpi_rsdp(boot_info.platform.acpi_rsdp_phys);
    time::init_tsc_calibration();
    kprintln!(
        "[rxnu-hal] TSC calibrated at {} MHz (Commpage nt_scale=0x{:08x}, CMOS UTC epoch={}s, ChaCha20 CSPRNG ready).",
        time::tsc_freq_hz() / 1_000_000,
        time::snapshot_commpage_time(1).nt_scale,
        time::boot_unix_epoch_sec()
    );

    let ctx = HalContext { boot_info };
    kernel_main(&ctx)
}

#[macro_export]
macro_rules! rxnu_entry {
    ($safe_main:path) => {
        #[doc(hidden)]
        #[export_name = "_start"]
        pub extern "sysv64" fn __rxnu_kernel_start(
            boot_info: &'static $crate::boot_proto::RustBootInfo,
        ) -> ! {
            let entry_fn: fn(&$crate::HalContext) -> ! = $safe_main;
            $crate::bootstrap_and_enter(boot_info, entry_fn)
        }
    };
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    kprintln!("\n[rxnu-hal] KERNEL PANIC: {}", info);
    halt_or_qemu_exit(QemuExitCode::Failed)
}
