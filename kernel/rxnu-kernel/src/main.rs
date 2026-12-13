#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(feature = "ktest"),
    allow(dead_code, unused_imports)
)]

//! `rxnu-kernel` (`v9.1.0` M51) — 100% Safe Rust (`#![forbid(unsafe_code)]`) RXNU Core Entry.
//! - Default production build (`default = []`): `PID 0 kernel_task` -> `PID 1 /sbin/launchd` (`production_boot.rs`).
//! - `--features interactive-shell`: Direct interactive serial / GOP VT100 shell (`interactive_shell.rs`).
//! - `--features ktest`: Complete Stages M1..M30 live hardware & userland regression verification suite.

extern crate alloc;

use drv_intel_igc as _;
use drv_usb_storage as _;
use drv_virtio_gpu as _;
use drv_intel_hda as _;
use drv_virtio_blk as _;
use drv_virtio_rng as _;
use rxnu_crypto as _;
use rxnu_fat32 as _;
use rxnu_hfsplus as _;
use rxnu_launchd as _;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use bus_pcie::{enable_pcie_msi_for_device, enumerate_pcie_ecam, PciBus, PciRkextKernelApi};
use bus_xhci::{XhciDriver, XHCI_IOVA_BASE, XHCI_MSIX_VECTOR};
use drv_gop_fb::{register_gop_framebuffer, Vt100FramebufferConsole};
use drv_hid_input::{
    VirtioHidDriver, HID_EV_KEY, HID_EV_REL, KEY_R, KEY_X, REL_X, VIRTIO_HID_IOVA_BASE,
};
use drv_intel_e1000e::{E1000eController, E1000eDriver, E1000E_IOVA_BASE, E1000E_MSIX_VECTOR};
use drv_nvme::{NvmeController, NvmeDriver, NVME_IOVA_BASE, NVME_MAX_IO_BYTES, NVME_MSIX_VECTOR};
use drv_virtio_net::{VirtioNetController, VirtioNetDriver, VIRTIO_NET_IOVA_BASE};
use rio_kit::{
    dispatch_sync_checked, BusManager, Driver, IoRegistry, MethodArgs, RegistryEntry,
    RegistryIterator, TaskCredentials, UserClientKObject,
};
use rxnu_apfs::{ApfsError, ApfsStreamingVolume, ApfsVolume};
use rxnu_bsd::commpage::{
    update_global_commpage_cpus, MappedCommpage, COMM_PAGE64_SIGNATURE_BYTES,
    COMM_PAGE_THIS_VERSION,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macho::{lookup_exports_trie, parse_macho64, MH_DYLIB};
use rxnu_bsd::proc::{BsdProcess, DEFAULT_DYLIB_BASE_X86_64, DEFAULT_PIE_SLIDE};
#[cfg(feature = "interactive-shell")]
use rxnu_bsd::sched::run_interactive_preemptive_process;
use rxnu_bsd::sched::{
    run_concurrent_preemptive_processes, SchedProcState, SmpComputeJob, SmpWorkStealingEngine,
};
use rxnu_bsd::shared_region::SHARED_REGION_BASE_X86_64;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::user_images::{
    build_macintosh_hd_apfs_container, populate_standard_system_ramfs, DYLD_LINK_BASE,
    DYLD_SHARED_CACHE_SLIDE, DYLD_TLS_CANARY, GFX_COMPOSITOR_STDOUT_BANNER, GOP_BLIT_PIXEL_COLOR,
    LAUNCHD_STDOUT_BANNER, M8_STDOUT_BANNER, PATH_IOKIT_DIAG, PATH_LAUNCHD, PATH_LAUNCHD_GFX_PLIST,
    PATH_M8_POSIX_SUITE, PATH_PREEMPT_WORKER, PREEMPT_TOKEN_MULTIPLIER, SHARED_CACHE_TAG_MAGIC,
    USER_STDOUT_BANNER,
};
use rxnu_bsd::vfs::{
    register_hw_network_hooks, FdTable, RamFs, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, SEEK_SET,
};
use rxnu_hal::apic::{
    deliver_pending_irqs, init_bsp_lapic_and_smp, last_ap_apic_id, msi_dispatch_count,
    msi_vector_count, online_cpu_count, register_ap_work_callback, register_msi_handler,
    send_ipi_and_run_on_ap, trigger_ap_work_steal_ipi, trigger_msi_vector_30_live,
    wait_for_msi_vector, IRQ_VECTOR_PCIE_MSI_BASE,
};
use rxnu_hal::arch::{
    decode_xnu_syscall, encode_xnu_syscall, execute_ring3_trampoline, register_page_fault_handler,
    register_syscall_handler, run_mapped_ring3_process, run_mapped_ring3_process_with_cr3,
    trigger_breakpoint_selftest, SyscallAction, SyscallFrame, XnuSyscall, MACH_TRAP_MACH_MSG,
    MACH_TRAP_MACH_MSG2, SYSCALL_CLASS_MACH, SYSCALL_CLASS_MDEP, SYSCALL_CLASS_UNIX,
};
use rxnu_hal::boot_proto::{COMM_PAGE64_BASE_ADDR, RKEXT_LOAD_BASE};
use rxnu_hal::console::{halt_or_qemu_exit, QemuExitCode};
use rxnu_hal::executor::{KernelExecutor, YieldOnce};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{probe_acpi_dmar, IntelVtdEngine, DEFAULT_VTD_REG_PHYS};
use rxnu_hal::kmod::{default_kernel_symbol_allowlist, RKEXT_DYNAMIC_WINDOW_START};
use rxnu_hal::mm::{
    alloc_frame, allocated_frame_count, dealloc_frame, kernel_heap_stats, PagePerms,
};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SleepMutex};
use rxnu_hal::time::{monotonic_ns, snapshot_commpage_time};
use rxnu_hal::{kprintln, rxnu_entry, HalContext, HalError};
use rxnu_mach::vm::{MachTaskContext, SharedCowFrame, VmProt};
use rxnu_mach::wire::{
    decode_io_async_completion_payload, finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire,
    MachPortDescriptorWire, K_OS_NOTIFICATION_MESSAGE_ID, MACH_MSGH_BITS_COMPLEX,
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, IpcSpace, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2863_map_memory, build_req_2865_connect_method,
    build_req_2866_connect_async_method, build_req_2872_var_output, build_req_2881_matching_bin,
    build_req_simple_no_args, parse_2863_map_memory_reply, parse_2865_connect_method_reply,
    parse_2871_entry_id_reply, parse_single_ool_complex_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64,
    MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK, MIG_IOKIT_ITERATOR_NEXT,
    MIG_IOKIT_REGISTRY_ENTRY_GET_ID, MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN,
    MIG_IOKIT_SERVICE_CLOSE,
};
use rxnu_osserialize::{decode_auto, decode_binary, encode_binary, OsValue, PropMap};
use rxnu_rkext_loader::load_rkext_elf;
use rxnu_storage::{
    parse_gpt_from_device, BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE,
};

rxnu_entry!(kernel_main);

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
struct ActiveRing3Session {
    mig_server: Arc<IokitMigServer>,
    task: Arc<MachTaskContext>,
    syscalls_handled: u64,
}

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
static ACTIVE_RING3_SESSION: IrqSpinLock<Option<ActiveRing3Session>> = IrqSpinLock::new(None);

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
struct ActiveBsdProcessSession {
    router: Arc<XnuSyscallRouter>,
    stats: SyscallStats,
}

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
static ACTIVE_BSD_SESSION: IrqSpinLock<Option<ActiveBsdProcessSession>> = IrqSpinLock::new(None);

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
fn m3_ring3_syscall_dispatcher(frame: &SyscallFrame) -> SyscallAction {
    let decoded = decode_xnu_syscall(frame.raw_rax);
    match decoded {
        XnuSyscall::UnixBsd(1) => SyscallAction::ExitRing3Session(frame.arg0_rdi as i64),
        XnuSyscall::IokitUserClientTrap => {
            let (srv, task) = {
                let mut g = ACTIVE_RING3_SESSION.lock();
                let Some(sess) = g.as_mut() else {
                    return SyscallAction::ReturnToUser(KernReturn::Failure.code() as i64);
                };
                sess.syscalls_handled += 1;
                (Arc::clone(&sess.mig_server), Arc::clone(&sess.task))
            };
            let conn = PortName(frame.arg0_rdi as u32);
            let index = frame.arg1_rsi as u32;
            match srv.handle_fast_trap_100(
                &task,
                conn,
                index,
                frame.arg2_rdx,
                frame.arg3_r10,
                frame.arg4_r8,
                frame.arg5_r9,
                0,
                0,
            ) {
                Ok(val) => SyscallAction::ReturnToUser(val as i64),
                Err(kr) => SyscallAction::ReturnToUser(kr.code() as i64),
            }
        }
        XnuSyscall::MachTrap(n) if n == MACH_TRAP_MACH_MSG || n == MACH_TRAP_MACH_MSG2 => {
            let (srv, task) = {
                let mut g = ACTIVE_RING3_SESSION.lock();
                let Some(sess) = g.as_mut() else {
                    return SyscallAction::ReturnToUser(KernReturn::Failure.code() as i64);
                };
                sess.syscalls_handled += 1;
                (Arc::clone(&sess.mig_server), Arc::clone(&sess.task))
            };

            let msg_va = frame.arg0_rdi;
            let options = frame.arg1_rsi;
            let send_size = frame.arg2_rdx as usize;
            let rcv_limit = frame.arg3_r10 as usize;

            if (options & 0x1) == 0 || send_size < MachMsgHeaderWire::SIZE || send_size > 65536 {
                return SyscallAction::ReturnToUser(KernReturn::InvalidArgument.code() as i64);
            }
            let req_bytes = match task.vm.lock().read_user_bytes(msg_va, send_size) {
                Ok(b) => b,
                Err(kr) => return SyscallAction::ReturnToUser(kr.code() as i64),
            };
            let reply_bytes = srv.handle_request_packet(&task, &req_bytes);
            if (options & 0x2) != 0 {
                if reply_bytes.len() > rcv_limit {
                    return SyscallAction::ReturnToUser(KernReturn::NoSpace.code() as i64);
                }
                if let Err(kr) = task.vm.lock().write_user_bytes(msg_va, &reply_bytes) {
                    return SyscallAction::ReturnToUser(kr.code() as i64);
                }
            }
            SyscallAction::ReturnToUser(KernReturn::Success.code() as i64)
        }
        _ => SyscallAction::ReturnToUser(KernReturn::NotSupported.code() as i64),
    }
}

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
fn m4_bsd_process_page_fault_dispatcher(cr2: u64, err_code: u64, cr3_phys: u64) -> bool {
    let router = {
        let g = ACTIVE_BSD_SESSION.lock();
        let Some(sess) = g.as_ref() else {
            return false;
        };
        Arc::clone(&sess.router)
    };
    router.resolve_page_fault(cr2, err_code, cr3_phys)
}

#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
fn m4_bsd_process_syscall_dispatcher(frame: &SyscallFrame) -> SyscallAction {
    let router = {
        let g = ACTIVE_BSD_SESSION.lock();
        let Some(sess) = g.as_ref() else {
            return SyscallAction::ReturnBsdError(Errno::Esrch.code());
        };
        Arc::clone(&sess.router)
    };
    let mut local_stats = SyscallStats::default();
    let action = router.dispatch_active(frame, &mut local_stats);
    if let Some(sess) = ACTIVE_BSD_SESSION.lock().as_mut() {
        sess.stats.mach_traps += local_stats.mach_traps;
        sess.stats.bsd_syscalls += local_stats.bsd_syscalls;
        sess.stats.mdep_traps += local_stats.mdep_traps;
        sess.stats.spawned_children += local_stats.spawned_children;
    }
    action
}

pub(crate) fn kernel_register_pci_driver(
    mgr: &BusManager<PciBus>,
    drv: Arc<dyn Driver<PciBus>>,
) -> usize {
    mgr.register_driver(drv)
}

fn kernel_main(ctx: &HalContext) -> ! {
    let bi = ctx.boot_info();
    kprintln!("\n[rxnu-kernel] Entered 100% #![forbid(unsafe_code)] High-Half Kernel (v9.1.0 M51)!");
    kprintln!(
        "[rxnu-kernel] BootSource={:?}, KernelVirt=0x{:x}, UsableRAM={} MiB, Initrd={} bytes",
        bi.source,
        bi.kernel_virt_base,
        bi.total_usable_ram_bytes() / (1024 * 1024),
        bi.boot_archive.size_bytes
    );

    #[cfg(feature = "interactive-shell")]
    boot_interactive_shell(ctx);

    #[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
    production_boot::boot_production_system(ctx);

    #[cfg(all(not(feature = "interactive-shell"), feature = "ktest"))]
    run_full_ktest_verification_suite(ctx)
}

#[cfg(all(not(feature = "interactive-shell"), feature = "ktest"))]
fn run_full_ktest_verification_suite(ctx: &HalContext) -> ! {
    kprintln!("\n--- [Phase 1] Stage M1 TCB Regression Checks ---");
    run_m1_regression_checks(ctx);

    kprintln!("\n--- [Phase 2] Stage M2 Subsystem & Dynamic .rkext Hardware Suite ---");
    m2_test_1_osserialize_binary_and_xml();
    m2_test_2_mach_ipc_space_and_wake_port();
    let (registry, pci_mgr) = m2_test_3_pcie_ecam_enumeration(ctx);
    let _loaded_ahci_rkext = m2_test_4_dynamic_rkext_load_and_bind(ctx, &registry, &pci_mgr);
    m2_test_5_end_to_end_iokit_connect_call(&registry);

    kprintln!("\n--- [Phase 3] Stage M3 MIG 2800 Wire, OOL/Shared-VM, Async wake_port & CPL=3 SYSCALL Suite ---");
    let mig_server = run_m3_verification_suite(ctx, &registry);

    kprintln!("\n--- [Phase 4] Stage M4 BSD/VFS, Commpage, Mach-O + dyld, #536 SharedCache & User Process Suite ---");
    let _commpage_guard = run_m4_verification_suite(ctx, &mig_server);

    kprintln!("\n--- [Phase 5] Stage M5 APFS, UEFI GOP IOFramebuffer, kqueue/kevent_qos, Voucher/Bootstrap & PID 1 launchd Suite ---");
    run_m5_verification_suite(ctx, &registry, &mig_server);

    kprintln!("\n--- [Phase 6] Stage M6 Isolated CR3 UserPmap, ACPI MADT SMP, PCIe MSI & Preemptive LAPIC Scheduler Suite ---");
    run_m6_verification_suite(ctx, &mig_server);

    kprintln!("\n--- [Phase 7] Stage M7 .rkext SATA H2D/PRDT DMA, UEFI GPT Partition & Multi-Level CoW APFS Disk Suite ---");
    run_m7_verification_suite(&registry);

    kprintln!("\n--- [Phase 8] Stage M8 #PF Demand Paging & CoW, POSIX Signals, Pipe/PTY & bsdthread/ulock Suite ---");
    run_m8_verification_suite(ctx, &mig_server);

    kprintln!("\n--- [Phase 9] Stage M9 Exports Trie, Chained Fixups, libSystem.B.dylib & /bin/rxsh Pipeline Suite ---");
    let usr_vol = run_m9_verification_suite(&registry, &mig_server);

    kprintln!("\n--- [Phase 10] Stage M10 Intel VT-d IOMMU, PCIe VirtIO-Net, TCP/IP BSD Sockets & HID Input Suite ---");
    let (nic, vtd) = run_m10_verification_suite(ctx, &registry, &pci_mgr, &mig_server, &usr_vol);

    kprintln!("\n--- [Phase 11] Stage M11 Symmetric SMP Work-Stealing, SleepMutex/WaitQueue & MSI-X Async I/O Suite ---");
    run_m11_verification_suite(&nic);

    kprintln!("\n--- [Phase 12] Stage M12 PCIe NVMe 1.4 Multi-Queue Storage, APFS Space Manager & VFS UBC Suite ---");
    let nvme_ctrl = run_m12_verification_suite(&pci_mgr, &vtd);

    kprintln!("\n--- [Phase 13] Stage M13 Darwin POSIX Filesystem, poll/fcntl & fork() Hardware CoW Suite ---");
    run_m13_verification_suite(&mig_server, &usr_vol);

    kprintln!("\n--- [Phase 14] Stage M14 Production TCP (Window/OOO/RTO), RFC 1035 DNS & /sbin/rxsshd Suite ---");
    run_m14_verification_suite(&mig_server, &usr_vol);

    kprintln!("\n--- [Phase 15] Stage M15 Async Preemptive fork+execve+wait4, Multi-Arena Heap & Streaming APFS Suite ---");
    run_m15_verification_suite(&mig_server, &usr_vol);

    kprintln!("\n--- [Phase 16] Stage M16 NVMe PRP2/PRP-List 64KiB SG-DMA, USB 3.0 xHCI HID & CMOS RTC/ACPI Suite ---");
    run_m16_verification_suite(ctx, &pci_mgr, &vtd, &nvme_ctrl);

    kprintln!("\n--- [Phase 17] Stage M17 Intel e1000e GbE, RFC 2131 DHCPv4 Lease, ICMP Ping & TCP AIMD Suite ---");
    run_m17_verification_suite(&pci_mgr, &vtd);

    kprintln!("\n--- [Phase 18] Stage M18 62-Symbol libSystem.B.dylib, termios/JobControl & 8x16 VT100 GOP Console Suite ---");
    run_m18_verification_suite(ctx, &mig_server, &usr_vol);

    kprintln!("\n--- [Phase 19] Stage M19 General /bin/rxsh Pipelines/Redirection/Scripts, /bin/corebox (17 Applets + USTAR tar) & Modal /bin/rxvi Suite ---");
    run_m19_verification_suite(&mig_server, &usr_vol);

    kprintln!("\n--- [Phase 20] Stage M20 rxnu-crypto (X25519 + Ed25519 + ChaCha20-Poly1305 + SHA-256), RXSSH-3.0 & /bin/netbox (rxcurl/ping/ifconfig) GA Suite ---");
    run_m20_verification_suite(&mig_server, &usr_vol);

    kprintln!("\n--- [Phase 21] Stage M21 CPU FPU/SSE4.2 512B FXSAVE64 Context, Full 19-Offset Commpage v14 & 1 GiB RAM Suite ---");
    run_m21_verification_suite(ctx, &mig_server);

    kprintln!("\n--- [Phase 22] Stage M22 VMA Interval Tree, Lazy File mmap + SharedFilePageCache & Streaming macOS 15.2 Rootfs Suite ---");
    let (_ahci_vtd_domain, macos_vfs) = run_m22_verification_suite(&registry, &mig_server, &vtd);

    kprintln!("\n--- [Phase 23..25] Stage M23..M25 Native Apple dyld-1241.17, libSystem/libobjc/CF, /bin/ps & /bin/bash Suite ---");
    run_m23_m24_m25_verification_suite(&mig_server, &macos_vfs);

    kprintln!("\n--- [Phase 26] Stage M26 Live e1000e BSD Socket Bridge & Native Apple /usr/bin/curl HTTP/HTTPS GA Suite ---");
    run_m26_verification_suite(&mig_server, &macos_vfs, &vtd);

    kprintln!("\n--- [Phase 27..30] Stage M27..M30 4-Core SMP + TLB Shootdown, Universal Fat Mach-O + RW FAT32, PID 1 launchd & USB 3.0 Mass Storage BOT v5.0.0 GA Suite ---");
    run_m27_m28_m29_m30_verification_suite(&pci_mgr, &mig_server, &macos_vfs, &vtd);

    kprintln!("================================================================");
    kprintln!("[M30 COMPLETE] RXNU Framekernel Stage M1..M30 (ktest) ALL VERIFIED!");
    kprintln!("================================================================");
    halt_or_qemu_exit(QemuExitCode::Success)
}

#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod audio_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod gpu_hid_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod intel_gpu_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod production_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod staged_tools_boot;
mod devtools_gui_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod vblk_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod vnet_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod vballoon_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod vscsi_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod vcrypto_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod wdog_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod pvpanic_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod ivshmem_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod sdhci_boot;
#[cfg(all(not(feature = "interactive-shell"), not(feature = "ktest")))]
mod edu_boot;
mod ehci2_boot;
mod lsi53c895a_boot;
mod cxl_type3_boot;
mod virtio_mem_boot;
mod virtio_pmem_boot;
mod i82559c_boot;
mod e1000_82545em_boot;
mod virtio_9p_boot;
mod mptsas_boot;
mod pvscsi_boot;
mod rocker_boot;
mod megasas_boot;
mod ehci_boot;
mod ohci_boot;
mod rtl8139_boot;
mod tulip_boot;
mod vmxnet3_boot;
mod vcon_boot;
mod vsock_boot;

#[cfg(feature = "interactive-shell")]
mod interactive_shell;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m1_m4;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m5_m8;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m9_m12;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m13_m18;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m19_m21;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m22_m26;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
mod phases_m27_m30;

#[cfg(feature = "interactive-shell")]
pub(crate) use interactive_shell::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m1_m4::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m5_m8::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m9_m12::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m13_m18::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m19_m21::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m22_m26::*;
#[cfg(any(feature = "ktest", feature = "interactive-shell"))]
pub(crate) use phases_m27_m30::*;
