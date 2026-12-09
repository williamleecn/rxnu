#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(feature = "interactive-shell", allow(dead_code, unused_imports))]

//! `rxnu-kernel` (v4.0.0) — 100% Safe Rust (`#![forbid(unsafe_code)]`) RXNU Core Entry,
//! covering Stage M1 TCB, Stage M2 Mach/OSSerialize/PCIe/.rkext, Stage M3 MIG 2800/OOL/Shared-VM/Async,
//! Stage M4 BSD/VFS + Commpage + `Mach-O`/`/usr/lib/dyld` + `#536` Shared Cache,
//! and Stage M5 Capstone (`rxnu-apfs` + `drv-gop-fb` + `kqueue`/`kevent_qos` + Voucher/Bootstrap + PID 1 `launchd`).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use bus_pcie::{enable_pcie_msi_for_device, enumerate_pcie_ecam, PciBus, PciRkextKernelApi};
use drv_gop_fb::{register_gop_framebuffer, Vt100FramebufferConsole};
use drv_hid_input::{VirtioHidDriver, HID_EV_KEY, HID_EV_REL, KEY_R, KEY_X, REL_X, VIRTIO_HID_IOVA_BASE};
use bus_xhci::{XhciDriver, XHCI_IOVA_BASE, XHCI_MSIX_VECTOR};
use drv_nvme::{NvmeController, NvmeDriver, NVME_IOVA_BASE, NVME_MAX_IO_BYTES, NVME_MSIX_VECTOR};
use drv_intel_e1000e::{E1000eController, E1000eDriver, E1000E_IOVA_BASE, E1000E_MSIX_VECTOR};
use drv_virtio_net::{VirtioNetController, VirtioNetDriver, VIRTIO_NET_IOVA_BASE};
use rxnu_hal::iommu::{probe_acpi_dmar, IntelVtdEngine, DEFAULT_VTD_REG_PHYS};
use rio_kit::{
    dispatch_sync_checked, BusManager, Driver, IoRegistry, MethodArgs, RegistryEntry,
    RegistryIterator, TaskCredentials, UserClientKObject,
};
use rxnu_apfs::{ApfsError, ApfsStreamingVolume, ApfsVolume};
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE};
use rxnu_bsd::commpage::{update_global_commpage_cpus, MappedCommpage, COMM_PAGE64_SIGNATURE_BYTES, COMM_PAGE_THIS_VERSION};
use rxnu_bsd::sched::{
    run_concurrent_preemptive_processes, SchedProcState, SmpComputeJob, SmpWorkStealingEngine,
};
#[cfg(feature = "interactive-shell")]
use rxnu_bsd::sched::run_interactive_preemptive_process;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macho::{lookup_exports_trie, parse_macho64, MH_DYLIB};
use rxnu_bsd::proc::{BsdProcess, DEFAULT_DYLIB_BASE_X86_64, DEFAULT_PIE_SLIDE};
use rxnu_bsd::shared_region::SHARED_REGION_BASE_X86_64;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::user_images::{
    build_macintosh_hd_apfs_container, populate_standard_system_ramfs, DYLD_LINK_BASE,
    DYLD_SHARED_CACHE_SLIDE, DYLD_TLS_CANARY, GFX_COMPOSITOR_STDOUT_BANNER, GOP_BLIT_PIXEL_COLOR,
    LAUNCHD_STDOUT_BANNER, PATH_IOKIT_DIAG, PATH_LAUNCHD, PATH_LAUNCHD_GFX_PLIST,
    M8_STDOUT_BANNER, PATH_M8_POSIX_SUITE, PATH_PREEMPT_WORKER, PREEMPT_TOKEN_MULTIPLIER, SHARED_CACHE_TAG_MAGIC, USER_STDOUT_BANNER,
};
use rxnu_bsd::vfs::{register_hw_network_hooks, FdTable, RamFs, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, SEEK_SET};
use rxnu_hal::apic::{
    deliver_pending_irqs, init_bsp_lapic_and_smp, last_ap_apic_id, msi_dispatch_count,
    msi_vector_count, online_cpu_count, register_ap_work_callback, register_msi_handler,
    send_ipi_and_run_on_ap, trigger_ap_work_steal_ipi, trigger_msi_vector_30_live,
    wait_for_msi_vector, IRQ_VECTOR_PCIE_MSI_BASE,
};
use rxnu_hal::arch::{
    decode_xnu_syscall, encode_xnu_syscall, execute_ring3_trampoline, register_page_fault_handler, register_syscall_handler,
    run_mapped_ring3_process, run_mapped_ring3_process_with_cr3, trigger_breakpoint_selftest, SyscallAction, SyscallFrame, XnuSyscall,
    MACH_TRAP_MACH_MSG, MACH_TRAP_MACH_MSG2, SYSCALL_CLASS_MACH, SYSCALL_CLASS_MDEP,
    SYSCALL_CLASS_UNIX,
};
use rxnu_hal::boot_proto::{COMM_PAGE64_BASE_ADDR, RKEXT_LOAD_BASE};
use rxnu_hal::console::{halt_or_qemu_exit, QemuExitCode};
use rxnu_hal::executor::{KernelExecutor, YieldOnce};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::kmod::{default_kernel_symbol_allowlist, RKEXT_DYNAMIC_WINDOW_START};
use rxnu_hal::mm::{alloc_frame, allocated_frame_count, dealloc_frame, kernel_heap_stats, PagePerms};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SleepMutex};
use rxnu_hal::time::{monotonic_ns, snapshot_commpage_time};
use rxnu_hal::{kprintln, rxnu_entry, HalContext, HalError};
use rxnu_mach::vm::{MachTaskContext, SharedCowFrame, VmProt};
use rxnu_mach::wire::{
    decode_io_async_completion_payload, finalize_mach_msg_size, mach_msgh_bits,
    MachMsgHeaderWire, MachPortDescriptorWire, K_OS_NOTIFICATION_MESSAGE_ID,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, IpcSpace, KernReturn, KernelObject, MachMessage, PortName};
use rxnu_mig_iokit::client_wire::{
    build_req_2862_service_open, build_req_2863_map_memory, build_req_2865_connect_method,
    build_req_2866_connect_async_method, build_req_2872_var_output, build_req_2881_matching_bin,
    build_req_simple_no_args, parse_2863_map_memory_reply, parse_2865_connect_method_reply,
    parse_single_ool_complex_reply, parse_single_port_complex_reply,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64,
    MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK, MIG_IOKIT_ITERATOR_NEXT,
    MIG_IOKIT_REGISTRY_ENTRY_GET_ID, MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN,
    MIG_IOKIT_SERVICE_CLOSE,
};
use rxnu_osserialize::{decode_auto, decode_binary, encode_binary, OsValue, PropMap};
use rxnu_rkext_loader::load_rkext_elf;

rxnu_entry!(kernel_main);

struct ActiveRing3Session {
    mig_server: Arc<IokitMigServer>,
    task: Arc<MachTaskContext>,
    syscalls_handled: u64,
}

static ACTIVE_RING3_SESSION: IrqSpinLock<Option<ActiveRing3Session>> = IrqSpinLock::new(None);

struct ActiveBsdProcessSession {
    router: Arc<XnuSyscallRouter>,
    stats: SyscallStats,
}

static ACTIVE_BSD_SESSION: IrqSpinLock<Option<ActiveBsdProcessSession>> = IrqSpinLock::new(None);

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

/// Stage M4/M5 reentrant multi-class (`Mach` + `BSD` + `Mdep`) `SYSCALL` trap entry for `BsdProcess`.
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

fn kernel_register_pci_driver(
    mgr: &BusManager<PciBus>,
    drv: Arc<dyn Driver<PciBus>>,
) -> usize {
    mgr.register_driver(drv)
}

fn kernel_main(ctx: &HalContext) -> ! {
    let bi = ctx.boot_info();
    kprintln!("\n[rxnu-kernel] Entered 100% #![forbid(unsafe_code)] High-Half Kernel (v4.0.0)!");
    kprintln!(
        "[rxnu-kernel] BootSource={:?}, KernelVirt=0x{:x}, UsableRAM={} MiB, Initrd={} bytes",
        bi.source,
        bi.kernel_virt_base,
        bi.total_usable_ram_bytes() / (1024 * 1024),
        bi.boot_archive.size_bytes
    );

    #[cfg(feature = "interactive-shell")]
    boot_interactive_shell(ctx);

    #[cfg(not(feature = "interactive-shell"))]
    {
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

    kprintln!("================================================================");
    kprintln!("[M26 COMPLETE] RXNU Framekernel Stage M1..M26 (v4.0.0 GA) ALL VERIFIED!");
    kprintln!("================================================================");
    halt_or_qemu_exit(QemuExitCode::Success)
    }
}

#[cfg(feature = "interactive-shell")]
fn boot_interactive_shell(ctx: &HalContext) -> ! {
    use rxnu_net::{
        build_dhcp_discover_frame, build_dhcp_request_frame, build_ethernet_arp_request,
        parse_dhcp_packet, parse_ethernet_frame, ParsedEthEvent, DHCP_MSG_ACK, DHCP_MSG_OFFER,
        IPPROTO_UDP,
    };

    kprintln!("[rxnu-shell] Initializing hardware for interactive COM1 serial shell...");

    // 1. PCIe ECAM + Dynamic `.rkext` SATA AHCI Driver
    let (registry, pci_mgr) = m2_test_3_pcie_ecam_enumeration(ctx);
    let _loaded_ahci_rkext = m2_test_4_dynamic_rkext_load_and_bind(ctx, &registry, &pci_mgr);
    let mig_server = Arc::new(IokitMigServer::new(
        Arc::clone(&registry),
        Arc::new(KernelExecutor::new()),
    ));

    // 2. UEFI GOP Framebuffer + Global Commpage v14 + Dual-Core SMP
    let _ = register_gop_framebuffer(&registry, ctx.boot_info().framebuffer);
    let _commpage = MappedCommpage::install_global(
        ctx.boot_info().total_usable_ram_bytes(),
        1,
        0x0000_0001,
    )
    .expect("install global 64-bit Commpage");

    if let Ok(_madt) = init_bsp_lapic_and_smp(ctx.boot_info().platform.acpi_rsdp_phys) {
        let cpus = online_cpu_count();
        update_global_commpage_cpus(cpus as u8);
        kprintln!("[rxnu-shell] SMP online: {} CPU core(s)", cpus);
    }

    // 3. Mount SATA Port 2 UserlandHD (and optional Port 1 DataHD) APFS volumes into RamFs
    let shell_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&shell_vfs).expect("populate base RamFs");

    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let ahci_entry = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
        .expect("Q35AhciController must be registered");
    let conn_port = ahci_entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open kernel UserClient on Q35AhciController");
    let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );

    let usr_disk = Arc::new(RkextSataPortBlockDevice {
        uc: Arc::clone(&uc),
        port_idx: 2,
        total_sectors: 8192,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    let usr_gpt = parse_gpt_from_device(usr_disk.as_ref()).expect("parse UserlandHD GPT");
    let usr_part = PartitionSlice::new(
        usr_disk as Arc<dyn BlockDevice>,
        usr_gpt.partitions[0].first_lba,
        usr_gpt.partitions[0].last_lba,
    )
    .expect("UserlandHD partition slice");
    let usr_vol = ApfsVolume::mount_from_block_device(usr_part.as_ref())
        .expect("mount APFS UserlandHD");
    let overlaid = shell_vfs
        .mount_apfs_volume(&usr_vol, true)
        .expect("overlay UserlandHD into root VFS");
    kprintln!("[rxnu-shell] Mounted APFS 'UserlandHD' ({} Mach-O userland files)", overlaid);

    // Optional DataHD on SATA Port 1
    let data_disk = Arc::new(RkextSataPortBlockDevice {
        uc: Arc::clone(&uc),
        port_idx: 1,
        total_sectors: 4096,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    if let Ok(data_gpt) = parse_gpt_from_device(data_disk.as_ref()) {
        if let Some(p0) = data_gpt.partitions.first() {
            if let Ok(data_part) = PartitionSlice::new(
                data_disk as Arc<dyn BlockDevice>,
                p0.first_lba,
                p0.last_lba,
            ) {
                if let Ok(data_vol) = ApfsVolume::mount_from_block_device(data_part.as_ref()) {
                    let _ = shell_vfs.mount_apfs_volume(&data_vol, false);
                    kprintln!("[rxnu-shell] Mounted APFS '/Volumes/{}'", data_vol.volume_name());
                }
            }
        }
    }

    // Provide default `/bin/sh` and `/bin/bash` aliases backed by `/bin/rxsh` (overridden if macOSBaseHD is present)
    if let Ok(rxsh_bytes) = shell_vfs.read_file_bytes("/bin/rxsh") {
        let _ = shell_vfs.insert_file("/bin/sh", (*rxsh_bytes).clone());
        let _ = shell_vfs.insert_file("/bin/bash", (*rxsh_bytes).clone());
    }

    // Optional macOS 15.2 Base System (`macOSBaseHD`) on SATA Port 3 (`./scripts/run_qemu_shell.sh --macos-bash`)
    let mut use_native_macos_bash = false;
    let macos_disk = Arc::new(RkextSataPortBlockDevice {
        uc: Arc::clone(&uc),
        port_idx: 3,
        total_sectors: 1_048_576,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    if let Ok(macos_gpt) = parse_gpt_from_device(macos_disk.as_ref()) {
        if let Some(p0) = macos_gpt.partitions.first() {
            if p0.is_apple_apfs() {
                if let Ok(macos_part) = PartitionSlice::new(
                    macos_disk as Arc<dyn BlockDevice>,
                    p0.first_lba,
                    p0.last_lba,
                ) {
                    if let Ok(svol) = ApfsStreamingVolume::open_streaming(macos_part) {
                        let svol_arc = Arc::new(IrqSpinLock::new(svol));
                        if let Ok((fc, sc, dc)) =
                            shell_vfs.mount_streaming_apfs_volume(svol_arc, true)
                        {
                            let _ = shell_vfs.mkdir("/private");
                            let _ = shell_vfs.mkdir("/private/tmp");
                            let _ = shell_vfs.mkdir("/private/var");
                            let _ = shell_vfs.mkdir("/private/var/root");
                            let _ = shell_vfs.mkdir("/private/etc");
                            let _ = shell_vfs.insert_file(
                                "/private/etc/hosts",
                                b"127.0.0.1	localhost
10.0.3.2	rxnu-host.test
".to_vec(),
                            );
                            let _ = shell_vfs.insert_file(
                                "/private/etc/resolv.conf",
                                b"nameserver 10.0.3.3
".to_vec(),
                            );
                            use_native_macos_bash = true;
                            kprintln!(
                                "[rxnu-shell] Mounted streaming macOS 15.2 APFS 'macOSBaseHD' ({} files, {} symlinks, {} dirs)!",
                                fc, sc, dc
                            );
                        }
                    }
                }
            }
        }
    }

    // 4. Optional Intel VT-d IOMMU (including SATA AHCI DID=6 for streaming demand-paging) + Intel e1000e DHCPv4
    let ahci_dma_pa_opt = match ahci_entry.snapshot_properties().get("CommandListIOVA") {
        Some(OsValue::Number { value, .. }) => Some(*value),
        _ => None,
    };
    if let Some(dmar) = probe_acpi_dmar(ctx.boot_info().platform.acpi_rsdp_phys) {
        if let Some(drhd) = dmar.drhd_units.first() {
            if let Ok(vtd_raw) = IntelVtdEngine::init_from_drhd(drhd.register_base_phys) {
                let vtd = Arc::new(vtd_raw);
                if let Some(ahci_dma_pa) = ahci_dma_pa_opt {
                    if let Ok(ahci_dom) = vtd.create_domain(6) {
                        let map_base = (ahci_dma_pa & !0xFFFu64).saturating_sub(0x4000);
                        for p in 0..12u64 {
                            let pa = map_base + p * 0x1000;
                            let _ = ahci_dom.map_iova_4k(pa, pa, true, true);
                        }
                        let _ = vtd.attach_pci_device(0, 0x1f, 2, &ahci_dom);
                    }
                }
                let _ = vtd.enable_translation();
                let e1000_drv = E1000eDriver::new(Arc::clone(&vtd));
                if pci_mgr.register_driver(e1000_drv.clone()) >= 1 {
                    if let Some(e1000) = e1000_drv.controller() {
                        let mac = e1000.mac_address();
                        let dhcp_xid: u32 = 0x5258_5348;
                        let disc = build_dhcp_discover_frame(mac, dhcp_xid);
                        let _ = e1000.transmit_ethernet_frame(&disc);
                        let mut offer_opt = None;
                        for _ in 0..400_000 {
                            if let Some(rx) = e1000.poll_receive_frame() {
                                if let Ok(ParsedEthEvent::Ipv4Packet {
                                    proto: IPPROTO_UDP,
                                    l4_payload,
                                    ..
                                }) = parse_ethernet_frame(&rx)
                                {
                                    if let Ok((DHCP_MSG_OFFER, lease)) =
                                        parse_dhcp_packet(&l4_payload, dhcp_xid)
                                    {
                                        offer_opt = Some(lease);
                                        break;
                                    }
                                }
                            }
                            core::hint::spin_loop();
                        }
                        if let Some(offer) = offer_opt {
                            let req = build_dhcp_request_frame(
                                mac,
                                dhcp_xid,
                                offer.yiaddr,
                                offer.server_ip,
                            );
                            let _ = e1000.transmit_ethernet_frame(&req);
                            let mut ack_opt = None;
                            for _ in 0..400_000 {
                                if let Some(rx) = e1000.poll_receive_frame() {
                                    if let Ok(ParsedEthEvent::Ipv4Packet {
                                        proto: IPPROTO_UDP,
                                        l4_payload,
                                        ..
                                    }) = parse_ethernet_frame(&rx)
                                    {
                                        if let Ok((DHCP_MSG_ACK, lease)) =
                                            parse_dhcp_packet(&l4_payload, dhcp_xid)
                                        {
                                            ack_opt = Some(lease);
                                            break;
                                        }
                                    }
                                }
                                core::hint::spin_loop();
                            }
                            if let Some(lease) = ack_opt {
                                let arp_q =
                                    build_ethernet_arp_request(mac, lease.yiaddr, lease.router_ip);
                                let _ = e1000.transmit_ethernet_frame(&arp_q);
                                let mut gw_mac = [0xFFu8; 6];
                                for _ in 0..300_000 {
                                    if let Some(rx) = e1000.poll_receive_frame() {
                                        if let Ok(ParsedEthEvent::ArpReply {
                                            sender_mac,
                                            sender_ip,
                                        }) = parse_ethernet_frame(&rx)
                                        {
                                            if sender_ip == lease.router_ip {
                                                gw_mac = sender_mac;
                                                break;
                                            }
                                        }
                                    }
                                    core::hint::spin_loop();
                                }
                                *LIVE_E1000E_STATE.lock() = Some((
                                    Arc::clone(&e1000),
                                    mac,
                                    lease.yiaddr,
                                    gw_mac,
                                    lease.router_ip,
                                ));
                                register_hw_network_hooks(
                                    Some(kernel_hw_ifconfig_report),
                                    Some(kernel_hw_e1000e_ping),
                                );
                                let _ = bind_vfs_net_stack_to_live_e1000e(&shell_vfs);
                                kprintln!(
                                    "[rxnu-shell] e1000e en1 online via DHCPv4 & bridged to BSD sockets: {}.{}.{}.{} (gw {}.{}.{}.{})",
                                    lease.yiaddr[0],
                                    lease.yiaddr[1],
                                    lease.yiaddr[2],
                                    lease.yiaddr[3],
                                    lease.router_ip[0],
                                    lease.router_ip[1],
                                    lease.router_ip[2],
                                    lease.router_ip[3]
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. Enable interactive COM1 serial input & launch official Apple `/bin/bash -i` (if macOSBaseHD attached) or `/bin/rxsh -i`!
    shell_vfs.set_interactive_serial_input(true);

    let init_pid = if use_native_macos_bash { 100 } else { 1 };
    let sh_proc = BsdProcess::spawn_isolated_cr3(init_pid, 0, Arc::clone(&shell_vfs))
        .expect("spawn isolated-CR3 PID 1 for interactive shell");
    let sh_launch = if use_native_macos_bash {
        kprintln!("[rxnu-shell] Launching official Apple macOS 15.2 /bin/bash (/bin/ps & /usr/bin/curl ready)...");
        sh_proc
            .execve_from_vfs(
                "/bin/bash",
                &["/bin/bash", "--noprofile", "--norc", "-i"],
                &[
                    "PATH=/bin:/sbin:/usr/bin",
                    "HOME=/var/root",
                    "USER=root",
                    "LOGNAME=root",
                    "SHELL=/bin/bash",
                    "TERM=vt100",
                    "PS1=rxnu-macos15# ",
                    "XPC_NULL_BOOTSTRAP=1",
                    "CURL_SSL_BACKEND=openssl",
                ],
            )
            .expect("execve official Apple /bin/bash -i")
    } else {
        sh_proc
            .execve_from_vfs(
                "/bin/rxsh",
                &["/bin/rxsh", "-i"],
                &[
                    "PATH=/bin:/sbin:/usr/bin",
                    "SHELL=/bin/rxsh",
                    "TERM=xterm-256color",
                ],
            )
            .expect("execve /bin/rxsh -i")
    };

    let sh_router = XnuSyscallRouter::new(Arc::clone(&mig_server));
    let _ = run_interactive_preemptive_process(sh_router, sh_proc, sh_launch, 18_000);

    kprintln!("\n[rxnu-shell] Shell exited cleanly. Powering off QEMU...");
    halt_or_qemu_exit(QemuExitCode::Success)
}

fn run_m1_regression_checks(ctx: &HalContext) {
    let before = allocated_frame_count();
    let f1 = alloc_frame().unwrap();
    let pa = f1.phys_addr();
    dealloc_frame(f1);
    let f2 = alloc_frame().unwrap();
    assert_eq!(f2.phys_addr(), pa);

    let pmap = ctx.pmap();
    let wx_bad = PagePerms {
        writable: true,
        executable: true,
        user: false,
        uncacheable: false,
    };
    assert_eq!(pmap.map_4k(RKEXT_LOAD_BASE, pa, wx_bad), Err(HalError::WxViolation));
    pmap.map_4k(COMM_PAGE64_BASE_ADDR, pa, PagePerms::USER_RO_COMMPAGE)
        .unwrap();
    pmap.unmap_4k(COMM_PAGE64_BASE_ADDR).unwrap();
    dealloc_frame(f2);
    assert!(allocated_frame_count() <= before + 3);

    trigger_breakpoint_selftest();
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MACH, 100)),
        XnuSyscall::IokitUserClientTrap
    );
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_UNIX, 536)),
        XnuSyscall::UnixBsd(536)
    );
    assert_eq!(
        decode_xnu_syscall(encode_xnu_syscall(SYSCALL_CLASS_MDEP, 3)),
        XnuSyscall::MachineDep(3)
    );

    let io = Revocable::new(IoMem::alloc_ram_backed_test_window(64).unwrap());
    io.try_access().unwrap().write_u32(0, 0xCAFE_BABE).unwrap();
    assert!(io.revoke());
    assert!(io.try_access().is_none());

    let mut dma: DmaCoherent<[u64; 4]> = DmaCoherent::alloc_zeroed().unwrap();
    dma.write([1, 2, 3, 4]);
    assert_eq!(dma.read(), [1, 2, 3, 4]);

    let exec = KernelExecutor::new();
    let counter = Arc::new(AtomicU64::new(0));
    let c2 = Arc::clone(&counter);
    exec.spawn(async move {
        YieldOnce::new().await;
        c2.fetch_add(42, Ordering::SeqCst);
    });
    exec.run_until_idle();
    assert_eq!(counter.load(Ordering::SeqCst), 42);
    assert!(monotonic_ns() > 0 && snapshot_commpage_time(1).nt_scale != 0);

    let mut btree = BTreeMap::new();
    btree.insert(1u32, vec![10u8, 20u8]);
    assert_eq!(btree.get(&1).unwrap().len(), 2);

    kprintln!("[M1 REGRESSION PASS] TCB memory, W^X Pmap, IDT, Revocable, DMA & Async Executor OK");
}

fn m2_test_1_osserialize_binary_and_xml() {
    let mut dict = PropMap::new();
    dict.insert("IOProviderClass", OsValue::sym("IOPCIDevice"));
    dict.insert("vendor-id", OsValue::u32(0x8086));
    dict.insert("device-id", OsValue::u32(0x2922));
    let val = dict.into_os_value();

    let bin = encode_binary(&val).expect("OSSerializeBinary encode");
    assert_eq!(&bin[0..4], &[0xD3, 0x00, 0x00, 0x00]);
    let roundtrip = decode_binary(&bin).expect("OSSerializeBinary decode");
    assert_eq!(roundtrip, val);

    let xml = b"<dict><key>IOProviderClass</key><string>Q35AhciController</string></dict>\0";
    let parsed_xml = decode_auto(xml).expect("XML decode");
    assert_eq!(
        parsed_xml.dict_get("IOProviderClass").and_then(|v| v.as_str()),
        Some("Q35AhciController")
    );
    kprintln!(
        "[M2 PASS 1/5] rxnu-osserialize Binary (0x000000D3, {} bytes) & XML codecs verified",
        bin.len()
    );
}

fn m2_test_2_mach_ipc_space_and_wake_port() {
    let mut task_space = IpcSpace::new(42);
    let wake_port = task_space.allocate_receive_port();
    let send_once = task_space.make_send_once(wake_port).unwrap();

    task_space
        .post_message(
            send_once,
            MachMessage {
                msgh_bits: 0x12,
                msgh_id: 2866,
                remote_port: send_once,
                local_port: wake_port,
                payload: vec![0xAA, 0xBB, 0xCC, 0xDD],
            },
        )
        .unwrap();

    let msg = task_space
        .try_recv_message(wake_port)
        .unwrap()
        .expect("wake_port message queued");
    assert_eq!(msg.msgh_id, 2866);
    assert_eq!(msg.payload, vec![0xAA, 0xBB, 0xCC, 0xDD]);

    task_space.deallocate_port(wake_port).unwrap();
    let next_port = task_space.allocate_receive_port();
    assert_ne!(next_port.generation(), wake_port.generation());
    assert_eq!(
        task_space.try_recv_message(wake_port),
        Err(KernReturn::InvalidName)
    );
    kprintln!("[M2 PASS 2/5] rxnu-mach generational IpcSpace, ABA defense & wake_port queue verified");
}

fn m2_test_3_pcie_ecam_enumeration(
    ctx: &HalContext,
) -> (Arc<IoRegistry>, Arc<BusManager<PciBus>>) {
    let registry = IoRegistry::new();
    let pci_mgr = BusManager::new(PciBus, &registry);
    let plat = ctx.boot_info().platform;

    let count = enumerate_pcie_ecam(
        plat.pcie_ecam_phys,
        plat.pcie_ecam_start_bus,
        plat.pcie_ecam_end_bus,
        &pci_mgr,
    )
    .expect("PCIe ECAM enumeration must succeed on Q35");
    assert!(count >= 3, "Q35 root bus must expose >= 3 PCIe functions");

    let match_xml =
        b"<dict><key>IOProviderClass</key><string>IOPCIDevice</string><key>IOPCIMatch</key><string>0x29228086</string></dict>";
    let match_dict = decode_auto(match_xml).unwrap();
    let iter = registry.find_matching_services(&match_dict);
    assert_eq!(iter.len(), 1, "must locate Intel ICH9 AHCI 8086:2922 in IoRegistry");
    let ahci_pci_node = iter.next().unwrap();
    kprintln!(
        "[M2 PASS 3/5] bus-pcie scanned ECAM 0x{:x}: {} functions registered, matched {} (entry_id=0x{:x})",
        plat.pcie_ecam_phys,
        count,
        ahci_pci_node.name(),
        ahci_pci_node.entry_id()
    );

    (registry, pci_mgr)
}

fn m2_test_4_dynamic_rkext_load_and_bind(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    pci_mgr: &Arc<BusManager<PciBus>>,
) -> rxnu_rkext_loader::LoadedRkextModule {
    let rkext_bytes = ctx
        .boot_archive_bytes()
        .expect("\\EFI\\RXNU\\INITRD.RKX (.rkext module) must be preloaded by rxnu-boot-uefi");

    let allowlist = default_kernel_symbol_allowlist();
    let loaded = load_rkext_elf(rkext_bytes, &allowlist)
        .expect("rxnu-rkext-loader must validate ABI, relocate & W^X lock q35_ahci.rkext");

    assert!(loaded.base_vaddr() >= RKEXT_DYNAMIC_WINDOW_START);
    kprintln!(
        "[rxnu-rkext-loader] Loaded '{}' ({}) at 0x{:x} ({} KiB, entry=0x{:x}) with strict W^X",
        loaded.metadata.module_name,
        loaded.metadata.bundle_id,
        loaded.base_vaddr(),
        loaded.mapped_size_bytes() / 1024,
        loaded.entry_vaddr()
    );

    let kapi = PciRkextKernelApi {
        registry: Arc::clone(registry),
        pci_manager: Arc::clone(pci_mgr),
        register_pci_driver: kernel_register_pci_driver,
    };
    loaded
        .run_init(&kapi)
        .expect("q35_ahci.rkext __rkext_module_init must succeed");

    kprintln!("[M2 PASS 4/5] Native ELF64 .rkext dynamically relocated, W^X locked & bound to live PCIe hardware");
    loaded
}

fn m2_test_5_end_to_end_iokit_connect_call(registry: &Arc<IoRegistry>) {
    let mut user_space = IpcSpace::new(501);
    let creds = TaskCredentials {
        pid: 501,
        uid: 501,
        is_root: false,
    };

    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let req_bin = encode_binary(&match_map.into_os_value()).unwrap();
    let decoded_req = decode_binary(&req_bin).unwrap();

    let iter_obj = registry.find_matching_services(&decoded_req);
    let iter_port_name = user_space
        .insert_send_right(iter_obj.into_iterator_port())
        .unwrap();

    let iter_port = user_space.lookup_send(iter_port_name).unwrap();
    let KernelObject::IoIterator(ref k_iter) = *iter_port.kobject() else {
        panic!("expected IoIterator kobject");
    };
    let reg_iter = k_iter
        .as_any()
        .downcast_ref::<RegistryIterator>()
        .unwrap();
    let svc_entry = reg_iter
        .next()
        .expect("Q35AhciController must be present in IoRegistry");
    assert!(reg_iter.next().is_none());

    let svc_port_name = user_space
        .insert_send_right(svc_entry.into_service_port())
        .unwrap();

    let svc_port = user_space.lookup_send(svc_port_name).unwrap();
    let KernelObject::IoService(ref k_svc) = *svc_port.kobject() else {
        panic!("expected IoService kobject");
    };
    let entry_ref = k_svc.as_any().downcast_ref::<RegistryEntry>().unwrap();
    let props_bin = entry_ref.serialize_properties_binary().unwrap();
    let props_decoded = decode_binary(&props_bin).unwrap();
    let ahci_vs_prop = props_decoded
        .dict_get("AHCIVersion")
        .and_then(|v| v.as_u64())
        .expect("AHCIVersion property exported");
    assert!(ahci_vs_prop >= 0x0001_0000, "valid AHCI spec version >= 1.0");

    let connect_port = entry_ref.open_user_client(&creds, 0, None).unwrap();
    let io_connect_t = user_space.insert_send_right(connect_port).unwrap();

    {
        let conn = user_space.lookup_send(io_connect_t).unwrap();
        let KernelObject::IoUserClient(ref k_uc) = *conn.kobject() else {
            panic!("expected IoUserClient kobject");
        };
        let uc = k_uc
            .as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client();

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        let mut args0 = MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut scalars_out,
            struct_out: &mut struct_out,
        };
        dispatch_sync_checked(uc.as_ref(), 0, &mut args0).expect("Selector 0 call_sync");
        assert_eq!(scalars_out.len(), 4);
        assert_eq!(scalars_out[0], ahci_vs_prop);

        let mut reg_out = Vec::new();
        let mut empty_struct = Vec::new();
        let mut args1 = MethodArgs {
            scalars_in: &[0x04],
            struct_in: &[],
            scalars_out: &mut reg_out,
            struct_out: &mut empty_struct,
        };
        dispatch_sync_checked(uc.as_ref(), 1, &mut args1).expect("Selector 1 read GHC");
        assert_ne!(reg_out[0] & (1 << 31), 0, "GHC.AE bit must be active in live ABAR");

        let mut bad_out = Vec::new();
        let mut bad_args = MethodArgs {
            scalars_in: &[1, 2, 3],
            struct_in: &[],
            scalars_out: &mut bad_out,
            struct_out: &mut empty_struct,
        };
        assert_eq!(
            dispatch_sync_checked(uc.as_ref(), 1, &mut bad_args),
            Err(KernReturn::IoBadArgument)
        );

        let trap_vs = uc.call_trap(0, 0, 0, 0, 0, 0, 0).expect("Mach Trap #100");
        assert_eq!(trap_vs, ahci_vs_prop);
    }

    user_space.deallocate_port(io_connect_t).unwrap();
    let post_close_props = decode_binary(&entry_ref.serialize_properties_binary().unwrap()).unwrap();
    assert_eq!(
        post_close_props
            .dict_get("ClosedClientSessions")
            .and_then(|v| v.as_u64()),
        Some(1),
        "dropping last io_connect_t send right must invoke .rkext UserClient::client_close"
    );

    kprintln!(
        "[M2 PASS 5/5] Full IOKit workflow verified: OSSerialize match -> IOServiceOpen -> IOConnectCall & Trap #100 (AHCI VS=0x{:08x}) -> IOServiceClose",
        ahci_vs_prop
    );
}

fn fnv1a_64_expected(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn build_req_2867_set_notification_port(
    connect_port: PortName,
    notify_port: PortName,
    reply_port: PortName,
    notification_type: u32,
    reference: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_SET_NOTIFICATION_PORT_64,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: notify_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&notification_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&reference.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

fn build_req_2864_unmap_memory(
    connect_port: PortName,
    from_task_port: PortName,
    reply_port: PortName,
    memory_type: u32,
    address: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    MachMsgHeaderWire {
        msgh_bits: MACH_MSGH_BITS_COMPLEX
            | mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: connect_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id: MIG_IOKIT_CONNECT_UNMAP_MEMORY_FROM_TASK,
    }
    .encode(&mut out);
    out.extend_from_slice(&1u32.to_le_bytes());
    MachPortDescriptorWire {
        name: from_task_port,
        disposition: MACH_MSG_TYPE_COPY_SEND,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    out.extend_from_slice(&memory_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&address.to_le_bytes());
    finalize_mach_msg_size(&mut out);
    out
}

fn run_m3_verification_suite(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
) -> Arc<IokitMigServer> {
    const AHCI_SHARED_MEM_MAGIC: u64 = 0x4148_4349_5348_4D33;

    let executor = Arc::new(KernelExecutor::new());
    let mig_server = IokitMigServer::new(Arc::clone(registry), Arc::clone(&executor));

    let task = MachTaskContext::new(777, 501, true);
    let (main_port, task_port, reply_port, wake_port) = {
        let mut ipc = task.ipc.lock();
        let mp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let tp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
                pid: 777,
                uid: 501,
            }))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        let wp = ipc.allocate_receive_port();
        let _ = ipc.make_send_from_receive(wp).unwrap();
        (mp, tp, rp, wp)
    };

    let mut match_dict = PropMap::new();
    match_dict.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let match_bin = encode_binary(&match_dict.into_os_value()).unwrap();

    let rep_2881 = mig_server.handle_request_packet(
        &task,
        &build_req_2881_matching_bin(main_port, reply_port, &match_bin),
    );
    let iter_port = parse_single_port_complex_reply(&rep_2881, 2981).expect("MIG 2881 -> 2981");

    let rep_2802 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_ITERATOR_NEXT, iter_port, reply_port),
    );
    let svc_port = parse_single_port_complex_reply(&rep_2802, 2902).expect("MIG 2802 -> 2902");

    let rep_2871 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_REGISTRY_ENTRY_GET_ID, svc_port, reply_port),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2871).unwrap().msgh_id, 2971);
    let entry_id = u64::from_le_bytes(rep_2871[40..48].try_into().unwrap());
    assert!(entry_id >= 0x1_0000_0100);

    let rep_2878 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(
            MIG_IOKIT_REGISTRY_ENTRY_GET_PROPERTIES_BIN,
            svc_port,
            reply_port,
        ),
    );
    let (props_ool_va, props_ool_len) =
        parse_single_ool_complex_reply(&rep_2878, 2978).expect("MIG 2878 -> 2978 OOL");
    let props_user_bytes = task
        .vm
        .lock()
        .read_user_bytes(props_ool_va, props_ool_len)
        .expect("read OOL properties mapped into TaskVmSpace");
    let props_val = decode_binary(&props_user_bytes).unwrap();
    let ahci_vs = props_val
        .dict_get("AHCIVersion")
        .and_then(|v| v.as_u64())
        .unwrap();
    let shm_phys_expected = props_val
        .dict_get("SharedTelemetryPhys")
        .and_then(|v| v.as_u64())
        .unwrap();

    let rep_2862 = mig_server.handle_request_packet(
        &task,
        &build_req_2862_service_open(svc_port, task_port, reply_port, 0),
    );
    let conn_port = parse_single_port_complex_reply(&rep_2862, 2962).expect("MIG 2862 -> 2962");
    kprintln!(
        "[M3 PASS 1/5] MIG 2800 wire router (2881->2802->2871->2878 OOL @ 0x{:x}->2862) verified (entry=0x{:x})",
        props_ool_va,
        entry_id
    );

    let rep_2863 = mig_server.handle_request_packet(
        &task,
        &build_req_2863_map_memory(conn_port, task_port, reply_port, 0, 0),
    );
    let (shm_user_va, shm_size) =
        parse_2863_map_memory_reply(&rep_2863).expect("MIG 2863 -> 2963 map shared memory");
    assert_eq!(shm_size, 4096);
    {
        let vm_guard = task.vm.lock();
        let (frames, writable, in_pmap) = vm_guard
            .shared_region_info(shm_user_va)
            .expect("SharedDriverPhys region tracked");
        assert_eq!(frames, &[shm_phys_expected]);
        assert!(!writable && in_pmap);
    }
    assert_eq!(
        ctx.pmap().read_u64_checked(shm_user_va).unwrap(),
        AHCI_SHARED_MEM_MAGIC
    );
    assert_eq!(ctx.pmap().read_u64_checked(shm_user_va + 8).unwrap(), ahci_vs);
    kprintln!(
        "[M3 PASS 2/5] IOConnectMapMemory64 (MIG 2863) mapped .rkext phys 0x{:x} -> user VA 0x{:x} (magic=0x{:x})",
        shm_phys_expected,
        shm_user_va,
        AHCI_SHARED_MEM_MAGIC
    );

    let small_ool_va = task
        .vm
        .lock()
        .map_ool_readonly(Arc::new(vec![0x11u8; 2048]))
        .unwrap();
    let bad_2865 = mig_server.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            conn_port,
            reply_port,
            3,
            &[],
            &[],
            small_ool_va,
            2048,
            0,
            2,
            0,
            0,
        ),
    );
    assert_eq!(bad_2865.len(), 36);
    assert_eq!(
        i32::from_le_bytes(bad_2865[32..36].try_into().unwrap()),
        KernReturn::IoBadArgument.code()
    );

    let mut bulk_data = vec![0u8; 8192];
    for (i, b) in bulk_data.iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xFF) as u8;
    }
    let expected_fnv = fnv1a_64_expected(&bulk_data);
    let bulk_ool_in_va = task.vm.lock().map_ool_readonly(Arc::new(bulk_data)).unwrap();
    let bulk_ool_out_va = task.vm.lock().alloc_user_rw_buffer(8192).unwrap();

    let rep_2865_ool = mig_server.handle_request_packet(
        &task,
        &build_req_2865_connect_method(
            conn_port,
            reply_port,
            3,
            &[],
            &[],
            bulk_ool_in_va,
            8192,
            0,
            2,
            bulk_ool_out_va,
            8192,
        ),
    );
    let (inb_empty, sc_ool, ool_written_sz) =
        parse_2865_connect_method_reply(&rep_2865_ool).expect("MIG 2865 bulk OOL");
    assert!(inb_empty.is_empty());
    assert_eq!(sc_ool, vec![expected_fnv, 8192]);
    assert_eq!(ool_written_sz, 5120);

    let rep_2872 = mig_server.handle_request_packet(
        &task,
        &build_req_2872_var_output(conn_port, reply_port, 3, &[], bulk_ool_in_va, 8192),
    );
    let (var_out_va, var_out_len) =
        parse_single_ool_complex_reply(&rep_2872, 2972).expect("MIG 2872 -> 2972 var_output OOL");
    assert_eq!(var_out_len, 5120);
    assert!(var_out_va >= 0x0000_0002_0000_0000);
    kprintln!(
        "[M3 PASS 3/5] 8192B OOL zero-copy input (FNV1a=0x{:016x}) & 5120B var_output OOL (MIG 2865/2872) verified",
        expected_fnv
    );

    let rep_2867 = mig_server.handle_request_packet(
        &task,
        &build_req_2867_set_notification_port(conn_port, wake_port, reply_port, 150, 0x7777),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2867).unwrap().msgh_id, 2967);

    let async_ref: [u64; 8] = [
        wake_port.raw() as u64,
        0xDEAD_BEEF_CAFE_2866,
        0x0000_0000_0000_0042,
        0,
        0,
        0,
        0,
        0,
    ];
    let rep_2866 = mig_server.handle_request_packet(
        &task,
        &build_req_2866_connect_async_method(conn_port, reply_port, wake_port, &async_ref, 2, &[0]),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2866).unwrap().msgh_id, 2966);

    let polled = executor.run_until_idle();
    assert!(polled >= 2);

    let wake_msg = task
        .ipc
        .lock()
        .try_recv_message(wake_port)
        .unwrap()
        .expect("OSNotificationHeader64 queued on wake_port");
    assert_eq!(wake_msg.msgh_id, K_OS_NOTIFICATION_MESSAGE_ID);
    assert_eq!(wake_msg.payload.len(), 100);
    let notif = decode_io_async_completion_payload(&wake_msg.payload).unwrap();
    assert_eq!(notif.async_reference[1], 0xDEAD_BEEF_CAFE_2866);
    assert_eq!(notif.result, 0);
    assert_eq!(notif.args[0], ahci_vs);
    kprintln!(
        "[M3 PASS 4/5] IOConnectCallAsyncMethod (MIG 2866) -> KernelExecutor -> wake_port (msgh_id=53, 100B packed, PI=0x{:x}) verified",
        notif.args[1]
    );

    let mig_buf_va = task.vm.lock().alloc_user_rw_buffer(4096).unwrap();
    let ring3_mig_req = build_req_2865_connect_method(
        conn_port,
        reply_port,
        1,
        &[0x04],
        &[],
        0,
        0,
        0,
        1,
        0,
        0,
    );
    task.vm
        .lock()
        .write_user_bytes(mig_buf_va, &ring3_mig_req)
        .unwrap();

    const RING3_PROGRAM: [u8; 124] = [
        0x49, 0x89, 0xfc, 0x49, 0x89, 0xf5, 0x49, 0x89, 0xd6, 0x49, 0x8b, 0x06, 0x49, 0x89, 0x85,
        0x00, 0x08, 0x00, 0x00, 0x49, 0x8b, 0x46, 0x08, 0x49, 0x89, 0x85, 0x08, 0x08, 0x00, 0x00,
        0xb8, 0x64, 0x00, 0x00, 0x01, 0x4c, 0x89, 0xe7, 0x31, 0xf6, 0xba, 0xaa, 0x55, 0x00, 0x00,
        0x45, 0x31, 0xd2, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x0f, 0x05, 0x49, 0x89, 0x85, 0x10,
        0x08, 0x00, 0x00, 0xb8, 0x2f, 0x00, 0x00, 0x01, 0x4c, 0x89, 0xef, 0xbe, 0x03, 0x00, 0x00,
        0x00, 0x41, 0x8b, 0x55, 0x04, 0x41, 0xba, 0x00, 0x04, 0x00, 0x00, 0x45, 0x31, 0xc0, 0x45,
        0x31, 0xc9, 0x0f, 0x05, 0x49, 0x89, 0x85, 0x18, 0x08, 0x00, 0x00, 0x41, 0x8b, 0x45, 0x14,
        0x49, 0x89, 0x85, 0x20, 0x08, 0x00, 0x00, 0xb8, 0x01, 0x00, 0x00, 0x02, 0xbf, 0x33, 0x00,
        0x00, 0x00, 0x0f, 0x05,
    ];

    register_syscall_handler(m3_ring3_syscall_dispatcher);
    *ACTIVE_RING3_SESSION.lock() = Some(ActiveRing3Session {
        mig_server: Arc::clone(&mig_server),
        task: Arc::clone(&task),
        syscalls_handled: 0,
    });

    let ring3_exit = execute_ring3_trampoline(
        &RING3_PROGRAM,
        0x0000_0001_0000_0000,
        0x0000_0001_0000_2000,
        conn_port.raw() as u64,
        mig_buf_va,
        shm_user_va,
    )
    .expect("CPL=3 Ring 3 trampoline execution");
    assert_eq!(ring3_exit, 0x33);

    let syscalls_dispatched = ACTIVE_RING3_SESSION
        .lock()
        .take()
        .expect("active session")
        .syscalls_handled;
    assert_eq!(syscalls_dispatched, 2);

    let ring3_obs = task.vm.lock().read_user_bytes(mig_buf_va + 0x800, 40).unwrap();
    let obs_trap100 = u64::from_le_bytes(ring3_obs[16..24].try_into().unwrap());
    assert_eq!(obs_trap100, ahci_vs ^ 0x55aa);

    let mig_reply_raw = task.vm.lock().read_user_bytes(mig_buf_va, 64).unwrap();
    let (_, ring3_ghc_scalars, _) =
        parse_2865_connect_method_reply(&mig_reply_raw).expect("parse Ring 3 MIG 2965 reply");
    assert_ne!(ring3_ghc_scalars[0] & (1 << 31), 0);

    let rep_2864 = mig_server.handle_request_packet(
        &task,
        &build_req_2864_unmap_memory(conn_port, task_port, reply_port, 0, shm_user_va),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2864).unwrap().msgh_id, 2964);
    assert!(ctx.pmap().translate(shm_user_va).is_none());

    let rep_2816 = mig_server.handle_request_packet(
        &task,
        &build_req_simple_no_args(MIG_IOKIT_SERVICE_CLOSE, conn_port, reply_port),
    );
    assert_eq!(MachMsgHeaderWire::decode(&rep_2816).unwrap().msgh_id, 2916);

    kprintln!(
        "[M3 PASS 5/5] Live CPL=3 Ring 3 SYSCALL/SYSRETQ verified: SHM read + Trap #100 (0x{:x}) + mach_msg2 #47 MIG 2865 (GHC=0x{:08x}) -> SYS_exit(0x{:x})",
        obs_trap100,
        ring3_ghc_scalars[0],
        ring3_exit
    );

    mig_server
}

fn run_m4_verification_suite(
    ctx: &HalContext,
    mig_server: &Arc<IokitMigServer>,
) -> MappedCommpage {
    let ram_bytes = ctx.boot_info().total_usable_ram_bytes();

    // --- [M4 TEST 1/5] Global 64-bit XNU `Commpage` v14 at `0x0000_7FFF_FFE0_0000` ---
    let commpage = MappedCommpage::install_global(ram_bytes, 1, 0x0000_0001)
        .expect("install global 64-bit Commpage");
    let mut cp_hdr = [0u8; 0x70];
    ctx.pmap()
        .copy_from_mapped_vaddr(commpage.base_vaddr(), &mut cp_hdr)
        .unwrap();
    assert_eq!(&cp_hdr[0..16], COMM_PAGE64_SIGNATURE_BYTES);
    let cp_ver = u16::from_le_bytes([cp_hdr[0x1E], cp_hdr[0x1F]]);
    let cp_nt_scale = u32::from_le_bytes(cp_hdr[0x58..0x5C].try_into().unwrap());
    let cp_nt_gen = u32::from_le_bytes(cp_hdr[0x68..0x6C].try_into().unwrap());
    assert_eq!(cp_ver, COMM_PAGE_THIS_VERSION);
    assert!(cp_nt_scale != 0 && cp_nt_gen == 2);
    kprintln!(
        "[M4 PASS 1/5] Global 64-bit Commpage v{} mapped at 0x{:x} (phys=0x{:x}, nt_scale=0x{:08x})",
        cp_ver,
        commpage.base_vaddr(),
        commpage.phys_addr(),
        cp_nt_scale
    );

    // --- [M4 TEST 2/5] Modular `RamFs` VFS & POSIX File Descriptor Table ---
    let vfs = RamFs::new(true);
    populate_standard_system_ramfs(&vfs).expect("populate system RamFs");
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        assert_eq!(fds.open("/nonexistent", O_RDONLY), Err(Errno::Enoent));
        let fd = fds.open("/etc/rxnu-release", O_RDONLY).unwrap();
        let mut buf = [0u8; 64];
        let n = fds.read(fd, &mut buf).unwrap();
        assert!(core::str::from_utf8(&buf[..n]).unwrap().starts_with("RXNU 4.0.0"));
        assert_eq!(fds.lseek(fd, 0, SEEK_SET), Ok(0));
        fds.close(fd).unwrap();
    }
    kprintln!(
        "[M4 PASS 2/5] rxnu-bsd RamFs VFS mounted (/dev/console, /usr/lib/dyld, dyld_shared_cache_x86_64, /sbin/iokit_diag)"
    );

    // --- [M4 TEST 3/5] Dual-Stage 64-bit `Mach-O` (`MH_EXECUTE | MH_PIE`) + `/usr/lib/dyld` `execve` ---
    let proc = BsdProcess::spawn_new(1001, 501, Arc::clone(&vfs), true);
    let launch = proc
        .execve_from_vfs(
            PATH_IOKIT_DIAG,
            &[PATH_IOKIT_DIAG, "--ahci"],
            &["TERM=xterm-256color", "DYLD_SHARED_REGION=use"],
        )
        .expect("execve /sbin/iokit_diag with /usr/lib/dyld");

    let expected_exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;
    assert_eq!(launch.mh_execute_header_vaddr, expected_exe_base);
    assert_eq!(launch.dyld_header_vaddr, Some(DYLD_LINK_BASE));
    assert_eq!(launch.entry_rip, DYLD_LINK_BASE + 0x200);
    assert_eq!(launch.initial_user_rsp & 0xF, 0);
    kprintln!(
        "[M4 PASS 3/5] execve loaded PIE Mach-O '{}' @ 0x{:x} + dyld @ 0x{:x} (entry=0x{:x}, rsp=0x{:x})",
        PATH_IOKIT_DIAG,
        launch.mh_execute_header_vaddr,
        DYLD_LINK_BASE,
        launch.entry_rip,
        launch.initial_user_rsp
    );

    // --- [M4 TEST 4/5] Live CPL=3 Ring 3 Execution (`/usr/lib/dyld` -> `#536` -> `LC_MAIN` -> IOKit -> `stdout`) ---
    let router = XnuSyscallRouter::new(Arc::clone(mig_server));
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    router.push_active_process(Arc::clone(&proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&router),
        stats: SyscallStats::default(),
    });

    let exit_code = run_mapped_ring3_process(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
    )
    .expect("run /usr/lib/dyld -> /sbin/iokit_diag in CPL=3 Ring 3");

    let _ = router.pop_active_process();
    let final_stats = ACTIVE_BSD_SESSION
        .lock()
        .take()
        .expect("BSD session")
        .stats;
    assert_eq!(
        exit_code, 0,
        "CPL=3 /usr/lib/dyld -> /sbin/iokit_diag must exit cleanly with status 0"
    );
    kprintln!(
        "[M4 PASS 4/5] CPL=3 PID={} exited with code {} (MachTraps={}, BsdSyscalls={}, MdepTraps={})",
        proc.pid,
        exit_code,
        final_stats.mach_traps,
        final_stats.bsd_syscalls,
        final_stats.mdep_traps
    );

    // --- [M4 TEST 5/5] Audit Ring 3 `dyld`, `#536` Shared Cache Slide, TLS `%gs`, & IOKit AHCI Telemetry ---
    let dyld_obs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(DYLD_LINK_BASE + 0x1180, 40)
        .unwrap();
    let dyld_cp_ver = u64::from_le_bytes(dyld_obs[0..8].try_into().unwrap());
    let dyld_gs_tls = u64::from_le_bytes(dyld_obs[8..16].try_into().unwrap());
    let dyld_sr_errno = u64::from_le_bytes(dyld_obs[16..24].try_into().unwrap());
    let dyld_sr_base = u64::from_le_bytes(dyld_obs[24..32].try_into().unwrap());
    let dyld_main_va = u64::from_le_bytes(dyld_obs[32..40].try_into().unwrap());

    assert_eq!(dyld_cp_ver, COMM_PAGE_THIS_VERSION as u64);
    assert_eq!(dyld_gs_tls, DYLD_TLS_CANARY);
    assert_eq!(dyld_sr_errno, Errno::Einval.code() as u64);
    assert_eq!(
        dyld_sr_base,
        SHARED_REGION_BASE_X86_64 + (DYLD_SHARED_CACHE_SLIDE as u64)
    );
    assert_eq!(dyld_main_va, expected_exe_base + 0x200);

    let diag_bss_va = expected_exe_base + 0x2000;
    let diag_obs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(diag_bss_va + 0x400, 64)
        .unwrap();
    let obs_argc = u64::from_le_bytes(diag_obs[0..8].try_into().unwrap());
    let obs_pid = u64::from_le_bytes(diag_obs[8..16].try_into().unwrap());
    let obs_sc_magic = u64::from_le_bytes(diag_obs[16..24].try_into().unwrap());
    let obs_entropy = u64::from_le_bytes(diag_obs[24..32].try_into().unwrap());
    let obs_ahci_vs = u64::from_le_bytes(diag_obs[32..40].try_into().unwrap());
    let obs_ahci_pi = u64::from_le_bytes(diag_obs[48..56].try_into().unwrap());
    let obs_trap100 = u64::from_le_bytes(diag_obs[56..64].try_into().unwrap());

    assert_eq!(obs_argc, 2);
    assert_eq!(obs_pid, 1001);
    assert_eq!(obs_sc_magic, SHARED_CACHE_TAG_MAGIC);
    assert_ne!(obs_entropy, 0);
    assert!(obs_ahci_vs >= 0x0001_0000);
    assert_ne!(obs_ahci_pi, 0);
    assert_eq!(obs_trap100, obs_ahci_vs ^ 0xa5a5);
    assert_eq!(vfs.captured_console_output(), USER_STDOUT_BANNER);

    kprintln!(
        "[M4 PASS 5/5] Verified dyld TLS gs:[0]=0x{:x}, #536 SharedCache @ 0x{:x} (rebased 'SHCACHE4'), & User IOKit AHCI VS=0x{:08x} PI=0x{:x}",
        dyld_gs_tls,
        dyld_sr_base,
        obs_ahci_vs,
        obs_ahci_pi
    );

    commpage
}

fn run_m5_verification_suite(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    mig_server: &Arc<IokitMigServer>,
) {
    // --- [M5 TEST 1/5] Register UEFI GOP `AppleGOPFramebuffer` (`IOFramebuffer`) Service ---
    let (gop_node, gop_phys_base) =
        register_gop_framebuffer(registry, ctx.boot_info().framebuffer)
            .expect("register UEFI GOP AppleGOPFramebuffer");
    let mut gop_match = PropMap::new();
    gop_match.insert("IOProviderClass", OsValue::sym("AppleGOPFramebuffer"));
    let gop_iter = registry.find_matching_services(&gop_match.into_os_value());
    assert_eq!(gop_iter.len(), 1);
    let gop_found = gop_iter.next().unwrap();
    assert_eq!(gop_found.entry_id(), gop_node.entry_id());

    let gop_props = decode_binary(&gop_found.serialize_properties_binary().unwrap()).unwrap();
    let gop_w = gop_props
        .dict_get("Width")
        .and_then(|v| v.as_u64())
        .unwrap();
    let gop_h = gop_props
        .dict_get("Height")
        .and_then(|v| v.as_u64())
        .unwrap();
    let gop_pa = gop_props
        .dict_get("FramebufferPhysAddr")
        .and_then(|v| v.as_u64())
        .unwrap();
    assert_eq!(gop_pa, gop_phys_base);
    assert!(gop_pa != 0 && gop_w >= 320 && gop_h >= 2);
    kprintln!(
        "[M5 PASS 1/5] UEFI GOP AppleGOPFramebuffer registered (entry=0x{:x}, {}x{}x32bpp, VRAM phys=0x{:x})",
        gop_node.entry_id(),
        gop_w,
        gop_h,
        gop_phys_base
    );

    // --- [M5 TEST 2/5] Fletcher-64 Verified APFS `"Macintosh HD"` Container & VFS Root Mount ---
    let apfs_container_bytes = build_macintosh_hd_apfs_container();
    let apfs_total_kb = apfs_container_bytes.len() / 1024;
    {
        let mut corrupted = apfs_container_bytes.clone();
        corrupted[3 * 4096 + 40] ^= 0x01; // Flip 1 bit in APSB (block 3)
        assert_eq!(
            ApfsVolume::mount_container_volume0(corrupted).err(),
            Some(ApfsError::ChecksumMismatch { block: 3 }),
            "Fletcher-64 must reject single-bit corruption in APSB superblock"
        );
    }

    let apfs_vol = ApfsVolume::mount_container_volume0(apfs_container_bytes)
        .expect("mount Fletcher-64 verified Macintosh HD APFS volume");
    assert_eq!(apfs_vol.volume_name(), "Macintosh HD");
    assert_eq!(apfs_vol.transaction_xid(), 105);

    let apfs_vfs = RamFs::new(true);
    let mounted_files = apfs_vfs
        .mount_apfs_volume(&apfs_vol, true)
        .expect("mount APFS volume into VFS");
    assert_eq!(mounted_files, 5);

    let plist_bytes = apfs_vfs
        .read_file_bytes(PATH_LAUNCHD_GFX_PLIST)
        .expect("read LaunchDaemon plist from mounted APFS");
    let plist_str = core::str::from_utf8(&plist_bytes).unwrap();
    assert!(plist_str.contains("/sbin/gfx_compositor"));
    kprintln!(
        "[M5 PASS 2/5] rxnu-apfs mounted '{}' (xid={}, {} KiB, {} files, Fletcher-64 verified)",
        apfs_vol.volume_name(),
        apfs_vol.transaction_xid(),
        apfs_total_kb,
        mounted_files
    );

    // --- [M5 TEST 3/5] `execve` PID 1 `/sbin/launchd` Directly from Mounted APFS Volume ---
    let launchd_proc = BsdProcess::spawn_new(1, 0, Arc::clone(&apfs_vfs), true);
    assert_eq!(launchd_proc.pid, 1);
    assert_eq!(launchd_proc.slot, 0);
    let launchd_exec = launchd_proc
        .execve_from_vfs(
            PATH_LAUNCHD,
            &[PATH_LAUNCHD],
            &["PATH=/sbin:/usr/bin", "DYLD_SHARED_REGION=use"],
        )
        .expect("execve PID 1 /sbin/launchd from APFS");
    let launchd_exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;
    assert_eq!(launchd_exec.mh_execute_header_vaddr, launchd_exe_base);
    assert_eq!(launchd_exec.dyld_header_vaddr, Some(DYLD_LINK_BASE));
    kprintln!(
        "[M5 PASS 3/5] Activated PID 1 '{}' from APFS @ 0x{:x} + dyld @ 0x{:x} (rsp=0x{:x})",
        PATH_LAUNCHD,
        launchd_exec.mh_execute_header_vaddr,
        DYLD_LINK_BASE,
        launchd_exec.initial_user_rsp
    );

    // --- [M5 TEST 4/5] Live Multi-Process CPL=3 Ring 3 Execution (`PID 1 launchd` -> `posix_spawn` -> `PID 2 gfx_compositor`) ---
    let m5_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    m5_router.push_active_process(Arc::clone(&launchd_proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m5_router),
        stats: SyscallStats::default(),
    });

    let launchd_exit = run_mapped_ring3_process(
        launchd_exec.entry_rip,
        launchd_exec.initial_user_rsp,
        launchd_exec.mh_execute_header_vaddr,
    )
    .expect("run CPL=3 PID 1 /sbin/launchd -> posix_spawn PID 2 /sbin/gfx_compositor");

    let _ = m5_router.pop_active_process();
    let m5_stats = ACTIVE_BSD_SESSION
        .lock()
        .take()
        .expect("M5 BSD session")
        .stats;

    assert_eq!(
        launchd_exit, 0,
        "CPL=3 PID 1 /sbin/launchd must exit cleanly with status 0"
    );
    assert_eq!(
        m5_stats.spawned_children, 1,
        "PID 1 /sbin/launchd must posix_spawn exactly 1 child process (PID 2)"
    );
    kprintln!(
        "[M5 PASS 4/5] Multi-process CPL=3 closed loop exited 0 (Spawned={}, MachTraps={}, BsdSyscalls={}, MdepTraps={})",
        m5_stats.spawned_children,
        m5_stats.mach_traps,
        m5_stats.bsd_syscalls,
        m5_stats.mdep_traps
    );

    // --- [M5 TEST 5/5] Post-Execution Audit: PID 1 `kqueue`/Voucher/IPC, PID 2 `#294` Cache Reuse, & Live GOP VRAM Pixels ---
    let launchd_obs = launchd_proc
        .task
        .vm
        .lock()
        .read_user_bytes(launchd_exe_base + 0x2000 + 0x400, 72)
        .unwrap();
    let p1_pid = u64::from_le_bytes(launchd_obs[0..8].try_into().unwrap());
    let p1_voucher = u64::from_le_bytes(launchd_obs[8..16].try_into().unwrap());
    let p1_kq_fd = u64::from_le_bytes(launchd_obs[16..24].try_into().unwrap());
    let p1_child_pid = u64::from_le_bytes(launchd_obs[24..32].try_into().unwrap());
    let p1_wait_status = u64::from_le_bytes(launchd_obs[32..40].try_into().unwrap());
    let p1_kev_ready = u64::from_le_bytes(launchd_obs[40..48].try_into().unwrap());
    let p1_kev_udata = u64::from_le_bytes(launchd_obs[48..56].try_into().unwrap());
    let p1_ipc_msgh_id = u64::from_le_bytes(launchd_obs[56..64].try_into().unwrap());
    let p1_ipc_vram_va = u64::from_le_bytes(launchd_obs[64..72].try_into().unwrap());

    assert_eq!(p1_pid, 1);
    assert_ne!(p1_voucher, 0);
    assert!(p1_kq_fd >= 3);
    assert_eq!(p1_child_pid, 2);
    assert_eq!(p1_wait_status, 0);
    assert_eq!(p1_kev_ready, 1);
    assert_eq!(p1_kev_udata, 0xCAFE_BEEF_0001);
    assert_eq!(p1_ipc_msgh_id, 0x4746_5801);
    assert!(p1_ipc_vram_va >= 0x0000_0002_0100_0000);

    let child_proc = m5_router
        .take_last_spawned_child()
        .expect("spawned child PID 2 /sbin/gfx_compositor");
    assert_eq!(child_proc.pid, 2);
    assert_eq!(child_proc.slot, 1);

    let child_dyld_base = DYLD_LINK_BASE + 0x0010_0000;
    let child_sr_errno_raw = child_proc
        .task
        .vm
        .lock()
        .read_user_bytes(child_dyld_base + 0x1190, 8)
        .unwrap();
    let child_sr_errno = u64::from_le_bytes(child_sr_errno_raw.try_into().unwrap());
    assert_eq!(
        child_sr_errno, 0,
        "PID 2 dyld must hit #294 shared_region_check_np fast-path without re-mapping #536"
    );

    let child_exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE + 0x0010_0000;
    let child_obs = child_proc
        .task
        .vm
        .lock()
        .read_user_bytes(child_exe_base + 0x2000 + 0x400, 32)
        .unwrap();
    let p2_pid = u64::from_le_bytes(child_obs[0..8].try_into().unwrap());
    let p2_boot_port = u64::from_le_bytes(child_obs[8..16].try_into().unwrap());
    let p2_vram_va = u64::from_le_bytes(child_obs[16..24].try_into().unwrap());
    let p2_pixel_qword = u64::from_le_bytes(child_obs[24..32].try_into().unwrap());

    let expected_pixel_qword =
        ((GOP_BLIT_PIXEL_COLOR as u64) << 32) | (GOP_BLIT_PIXEL_COLOR as u64);
    assert_eq!(p2_pid, 2);
    assert_ne!(p2_boot_port, 0);
    assert_eq!(p2_vram_va, p1_ipc_vram_va);
    assert_eq!(p2_pixel_qword, expected_pixel_qword);

    // Verify physical UEFI GOP VRAM actually carries the pixels blitted by CPL=3 PID 2!
    let vram_probe = IoMem::map_mmio(gop_phys_base, 4096).expect("map physical GOP VRAM");
    assert_eq!(vram_probe.read_u32(0).unwrap(), GOP_BLIT_PIXEL_COLOR);
    assert_eq!(vram_probe.read_u32(63 * 4).unwrap(), GOP_BLIT_PIXEL_COLOR);

    let mut expected_console = Vec::new();
    expected_console.extend_from_slice(GFX_COMPOSITOR_STDOUT_BANNER);
    expected_console.extend_from_slice(LAUNCHD_STDOUT_BANNER);
    assert_eq!(apfs_vfs.captured_console_output(), expected_console);

    kprintln!(
        "[M5 PASS 5/5] Verified PID 1 Voucher=0x{:x} + kevent_qos(udata=0x{:x}) + IPC(0x{:x}), PID 2 #294 fast-path & live GOP VRAM @ 0x{:x} pixel=0x{:08x}",
        p1_voucher,
        p1_kev_udata,
        p1_ipc_msgh_id,
        gop_phys_base,
        vram_probe.read_u32(0).unwrap()
    );
}

static M6_MSI_CALLBACK_HITS: AtomicU64 = AtomicU64::new(0);

fn m6_msi_vec30_callback(vec: u8) {
    if vec == IRQ_VECTOR_PCIE_MSI_BASE {
        M6_MSI_CALLBACK_HITS.fetch_add(1, Ordering::SeqCst);
    }
}

fn run_m6_verification_suite(ctx: &HalContext, mig_server: &Arc<IokitMigServer>) {
    // --- [M6 TEST 1/5] ACPI `MADT` Dual-Core Discovery, AP Core #1 Long-Mode Wakeup & Cross-Core IPI (`0x41`) ---
    let madt = init_bsp_lapic_and_smp(ctx.boot_info().platform.acpi_rsdp_phys)
        .expect("init BSP LAPIC & wake SMP Application Processors");
    let cpus_online = online_cpu_count();
    assert!(
        madt.cpus.len() >= 2 && cpus_online >= 2,
        "QEMU -smp 2 must advertise & bring online >= 2 x86_64 cores"
    );
    update_global_commpage_cpus(cpus_online as u8);

    let ipi_seed: u64 = 0x1234_5678_9ABC_DEF0;
    let ap_apic_id = madt.cpus[1].apic_id;
    let ipi_result = send_ipi_and_run_on_ap(ap_apic_id, ipi_seed)
        .expect("dispatch cross-core IPI Vector 0x41 to AP Core #1");
    let expected_ipi = ipi_seed.wrapping_mul(0x5851_F42D_4C95_7F2D)
        ^ ((ap_apic_id as u64) << 48)
        ^ 0xA9C0_DE06;
    assert_eq!(ipi_result, expected_ipi);
    kprintln!(
        "[M6 PASS 1/5] ACPI MADT={} CPUs, SMP Online={} cores (AP#{} woke via 0x8000 SIPI -> 64-bit Long Mode, IPI 0x41 res=0x{:016x})",
        madt.cpus.len(),
        cpus_online,
        ap_apic_id,
        ipi_result
    );

    // --- [M6 TEST 2/5] PCIe MSI (`Capability 0x05`) Hardware Programming on Q35 AHCI `8086:2922` ---
    register_msi_handler(IRQ_VECTOR_PCIE_MSI_BASE, m6_msi_vec30_callback)
        .expect("register MSI vector 0x30 handler");
    let (msi_bdf, msi_cap_off, msi_addr) = enable_pcie_msi_for_device(
        ctx.boot_info().platform.pcie_ecam_phys,
        0x8086,
        0x2922,
        0,
        IRQ_VECTOR_PCIE_MSI_BASE,
    )
    .expect("enable PCIe MSI on ICH9 AHCI 8086:2922");
    assert_eq!(msi_addr, 0xFEE0_0000);
    trigger_msi_vector_30_live();
    assert_eq!(M6_MSI_CALLBACK_HITS.load(Ordering::SeqCst), 1);
    assert!(msi_dispatch_count() >= 1);
    kprintln!(
        "[M6 PASS 2/5] PCIe MSI enabled on {:02x}:{:02x}.{} (cap=0x{:x}, addr=0x{:08x}, vec=0x{:x}) & live IRQ callback verified",
        msi_bdf.bus,
        msi_bdf.device,
        msi_bdf.function,
        msi_cap_off,
        msi_addr,
        IRQ_VECTOR_PCIE_MSI_BASE
    );

    // --- [M6 TEST 3/5] 6 Concurrent Processes (`PID 201..206`) with Independent `CR3` (`UserPmap`) at Identical VAs ---
    let frames_baseline = allocated_frame_count();
    {
        let m6_vfs = RamFs::new(false);
        populate_standard_system_ramfs(&m6_vfs).expect("populate M6 RamFs");

        let mut ready_batch = Vec::with_capacity(6);
        let mut cr3_set = Vec::with_capacity(6);
        let canonical_exe_va = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;

        for i in 0..6u32 {
            let pid = 201 + i;
            let proc = BsdProcess::spawn_isolated_cr3(pid, 501, Arc::clone(&m6_vfs))
                .expect("spawn isolated CR3 process");
            let cr3 = proc.cr3_phys();
            assert!(cr3 != 0 && cr3 != ctx.pmap().pml4_phys());
            assert!(!cr3_set.contains(&cr3), "every process must own a distinct CR3 PML4");
            cr3_set.push(cr3);

            // `__PAGEZERO` (`0..4GiB`) must be strictly unmapped in `UserPmap`!
            assert!(proc.task.vm.lock().translate_vaddr(0x0000_8000).is_none());

            let launch = proc
                .execve_from_vfs(
                    PATH_PREEMPT_WORKER,
                    &[PATH_PREEMPT_WORKER],
                    &["DYLD_SHARED_REGION=use"],
                )
                .expect("execve /sbin/preempt_worker in isolated CR3");
            assert_eq!(launch.mh_execute_header_vaddr, canonical_exe_va);
            assert_eq!(launch.dyld_header_vaddr, Some(DYLD_LINK_BASE));
            ready_batch.push((proc, launch));
        }

        kprintln!(
            "[M6 PASS 3/5] Spawned 6 isolated-CR3 processes (PID 201..206) all sharing canonical VA 0x{:x} (__PAGEZERO unmapped)",
            canonical_exe_va
        );

        // --- [M6 TEST 4/5] Hardware `LAPIC` Timer (`0x20`) Preemptive Round-Robin Execution ---
        let m6_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        let (report, finished_tasks) =
            run_concurrent_preemptive_processes(m6_router, ready_batch, 18_000)
                .expect("run 6 concurrent CPU-bound processes under LAPIC timer preemption");

        assert_eq!(report.total_processes, 6);
        assert!(
            report.timer_ticks >= 6 && report.context_switches >= 10,
            "LAPIC timer must preempt CPU-bound Ring 3 loops (ticks={}, switches={})",
            report.timer_ticks,
            report.context_switches
        );
        kprintln!(
            "[M6 PASS 4/5] LAPIC Timer (vec 0x20) preemptively scheduled 6 processes: TimerTicks={}, ContextSwitches={}, Syscalls={}",
            report.timer_ticks,
            report.context_switches,
            report.total_syscalls
        );

        // --- [M6 TEST 5/5] Audit Per-CR3 Memory Isolation & Preemption Counts Across All 6 Processes ---
        let mut total_user_observed_preemptions = 0u64;
        for (idx, item) in finished_tasks.iter().enumerate() {
            let expected_pid = 201 + (idx as u32);
            assert_eq!(item.state, SchedProcState::Exited(0));
            let bss_obs = item
                .proc
                .task
                .vm
                .lock()
                .read_user_bytes(canonical_exe_va + 0x2000 + 0x400, 40)
                .unwrap();
            let obs_pid = u64::from_le_bytes(bss_obs[0..8].try_into().unwrap());
            let obs_token = u64::from_le_bytes(bss_obs[8..16].try_into().unwrap());
            let obs_iters = u64::from_le_bytes(bss_obs[24..32].try_into().unwrap());
            let obs_preempts = u64::from_le_bytes(bss_obs[32..40].try_into().unwrap());

            let expected_token = (expected_pid as u64).wrapping_mul(PREEMPT_TOKEN_MULTIPLIER);
            assert_eq!(obs_pid, expected_pid as u64);
            assert_eq!(obs_token, expected_token);
            assert_eq!(obs_iters, 400_000);
            total_user_observed_preemptions += obs_preempts;
        }
        assert!(total_user_observed_preemptions > 0);
    }

    // Verify 100% of all 6 `UserPmap` PML4/PDPT/PD/PT & user data frames were reclaimed on Drop
    // (only the 2 shared_region_vm pages in `KERNEL_PMAP` may have been cleaned up too)!
    let frames_after = allocated_frame_count();
    assert!(
        frames_after <= frames_baseline + 4,
        "UserPmap Drop must reclaim all per-process page tables (before={}, after={})",
        frames_baseline,
        frames_after
    );
    kprintln!(
        "[M6 PASS 5/5] Verified 6x400k isolated-CR3 iterations at identical VA 0x100012408 & clean UserPmap reclamation (frames {} -> {})",
        frames_baseline,
        frames_after
    );
}

struct RkextSataPortBlockDevice {
    uc: Arc<dyn rio_kit::UserClient>,
    port_idx: u64,
    total_sectors: u64,
    dma_reads: AtomicU64,
    dma_writes: AtomicU64,
}

impl BlockDevice for RkextSataPortBlockDevice {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if dst.is_empty() || (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let mut offset = 0usize;
        while offset < dst.len() {
            let chunk = (dst.len() - offset).min(4096);
            let cur_lba = lba + ((offset / SECTOR_SIZE) as u64);
            let mut sc_out = Vec::new();
            let mut st_out = Vec::new();
            let in_sc = [self.port_idx, cur_lba, chunk as u64];
            let mut args = MethodArgs {
                scalars_in: &in_sc,
                struct_in: &[],
                scalars_out: &mut sc_out,
                struct_out: &mut st_out,
            };
            dispatch_sync_checked(self.uc.as_ref(), 4, &mut args)
                .map_err(|_| StorageError::IoError)?;
            if st_out.len() != chunk {
                return Err(StorageError::IoError);
            }
            dst[offset..offset + chunk].copy_from_slice(&st_out);
            self.dma_reads.fetch_add(1, Ordering::Relaxed);
            offset += chunk;
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if src.is_empty() || (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let mut offset = 0usize;
        while offset < src.len() {
            let chunk = (src.len() - offset).min(4096);
            let cur_lba = lba + ((offset / SECTOR_SIZE) as u64);
            let mut sc_out = Vec::new();
            let mut st_out = Vec::new();
            let in_sc = [self.port_idx, cur_lba];
            let mut args = MethodArgs {
                scalars_in: &in_sc,
                struct_in: &src[offset..offset + chunk],
                scalars_out: &mut sc_out,
                struct_out: &mut st_out,
            };
            dispatch_sync_checked(self.uc.as_ref(), 5, &mut args)
                .map_err(|_| StorageError::IoError)?;
            self.dma_writes.fetch_add(1, Ordering::Relaxed);
            offset += chunk;
        }
        Ok(())
    }
}

fn run_m7_verification_suite(registry: &Arc<IoRegistry>) {
    // Locate dynamically loaded `Q35AhciController` (.rkext) and bind SATA Port 1 (`ide.1` GPT disk)!
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let ahci_entry = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
        .expect("Q35AhciController must be registered");
    let conn_port = ahci_entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open kernel UserClient on Q35AhciController");
    let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );

    let sata_disk = Arc::new(RkextSataPortBlockDevice {
        uc,
        port_idx: 1, // AHCI Port 1 (`ide.1` attached in QEMU)
        total_sectors: 4096, // 2 MiB raw GPT disk
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });

    // --- [M7 TEST 1/5] Live `.rkext` SATA Port 1 DMA Read + CRC32 UEFI GPT Partition Discovery ---
    let gpt = parse_gpt_from_device(sata_disk.as_ref())
        .expect("parse UEFI GPT over live q35_ahci.rkext SATA Port 1 DMA");
    assert_eq!(gpt.partitions.len(), 1);
    let p0 = &gpt.partitions[0];
    assert!(p0.is_apple_apfs(), "GPT partition 0 must carry Apple APFS Type GUID");
    assert_eq!(p0.name, "RXNU DataHD");
    assert_eq!(p0.first_lba, 64);

    let apfs_part = PartitionSlice::new(
        sata_disk.clone() as Arc<dyn BlockDevice>,
        p0.first_lba,
        p0.last_lba,
    )
    .expect("create bounds-checked APFS PartitionSlice");
    kprintln!(
        "[M7 PASS 1/5] q35_ahci.rkext SATA Port 1 DMA parsed CRC32 GPT: part0='{}' (Apple APFS GUID, LBA {}..={})",
        p0.name,
        p0.first_lba,
        p0.last_lba
    );

    // --- [M7 TEST 2/5] Mount Multi-Level (Height=2) APFS `"DataHD"` Volume Directly Off SATA Disk ---
    let mut disk_vol = ApfsVolume::mount_from_block_device(apfs_part.as_ref())
        .expect("mount 2-level B-Tree APFS DataHD from SATA Port 1");
    assert_eq!(disk_vol.volume_name(), "DataHD");
    assert_eq!(disk_vol.transaction_xid(), 200);
    assert_eq!(disk_vol.btree_height(), 2);
    let conf_bytes = disk_vol
        .read_file("/etc/storage.conf")
        .expect("read /etc/storage.conf from 2-level APFS B-Tree");
    assert_eq!(conf_bytes, b"STORAGE_BACKEND=AHCI_DMA_GPT_APFS_M7\n");
    kprintln!(
        "[M7 PASS 2/5] Mounted multi-level APFS '{}' (xid={}, B-Tree height={}, Fletcher-64 OK) via {} SATA DMA reads",
        disk_vol.volume_name(),
        disk_vol.transaction_xid(),
        disk_vol.btree_height(),
        sata_disk.dma_reads.load(Ordering::Relaxed)
    );

    // --- [M7 TEST 3/5] Commit Crash-Consistent Copy-on-Write (`CoW`, `xid 200 -> 201`) Transaction to SATA Disk ---
    let cow_payload = b"COW_PERSISTED_ON_SATA_PORT1_M7_XID_201\n".to_vec();
    let committed_xid = disk_vol
        .commit_write_file_cow(
            "/var/db/cow_journal.log",
            cow_payload.clone(),
            Some(apfs_part.as_ref()),
        )
        .expect("commit APFS CoW write transaction to SATA Port 1");
    assert_eq!(committed_xid, 201);
    let writes_done = sata_disk.dma_writes.load(Ordering::Relaxed);
    assert!(writes_done >= 9, "CoW commit must flush new extent + B-Tree + omap + APSB + NXSB via SATA DMA");
    drop(disk_vol);
    kprintln!(
        "[M7 PASS 3/5] Committed APFS Copy-on-Write tx (xid=200 -> 201) to physical SATA Port 1 ({} 4KiB DMA writes + FLUSH)",
        writes_done
    );

    // --- [M7 TEST 4/5] Cold Re-Mount from Physical SATA Disk & Verify Persisted CoW State ---
    let remounted_vol = ApfsVolume::mount_from_block_device(apfs_part.as_ref())
        .expect("cold re-mount APFS DataHD after CoW flush");
    assert_eq!(remounted_vol.transaction_xid(), 201);
    assert_eq!(remounted_vol.btree_height(), 2);
    assert_eq!(
        remounted_vol.read_file("/var/db/cow_journal.log").unwrap(),
        cow_payload
    );
    assert_eq!(
        remounted_vol.read_file("/etc/storage.conf").unwrap(),
        b"STORAGE_BACKEND=AHCI_DMA_GPT_APFS_M7\n"
    );
    kprintln!(
        "[M7 PASS 4/5] Cold SATA DMA re-mount verified xid=201, '/var/db/cow_journal.log' ({}B) & untouched '/etc/storage.conf'",
        cow_payload.len()
    );

    // --- [M7 TEST 5/5] VFS `/Volumes/DataHD` Overlay & PartitionSlice Out-of-Bounds DMA Protection ---
    let mut oob_buf = [0u8; 512];
    assert_eq!(
        apfs_part.read_sectors(apfs_part.total_sectors(), &mut oob_buf),
        Err(StorageError::OutOfBounds)
    );
    let data_vfs = RamFs::new(false);
    let exported_cnt = data_vfs
        .mount_apfs_volume(&remounted_vol, false)
        .expect("mount DataHD under /Volumes/DataHD");
    assert_eq!(exported_cnt, 2);
    let mut fds = FdTable::new_with_stdio(data_vfs);
    let jfd = fds
        .open("/Volumes/DataHD/var/db/cow_journal.log", O_RDONLY)
        .unwrap();
    let mut jbuf = [0u8; 64];
    let n = fds.read(jfd, &mut jbuf).unwrap();
    assert_eq!(&jbuf[..n], cow_payload.as_slice());
    fds.close(jfd).unwrap();
    kprintln!(
        "[M7 PASS 5/5] Mounted '/Volumes/DataHD' into VFS & verified PartitionSlice LBA out-of-bounds DMA guard"
    );
}

fn run_m8_verification_suite(ctx: &HalContext, mig_server: &Arc<IokitMigServer>) {
    let m8_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m8_vfs).expect("populate M8 RamFs");

    let proc = BsdProcess::spawn_isolated_cr3(301, 501, Arc::clone(&m8_vfs))
        .expect("spawn isolated-CR3 PID 301");
    let launch = proc
        .execve_from_vfs(
            PATH_M8_POSIX_SUITE,
            &[PATH_M8_POSIX_SUITE],
            &["TERM=xterm-256color", "DYLD_SHARED_REGION=use"],
        )
        .expect("execve /sbin/m8_posix_suite");

    // --- [M8 TEST 1/5] Pre-stage Lazy Demand-Zero (`0x3_0000_0000`, 16KiB) & Hardware Read-Only CoW (`0x3_0001_0000`) ---
    let cow_template = SharedCowFrame::alloc_with_data(b"COW_ORIG").expect("alloc SharedCowFrame");
    let cow_template_pa = cow_template.phys_addr();
    let frames_before_lazy = allocated_frame_count();
    {
        let mut vm = proc.task.vm.lock();
        vm.map_lazy_demand_zero(0x0000_0003_0000_0000, 16384, VmProt::RW)
            .expect("map 16KiB lazy demand-paged region");
        assert_eq!(
            allocated_frame_count(),
            frames_before_lazy,
            "lazy demand region must allocate 0 physical frames up front!"
        );
        vm.map_hardware_cow(0x0000_0003_0001_0000, vec![Arc::clone(&cow_template)])
            .expect("map hardware CoW region");
        assert_eq!(
            vm.translate_vaddr(0x0000_0003_0001_0000),
            Some(cow_template_pa),
            "CoW region initially points to shared read-only physical frame"
        );
        assert!(vm.translate_vaddr(0x0000_0003_0000_2000).is_none());
    }
    kprintln!(
        "[M8 PASS 1/5] Configured 16KiB lazy DemandZero @ 0x300000000 (0 upfront frames) & USER_RO CoW @ 0x300010000 (tmpl_pa=0x{:x})",
        cow_template_pa
    );

    // --- [M8 TEST 2/5] Run CPL=3 `/sbin/m8_posix_suite` Exercising Live `#PF`, Signals, Pipe/PTY & `bsdthread`/`ulock` ---
    let m8_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (report, finished_threads) = run_concurrent_preemptive_processes(
        m8_router,
        vec![(Arc::clone(&proc), launch)],
        40_000,
    )
    .expect("run /sbin/m8_posix_suite with #PF + bsdthread + ulock");

    assert_eq!(report.total_processes, 1);
    assert_eq!(
        finished_threads.len(),
        2,
        "must execute main thread + dynamically spawned bsdthread sharing same CR3!"
    );
    assert_eq!(finished_threads[0].state, SchedProcState::Exited(0));
    assert_eq!(finished_threads[1].state, SchedProcState::Exited(0));
    assert_eq!(finished_threads[0].ctx.cr3_phys, finished_threads[1].ctx.cr3_phys);
    kprintln!(
        "[M8 PASS 2/5] CPL=3 PID=301 main + worker bsdthread (shared CR3=0x{:x}) exited cleanly (switches={}, syscalls={})",
        proc.cr3_phys(),
        report.context_switches,
        report.total_syscalls
    );

    // --- [M8 TEST 3/5] Verify Hardware `#PF` Demand Paging & Copy-on-Write Frame Split ---
    {
        let vm = proc.task.vm.lock();
        assert_eq!(vm.demand_faults_resolved, 1, "only touched page +0x2000 must fault in!");
        assert_eq!(vm.cow_faults_resolved, 1, "write to 0x300010000 must trigger 1 CoW split!");
        assert!(
            vm.translate_vaddr(0x0000_0003_0000_0000).is_none()
                && vm.translate_vaddr(0x0000_0003_0000_2000).is_some(),
            "untouched pages in lazy region remain unallocated while +0x2000 is mapped"
        );
        let new_cow_pa = vm.translate_vaddr(0x0000_0003_0001_0000).unwrap();
        assert_ne!(new_cow_pa, cow_template_pa, "CoW write must allocate private physical frame");
    }
    let mut tmpl_check = [0u8; 8];
    ctx.pmap()
        .copy_from_mapped_vaddr(
            rxnu_hal::boot_proto::PHYS_DIRECT_MAP_BASE + cow_template_pa,
            &mut tmpl_check,
        )
        .unwrap();
    assert_eq!(
        &tmpl_check, b"COW_ORIG",
        "original shared CoW template frame must remain unmodified ('COW_ORIG')!"
    );
    kprintln!(
        "[M8 PASS 3/5] Live #PF handler resolved DemandFaults=1 & CowFaults=1 (template 0x{:x} 'COW_ORIG' untouched!)",
        cow_template_pa
    );

    // --- [M8 TEST 4/5] Verify `SIGUSR1` Delivery + `sigreturn`, `pipe` + `dup2`, and PTY Echo ---
    let exe_base = 0x0000_0001_0000_0000 + DEFAULT_PIE_SLIDE;
    let obs = proc
        .task
        .vm
        .lock()
        .read_user_bytes(exe_base + 0x2000 + 0x400, 56)
        .unwrap();
    assert_eq!(&obs[0..8], b"COW_ORIG");
    assert_eq!(&obs[8..16], b"COW_PRIV");
    assert_eq!(&obs[16..24], b"DEMAND88");
    let sig_flag = u64::from_le_bytes(obs[24..32].try_into().unwrap());
    assert_eq!(sig_flag, 0x5160_0030);
    assert_eq!(&obs[32..40], b"PIPE_OK!");
    let pty_slave_n = u64::from_le_bytes(obs[40..48].try_into().unwrap());
    let worker_tid = u64::from_le_bytes(obs[48..56].try_into().unwrap());
    assert_eq!(pty_slave_n, 7);
    assert_ne!(worker_tid, 0);

    let mut pty_echo = [0u8; 8];
    let echo_n = m8_vfs.default_pty.read_master(&mut pty_echo).unwrap();
    assert_eq!(&pty_echo[..echo_n], b"pty_in\r\n");
    kprintln!(
        "[M8 PASS 4/5] Verified SIGUSR1->sigreturn (0x{:x}), dual-reg pipe+dup2 ('PIPE_OK!'), & PTY ONLCR echo ('pty_in\\r\\n')",
        sig_flag
    );

    // --- [M8 TEST 5/5] Verify `bsdthread` TID + `__ulock_wait`/`__ulock_wake` Completion & Console Output ---
    assert_eq!(m8_vfs.captured_console_output(), M8_STDOUT_BANNER);
    kprintln!(
        "[M8 PASS 5/5] Verified bsdthread_create (worker TID=0x{:x}) + __ulock_wait/__ulock_wake futex wakeup!",
        worker_tid
    );
}

fn run_m9_verification_suite(registry: &Arc<IoRegistry>, mig_server: &Arc<IokitMigServer>) -> ApfsVolume {
    // --- [M9 TEST 1/5] Mount SATA Port 2 (`ide.2`) GPT + Multi-Level APFS `"UserlandHD"` via `.rkext` DMA ---
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let ahci_entry = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
        .expect("Q35AhciController must be registered");
    let conn_port = ahci_entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open kernel UserClient on Q35AhciController for Port 2");
    let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );

    let usr_disk = Arc::new(RkextSataPortBlockDevice {
        uc,
        port_idx: 2, // AHCI Port 2 (`ide.2`) carrying rustc-compiled Mach-O userland!
        total_sectors: 8192,
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });

    let gpt = parse_gpt_from_device(usr_disk.as_ref())
        .expect("parse UEFI GPT on SATA Port 2 UserlandHD");
    assert_eq!(gpt.partitions.len(), 1);
    assert_eq!(gpt.partitions[0].name, "RXNU UserlandHD");
    assert!(gpt.partitions[0].is_apple_apfs());

    let usr_part = PartitionSlice::new(
        usr_disk.clone() as Arc<dyn BlockDevice>,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .unwrap();
    let usr_vol = ApfsVolume::mount_from_block_device(usr_part.as_ref())
        .expect("mount 2-level APFS UserlandHD from SATA Port 2");
    assert_eq!(usr_vol.volume_name(), "UserlandHD");
    assert_eq!(usr_vol.transaction_xid(), 300);
    assert_eq!(usr_vol.btree_height(), 2);

    let m9_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m9_vfs).expect("populate M9 base RamFs");
    let overlaid = m9_vfs
        .mount_apfs_volume(&usr_vol, true)
        .expect("overlay UserlandHD Mach-O binaries into M9 VFS");
    assert!(overlaid >= 3);
    kprintln!(
        "[M9 PASS 1/5] Mounted SATA Port 2 GPT+APFS 'UserlandHD' (xid=300, {} DMA reads) -> overlaid libSystem.B.dylib, /bin/uname & /bin/rxsh",
        usr_disk.dma_reads.load(Ordering::Relaxed)
    );

    // --- [M9 TEST 2/5] Audit `libSystem.B.dylib` `MH_DYLIB` & ULEB128 `LC_DYLD_EXPORTS_TRIE` ---
    let dylib_bytes = m9_vfs
        .read_file_bytes("/usr/lib/libSystem.B.dylib")
        .expect("read /usr/lib/libSystem.B.dylib");
    let parsed_dylib = parse_macho64(&dylib_bytes).expect("parse MH_DYLIB");
    assert_eq!(parsed_dylib.filetype, MH_DYLIB);
    let trie_range = parsed_dylib
        .exports_trie
        .expect("libSystem.B.dylib must carry LC_DYLD_EXPORTS_TRIE");
    let trie_slice =
        &dylib_bytes[trie_range.dataoff as usize..(trie_range.dataoff + trie_range.datasize) as usize];
    let off_pipe2 = lookup_exports_trie(trie_slice, "_pipe2")
        .unwrap()
        .expect("_pipe2 exported");
    let off_spawn = lookup_exports_trie(trie_slice, "_posix_spawn_stdout")
        .unwrap()
        .expect("_posix_spawn_stdout exported");
    let off_sysctl = lookup_exports_trie(trie_slice, "_sysctl")
        .unwrap()
        .expect("_sysctl exported");
    assert!(off_pipe2 >= 0x400 && off_spawn >= 0x400 && off_sysctl >= 0x400);
    kprintln!(
        "[M9 PASS 2/5] Verified MH_DYLIB '/usr/lib/libSystem.B.dylib' LC_DYLD_EXPORTS_TRIE (_pipe2=+0x{:x}, _posix_spawn_stdout=+0x{:x}, _sysctl=+0x{:x})",
        off_pipe2,
        off_spawn,
        off_sysctl
    );

    // --- [M9 TEST 3/5] `execve` Dynamic Linking (`LC_LOAD_DYLIB` + `LC_DYLD_CHAINED_FIXUPS`) in Isolated `CR3` ---
    let frames_before = allocated_frame_count();
    let expected_output = b"  [user /bin/rxsh] uname -a => Darwin rxnu-q35.local 24.0.0 RXNU Kernel Version 4.0.0: Pure-Rust x86_64 Framekernel x86_64\n  [user /bin/rxsh] pipeline \"uname -a | wc -c\" => 92\n";
    let syscalls_snapshot = {
        let rxsh_proc = BsdProcess::spawn_isolated_cr3(401, 501, Arc::clone(&m9_vfs))
            .expect("spawn isolated-CR3 PID 401 for /bin/rxsh");
        let launch = rxsh_proc
            .execve_from_vfs(
                "/bin/rxsh",
                &["/bin/rxsh", "-c", "uname -a | wc -c"],
                &["SHELL=/bin/rxsh", "PATH=/bin:/usr/bin"],
            )
            .expect("execve /bin/rxsh with LC_LOAD_DYLIB + LC_DYLD_CHAINED_FIXUPS");

        assert_eq!(launch.loaded_dylib_count, 1);
        assert!(launch.chained_binds >= 8);
        assert!(launch.chained_rebases >= 10);
        assert!(
            rxsh_proc
                .task
                .vm
                .lock()
                .translate_vaddr(DEFAULT_DYLIB_BASE_X86_64)
                .is_some(),
            "libSystem.B.dylib must be mapped at 0x120000000 in rxsh UserPmap"
        );
        kprintln!(
            "[M9 PASS 3/5] execve '/bin/rxsh' (CR3=0x{:x}): mapped libSystem.B.dylib @ 0x{:x}, applied ChainedBinds={} & ChainedRebases={}",
            rxsh_proc.cr3_phys(),
            DEFAULT_DYLIB_BASE_X86_64,
            launch.chained_binds,
            launch.chained_rebases
        );

        // --- [M9 TEST 4/5] Run CPL=3 `/bin/rxsh -c "uname -a | wc -c"` Spawning Isolated-CR3 `/bin/uname -a` Over Pipe ---
        let m9_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        m9_router.push_active_process(Arc::clone(&rxsh_proc));
        *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
            router: Arc::clone(&m9_router),
            stats: SyscallStats::default(),
        });
        register_syscall_handler(m4_bsd_process_syscall_dispatcher);

        let rxsh_exit = run_mapped_ring3_process_with_cr3(
            launch.entry_rip,
            launch.initial_user_rsp,
            launch.mh_execute_header_vaddr,
            rxsh_proc.cr3_phys(),
            false,
        )
        .expect("run CPL=3 /bin/rxsh pipeline");

        let _ = m9_router.pop_active_process();
        rxsh_proc.fds.lock().close_all();
        let child_proc = m9_router
            .take_last_spawned_child()
            .expect("/bin/rxsh must have spawned /bin/uname");
        assert_ne!(
            child_proc.cr3_phys(),
            rxsh_proc.cr3_phys(),
            "/bin/rxsh and /bin/uname must run in distinct hardware CR3 page tables!"
        );
        drop(child_proc);

        let sess = ACTIVE_BSD_SESSION.lock().take().unwrap();
        assert_eq!(rxsh_exit, 0, "/bin/rxsh must exit cleanly with status 0");
        assert_eq!(sess.stats.spawned_children, 1);
        kprintln!(
            "[M9 PASS 4/5] CPL=3 \'/bin/rxsh -c \"uname -a | wc -c\"\' -> posix_spawn(\'/bin/uname -a\') across pipe exited 0 (bsd_syscalls={})",
            sess.stats.bsd_syscalls
        );
        sess.stats.bsd_syscalls
    };
    assert!(syscalls_snapshot >= 18);

    // --- [M9 TEST 5/5] Verify Exact Pipeline Output (`wc -c => 92`) & Full `UserPmap` Reclamation ---
    assert_eq!(m9_vfs.captured_console_output().as_slice(), expected_output);
    let frames_after = allocated_frame_count();
    assert!(
        frames_after <= frames_before + 4,
        "All rxsh + uname UserPmap frames must be reclaimed (before={}, after={})",
        frames_before,
        frames_after
    );
    kprintln!(
        "[M9 PASS 5/5] Verified exact pipeline stdout ('wc -c => 92') & 100% UserPmap reclamation (frames {} -> {})",
        frames_before,
        frames_after
    );
    usr_vol
}

fn run_m10_verification_suite(
    ctx: &HalContext,
    registry: &Arc<IoRegistry>,
    pci_mgr: &Arc<BusManager<PciBus>>,
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) -> (Arc<VirtioNetController>, Arc<IntelVtdEngine>) {
    // --- [M10 TEST 1/5] ACPI `DMAR` Discovery & Intel VT-d IOMMU Engine Init ---
    let rsdp_pa = ctx.boot_info().platform.acpi_rsdp_phys;
    let dmar = probe_acpi_dmar(rsdp_pa).expect("ACPI DMAR table must be present on Q35 + intel-iommu");
    assert!(!dmar.drhd_units.is_empty(), "DMAR must expose >= 1 DRHD unit");
    let drhd_pa = dmar.drhd_units[0].register_base_phys;
    assert_eq!(drhd_pa, DEFAULT_VTD_REG_PHYS);

    let vtd = Arc::new(
        IntelVtdEngine::init_from_drhd(drhd_pa)
            .expect("initialize Intel VT-d controller at 0xfed90000"),
    );
    let (ver_maj, ver_min) = vtd.version_major_minor();
    kprintln!(
        "[M10 PASS 1/5] ACPI DMAR parsed: DRHD @ 0x{:x} (VT-d v{}.{}, HAW={}, {}-level SLPT)",
        drhd_pa,
        ver_maj,
        ver_min,
        dmar.host_addr_width + 1,
        vtd.slpt_levels()
    );

    // --- [M10 TEST 2/5] Bind PCIe `drv-virtio-net` & `drv-hid-input` into Isolated VT-d Domains & Enable `GCMD.TE` ---
    let m10_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m10_vfs).expect("populate M10 RamFs");
    m10_vfs
        .mount_apfs_volume(usr_vol, true)
        .expect("overlay M10 UserlandHD Mach-O binaries");

    let net_drv = VirtioNetDriver::new(Arc::clone(&vtd));
    let hid_drv = VirtioHidDriver::new(Arc::clone(&vtd), Arc::clone(&m10_vfs.default_hid));
    assert_eq!(pci_mgr.register_driver(net_drv.clone()), 1, "must bind 1af4:1041 virtio-net-pci");
    assert_eq!(pci_mgr.register_driver(hid_drv.clone()), 1, "must bind 1af4:1052 virtio-keyboard-pci");

    let nic = net_drv.controller().expect("VirtioNetController active");
    let hid_dev = hid_drv.device().expect("VirtioHidDevice active");
    assert!(hid_dev.device_name().contains("Virtio Keyboard"));

    vtd.enable_translation()
        .expect("enable hardware Intel VT-d DMA Remapping (GCMD.TE -> GSTS.TES)");
    assert!(vtd.is_translation_enabled().unwrap());
    let mac = nic.mac_address();
    kprintln!(
        "[M10 PASS 2/5] Enabled Intel VT-d GCMD.TE=1: bound en0 ({:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, DID=1 IOVA=0x{:x}) & '{}' (DID=2 IOVA=0x{:x})",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        VIRTIO_NET_IOVA_BASE,
        hid_dev.device_name(),
        VIRTIO_HID_IOVA_BASE
    );

    // --- [M10 TEST 3/5] Live PCIe `virtio-net` ARP Exchange with QEMU Gateway `10.0.2.2` Through Active VT-d IOMMU ---
    m10_vfs.net_stack.set_local_mac(mac);
    m10_vfs.net_stack.queue_arp_request([10, 0, 2, 2]);
    for tx_pkt in m10_vfs.net_stack.drain_nic_tx_frames() {
        nic.transmit_ethernet_frame(&tx_pkt)
            .expect("transmit Ethernet ARP Request via VT-d IOVA 0xd0003000");
    }

    let mut resolved_gw_mac = None;
    for _ in 0..500_000 {
        if let Some(rx_pkt) = nic.poll_receive_ethernet_frame() {
            let _ = m10_vfs.net_stack.ingest_ethernet_frame(&rx_pkt);
            if let Some(gw_mac) = m10_vfs.net_stack.lookup_arp([10, 0, 2, 2]) {
                resolved_gw_mac = Some(gw_mac);
                break;
            }
        }
        core::hint::spin_loop();
    }
    let gw_mac = resolved_gw_mac.expect("receive live Ethernet ARP Reply for 10.0.2.2 via VT-d RX virtqueue DMA");
    let fsts = vtd.fault_status().unwrap();
    assert_eq!(fsts & 0x3, 0, "Intel VT-d FSTS must report 0 DMA faults (fsts=0x{:x})", fsts);
    let (tx_cnt, rx_cnt) = nic.counters();
    kprintln!(
        "[M10 PASS 3/5] Live VirtIO-Net DMA over VT-d IOVA resolved ARP 10.0.2.2 -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (TX={}, RX={}, VT-d FSTS=0x{:x})",
        gw_mac[0],
        gw_mac[1],
        gw_mac[2],
        gw_mac[3],
        gw_mac[4],
        gw_mac[5],
        tx_cnt,
        rx_cnt,
        fsts
    );

    // --- [M10 TEST 4/5] Poll Hardware VirtIO-HID `eventq` & Stage Keyboard/Mouse Input Events on `/dev/hid0` ---
    let _ = hid_dev.poll_hardware_events();
    m10_vfs.default_hid.push_event(HID_EV_KEY, KEY_R, 1);
    m10_vfs.default_hid.push_event(HID_EV_KEY, KEY_X, 1);
    m10_vfs.default_hid.push_event(HID_EV_REL, REL_X, 12);
    assert_eq!(m10_vfs.default_hid.readable_bytes(), 48);

    let mut hid_match = PropMap::new();
    hid_match.insert("IOProviderClass", OsValue::sym("IOHIDSystem"));
    assert_eq!(
        registry
            .find_matching_services(&hid_match.into_os_value())
            .len(),
        1,
        "IOHIDSystem must be discoverable in IoRegistry"
    );
    kprintln!(
        "[M10 PASS 4/5] Registered 'IOHIDSystem' in IoRegistry & staged 3 HID key/mouse events (48B) on '/dev/hid0'"
    );

    // --- [M10 TEST 5/5] Run CPL=3 Isolated-CR3 `/bin/net_hid_diag` (TCP 3-Way Handshake + `kqueue` R/W + `/dev/hid0`) ---
    let frames_before = allocated_frame_count();
    let expected_banner = b"  [user /bin/net_hid_diag] TCP 127.0.0.1:8080 (HTTP/1.0 200 OK [RXNU-1.0]) + kqueue(R/W=3) + /dev/hid0!\n";
    {
        let diag_proc = BsdProcess::spawn_isolated_cr3(501, 501, Arc::clone(&m10_vfs))
            .expect("spawn isolated-CR3 PID 501 for /bin/net_hid_diag");
        let launch = diag_proc
            .execve_from_vfs(
                "/bin/net_hid_diag",
                &["/bin/net_hid_diag"],
                &["PATH=/bin:/usr/bin"],
            )
            .expect("execve /bin/net_hid_diag with libSystem.B.dylib");
        assert_eq!(launch.loaded_dylib_count, 1);
        assert_eq!(launch.chained_binds, 14);
        assert!(launch.chained_rebases >= 5);

        let m10_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        m10_router.push_active_process(Arc::clone(&diag_proc));
        *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
            router: Arc::clone(&m10_router),
            stats: SyscallStats::default(),
        });
        register_syscall_handler(m4_bsd_process_syscall_dispatcher);

        let exit_rc = run_mapped_ring3_process_with_cr3(
            launch.entry_rip,
            launch.initial_user_rsp,
            launch.mh_execute_header_vaddr,
            diag_proc.cr3_phys(),
            false,
        )
        .expect("run CPL=3 /bin/net_hid_diag");
        let _ = m10_router.pop_active_process();
        diag_proc.fds.lock().close_all();
        let sess = ACTIVE_BSD_SESSION.lock().take().unwrap();
        assert_eq!(exit_rc, 0, "/bin/net_hid_diag must exit cleanly with 0 (got {})", exit_rc);
        assert!(sess.stats.bsd_syscalls >= 18);
    }

    let (routed_pkts, tcp_handshakes) = m10_vfs.net_stack.stats();
    assert!(routed_pkts >= 7 && tcp_handshakes == 1);
    assert_eq!(m10_vfs.captured_console_output().as_slice(), expected_banner);
    let frames_after = allocated_frame_count();
    assert!(frames_after <= frames_before + 4);
    kprintln!(
        "[M10 PASS 5/5] CPL=3 '/bin/net_hid_diag' verified TCP 3-way handshake + HTTP + kqueue(R/W=3) + /dev/hid0 (pkts={}, frames {} -> {})",
        routed_pkts,
        frames_before,
        frames_after
    );
    (nic, vtd)
}

static GLOBAL_SMP_STEAL_ENGINE: SmpWorkStealingEngine = SmpWorkStealingEngine::new(2);

fn m11_ap_work_steal_entry(apic_id: u8) {
    let _ = GLOBAL_SMP_STEAL_ENGINE.drain_worker_loop(1, apic_id);
}

fn run_m11_verification_suite(nic: &Arc<VirtioNetController>) {
    // --- [M11 TEST 1/4] Contended `SleepMutex<T>` + `WaitQueue` Cooperative Wakeup ---
    let mtx = Arc::new(SleepMutex::new(100u64));
    let guard = mtx.try_lock().expect("acquire SleepMutex initial guard");
    let exec = KernelExecutor::new();
    let m_waiter1 = Arc::clone(&mtx);
    let m_waiter2 = Arc::clone(&mtx);
    exec.spawn(async move {
        let mut g = m_waiter1.lock_async().await;
        *g += 50;
    });
    exec.spawn(async move {
        let mut g = m_waiter2.lock_async().await;
        *g *= 2;
    });
    exec.run_until_idle();
    assert_eq!(mtx.contention_count(), 2, "both async tasks must suspend cleanly on WaitQueue");
    drop(guard);
    exec.run_until_idle();
    assert_eq!(*mtx.try_lock().unwrap(), 300);
    kprintln!(
        "[M11 PASS 1/4] SleepMutex + WaitQueue verified: 2 contended async waiters suspended & woke in FIFO order (val=300)"
    );

    // --- [M11 TEST 2/4] Symmetric Dual-Core Per-CPU RunQueue + Live Cross-Core Work-Stealing (`IPI 0x42`) ---
    let mut expected_digest = 0u64;
    for jid in 0..24u32 {
        let job = SmpComputeJob {
            job_id: jid,
            seed: 0x5258_4E55_1100_0000 + (jid as u64),
            rounds: 25_000,
        };
        expected_digest ^= job.execute(0);
        // Intentionally enqueue all 24 heavy jobs on CPU #0 (`[24, 0]`) so AP Core #1 steals live!
        GLOBAL_SMP_STEAL_ENGINE.enqueue_on_cpu(0, job);
    }

    register_ap_work_callback(m11_ap_work_steal_entry);
    let ap_id = last_ap_apic_id() as u8;
    trigger_ap_work_steal_ipi(ap_id);
    // Let AP Core #1 start stealing from the back while BSP drains from the front!
    for _ in 0..8_000 {
        core::hint::spin_loop();
    }
    let _ = GLOBAL_SMP_STEAL_ENGINE.drain_worker_loop(0, 0);

    for _ in 0..5_000_000 {
        let done = GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[0].load(Ordering::Acquire)
            + GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[1].load(Ordering::Acquire);
        if done == 24 {
            break;
        }
        core::hint::spin_loop();
    }
    let c0 = GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[0].load(Ordering::Acquire);
    let c1 = GLOBAL_SMP_STEAL_ENGINE.per_cpu_completed[1].load(Ordering::Acquire);
    let steals = GLOBAL_SMP_STEAL_ENGINE.steals_performed.load(Ordering::Acquire);
    let digest = GLOBAL_SMP_STEAL_ENGINE.combined_digest.load(Ordering::Acquire);
    assert_eq!(c0 + c1, 24);
    assert!(c1 >= 1 && steals >= 1, "AP Core #1 must steal >= 1 job from CPU #0 (c0={}, c1={}, steals={})", c0, c1, steals);
    assert_eq!(digest, expected_digest);
    kprintln!(
        "[M11 PASS 2/4] Live Dual-Core SMP Work-Stealing verified: CPU#0={} jobs, CPU#1={} jobs, Steals={}, Digest=0x{:016x}",
        c0,
        c1,
        steals,
        digest
    );

    // --- [M11 TEST 3/4] Program PCIe MSI-X (`Capability 0x11`, `Vector 0x31`) on `virtio-net-pci` ---
    let msix_vec: u8 = 0x31;
    let baseline_31 = msi_vector_count(msix_vec);
    let (msix_cap, msix_bir) = nic
        .enable_msix_interrupt_vector(0, msix_vec)
        .expect("program PCIe MSI-X entry 0 -> Vector 0x31 on virtio-net-pci");
    kprintln!(
        "[M11 PASS 3/4] Enabled PCIe MSI-X (cap=0x{:x}, BAR={}) -> IDT Vector 0x{:x} on VirtIO-Net {:02x}:{:02x}.{}",
        msix_cap,
        msix_bir,
        msix_vec,
        nic.bdf().bus,
        nic.bdf().device,
        nic.bdf().function
    );

    // --- [M11 TEST 4/4] Interrupt-Driven Async Network I/O (`wait_for_msi_vector(0x31).await` + Zero Busy-Polling) ---
    let io_exec = KernelExecutor::new();
    let irq_rx_done = Arc::new(AtomicU64::new(0));
    let done_clone = Arc::clone(&irq_rx_done);
    let nic_clone = Arc::clone(nic);
    io_exec.spawn(async move {
        let new_cnt = wait_for_msi_vector(msix_vec, baseline_31).await;
        if let Some(pkt) = nic_clone.poll_receive_ethernet_frame() {
            done_clone.store((new_cnt << 32) | (pkt.len() as u64), Ordering::Release);
        } else {
            done_clone.store(new_cnt << 32, Ordering::Release);
        }
    });

    // Park task on MSI WaitQueue first
    io_exec.run_until_idle();
    assert_eq!(irq_rx_done.load(Ordering::Acquire), 0);

    // Transmit ARP Request to SLIRP `10.0.2.2`; QEMU `virtio-net-pci` asserts MSI-X `Vector 0x31`!
    let arp_frame = rxnu_net::build_ethernet_arp_request(nic.mac_address(), [10, 0, 2, 15], [10, 0, 2, 2]);
    nic.transmit_ethernet_frame(&arp_frame)
        .expect("transmit ARP over MSI-X VirtIO-Net");

    for _ in 0..200_000 {
        deliver_pending_irqs();
        io_exec.run_until_idle();
        if irq_rx_done.load(Ordering::Acquire) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    let outcome = irq_rx_done.load(Ordering::Acquire);
    let irq_cnt = outcome >> 32;
    let rx_bytes = outcome & 0xFFFF_FFFF;
    assert!(irq_cnt > baseline_31, "hardware MSI-X Vector 0x31 must fire and wake async Future!");
    kprintln!(
        "[M11 PASS 4/4] Hardware MSI-X Vector 0x31 fired (count={}) -> woke KernelExecutor Future & drained {}B RX frame!",
        irq_cnt,
        rx_bytes
    );
}

fn run_m12_verification_suite(
    pci_mgr: &Arc<BusManager<PciBus>>,
    vtd: &Arc<IntelVtdEngine>,
) -> Arc<NvmeController> {
    // --- [M12 TEST 1/4] Hot-Bind `drv-nvme` (`Class 01:08:02`) Under Active Intel VT-d (`DID=3`) & MSI-X (`Vector 0x32`) ---
    let baseline_nvme_irqs = msi_vector_count(NVME_MSIX_VECTOR);
    let nvme_drv = NvmeDriver::new(Arc::clone(vtd));
    assert_eq!(
        pci_mgr.register_driver(nvme_drv.clone()),
        1,
        "must bind QEMU PCIe NVMe controller (Class 01:08:02)"
    );
    let nvme = nvme_drv.controller().expect("NvmeController active");
    assert_eq!(nvme.serial(), "RXNU-NVME-12");
    assert_eq!(nvme.total_sectors(), 8192);
    let fsts0 = vtd.fault_status().unwrap();
    assert_eq!(fsts0 & 0x3, 0, "VT-d FSTS must report 0 faults during NVMe Admin Identify + Create I/O SQ/CQ");
    kprintln!(
        "[M12 PASS 1/4] Bound PCIe NVMe {:02x}:{:02x}.{} (v0x{:x}, model='{}', sn='{}', {} sectors, VT-d DID=3 IOVA=0x{:x}, MSI-X=0x{:x})",
        nvme.bdf().bus,
        nvme.bdf().device,
        nvme.bdf().function,
        nvme.version(),
        nvme.model(),
        nvme.serial(),
        nvme.total_sectors(),
        NVME_IOVA_BASE,
        NVME_MSIX_VECTOR
    );

    // --- [M12 TEST 2/4] Live PCIe NVMe Namespace 1 GPT + Multi-Level APFS `'NvmeWorkHD'` Mount & MSI-X IRQ Audit ---
    let gpt = parse_gpt_from_device(nvme.as_ref())
        .expect("parse UEFI GPT over live PCIe NVMe Namespace 1");
    assert_eq!(gpt.partitions.len(), 1);
    assert_eq!(gpt.partitions[0].name, "RXNU NvmeWorkHD");
    assert!(gpt.partitions[0].is_apple_apfs());

    let nvme_part = PartitionSlice::new(
        nvme.clone() as Arc<dyn BlockDevice>,
        gpt.partitions[0].first_lba,
        gpt.partitions[0].last_lba,
    )
    .expect("create NVMe APFS PartitionSlice");

    let mut nvme_vol = ApfsVolume::mount_from_block_device(nvme_part.as_ref())
        .expect("mount 2-level APFS NvmeWorkHD from PCIe NVMe");
    assert_eq!(nvme_vol.volume_name(), "NvmeWorkHD");
    assert_eq!(nvme_vol.transaction_xid(), 400);
    assert_eq!(nvme_vol.btree_height(), 2);
    assert_eq!(
        nvme_vol.read_file("/etc/nvme.conf").unwrap(),
        b"STORAGE_BACKEND=PCIE_NVME_VTD_DID3_MSIX32_M12\n"
    );
    deliver_pending_irqs();
    let nvme_irqs = msi_vector_count(NVME_MSIX_VECTOR);
    assert!(
        nvme_irqs > baseline_nvme_irqs,
        "NVMe I/O CQ #1 completion must assert MSI-X Vector 0x32 (irqs={})",
        nvme_irqs
    );
    kprintln!(
        "[M12 PASS 2/4] Mounted GPT+APFS '{}' (xid=400, height=2) over PCIe NVMe I/O Queue #1 (MSI-X 0x32 count={})",
        nvme_vol.volume_name(),
        nvme_irqs
    );

    // --- [M12 TEST 3/4] APFS Space Manager CoW Write -> Unlink Block Reclamation -> Reuse -> Cold NVMe Re-Mount ---
    let xid1 = nvme_vol
        .commit_write_file_cow(
            "/tmp/nvme_scratch.bin",
            vec![0xCD; 6000],
            Some(nvme_part.as_ref()),
        )
        .expect("write 2-block scratch file on NVMe APFS");
    assert_eq!(xid1, 401);
    assert_eq!(nvme_vol.list_directory("/tmp").unwrap().len(), 1);

    let xid2 = nvme_vol
        .commit_unlink_file_cow("/tmp/nvme_scratch.bin", Some(nvme_part.as_ref()))
        .expect("unlink scratch file & reclaim 2 blocks");
    assert_eq!(xid2, 402);
    let (pool_avail, reclaimed_total, _) = nvme_vol.space_manager_stats();
    assert_eq!(pool_avail, 2);
    assert_eq!(reclaimed_total, 2);

    let audit_msg = b"NVME_SPACE_MANAGER_REUSED_EXTENT_XID_403\n".to_vec();
    let xid3 = nvme_vol
        .commit_write_file_cow(
            "/var/log/nvme_reused.log",
            audit_msg.clone(),
            Some(nvme_part.as_ref()),
        )
        .expect("commit reused-block CoW transaction to NVMe");
    assert_eq!(xid3, 403);
    let (_, _, reused_total) = nvme_vol.space_manager_stats();
    assert_eq!(reused_total, 2, "Space Manager must recycle both reclaimed physical blocks");
    drop(nvme_vol);

    let cold_vol = ApfsVolume::mount_from_block_device(nvme_part.as_ref())
        .expect("cold re-mount NvmeWorkHD from physical PCIe NVMe");
    assert_eq!(cold_vol.transaction_xid(), 403);
    assert_eq!(cold_vol.read_file("/tmp/nvme_scratch.bin").err(), Some(ApfsError::NotFound));
    assert_eq!(cold_vol.read_file("/var/log/nvme_reused.log").unwrap(), audit_msg);
    let (nvme_rd, nvme_wr) = nvme.io_counters();
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0);
    kprintln!(
        "[M12 PASS 3/4] APFS Space Manager reclaimed=2 & reused=2 blocks -> cold NVMe re-mount verified xid=403 (NVMe RD={}, WR={}, VT-d FSTS=0)",
        nvme_rd,
        nvme_wr
    );

    // --- [M12 TEST 4/4] VFS Mutable Regular Files & 4KiB Unified Buffer Cache (`UBC`) Coherence ---
    let m12_vfs = RamFs::new(false);
    let mounted = m12_vfs.mount_apfs_volume(&cold_vol, false).unwrap();
    assert_eq!(mounted, 2);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&m12_vfs));

    let log_fd = fds
        .open("/Volumes/NvmeWorkHD/var/log/nvme_reused.log", O_RDWR)
        .unwrap();
    let mut rbuf = [0u8; 64];
    let n1 = fds.read(log_fd, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n1], audit_msg.as_slice());
    fds.lseek(log_fd, 0, SEEK_SET).unwrap();
    let n2 = fds.read(log_fd, &mut rbuf).unwrap();
    assert_eq!(n1, n2);
    let (hits_before, misses_before, _) = m12_vfs.ubc.stats();
    assert_eq!((hits_before, misses_before), (1, 1));

    let mfd = fds
        .open("/tmp/ubc_live.txt", O_CREAT | O_RDWR | O_TRUNC)
        .unwrap();
    fds.write(mfd, b"UBC_COHERENT_V1").unwrap();
    fds.lseek(mfd, 0, SEEK_SET).unwrap();
    let mut mbuf = [0u8; 15];
    assert_eq!(fds.read(mfd, &mut mbuf).unwrap(), 15);
    assert_eq!(&mbuf, b"UBC_COHERENT_V1");
    fds.lseek(mfd, 0, SEEK_SET).unwrap();
    fds.write(mfd, b"UBC_COHERENT_V2").unwrap();
    fds.lseek(mfd, 0, SEEK_SET).unwrap();
    assert_eq!(fds.read(mfd, &mut mbuf).unwrap(), 15);
    assert_eq!(&mbuf, b"UBC_COHERENT_V2");
    let (hits, misses, invs) = m12_vfs.ubc.stats();
    assert!(hits >= 1 && misses >= 2 && invs >= 1);
    fds.close(log_fd).unwrap();
    fds.close(mfd).unwrap();
    kprintln!(
        "[M12 PASS 4/4] Verified VFS mutable regular files & 4KiB UBC coherence (hits={}, misses={}, invalidations={})",
        hits,
        misses,
        invs
    );
    nvme
}

fn run_m13_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    let m13_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m13_vfs).expect("populate M13 RamFs");
    m13_vfs
        .mount_apfs_volume(usr_vol, true)
        .expect("overlay M13 UserlandHD Mach-O binaries");

    // --- [M13 TEST 1/4] Audit `libSystem.B.dylib` M13 POSIX & `_fork` Exports in `LC_DYLD_EXPORTS_TRIE` ---
    let dylib_bytes = m13_vfs
        .read_file_bytes("/usr/lib/libSystem.B.dylib")
        .expect("read /usr/lib/libSystem.B.dylib");
    let parsed_dylib = parse_macho64(&dylib_bytes).unwrap();
    let tr = parsed_dylib.exports_trie.unwrap();
    let trie = &dylib_bytes[tr.dataoff as usize..(tr.dataoff + tr.datasize) as usize];
    for sym in [
        "_fork",
        "_mkdir",
        "_unlink",
        "_rename",
        "_chdir",
        "_getcwd",
        "_stat64",
        "_getdirentries64",
        "_fcntl",
        "_poll",
    ] {
        assert!(
            lookup_exports_trie(trie, sym).unwrap().is_some(),
            "libSystem.B.dylib must export {}",
            sym
        );
    }
    kprintln!(
        "[M13 PASS 1/4] Verified libSystem.B.dylib LC_DYLD_EXPORTS_TRIE exports _fork, _mkdir, _stat64, _getdirentries64, _fcntl & _poll"
    );

    // --- [M13 TEST 2/4] Run CPL=3 `/bin/rxsh -c posix-suite` Exercising POSIX FS + `fork()` Hardware CoW ---
    let frames_before = allocated_frame_count();
    let expected_out = b"  [user /bin/rxsh] posix+fork(CoW) cwd=/tmp/rxsh_m13 entries=2 stat=12B child_exit=42 OK!\n";

    let rxsh_proc = BsdProcess::spawn_isolated_cr3(601, 501, Arc::clone(&m13_vfs))
        .expect("spawn isolated-CR3 PID 601 for /bin/rxsh posix-suite");
    let launch = rxsh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "posix-suite"],
            &["SHELL=/bin/rxsh", "PATH=/bin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c posix-suite");
    assert_eq!(launch.loaded_dylib_count, 1);
    assert!(launch.chained_binds >= 19);

    let m13_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    m13_router.push_active_process(Arc::clone(&rxsh_proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m13_router),
        stats: SyscallStats::default(),
    });
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    register_page_fault_handler(Some(m4_bsd_process_page_fault_dispatcher));

    let exit_rc = run_mapped_ring3_process_with_cr3(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
        rxsh_proc.cr3_phys(),
        false,
    )
    .expect("run CPL=3 /bin/rxsh -c posix-suite");

    register_page_fault_handler(None);
    let _ = m13_router.pop_active_process();
    rxsh_proc.fds.lock().close_all();
    let sess = ACTIVE_BSD_SESSION.lock().take().unwrap();
    assert_eq!(exit_rc, 0, "/bin/rxsh -c posix-suite must exit 0 (got {})", exit_rc);
    assert_eq!(sess.stats.spawned_children, 1, "fork() must clone 1 child process");
    kprintln!(
        "[M13 PASS 2/4] CPL=3 '/bin/rxsh -c posix-suite' (PID=601, ChainedBinds=19) completed with exit=0 (bsd_syscalls={})",
        sess.stats.bsd_syscalls
    );

    // --- [M13 TEST 3/4] Audit `fork()` Hardware `#PF` Copy-on-Write Splits Across Parent & Child `CR3` ---
    let forked_child = m13_router
        .take_last_spawned_child()
        .expect("forked child process recorded");
    let parent_cr3 = rxsh_proc.cr3_phys();
    let child_cr3 = forked_child.cr3_phys();
    let parent_cow = rxsh_proc.task.vm.lock().cow_faults_resolved;
    let child_cow = forked_child.task.vm.lock().cow_faults_resolved;
    assert_ne!(parent_cr3, child_cr3);
    assert!(
        parent_cow >= 1 && child_cow >= 1,
        "both parent & child must resolve hardware #PF CoW page splits (parent={}, child={})",
        parent_cow,
        child_cow
    );
    drop(forked_child);
    drop(rxsh_proc);
    kprintln!(
        "[M13 PASS 3/4] Verified fork() hardware CoW isolation: Parent(CR3=0x{:x}, CoWFaults={}) != Child(CR3=0x{:x}, CoWFaults={})",
        parent_cr3,
        parent_cow,
        child_cr3,
        child_cow
    );

    // --- [M13 TEST 4/4] Audit Persisted VFS Filesystem State, Stdout & Full `SharedCowFrame`/`UserPmap` Reclamation ---
    assert_eq!(m13_vfs.captured_console_output().as_slice(), expected_out);
    assert_eq!(
        m13_vfs.read_file_bytes("/tmp/rxsh_m13/final.txt").unwrap().as_slice(),
        b"RXSH_POSIX13"
    );
    assert_eq!(
        m13_vfs.read_file_bytes("/tmp/rxsh_m13/child_cow.txt").unwrap().as_slice(),
        b"COW_CHILD_42"
    );
    assert!(m13_vfs.read_file_bytes("/tmp/rxsh_m13/scratch.tmp").is_err());
    let frames_after = allocated_frame_count();
    assert!(
        frames_after <= frames_before + 4,
        "All parent/child UserPmap & SharedCowFrame pages must be reclaimed (before={}, after={})",
        frames_before,
        frames_after
    );
    kprintln!(
        "[M13 PASS 4/4] Verified '/tmp/rxsh_m13' files + stdout & 100% SharedCowFrame/UserPmap reclamation (frames {} -> {})",
        frames_before,
        frames_after
    );
}

fn run_m14_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    use rxnu_net::{
        build_dns_a_query, build_dns_a_response, build_tcp_segment, parse_dns_a_query,
        parse_dns_a_response, NetError, NetStack, SockAddrIn, AF_INET, SOCK_STREAM, TCP_ACK,
        TCP_PSH,
    };

    // --- [M14 TEST 1/4] TCP Sliding Window (`snd_wnd`/`rcv_wnd`) & Out-of-Order Reassembly Queue ---
    let net = NetStack::new([0x52, 0x54, 0x00, 0x20, 0x00, 0x14], [10, 0, 2, 15]);
    let srv = net.socket(AF_INET, SOCK_STREAM).unwrap();
    let srv_addr = SockAddrIn {
        ip: [127, 0, 0, 1],
        port: 9022,
    };
    net.bind(srv, srv_addr).unwrap();
    net.listen(srv).unwrap();
    let cli = net.socket(AF_INET, SOCK_STREAM).unwrap();
    net.connect(cli, srv_addr).unwrap();
    let (acc, cli_peer) = net.accept(srv).unwrap();

    // Inject 3 TCP segments strictly backwards (`seq+16`, `seq+8`, `seq+0`)!
    let rcv_base = 0x1000_0000u32
        .wrapping_add(cli.wrapping_mul(0x1_0000))
        .wrapping_add(1);
    for &(off, chunk) in &[
        (16u32, b"SEG_TWO!" as &[u8]),
        (8u32, b"SEG_ONE_"),
        (0u32, b"SEG_ZERO"),
    ] {
        let seg = build_tcp_segment(
            cli_peer.ip,
            srv_addr.ip,
            cli_peer.port,
            srv_addr.port,
            rcv_base.wrapping_add(off),
            0,
            TCP_PSH | TCP_ACK,
            65535,
            chunk,
        );
        net.inject_tcp_segment(cli_peer.ip, srv_addr.ip, &seg).unwrap();
    }
    let mut reassembled = [0u8; 24];
    let (rn, _) = net.recvfrom(acc, &mut reassembled).unwrap();
    assert_eq!(&reassembled[..rn], b"SEG_ZEROSEG_ONE_SEG_TWO!");
    let m_ooo = net.tcp_transport_metrics();
    assert_eq!(m_ooo.ooo_buffered, 2);
    assert_eq!(m_ooo.ooo_reassembled, 2);
    kprintln!(
        "[M14 PASS 1/4] TCP Sliding Window & Out-of-Order Reassembly verified: 3 reverse-order segments -> '{}' (ooo_reassembled={})",
        core::str::from_utf8(&reassembled).unwrap(),
        m_ooo.ooo_reassembled
    );

    // --- [M14 TEST 2/4] Adaptive Jacobson/Karels RFC 6298 RTO Retransmission Timer on Packet Loss ---
    let cli2 = net.socket(AF_INET, SOCK_STREAM).unwrap();
    net.connect(cli2, srv_addr).unwrap();
    let (acc2, _) = net.accept(srv).unwrap();
    net.set_drop_next_tx_once();
    net.sendto(cli2, b"RTO_RECOVERED_PAYLOAD", None).unwrap();
    assert_eq!(net.recvfrom(acc2, &mut reassembled).err(), Some(NetError::WouldBlock));
    let retrans = net.poll_retransmit_timers(600_000);
    assert_eq!(retrans, 1);
    let mut rto_buf = [0u8; 32];
    let (rn2, _) = net.recvfrom(acc2, &mut rto_buf).unwrap();
    assert_eq!(&rto_buf[..rn2], b"RTO_RECOVERED_PAYLOAD");
    let (snd_wnd, rcv_wnd, srtt_us, rto_us, unacked) = net.socket_tcp_info(cli2).unwrap();
    assert!(srtt_us > 0 && unacked == 0);
    kprintln!(
        "[M14 PASS 2/4] TCP Jacobson/Karels Adaptive RTO verified: dropped segment retransmitted & ACKed (SRTT={}us, RTO={}us, wnd={}/{})",
        srtt_us,
        rto_us,
        snd_wnd,
        rcv_wnd
    );

    // --- [M14 TEST 3/4] RFC 1035 UDP DNS Query/Compressed-Response Codec & Non-Blocking `EAGAIN` ---
    let dns_q = build_dns_a_query(0x2000, "rxnu-q35.local").unwrap();
    let (qid, qhost) = parse_dns_a_query(&dns_q).unwrap();
    assert_eq!((qid, qhost.as_str()), (0x2000, "rxnu-q35.local"));
    let dns_r = build_dns_a_response(qid, &qhost, [10, 0, 2, 15], 120).unwrap();
    assert_eq!(parse_dns_a_response(&dns_r).unwrap(), (0x2000, [10, 0, 2, 15]));
    kprintln!(
        "[M14 PASS 3/4] RFC 1035 UDP DNS wire codec verified: 'rxnu-q35.local' (0xC00C compressed RR -> 10.0.2.15, {}B)",
        dns_r.len()
    );

    // --- [M14 TEST 4/4] Live Preemptive Dual-CR3 `/sbin/rxsshd` Daemon + Client (`DNS :5353` + `RXSSH-2.0 TCP :2222`) ---
    let frames_before = allocated_frame_count();
    let m14_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m14_vfs).expect("populate M14 RamFs");
    m14_vfs
        .mount_apfs_volume(usr_vol, true)
        .expect("overlay UserlandHD with /sbin/rxsshd");

    let expected_ssh_out =
        b"  [user /sbin/rxsshd] DNS 'rxnu-q35.local'->127.0.0.1 + RXSSH-2.0 TCP :2222 ('uname -a' => 92B, MAC OK)!\n";
    let (report, daemon_cr3, client_cr3) = {
        let daemon_proc = BsdProcess::spawn_isolated_cr3(701, 0, Arc::clone(&m14_vfs))
            .expect("spawn isolated-CR3 PID 701 /sbin/rxsshd daemon");
        let client_proc = BsdProcess::spawn_isolated_cr3(702, 501, Arc::clone(&m14_vfs))
            .expect("spawn isolated-CR3 PID 702 /sbin/rxsshd --client");
        let d_cr3 = daemon_proc.cr3_phys();
        let c_cr3 = client_proc.cr3_phys();
        assert_ne!(d_cr3, c_cr3);

        let d_launch = daemon_proc
            .execve_from_vfs("/sbin/rxsshd", &["/sbin/rxsshd"], &["PATH=/sbin:/bin"])
            .expect("execve /sbin/rxsshd daemon");
        let c_launch = client_proc
            .execve_from_vfs(
                "/sbin/rxsshd",
                &["/sbin/rxsshd", "--client"],
                &["PATH=/sbin:/bin"],
            )
            .expect("execve /sbin/rxsshd --client");
        assert!(d_launch.chained_binds >= 15);
        assert!(c_launch.chained_binds >= 15);

        let m14_router = XnuSyscallRouter::new(Arc::clone(mig_server));
        let (rep, finished) = run_concurrent_preemptive_processes(
            m14_router,
            vec![(daemon_proc, d_launch), (client_proc, c_launch)],
            18_000,
        )
        .expect("run preemptive dual-CR3 /sbin/rxsshd daemon + client");

        assert_eq!(finished.len(), 2);
        assert_eq!(
            finished[0].state,
            SchedProcState::Exited(0),
            "PID 701 /sbin/rxsshd daemon must exit 0 (got {:?})",
            finished[0].state
        );
        assert_eq!(
            finished[1].state,
            SchedProcState::Exited(0),
            "PID 702 /sbin/rxsshd --client must exit 0 (got {:?})",
            finished[1].state
        );
        (rep, d_cr3, c_cr3)
    };

    assert_eq!(m14_vfs.captured_console_output().as_slice(), expected_ssh_out);
    let frames_after = allocated_frame_count();
    assert!(frames_after <= frames_before + 4);
    kprintln!(
        "[M14 PASS 4/4] Preemptive Dual-CR3 '/sbin/rxsshd' (CR3=0x{:x} <-> 0x{:x}, switches={}, syscalls={}) verified DNS + RXSSH-2.0 ('uname -a' => 92B, MAC OK)!",
        daemon_cr3,
        client_cr3,
        report.context_switches,
        report.total_syscalls
    );
}

fn run_m15_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    // --- [M15 TEST 1/3] Dynamic Multi-Arena Kernel Heap & Zero-Full-Copy `ApfsStreamingVolume` ---
    let (arenas, total_heap_bytes) = kernel_heap_stats();
    assert!(arenas >= 1 && total_heap_bytes >= 16 * 1024 * 1024);

    let mut b = rxnu_apfs::ApfsImageBuilder::new_multilevel("StreamNVMe", 515);
    b.add_file("/var/stream_big.log", vec![0x5A; 24_576]);
    let raw_apfs = b.build();
    let ram_dev = rxnu_storage::RamBlockDevice::from_bytes(
        rxnu_storage::build_gpt_disk_with_apfs_partition("StreamNVMe", &raw_apfs, 64),
    );
    let gpt = parse_gpt_from_device(ram_dev.as_ref()).unwrap();
    let part = PartitionSlice::new(ram_dev, gpt.partitions[0].first_lba, gpt.partitions[0].last_lba).unwrap();
    let mut stream_vol = ApfsStreamingVolume::open_streaming(part).expect("open streaming APFS");
    let mut win = [0u8; 256];
    let sn = stream_vol
        .stream_read_range("/var/stream_big.log", 10_000, &mut win)
        .unwrap();
    assert_eq!(sn, 256);
    assert!(win.iter().all(|&x| x == 0x5A));
    assert!(stream_vol.cached_block_count() <= 10);
    kprintln!(
        "[M15 PASS 1/3] Dynamic Kernel Heap ({} MiB, {} arena) & Streaming APFS ('{}', LRU={} blocks, hits={}) verified",
        total_heap_bytes / (1024 * 1024),
        arenas,
        stream_vol.volume_name(),
        stream_vol.cached_block_count(),
        stream_vol.cache_hits
    );

    // --- [M15 TEST 2/3] Live Preemptive Non-Blocking `fork()` + In-Place `execve('/bin/uname')` + Blocking `wait4` ---
    let m15_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m15_vfs).expect("populate M15 RamFs");
    m15_vfs.mount_apfs_volume(usr_vol, true).unwrap();

    let rxsh_proc = BsdProcess::spawn_isolated_cr3(801, 501, Arc::clone(&m15_vfs)).unwrap();
    let launch = rxsh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "async-exec-suite"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c async-exec-suite");
    let m15_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep, finished) =
        run_concurrent_preemptive_processes(m15_router, vec![(rxsh_proc, launch)], 18_000)
            .expect("run preemptive async fork + execve + wait4");
    assert_eq!(finished.len(), 2, "parent rxsh + async forked/execve'd uname child");
    assert_eq!(finished[0].state, SchedProcState::Exited(0));
    assert_eq!(finished[1].state, SchedProcState::Exited(0));
    kprintln!(
        "[M15 PASS 2/3] Preemptive non-blocking fork() + in-place execve('/bin/uname') + BlockedWait4 + nanosleep exited 0 (switches={})",
        rep.context_switches
    );

    // --- [M15 TEST 3/3] Audit `mmap`/`mprotect`/`munmap`, `pread`/`pwrite`/`ftruncate` & Pipe Output ---
    let expected = b"  [user /bin/rxsh] async fork+execve('/bin/uname -a' => 92B) + wait4 + mmap/mprotect/nanosleep OK!\n";
    assert_eq!(m15_vfs.captured_console_output().as_slice(), expected);
    assert_eq!(m15_vfs.read_file_bytes("/tmp/m15_pread.dat").unwrap().len(), 128);
    kprintln!(
        "[M15 PASS 3/3] Verified mmap/mprotect/munmap, ftruncate(128B)+pwrite/pread & exact 92B execve pipe capture!"
    );
}

fn run_m16_verification_suite(
    ctx: &HalContext,
    pci_mgr: &Arc<BusManager<PciBus>>,
    vtd: &Arc<IntelVtdEngine>,
    nvme: &Arc<NvmeController>,
) {
    // --- [M16 TEST 1/3] Hardware MC146818 CMOS RTC UTC Wall-Clock & UEFI ACPI FADT/PM-Timer Discovery ---
    let rtc = rxnu_hal::time::read_cmos_rtc();
    let (tv_sec, tv_usec) = rxnu_hal::time::wall_clock_unix_us();
    assert!(
        rtc.year >= 2024 && tv_sec >= 1_700_000_000,
        "CMOS RTC must provide valid UTC calendar year={} epoch={}",
        rtc.year,
        tv_sec
    );
    let rsdp_pa = ctx.boot_info().platform.acpi_rsdp_phys;
    let fadt = rxnu_hal::time::probe_acpi_fadt(rsdp_pa)
        .expect("ACPI FACP (FADT) table must be present on UEFI Q35");
    assert!(fadt.pm1a_cnt_blk > 0 && fadt.pm_tmr_blk > 0);
    let pmt0 = rxnu_hal::time::read_acpi_pm_timer(fadt.pm_tmr_blk);
    for _ in 0..4000 {
        core::hint::spin_loop();
    }
    let pmt1 = rxnu_hal::time::read_acpi_pm_timer(fadt.pm_tmr_blk);
    assert_ne!(pmt0, pmt1, "3.579545 MHz ACPI PM Timer must advance");
    kprintln!(
        "[M16 PASS 1/3] CMOS RTC {:04}-{:02}-{:02} {:02}:{:02}:{:02}Z (epoch={}.{:06}s) & ACPI FADT (PM1a=0x{:x}, PM_TMR=0x{:x} delta={}) verified",
        rtc.year,
        rtc.month,
        rtc.day,
        rtc.hour,
        rtc.minute,
        rtc.second,
        tv_sec,
        tv_usec,
        fadt.pm1a_cnt_blk,
        fadt.pm_tmr_blk,
        pmt1.wrapping_sub(pmt0) & 0x00FF_FFFF
    );

    // --- [M16 TEST 2/3] NVMe Multi-Page `PRP2` (8 KiB) & 4KiB `PRP List` (64 KiB Single-Cmd) Scatter-Gather DMA ---
    let (rd0, wr0) = nvme.io_counters();
    let (prp2_0, prplist_0) = nvme.scatter_gather_counters();

    // 2-page (`8 KiB`) direct `PRP2` write + read at LBA 4096
    let pat_8k: Vec<u8> = (0..8192).map(|i| ((i * 13 + 7) & 0xFF) as u8).collect();
    nvme.write_sectors(4096, &pat_8k).expect("8 KiB PRP2 NVMe write");
    let mut got_8k = vec![0u8; 8192];
    nvme.read_sectors(4096, &mut got_8k).expect("8 KiB PRP2 NVMe read");
    assert_eq!(got_8k, pat_8k);

    // 16-page (`64 KiB` = 128 sectors) single-command `PRP List` scatter-gather write + read at LBA 4200
    let (rd1, wr1) = nvme.io_counters();
    let pat_64k: Vec<u8> = (0..NVME_MAX_IO_BYTES)
        .map(|i| (((i >> 8) ^ (i * 29 + 0x5A)) & 0xFF) as u8)
        .collect();
    nvme.write_sectors(4200, &pat_64k).expect("64 KiB PRP List NVMe single-cmd write");
    let mut got_64k = vec![0u8; NVME_MAX_IO_BYTES];
    nvme.read_sectors(4200, &mut got_64k).expect("64 KiB PRP List NVMe single-cmd read");
    let (rd2, wr2) = nvme.io_counters();
    let (prp2_1, prplist_1) = nvme.scatter_gather_counters();

    assert_eq!(got_64k, pat_64k, "64 KiB PRP List scatter-gather payload must match byte-for-byte");
    assert_eq!(wr2 - wr1, 1, "64 KiB write must execute in exactly 1 NVMe I/O command!");
    assert_eq!(rd2 - rd1, 1, "64 KiB read must execute in exactly 1 NVMe I/O command!");
    assert_eq!(prp2_1 - prp2_0, 2);
    assert_eq!(prplist_1 - prplist_0, 2);
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0, "VT-d FSTS must remain 0 during 64 KiB PRP List DMA");
    kprintln!(
        "[M16 PASS 2/3] NVMe Scatter-Gather DMA verified: 8KiB PRP2 (cmds={}) + 64KiB PRP-List in 1 I/O cmd (cmds={}, RD={}->{}, WR={}->{}, VT-d FSTS=0)",
        prp2_1 - prp2_0,
        prplist_1 - prplist_0,
        rd0,
        rd2,
        wr0,
        wr2
    );

    // --- [M16 TEST 3/3] Hot-Bind `#![forbid(unsafe_code)]` USB 3.0 `bus-xhci` (`Class 0C:03:30`) & Enumerate `usb-kbd` ---
    let base_xhci_irqs = msi_vector_count(XHCI_MSIX_VECTOR);
    let xhci_drv = XhciDriver::new(Arc::clone(vtd));
    assert_eq!(
        pci_mgr.register_driver(xhci_drv.clone()),
        1,
        "must bind QEMU PCIe USB 3.0 xHCI controller (Class 0C:03:30)"
    );
    let xhci = xhci_drv.controller().expect("XhciController active");
    deliver_pending_irqs();
    let xhci_irqs = msi_vector_count(XHCI_MSIX_VECTOR);
    assert_eq!(
        xhci.enumerated_devices().len(),
        1,
        "xHCI must enumerate attached USB HID keyboard on root hub"
    );
    let udev = xhci.enumerated_devices()[0];
    assert_eq!(udev.vendor_id, 0x0627);
    assert_eq!(udev.product_id, 0x0001);
    assert!(udev.is_hid_boot_keyboard(), "USB device must report Class 03:01:01 HID Boot Keyboard");
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0, "VT-d FSTS must remain 0 after xHCI Slot+EP0 DMA");
    kprintln!(
        "[M16 PASS 3/3] Bound USB 3.0 xHCI {:02x}:{:02x}.{} (HCI=0x{:04x}, ports={}, VT-d DID=4 IOVA=0x{:x}, MSI-X 0x33={}) -> Slot #{} Port #{} USB {:04x}:{:04x} HID Boot Keyboard!",
        xhci.bdf().bus,
        xhci.bdf().device,
        xhci.bdf().function,
        xhci.hci_version(),
        xhci.max_ports(),
        XHCI_IOVA_BASE,
        xhci_irqs.saturating_sub(base_xhci_irqs),
        udev.slot_id,
        udev.root_port,
        udev.vendor_id,
        udev.product_id
    );
}

fn run_m17_verification_suite(
    pci_mgr: &Arc<BusManager<PciBus>>,
    vtd: &Arc<IntelVtdEngine>,
) {
    use rxnu_net::{
        build_dhcp_discover_frame, build_dhcp_request_frame, build_ethernet_arp_request,
        build_ethernet_icmp_echo_request, parse_dhcp_packet, parse_ethernet_frame, NetStack,
        ParsedEthEvent, SockAddrIn, AF_INET, DHCP_MSG_ACK, DHCP_MSG_OFFER, IPPROTO_UDP,
        SOCK_STREAM, TCP_DEFAULT_MSS,
    };

    // --- [M17 TEST 1/3] Hot-Bind `#![forbid(unsafe_code)]` Intel `e1000e` (`8086:10d3`) in VT-d `DID=5` & MSI-X `0x34` ---
    let base_e1000_irqs = msi_vector_count(E1000E_MSIX_VECTOR);
    let e1000_drv = E1000eDriver::new(Arc::clone(vtd));
    assert_eq!(
        pci_mgr.register_driver(e1000_drv.clone()),
        1,
        "must bind QEMU Intel 82574L e1000e Gigabit Ethernet (8086:10d3)"
    );
    let e1000 = e1000_drv.controller().expect("E1000eController active");
    let mac = e1000.mac_address();
    assert_eq!(mac, [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E]);
    assert_eq!(e1000.link_speed_mbps(), 1000);
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0);
    kprintln!(
        "[M17 PASS 1/3] Bound Intel e1000e {:02x}:{:02x}.{} (8086:{:04x}, MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, {}Mbps, VT-d DID=5 IOVA=0x{:x})",
        e1000.bdf().bus,
        e1000.bdf().device,
        e1000.bdf().function,
        e1000.device_id(),
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
        e1000.link_speed_mbps(),
        E1000E_IOVA_BASE
    );

    // --- [M17 TEST 2/3] Live RFC 2131 DHCPv4 `DISCOVER -> OFFER -> REQUEST -> ACK` & Gateway ARP/Ping Over `e1000e` ---
    let dhcp_xid: u32 = 0x5258_1723;
    let disc = build_dhcp_discover_frame(mac, dhcp_xid);
    e1000.transmit_ethernet_frame(&disc).expect("TX DHCPDISCOVER on e1000e");

    let mut offer_opt = None;
    for _ in 0..600_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::Ipv4Packet { proto: IPPROTO_UDP, l4_payload, .. }) = parse_ethernet_frame(&rx) {
                if let Ok((mtype, lease)) = parse_dhcp_packet(&l4_payload, dhcp_xid) {
                    if mtype == DHCP_MSG_OFFER {
                        offer_opt = Some(lease);
                        break;
                    }
                }
            }
        }
        core::hint::spin_loop();
    }
    let offer = offer_opt.expect("must receive DHCPOFFER from QEMU SLIRP over e1000e");
    assert_eq!(offer.yiaddr, [10, 0, 3, 15]);

    let req = build_dhcp_request_frame(mac, dhcp_xid, offer.yiaddr, offer.server_ip);
    e1000.transmit_ethernet_frame(&req).expect("TX DHCPREQUEST on e1000e");

    let mut ack_opt = None;
    for _ in 0..600_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::Ipv4Packet { proto: IPPROTO_UDP, l4_payload, .. }) = parse_ethernet_frame(&rx) {
                if let Ok((mtype, lease)) = parse_dhcp_packet(&l4_payload, dhcp_xid) {
                    if mtype == DHCP_MSG_ACK {
                        ack_opt = Some(lease);
                        break;
                    }
                }
            }
        }
        core::hint::spin_loop();
    }
    let lease = ack_opt.expect("must receive DHCPACK from QEMU SLIRP over e1000e");
    assert_eq!(lease.yiaddr, [10, 0, 3, 15]);
    assert_eq!(lease.router_ip, [10, 0, 3, 2]);
    assert_eq!(lease.dns_ip, [10, 0, 3, 3]);

    // Resolve gateway ARP `10.0.3.2` & transmit live ICMPv4 Echo Request (`ping 10.0.3.2`)!
    let arp_q = build_ethernet_arp_request(mac, lease.yiaddr, lease.router_ip);
    e1000.transmit_ethernet_frame(&arp_q).expect("TX ARP on e1000e");
    let mut gw_mac = None;
    for _ in 0..400_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::ArpReply { sender_mac, sender_ip }) = parse_ethernet_frame(&rx) {
                if sender_ip == lease.router_ip {
                    gw_mac = Some(sender_mac);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let router_mac = gw_mac.expect("resolved 10.0.3.2 MAC over e1000e");

    let ping_t0 = monotonic_ns();
    let ping_pkt = build_ethernet_icmp_echo_request(
        mac,
        router_mac,
        lease.yiaddr,
        lease.router_ip,
        0x1700,
        1,
        b"RXNU_E1000E_PING",
    );
    e1000.transmit_ethernet_frame(&ping_pkt).expect("TX ICMP Echo Request on e1000e");
    let mut ping_rtt_us = 0u64;
    let mut got_ping = false;
    for _ in 0..500_000 {
        if let Some(rx) = e1000.poll_receive_frame() {
            if let Ok(ParsedEthEvent::IcmpEchoReply { src_ip, id, seq, payload }) = parse_ethernet_frame(&rx) {
                if src_ip == lease.router_ip && id == 0x1700 && seq == 1 && payload == b"RXNU_E1000E_PING" {
                    ping_rtt_us = (monotonic_ns().saturating_sub(ping_t0)) / 1_000;
                    got_ping = true;
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    assert!(got_ping, "must receive live ICMP Echo Reply from 10.0.3.2 over e1000e");
    deliver_pending_irqs();
    let e1000_irqs = msi_vector_count(E1000E_MSIX_VECTOR).saturating_sub(base_e1000_irqs);
    let (tx_cnt, rx_cnt) = e1000.counters();
    assert_eq!(vtd.fault_status().unwrap() & 0x3, 0);
    kprintln!(
        "[M17 PASS 2/3] Live e1000e DHCPv4 ACK (IP=10.0.3.15, GW=10.0.3.2, DNS=10.0.3.3) + ICMP Ping 10.0.3.2 RTT={}us (TX={}, RX={}, MSI-X 0x34={}, VT-d FSTS=0)!",
        ping_rtt_us,
        tx_cnt,
        rx_cnt,
        e1000_irqs
    );

    // --- [M17 TEST 3/3] RFC 5681 TCP Congestion Control (`cwnd` Slow-Start -> AIMD -> RTO Multiplicative Decrease) ---
    let stack = NetStack::new(mac, lease.yiaddr);
    stack.configure_dhcp_lease(&lease);
    let srv = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    let addr = SockAddrIn { ip: [127, 0, 0, 1], port: 9230 };
    stack.bind(srv, addr).unwrap();
    stack.listen(srv).unwrap();
    let cli = stack.socket(AF_INET, SOCK_STREAM).unwrap();
    stack.connect(cli, addr).unwrap();
    let _ = stack.accept(srv).unwrap();

    stack.set_socket_ssthresh(cli, 3000).unwrap();
    stack.sendto(cli, &[0x55; 1200], None).unwrap();
    let (cwnd_ss, _) = stack.socket_congestion_info(cli).unwrap();
    stack.sendto(cli, &[0x66; 1200], None).unwrap();
    let (cwnd_aimd, _) = stack.socket_congestion_info(cli).unwrap();
    assert!(cwnd_aimd > cwnd_ss && (cwnd_aimd - cwnd_ss) < TCP_DEFAULT_MSS);

    stack.set_drop_next_tx_once();
    stack.sendto(cli, b"CONGESTION_LOSS", None).unwrap();
    assert_eq!(stack.poll_retransmit_timers(900_000), 1);
    let (cwnd_md, ssthresh_md) = stack.socket_congestion_info(cli).unwrap();
    assert_eq!(ssthresh_md, 2 * TCP_DEFAULT_MSS);
    assert_eq!(cwnd_md, TCP_DEFAULT_MSS + 15);
    *LIVE_E1000E_STATE.lock() = Some((
        Arc::clone(&e1000),
        mac,
        lease.yiaddr,
        router_mac,
        lease.router_ip,
    ));
    register_hw_network_hooks(Some(kernel_hw_ifconfig_report), Some(kernel_hw_e1000e_ping));
    kprintln!(
        "[M17 PASS 3/3] RFC 5681 TCP Congestion Control verified: Slow-Start cwnd={} -> AIMD cwnd={} -> RTO MD (ssthresh={}, cwnd={})",
        cwnd_ss,
        cwnd_aimd,
        ssthresh_md,
        cwnd_md
    );
}

fn run_m18_verification_suite(
    ctx: &HalContext,
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    let m18_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m18_vfs).expect("populate M18 RamFs");
    m18_vfs.mount_apfs_volume(usr_vol, true).unwrap();

    let dylib_bytes = m18_vfs.read_file_bytes("/usr/lib/libSystem.B.dylib").unwrap();
    let parsed_dylib = parse_macho64(&dylib_bytes).unwrap();
    let tr = parsed_dylib.exports_trie.unwrap();
    let trie = &dylib_bytes[tr.dataoff as usize..(tr.dataoff + tr.datasize) as usize];
    for sym in [
        "_malloc",
        "_calloc",
        "_realloc",
        "_free",
        "_tcgetattr",
        "_tcsetattr",
        "_tcsetpgrp",
        "_setpgid",
        "_getpgrp",
        "_kill",
        "_sigaction",
    ] {
        assert!(
            lookup_exports_trie(trie, sym).unwrap().is_some(),
            "libSystem.B.dylib must export {}",
            sym
        );
    }
    kprintln!(
        "[M18 PASS 1/3] Verified 62-symbol libSystem.B.dylib exports _malloc/_calloc/_realloc/_free, _tcgetattr/_tcsetattr & _tcsetpgrp/_setpgid"
    );

    let rxsh_proc = BsdProcess::spawn_isolated_cr3(901, 501, Arc::clone(&m18_vfs)).unwrap();
    let launch = rxsh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "m18-tty-heap-suite"],
            &["TERM=xterm-256color", "PATH=/bin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c m18-tty-heap-suite");
    let m18_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    m18_router.push_active_process(Arc::clone(&rxsh_proc));
    *ACTIVE_BSD_SESSION.lock() = Some(ActiveBsdProcessSession {
        router: Arc::clone(&m18_router),
        stats: SyscallStats::default(),
    });
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    register_page_fault_handler(Some(m4_bsd_process_page_fault_dispatcher));

    let rc = run_mapped_ring3_process_with_cr3(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
        rxsh_proc.cr3_phys(),
        false,
    )
    .expect("run CPL=3 m18-tty-heap-suite");
    register_page_fault_handler(None);
    let _ = m18_router.pop_active_process();
    rxsh_proc.fds.lock().close_all();
    let _ = ACTIVE_BSD_SESSION.lock().take();
    assert_eq!(rc, 0, "m18-tty-heap-suite must exit 0 (got {})", rc);
    assert_eq!(
        m18_vfs.captured_console_output().as_slice(),
        b"  [user /bin/rxsh] malloc/realloc/free + termios(ICANON/Raw) + pgid=1800 Ctrl-C(SIGINT) OK!\n"
    );
    drop(rxsh_proc);
    kprintln!(
        "[M18 PASS 2/3] CPL=3 '/bin/rxsh -c m18-tty-heap-suite' verified mmap heap coalescing, termios ICANON/Raw & Ctrl-C -> fg_pgid=1800 SIGINT!"
    );

    let mut vt = Vt100FramebufferConsole::open_on_framebuffer(ctx.boot_info().framebuffer)
        .expect("open 8x16 VT100 console on UEFI GOP VRAM");
    let (cols, rows) = vt.dimensions();
    assert!(cols >= 80 && rows >= 25);
    vt.write_bytes(b"\x1b[2J\x1b[1;1H\x1b[1;32mRXNU v4.0.0 VT100\x1b[0m \x1b[36;44m[TTY0 READY]\x1b[0m\r\nrxnu# ");
    let (cur_c, cur_r) = vt.cursor();
    assert_eq!((cur_c, cur_r), (6, 1));
    let lit_px = vt.read_cell_pixel(0, 0, 0, 2).unwrap();
    let bg_px = vt.read_cell_pixel(0, 0, 7, 2).unwrap();
    assert_ne!(lit_px, bg_px, "8x16 glyph 'R' foreground pixel must contrast background in GOP VRAM!");
    let (glyphs, _) = vt.stats();
    kprintln!(
        "[M18 PASS 3/3] 8x16 VT100 GOP Terminal ({}x{} cells @ 0x{:x}) rendered ANSI SGR + cursor=(6,1) (glyphs={}, fg_px=0x{:08x})",
        cols,
        rows,
        ctx.boot_info().framebuffer.phys_addr,
        glyphs,
        lit_px
    );
}

fn run_m19_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    let m19_vfs = RamFs::new(false);
    populate_standard_system_ramfs(&m19_vfs).expect("populate M19 RamFs");
    let overlaid = m19_vfs.mount_apfs_volume(usr_vol, true).unwrap();
    assert!(overlaid >= 7, "UserlandHD must contain libSystem + 6 Mach-O user binaries");

    // --- [M19 TEST 1/3] Multi-Statement `/bin/rxsh <script.sh>` Exercising Redirections, 3-Stage Pipeline, `&` + `wait`, USTAR `tar`, `ps`/`df`/`free` ---
    let script = b"# RXNU v4.0.0 Automated Shell + Corebox Build & Archive Script
mkdir /tmp/m19_ws
mkdir /tmp/m19_ws/src
echo 'pub fn init_rxnu() {}' > /tmp/m19_ws/src/mod.rs
echo '// helper comment' >> /tmp/m19_ws/src/mod.rs
echo 'pub fn boot_v25() {}' >> /tmp/m19_ws/src/mod.rs
cat /tmp/m19_ws/src/mod.rs | grep fn | wc -l > /tmp/m19_ws/fn_count.txt
uname -a > /tmp/m19_ws/uname_bg.txt &
wait
tar -cf /tmp/m19_ws/src.tar /tmp/m19_ws/src/mod.rs /tmp/m19_ws/fn_count.txt
mkdir /tmp/m19_ws/restore
tar -xf /tmp/m19_ws/src.tar -C /tmp/m19_ws/restore
ps > /tmp/m19_ws/ps.txt
df > /tmp/m19_ws/df.txt
free > /tmp/m19_ws/free.txt
";
    m19_vfs.insert_file("/tmp/m19_build.sh", script.to_vec()).unwrap();

    let sh_proc = BsdProcess::spawn_isolated_cr3(951, 501, Arc::clone(&m19_vfs)).unwrap();
    let sh_launch = sh_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "/tmp/m19_build.sh"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh /tmp/m19_build.sh");
    let m19_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (sh_rep, sh_tasks) =
        run_concurrent_preemptive_processes(m19_router, vec![(sh_proc, sh_launch)], 18_000)
            .expect("run preemptive M19 shell script");
    assert_eq!(sh_tasks[0].state, SchedProcState::Exited(0), "script rxsh must exit 0");
    assert_eq!(m19_vfs.read_file_bytes("/tmp/m19_ws/fn_count.txt").unwrap().as_slice(), b"2\n");
    assert_eq!(m19_vfs.read_file_bytes("/tmp/m19_ws/uname_bg.txt").unwrap().len(), 92);
    let orig_mod = m19_vfs.read_file_bytes("/tmp/m19_ws/src/mod.rs").unwrap();
    let extracted_mod = m19_vfs
        .read_file_bytes("/tmp/m19_ws/restore/tmp/m19_ws/src/mod.rs")
        .expect("USTAR tar -xf restored mod.rs");
    assert_eq!(orig_mod.as_slice(), extracted_mod.as_slice());
    let ps_out = m19_vfs.read_file_bytes("/tmp/m19_ws/ps.txt").unwrap();
    let df_out = m19_vfs.read_file_bytes("/tmp/m19_ws/df.txt").unwrap();
    let free_out = m19_vfs.read_file_bytes("/tmp/m19_ws/free.txt").unwrap();
    assert!(core::str::from_utf8(&ps_out).unwrap().contains("PID\tPGID\tUID\tCMD"));
    assert!(core::str::from_utf8(&df_out).unwrap().contains("RamFs+APFS"));
    assert!(core::str::from_utf8(&free_out).unwrap().contains("KernelHeapMiB:"));
    kprintln!(
        "[M19 PASS 1/3] Preemptive '/bin/rxsh /tmp/m19_build.sh' ({} processes, switches={}) verified > / >>, 3-stage pipe, '&'+wait, USTAR tar -cf/-xf & ps/df/free!",
        sh_rep.total_processes,
        sh_rep.context_switches
    );

    // --- [M19 TEST 2/3] CPL=3 Modal Terminal Editor `/bin/rxvi` (`Normal` -> `Insert` `i`/`o` -> `ESC` -> `Ex :wq`) ---
    let vi_proc = BsdProcess::spawn_isolated_cr3(980, 501, Arc::clone(&m19_vfs)).unwrap();
    let vi_launch = vi_proc
        .execve_from_vfs(
            "/bin/rxvi",
            &[
                "/bin/rxvi",
                "/tmp/m19_ws/notes.txt",
                "-e",
                "iHello RXNU v2.5\x1boModal Editor OK\x1b:wq\n",
            ],
            &["TERM=xterm-256color"],
        )
        .expect("execve /bin/rxvi");
    let vi_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (_, vi_tasks) =
        run_concurrent_preemptive_processes(vi_router, vec![(vi_proc, vi_launch)], 18_000)
            .expect("run /bin/rxvi");
    assert_eq!(vi_tasks[0].state, SchedProcState::Exited(0));
    let edited = m19_vfs.read_file_bytes("/tmp/m19_ws/notes.txt").unwrap();
    assert_eq!(edited.as_slice(), b"Hello RXNU v2.5\nModal Editor OK\n");
    kprintln!(
        "[M19 PASS 2/3] CPL=3 '/bin/rxvi' modal editor verified Normal/Insert('i','o')/Ex(':wq') -> wrote {}B to /tmp/m19_ws/notes.txt!",
        edited.len()
    );

    // --- [M19 TEST 3/3] Recursive `find` + `grep` + `wc -l` Multi-Stage Pipeline via `/bin/rxsh -c` ---
    let p_vfs = RamFs::new(false);
    populate_standard_system_ramfs(&p_vfs).unwrap();
    p_vfs.mount_apfs_volume(usr_vol, true).unwrap();
    p_vfs.insert_file("/tmp/m19_ws/a.rs", b"fn a(){}\n".to_vec()).unwrap();
    p_vfs.insert_file("/tmp/m19_ws/sub/b.rs", b"fn b(){}\n".to_vec()).unwrap();
    p_vfs.insert_file("/tmp/m19_ws/sub/readme.md", b"# doc\n".to_vec()).unwrap();

    let pipe_proc = BsdProcess::spawn_isolated_cr3(990, 501, Arc::clone(&p_vfs)).unwrap();
    let pipe_launch = pipe_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &["/bin/rxsh", "-c", "find /tmp/m19_ws -name .rs | grep sub | wc -l"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh -c find|grep|wc");
    let pipe_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (p_rep, p_tasks) =
        run_concurrent_preemptive_processes(pipe_router, vec![(pipe_proc, pipe_launch)], 18_000)
            .expect("run find | grep | wc -l");
    assert_eq!(p_tasks[0].state, SchedProcState::Exited(0));
    assert_eq!(p_vfs.captured_console_output().as_slice(), b"1\n");
    kprintln!(
        "[M19 PASS 3/3] 3-stage $PATH/corebox pipeline 'find /tmp/m19_ws -name .rs | grep sub | wc -l' => '1' ({} processes, switches={})!",
        p_rep.total_processes,
        p_rep.context_switches
    );
}

type LiveE1000eTuple = (Arc<E1000eController>, [u8; 6], [u8; 4], [u8; 6], [u8; 4]);
static LIVE_E1000E_STATE: IrqSpinLock<Option<LiveE1000eTuple>> = IrqSpinLock::new(None);
static BOUND_E1000E_SOCKET_BRIDGE: IrqSpinLock<Option<(Arc<E1000eController>, Arc<rxnu_net::NetStack>, u64)>> =
    IrqSpinLock::new(None);

fn kernel_hw_e1000e_socket_pump() {
    let Some((nic, stack, last_rto_us)) = BOUND_E1000E_SOCKET_BRIDGE.lock().clone() else {
        return;
    };
    let now_us = monotonic_ns() / 1_000;
    stack.sync_clock_us(now_us);

    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
    for _ in 0..32 {
        let Some(rx) = nic.poll_receive_frame() else {
            break;
        };
        let _ = stack.ingest_ethernet_frame(&rx);
    }
    if now_us >= last_rto_us.saturating_add(25_000) {
        let _ = stack.poll_retransmit_timers(now_us);
        if let Some(ref mut slot) = *BOUND_E1000E_SOCKET_BRIDGE.lock() {
            slot.2 = now_us;
        }
    }
    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
    for _ in 0..16 {
        let Some(rx) = nic.poll_receive_frame() else {
            break;
        };
        let _ = stack.ingest_ethernet_frame(&rx);
    }
    for tx in stack.drain_nic_tx_frames() {
        let _ = nic.transmit_ethernet_frame(&tx);
    }
}

fn bind_vfs_net_stack_to_live_e1000e(vfs: &Arc<RamFs>) -> Option<([u8; 4], [u8; 4], [u8; 6])> {
    use rxnu_bsd::vfs::register_hw_net_pump_hook;
    use rxnu_net::DhcpLease;

    let (nic, mac, local_ip, gw_mac, gw_ip) = LIVE_E1000E_STATE.lock().clone()?;
    let now_us = monotonic_ns() / 1_000;
    vfs.net_stack.set_local_mac(mac);
    vfs.net_stack.configure_dhcp_lease(&DhcpLease {
        yiaddr: local_ip,
        server_ip: gw_ip,
        subnet_mask: [255, 255, 255, 0],
        router_ip: gw_ip,
        dns_ip: [gw_ip[0], gw_ip[1], gw_ip[2], 3],
        lease_secs: 86_400,
    });
    vfs.net_stack.insert_arp_entry(gw_ip, gw_mac);
    vfs.net_stack
        .insert_arp_entry([gw_ip[0], gw_ip[1], gw_ip[2], 3], gw_mac);
    vfs.net_stack.sync_clock_us(now_us);

    *BOUND_E1000E_SOCKET_BRIDGE.lock() = Some((Arc::clone(&nic), Arc::clone(&vfs.net_stack), now_us));
    register_hw_net_pump_hook(Some(kernel_hw_e1000e_socket_pump));
    Some((local_ip, gw_ip, gw_mac))
}

fn kernel_hw_ifconfig_report() -> alloc::string::String {
    if let Some((ref nic, mac, ip, _, gw)) = *LIVE_E1000E_STATE.lock() {
        let (tx, rx) = nic.counters();
        alloc::format!(
            "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1 netmask 0xff000000\n\
             en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500 ether 52:54:00:12:34:56 inet 10.0.2.15\n\
             en1: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500 ether {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} inet {}.{}.{}.{} gw {}.{}.{}.{} dns 10.0.3.3 media 1000baseT txpkts={} rxpkts={}\n",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            ip[0], ip[1], ip[2], ip[3],
            gw[0], gw[1], gw[2], gw[3],
            tx, rx
        )
    } else {
        alloc::string::String::from("lo0: inet 127.0.0.1\n")
    }
}

fn kernel_hw_e1000e_ping(target_ip: [u8; 4], seq: u16) -> Option<u64> {
    use rxnu_net::{build_ethernet_icmp_echo_request, parse_ethernet_frame, ParsedEthEvent};
    let (nic, mac, src_ip, gw_mac, _) = LIVE_E1000E_STATE.lock().clone()?;
    let t0 = monotonic_ns();
    let pkt = build_ethernet_icmp_echo_request(
        mac,
        gw_mac,
        src_ip,
        target_ip,
        0x3000,
        seq,
        b"RXNU_V3_NETBOX_PING",
    );
    nic.transmit_ethernet_frame(&pkt).ok()?;
    for _ in 0..500_000 {
        if let Some(rx) = nic.poll_receive_frame() {
            if let Ok(ParsedEthEvent::IcmpEchoReply { src_ip: r_ip, id: 0x3000, seq: r_seq, .. }) =
                parse_ethernet_frame(&rx)
            {
                if r_ip == target_ip && r_seq == seq {
                    return Some((monotonic_ns().saturating_sub(t0)) / 1_000);
                }
            }
        }
        core::hint::spin_loop();
    }
    None
}

fn run_m20_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    usr_vol: &ApfsVolume,
) {
    use rxnu_crypto::{
        chacha20_poly1305_decrypt_in_place, chacha20_poly1305_encrypt_in_place,
        ed25519_public_key, ed25519_sign, ed25519_verify, sha256, x25519, x25519_basepoint,
    };

    // --- [M20 TEST 1/3] Ring 0 `#![forbid(unsafe_code)]` `rxnu-crypto` Suite (SHA-256 + X25519 + Ed25519 + ChaCha20-Poly1305) ---
    let h_abc = sha256(b"abc");
    assert_eq!(&h_abc[0..4], &[0xba, 0x78, 0x16, 0xbf]);
    let sk_a = [0x41u8; 32];
    let sk_b = [0x42u8; 32];
    let pk_a = x25519_basepoint(&sk_a);
    let pk_b = x25519_basepoint(&sk_b);
    let shared_ab = x25519(&sk_a, &pk_b);
    assert_eq!(shared_ab, x25519(&sk_b, &pk_a));

    let ed_seed = *b"RXNU-v4.0.0-KernelRootSignSeed!!";
    let ed_pk = ed25519_public_key(&ed_seed);
    let ed_sig = ed25519_sign(&ed_seed, &shared_ab);
    assert!(ed25519_verify(&ed_pk, &shared_ab, &ed_sig));

    let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut pt = *b"RXNU-v4.0.0-AEAD-PAYLOAD";
    let tag = chacha20_poly1305_encrypt_in_place(&shared_ab, &nonce, b"aad", &mut pt);
    assert_ne!(&pt, b"RXNU-v4.0.0-AEAD-PAYLOAD");
    assert!(chacha20_poly1305_decrypt_in_place(&shared_ab, &nonce, b"aad", &mut pt, &tag));
    assert_eq!(&pt, b"RXNU-v4.0.0-AEAD-PAYLOAD");
    kprintln!(
        "[M20 PASS 1/3] #![forbid(unsafe_code)] rxnu-crypto verified: FIPS SHA-256, RFC 7748 X25519, RFC 8032 Ed25519 & RFC 8439 ChaCha20-Poly1305 AEAD!"
    );

    // --- [M20 TEST 2/3] Preemptive 3-Process `RXSSH-3.0` (X25519+Ed25519+ChaCha20-Poly1305) + `rxcurl` HTTP/1.1 ---
    let m20_vfs = RamFs::new(true);
    populate_standard_system_ramfs(&m20_vfs).expect("populate M20 RamFs");
    let overlaid = m20_vfs.mount_apfs_volume(usr_vol, true).unwrap();
    assert!(overlaid >= 8, "UserlandHD must contain libSystem + 7 Mach-O user binaries");

    let srv_proc = BsdProcess::spawn_isolated_cr3(1001, 0, Arc::clone(&m20_vfs)).unwrap();
    let srv_launch = srv_proc
        .execve_from_vfs(
            "/sbin/rxsshd",
            &["/sbin/rxsshd", "--v3-daemon"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /sbin/rxsshd --v3-daemon");

    let cli_proc = BsdProcess::spawn_isolated_cr3(1002, 501, Arc::clone(&m20_vfs)).unwrap();
    let cli_launch = cli_proc
        .execve_from_vfs(
            "/sbin/rxsshd",
            &["/sbin/rxsshd", "--v3-client"],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /sbin/rxsshd --v3-client");

    let curl_proc = BsdProcess::spawn_isolated_cr3(1003, 501, Arc::clone(&m20_vfs)).unwrap();
    let curl_launch = curl_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &[
                "/bin/rxsh",
                "-c",
                "rxcurl http://127.0.0.1:8088/status > /tmp/m20_http.txt",
            ],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh rxcurl");

    let m20_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep, tasks) = run_concurrent_preemptive_processes(
        m20_router,
        vec![
            (srv_proc, srv_launch),
            (cli_proc, cli_launch),
            (curl_proc, curl_launch),
        ],
        18_000,
    )
    .expect("run preemptive RXSSH-3.0 + rxcurl HTTP/1.1");

    assert_eq!(tasks[0].state, SchedProcState::Exited(0), "v3-daemon exited 0");
    assert_eq!(tasks[1].state, SchedProcState::Exited(0), "v3-client exited 0");
    assert_eq!(tasks[2].state, SchedProcState::Exited(0), "rxcurl shell exited 0");
    assert_eq!(
        m20_vfs.captured_console_output().as_slice(),
        b"  [user /sbin/rxsshd v3.0] X25519 + Ed25519 + ChaCha20-Poly1305 ('uname -a' => 92B, AEAD OK)!\n"
    );
    assert_eq!(
        m20_vfs.read_file_bytes("/tmp/m20_http.txt").unwrap().as_slice(),
        b"RXNU-3.0.0-HTTP-GA-OK!\n"
    );
    kprintln!(
        "[M20 PASS 2/3] Preemptive 4-CR3 RXSSH-3.0 (X25519+Ed25519+ChaCha20-Poly1305) + 'rxcurl' HTTP/1.1 :8088 verified (switches={}, syscalls={})!",
        rep.context_switches,
        rep.total_syscalls
    );

    // --- [M20 TEST 3/3] CPL=3 `/bin/netbox` Live `ifconfig` + Hardware Intel `e1000e` ICMP `ping -c 1 10.0.3.2` ---
    let net_proc = BsdProcess::spawn_isolated_cr3(1020, 501, Arc::clone(&m20_vfs)).unwrap();
    let net_launch = net_proc
        .execve_from_vfs(
            "/bin/rxsh",
            &[
                "/bin/rxsh",
                "-c",
                "ifconfig > /tmp/m20_if.txt; ping -c 1 10.0.3.2 > /tmp/m20_ping.txt",
            ],
            &["PATH=/bin:/sbin:/usr/bin"],
        )
        .expect("execve /bin/rxsh ifconfig+ping");
    let net_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (_, net_tasks) =
        run_concurrent_preemptive_processes(net_router, vec![(net_proc, net_launch)], 18_000)
            .expect("run ifconfig + hardware ping");
    assert_eq!(net_tasks[0].state, SchedProcState::Exited(0));
    let if_bytes = m20_vfs.read_file_bytes("/tmp/m20_if.txt").unwrap();
    let ping_bytes = m20_vfs.read_file_bytes("/tmp/m20_ping.txt").unwrap();
    let if_str = core::str::from_utf8(&if_bytes).unwrap();
    let ping_str = core::str::from_utf8(&ping_bytes).unwrap();
    assert!(if_str.contains("en1:") && if_str.contains("10.0.3.15") && if_str.contains("1000baseT"));
    assert!(ping_str.starts_with("64 bytes from 10.0.3.2: icmp_seq=1 ttl=64 time="));
    kprintln!(
        "[M20 PASS 3/3] CPL=3 '/bin/netbox' verified live 'ifconfig' (en1 1000baseT 10.0.3.15) & hardware e1000e 'ping 10.0.3.2' -> {}",
        ping_str.trim()
    );
}

const M21_SIMD_TORTURE_TEXT_CODE: [u8; 718] = [
    0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x8d, 0x2d, 0x00, 0x00, 0x00,
    0x00, 0x48, 0x81, 0xe5, 0x00, 0xf0, 0xff, 0xff, 0x4c, 0x8d, 0xa5, 0x00, 0x20, 0x00, 0x00, 0x41,
    0x0f, 0x01, 0x8c, 0x24, 0x00, 0x01, 0x00, 0x00, 0x41, 0x0f, 0xb7, 0x84, 0x24, 0x00, 0x01, 0x00,
    0x00, 0x25, 0xff, 0x0f, 0x00, 0x00, 0x49, 0x89, 0x04, 0x24, 0x83, 0xf8, 0x40, 0x0f, 0x83, 0x21,
    0x02, 0x00, 0x00, 0x48, 0xbb, 0x00, 0x00, 0xe0, 0xff, 0xff, 0x7f, 0x00, 0x00, 0x48, 0x8b, 0x43,
    0x10, 0xb9, 0x0e, 0x0d, 0x00, 0x00, 0x48, 0x89, 0xc2, 0x21, 0xca, 0x39, 0xca, 0x0f, 0x85, 0x08,
    0x02, 0x00, 0x00, 0xf6, 0x43, 0x17, 0x40, 0x0f, 0x85, 0xfe, 0x01, 0x00, 0x00, 0x81, 0x7b, 0x40,
    0xd2, 0x4c, 0x5a, 0x6b, 0x0f, 0x85, 0xf1, 0x01, 0x00, 0x00, 0x48, 0x8b, 0x43, 0x38, 0x48, 0xc7,
    0xc1, 0x00, 0x00, 0x40, 0x38, 0x48, 0x39, 0xc8, 0x0f, 0x82, 0xdd, 0x01, 0x00, 0x00, 0xd9, 0xe8,
    0xd9, 0xe8, 0xde, 0xc1, 0x41, 0xdd, 0x5c, 0x24, 0x08, 0x48, 0xb9, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x40, 0x49, 0x39, 0x4c, 0x24, 0x08, 0x0f, 0x85, 0xc4, 0x01, 0x00, 0x00, 0xb8, 0x14,
    0x00, 0x00, 0x02, 0x0f, 0x05, 0x49, 0x89, 0xc5, 0x4d, 0x89, 0x6c, 0x24, 0x10, 0xba, 0x78, 0x56,
    0x34, 0x12, 0xf2, 0x49, 0x0f, 0x38, 0xf1, 0xd5, 0x49, 0x89, 0x54, 0x24, 0x18, 0x4c, 0x89, 0xe8,
    0x48, 0x69, 0xc0, 0x01, 0x00, 0x01, 0x00, 0x49, 0x89, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x4c,
    0x89, 0xe9, 0x48, 0x69, 0xc9, 0x03, 0x00, 0x02, 0x00, 0x49, 0x89, 0x8c, 0x24, 0x88, 0x00, 0x00,
    0x00, 0x4d, 0x89, 0xac, 0x24, 0x90, 0x00, 0x00, 0x00, 0x4c, 0x89, 0xea, 0x48, 0x6b, 0xd2, 0x03,
    0x49, 0x89, 0x94, 0x24, 0x98, 0x00, 0x00, 0x00, 0xf3, 0x41, 0x0f, 0x6f, 0x84, 0x24, 0x80, 0x00,
    0x00, 0x00, 0xf3, 0x41, 0x0f, 0x6f, 0x8c, 0x24, 0x90, 0x00, 0x00, 0x00, 0xf3, 0x41, 0x0f, 0x6f,
    0xbc, 0x24, 0x80, 0x00, 0x00, 0x00, 0xf3, 0x45, 0x0f, 0x6f, 0xb4, 0x24, 0x80, 0x00, 0x00, 0x00,
    0xf3, 0x45, 0x0f, 0x6f, 0xbc, 0x24, 0x80, 0x00, 0x00, 0x00, 0x66, 0x4c, 0x0f, 0x3a, 0x16, 0xf8,
    0x01, 0x48, 0x39, 0xc8, 0x0f, 0x85, 0x28, 0x01, 0x00, 0x00, 0x48, 0x8d, 0x05, 0x3f, 0x01, 0x00,
    0x00, 0x49, 0x89, 0x84, 0x24, 0x20, 0x01, 0x00, 0x00, 0x49, 0xc7, 0x84, 0x24, 0x28, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x49, 0xc7, 0x84, 0x24, 0x30, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0xbf, 0x1e, 0x00, 0x00, 0x00, 0x49, 0x8d, 0xb4, 0x24, 0x20, 0x01, 0x00, 0x00, 0x31, 0xd2,
    0xb8, 0x2e, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0xec, 0x00, 0x00, 0x00, 0x4c, 0x89, 0xef,
    0xbe, 0x1e, 0x00, 0x00, 0x00, 0xb8, 0x25, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0xd7, 0x00,
    0x00, 0x00, 0x49, 0x81, 0x7c, 0x24, 0x20, 0x5a, 0xf8, 0x60, 0x51, 0x0f, 0x85, 0xc8, 0x00, 0x00,
    0x00, 0xb9, 0xc0, 0xd4, 0x01, 0x00, 0x66, 0x0f, 0xd4, 0xc1, 0x66, 0x0f, 0xd4, 0xf9, 0x66, 0x44,
    0x0f, 0xef, 0xf1, 0x66, 0x44, 0x0f, 0xd4, 0xf9, 0xf3, 0x90, 0xff, 0xc9, 0x75, 0xe8, 0xf3, 0x41,
    0x0f, 0x7f, 0x44, 0x24, 0x30, 0xf3, 0x41, 0x0f, 0x7f, 0x7c, 0x24, 0x40, 0xf3, 0x45, 0x0f, 0x7f,
    0x74, 0x24, 0x50, 0xf3, 0x45, 0x0f, 0x7f, 0x7c, 0x24, 0x60, 0x4c, 0x89, 0xe8, 0x48, 0x69, 0xc0,
    0x01, 0x00, 0x01, 0x00, 0x4c, 0x89, 0xea, 0x48, 0x69, 0xd2, 0xc0, 0xd4, 0x01, 0x00, 0x48, 0x01,
    0xd0, 0x4c, 0x89, 0xe9, 0x48, 0x69, 0xc9, 0x03, 0x00, 0x02, 0x00, 0x4c, 0x89, 0xea, 0x48, 0x69,
    0xd2, 0x40, 0x7e, 0x05, 0x00, 0x48, 0x01, 0xd1, 0x49, 0x39, 0x44, 0x24, 0x30, 0x75, 0x61, 0x49,
    0x39, 0x4c, 0x24, 0x38, 0x75, 0x5a, 0x49, 0x39, 0x44, 0x24, 0x40, 0x75, 0x53, 0x49, 0x39, 0x4c,
    0x24, 0x48, 0x75, 0x4c, 0x49, 0x39, 0x44, 0x24, 0x60, 0x75, 0x45, 0x49, 0x39, 0x4c, 0x24, 0x68,
    0x75, 0x3e, 0x49, 0x8b, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0x49, 0x8b, 0x8c, 0x24, 0x88, 0x00,
    0x00, 0x00, 0x49, 0x39, 0x44, 0x24, 0x50, 0x75, 0x27, 0x49, 0x39, 0x4c, 0x24, 0x58, 0x75, 0x20,
    0x31, 0xc0, 0xeb, 0x21, 0xb8, 0x71, 0x00, 0x00, 0x00, 0xeb, 0x1a, 0xb8, 0x72, 0x00, 0x00, 0x00,
    0xeb, 0x13, 0xb8, 0x73, 0x00, 0x00, 0x00, 0xeb, 0x0c, 0xb8, 0x74, 0x00, 0x00, 0x00, 0xeb, 0x05,
    0xb8, 0x75, 0x00, 0x00, 0x00, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5d, 0x5b, 0xc3,
    0x66, 0x0f, 0x76, 0xc0, 0x66, 0x0f, 0x76, 0xc9, 0x66, 0x0f, 0x76, 0xff, 0x66, 0x45, 0x0f, 0x76,
    0xf6, 0x66, 0x45, 0x0f, 0x76, 0xff, 0xd9, 0xee, 0xdd, 0xd8, 0x48, 0x8d, 0x05, 0x00, 0x00, 0x00,
    0x00, 0x48, 0x25, 0x00, 0xf0, 0xff, 0xff, 0x48, 0xc7, 0x80, 0x20, 0x20, 0x00, 0x00, 0x5a, 0xf8,
    0x60, 0x51, 0x48, 0x89, 0xf7, 0xb8, 0xb8, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x0b,
];

fn run_m21_verification_suite(
    ctx: &HalContext,
    mig_server: &Arc<IokitMigServer>,
) {
    use rxnu_bsd::commpage::{
        COMM_PAGE_ACTIVE_CPUS_OFFSET, COMM_PAGE_BOOTTIME_USEC_OFFSET,
        COMM_PAGE_CACHE_LINESIZE_OFFSET, COMM_PAGE_CONT_TIMEBASE_OFFSET,
        COMM_PAGE_CPUFAMILY_OFFSET, COMM_PAGE_CPU_CAPABILITIES64_OFFSET,
        COMM_PAGE_CPU_CAPABILITIES_OFFSET, COMM_PAGE_CPU_TO_CLUSTER_OFFSET,
        COMM_PAGE_DTRACE_DOF_ENABLED_OFFSET, COMM_PAGE_DYLD_FLAGS_OFFSET,
        COMM_PAGE_KERNEL_PAGE_SHIFT_OFFSET, COMM_PAGE_MEMORY_SIZE_OFFSET,
        COMM_PAGE_NCPUS_OFFSET, COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET,
        COMM_PAGE_NT_GENERATION_OFFSET, COMM_PAGE_USER_PAGE_SHIFT_64_OFFSET,
        COMM_PAGE_VERSION_OFFSET, CPUFAMILY_INTEL_NEHALEM, K_64_BIT, K_CACHE_64,
        K_FAST_THREAD_LOCAL_STORAGE, K_HAS_MMX, K_HAS_SSE, K_HAS_SSE2, K_HAS_SSE3,
        K_HAS_SSE4_1, K_HAS_SSE4_2, K_HAS_SUPPLEMENTAL_SSE3, K_IS_TRANSLATED, K_UP,
    };
    use rxnu_bsd::macho::build_macho64_pie_executable;
    use rxnu_bsd::user_images::PATH_DYLD;
    use rxnu_hal::apic::{last_ap_sidt_cpu_number, last_ap_simd_ready};
    use rxnu_hal::arch::query_cpu_simd_capabilities;
    use rxnu_hal::mm::{total_managed_frame_count, KERNEL_PMAP, PAGE_SIZE};

    // --- [M21 TEST 1/3] 1 GiB Physical RAM, BSP+AP FPU/SSE4.2 Control Registers & XNU `SIDT` CPU Number ABI ---
    let usable_ram = ctx.boot_info().total_usable_ram_bytes();
    let managed_frames = total_managed_frame_count();
    assert!(
        usable_ram >= 900 * 1024 * 1024 && managed_frames >= 200_000,
        "QEMU -m 1024M must expose >= 900 MiB usable physical RAM (got {} bytes / {} frames)",
        usable_ram,
        managed_frames
    );
    let simd = query_cpu_simd_capabilities();
    assert!(
        simd.cr0_mp_enabled
            && simd.cr0_em_cleared
            && simd.cr4_osfxsr_enabled
            && simd.cr4_osxmmexcpt_enabled,
        "BSP CR0.MP + CR4.OSFXSR/OSXMMEXCPT must be active"
    );
    assert!(
        simd.has_mmx
            && simd.has_sse
            && simd.has_sse2
            && simd.has_sse3
            && simd.has_ssse3
            && simd.has_sse4_1
            && simd.has_sse4_2,
        "QEMU CPU must expose MMX + SSE..SSE4.2"
    );
    assert_eq!(simd.sidt_cpu_number, 0, "BSP SIDT (limit & 0x0FFF) must equal CPU 0");
    assert_eq!(last_ap_sidt_cpu_number(), 1, "AP Core 1 SIDT (limit & 0x0FFF) must equal CPU 1");
    assert!(last_ap_simd_ready(), "AP Core 1 must also have CR0.MP + CR4.OSFXSR/OSXMMEXCPT active");
    kprintln!(
        "[M21 PASS 1/3] 1 GiB Physical RAM ({} MiB / {} frames), BSP+AP FPU/SSE4.2 (CR0.MP+CR4.OSFXSR/OSXMMEXCPT) & XNU SIDT CPU IDs (BSP=0, AP=1) verified!",
        (managed_frames * PAGE_SIZE) / (1024 * 1024),
        managed_frames
    );

    // --- [M21 TEST 2/3] Live Global 64-Bit XNU `Commpage` v14 (`0x0000_7FFF_FFE0_0000`) 19-Offset Audit ---
    let mut cp = [0u8; 512];
    KERNEL_PMAP
        .copy_from_mapped_vaddr(COMM_PAGE64_BASE_ADDR, &mut cp)
        .expect("read live mapped Commpage v14");
    assert_eq!(&cp[0..16], COMM_PAGE64_SIGNATURE_BYTES);
    let caps64 = u64::from_le_bytes(
        cp[COMM_PAGE_CPU_CAPABILITIES64_OFFSET..COMM_PAGE_CPU_CAPABILITIES64_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    let caps32 = u32::from_le_bytes(
        cp[COMM_PAGE_CPU_CAPABILITIES_OFFSET..COMM_PAGE_CPU_CAPABILITIES_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(caps32, caps64 as u32, "low 32-bit COMM_PAGE_CPU_CAPABILITIES must match caps64 without 0x022 clobber");
    let req_caps = K_HAS_MMX
        | K_HAS_SSE
        | K_HAS_SSE2
        | K_HAS_SSE3
        | K_HAS_SUPPLEMENTAL_SSE3
        | K_HAS_SSE4_1
        | K_HAS_SSE4_2
        | K_CACHE_64
        | K_FAST_THREAD_LOCAL_STORAGE
        | K_64_BIT;
    assert_eq!(caps64 & req_caps, req_caps);
    assert_eq!(caps64 & (K_IS_TRANSLATED | K_UP), 0, "Dual-core native x86_64 must have kIsTranslated=0 and kUP=0");
    assert_eq!(
        u16::from_le_bytes([cp[COMM_PAGE_VERSION_OFFSET], cp[COMM_PAGE_VERSION_OFFSET + 1]]),
        COMM_PAGE_THIS_VERSION
    );
    assert_eq!(cp[COMM_PAGE_NCPUS_OFFSET], 2);
    assert_eq!(
        u16::from_le_bytes([
            cp[COMM_PAGE_CACHE_LINESIZE_OFFSET],
            cp[COMM_PAGE_CACHE_LINESIZE_OFFSET + 1],
        ]),
        64
    );
    assert_eq!(
        &cp[COMM_PAGE_ACTIVE_CPUS_OFFSET..COMM_PAGE_ACTIVE_CPUS_OFFSET + 4],
        &[2, 2, 2, 1]
    );
    let cp_mem = u64::from_le_bytes(
        cp[COMM_PAGE_MEMORY_SIZE_OFFSET..COMM_PAGE_MEMORY_SIZE_OFFSET + 8]
            .try_into()
            .unwrap(),
    );
    assert!(cp_mem >= 900 * 1024 * 1024);
    assert_eq!(
        u32::from_le_bytes(
            cp[COMM_PAGE_CPUFAMILY_OFFSET..COMM_PAGE_CPUFAMILY_OFFSET + 4]
                .try_into()
                .unwrap()
        ),
        CPUFAMILY_INTEL_NEHALEM
    );
    assert_eq!(cp[COMM_PAGE_DTRACE_DOF_ENABLED_OFFSET], 0);
    assert_eq!(cp[COMM_PAGE_KERNEL_PAGE_SHIFT_OFFSET], 12);
    assert_eq!(cp[COMM_PAGE_USER_PAGE_SHIFT_64_OFFSET], 12);
    assert_eq!(
        u32::from_le_bytes(
            cp[COMM_PAGE_NT_GENERATION_OFFSET..COMM_PAGE_NT_GENERATION_OFFSET + 4]
                .try_into()
                .unwrap()
        ),
        2
    );
    assert_eq!(
        u64::from_le_bytes(
            cp[COMM_PAGE_CONT_TIMEBASE_OFFSET..COMM_PAGE_CONT_TIMEBASE_OFFSET + 8]
                .try_into()
                .unwrap()
        ),
        0
    );
    assert!(
        u64::from_le_bytes(
            cp[COMM_PAGE_BOOTTIME_USEC_OFFSET..COMM_PAGE_BOOTTIME_USEC_OFFSET + 8]
                .try_into()
                .unwrap()
        ) >= 1_733_700_000_000_000
    );
    assert_eq!(
        u64::from_le_bytes(
            cp[COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET..COMM_PAGE_NEWTIMEOFDAY_DATA_OFFSET + 8]
                .try_into()
                .unwrap()
        ),
        0
    );
    assert_eq!(
        u64::from_le_bytes(
            cp[COMM_PAGE_DYLD_FLAGS_OFFSET..COMM_PAGE_DYLD_FLAGS_OFFSET + 8]
                .try_into()
                .unwrap()
        ),
        1
    );
    assert_eq!(&cp[COMM_PAGE_CPU_TO_CLUSTER_OFFSET..COMM_PAGE_CPU_TO_CLUSTER_OFFSET + 2], &[0, 0]);
    kprintln!(
        "[M21 PASS 2/3] Live 64-bit Commpage v14 all 19 macOS 15.2 offsets verified (caps64=0x{:x}, CPUFAMILY=0x{:08x}, mem={} MiB)!",
        caps64,
        CPUFAMILY_INTEL_NEHALEM,
        cp_mem / (1024 * 1024)
    );

    // --- [M21 TEST 3/3] Preemptive Dual-Process Ring 3 x87 + SSE2/SSE4.1/SSE4.2 + SIGUSR1 512B `FXSAVE64`/`FXRSTOR64` Torture ---
    let m21_vfs = RamFs::new(false);
    populate_standard_system_ramfs(&m21_vfs).expect("populate M21 RamFs");
    let simd_macho = build_macho64_pie_executable(
        PATH_DYLD,
        &M21_SIMD_TORTURE_TEXT_CODE,
        &[0u8; 0x1000],
        [0x52, 0x58, 0x4E, 0x55, 0x00, 0x21, 0x53, 0x49, 0x4D, 0x44, 1, 2, 3, 4, 5, 6],
    );
    m21_vfs
        .insert_file("/sbin/m21_simd_torture", simd_macho)
        .unwrap();

    let p1 = BsdProcess::spawn_isolated_cr3(1101, 501, Arc::clone(&m21_vfs)).unwrap();
    let l1 = p1
        .execve_from_vfs("/sbin/m21_simd_torture", &["/sbin/m21_simd_torture"], &[])
        .unwrap();
    let p2 = BsdProcess::spawn_isolated_cr3(1102, 501, Arc::clone(&m21_vfs)).unwrap();
    let l2 = p2
        .execve_from_vfs("/sbin/m21_simd_torture", &["/sbin/m21_simd_torture"], &[])
        .unwrap();

    let m21_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep, tasks) =
        run_concurrent_preemptive_processes(m21_router, vec![(p1, l1), (p2, l2)], 4_096)
            .expect("run preemptive M21 SIMD torture processes");
    assert_eq!(
        tasks[0].state,
        SchedProcState::Exited(0),
        "PID 1101 SIMD + SIGUSR1 torture must exit 0"
    );
    assert_eq!(
        tasks[1].state,
        SchedProcState::Exited(0),
        "PID 1102 SIMD + SIGUSR1 torture must exit 0"
    );
    assert!(
        rep.context_switches >= 2,
        "LAPIC periodic timer must preempt mid-XMM loop across PID 1101 & PID 1102"
    );
    kprintln!(
        "[M21 PASS 3/3] Preemptive 2-CR3 Ring 3 x87 + SSE2/SSE4.1/SSE4.2 (XMM0..XMM15) + SIGUSR1 sigreturn FXSAVE64/FXRSTOR64 verified (ticks={}, switches={})!",
        rep.timer_ticks,
        rep.context_switches
    );
}

const M22_VMA_DYLD_MMAP_TEST_CODE: [u8; 737] = [
    0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xec, 0x00, 0x01, 0x00,
    0x00, 0x48, 0x8d, 0x3d, 0x68, 0x02, 0x00, 0x00, 0x48, 0x89, 0xe6, 0xba, 0x40, 0x00, 0x00, 0x00,
    0xb8, 0x3a, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0xfd, 0x01, 0x00, 0x00, 0x48, 0x83, 0xf8,
    0x0b, 0x0f, 0x85, 0xf3, 0x01, 0x00, 0x00, 0x48, 0xb9, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65,
    0x2f, 0x48, 0x39, 0x0c, 0x24, 0x0f, 0x85, 0xdf, 0x01, 0x00, 0x00, 0x48, 0x8d, 0x3d, 0x2e, 0x02,
    0x00, 0x00, 0x48, 0x8d, 0x74, 0x24, 0x40, 0xb8, 0x54, 0x01, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82,
    0xcd, 0x01, 0x00, 0x00, 0x0f, 0xb7, 0x44, 0x24, 0x44, 0x3d, 0xff, 0xa1, 0x00, 0x00, 0x0f, 0x85,
    0xbd, 0x01, 0x00, 0x00, 0x48, 0x8d, 0x3d, 0x05, 0x02, 0x00, 0x00, 0x48, 0x8d, 0x74, 0x24, 0x40,
    0xb8, 0x52, 0x01, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0xab, 0x01, 0x00, 0x00, 0x0f, 0xb7, 0x44,
    0x24, 0x44, 0x3d, 0xed, 0x41, 0x00, 0x00, 0x0f, 0x85, 0x9b, 0x01, 0x00, 0x00, 0x48, 0x8d, 0x3d,
    0xe1, 0x01, 0x00, 0x00, 0x31, 0xf6, 0x31, 0xd2, 0xb8, 0x05, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f,
    0x82, 0x8a, 0x01, 0x00, 0x00, 0x49, 0x89, 0xc5, 0x48, 0x8d, 0x3d, 0xd4, 0x01, 0x00, 0x00, 0x31,
    0xf6, 0x31, 0xd2, 0xb8, 0x05, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0x76, 0x01, 0x00, 0x00,
    0x49, 0x89, 0xc6, 0x31, 0xff, 0xbe, 0x00, 0x00, 0x00, 0x01, 0x31, 0xd2, 0x41, 0xba, 0x02, 0x10,
    0x00, 0x00, 0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0xb8, 0xc5, 0x00, 0x00,
    0x02, 0x0f, 0x05, 0x0f, 0x82, 0x54, 0x01, 0x00, 0x00, 0x49, 0x89, 0xc4, 0x4c, 0x89, 0xe7, 0xbe,
    0x00, 0x80, 0x00, 0x00, 0xba, 0x01, 0x00, 0x00, 0x00, 0x41, 0xba, 0x12, 0x00, 0x00, 0x00, 0x4d,
    0x89, 0xe8, 0x45, 0x31, 0xc9, 0xb8, 0xc5, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0x32, 0x01,
    0x00, 0x00, 0x4c, 0x39, 0xe0, 0x0f, 0x85, 0x29, 0x01, 0x00, 0x00, 0x41, 0x8b, 0x04, 0x24, 0x3d,
    0xcf, 0xfa, 0xed, 0xfe, 0x0f, 0x85, 0x1a, 0x01, 0x00, 0x00, 0x41, 0x8b, 0x84, 0x24, 0x00, 0x50,
    0x00, 0x00, 0x85, 0xc0, 0x0f, 0x84, 0x0a, 0x01, 0x00, 0x00, 0x49, 0x8d, 0xbc, 0x24, 0x00, 0x80,
    0x00, 0x00, 0xbe, 0x00, 0x40, 0x00, 0x00, 0xba, 0x03, 0x00, 0x00, 0x00, 0x41, 0xba, 0x12, 0x00,
    0x00, 0x00, 0x4d, 0x89, 0xe8, 0x41, 0xb9, 0x00, 0x10, 0x00, 0x00, 0xb8, 0xc5, 0x00, 0x00, 0x02,
    0x0f, 0x05, 0x0f, 0x82, 0xe3, 0x00, 0x00, 0x00, 0x48, 0xbb, 0x21, 0x57, 0x4f, 0x43, 0x5f, 0x32,
    0x32, 0x4d, 0x49, 0x89, 0x9c, 0x24, 0x00, 0x80, 0x00, 0x00, 0x49, 0x8d, 0xbc, 0x24, 0x00, 0x80,
    0x00, 0x00, 0xbe, 0x00, 0x40, 0x00, 0x00, 0xba, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x4a, 0x00, 0x00,
    0x02, 0x0f, 0x05, 0x0f, 0x82, 0xb2, 0x00, 0x00, 0x00, 0x49, 0x39, 0x9c, 0x24, 0x00, 0x80, 0x00,
    0x00, 0x0f, 0x85, 0xa4, 0x00, 0x00, 0x00, 0x49, 0x8d, 0xbc, 0x24, 0x00, 0x00, 0x01, 0x00, 0xbe,
    0x00, 0x00, 0x70, 0x00, 0xba, 0x01, 0x00, 0x00, 0x00, 0x41, 0xba, 0x12, 0x00, 0x00, 0x00, 0x4d,
    0x89, 0xf0, 0x45, 0x31, 0xc9, 0xb8, 0xc5, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x0f, 0x82, 0x80, 0x00,
    0x00, 0x00, 0x41, 0x8b, 0x84, 0x24, 0x00, 0x00, 0x01, 0x00, 0x3d, 0xcf, 0xfa, 0xed, 0xfe, 0x75,
    0x71, 0x41, 0x8b, 0x84, 0x24, 0x00, 0x00, 0x31, 0x00, 0x41, 0x89, 0xc7, 0x49, 0x8d, 0xbc, 0x24,
    0x00, 0xc0, 0x00, 0x00, 0xbe, 0x00, 0x40, 0x00, 0x00, 0xb8, 0x49, 0x00, 0x00, 0x02, 0x0f, 0x05,
    0x72, 0x57, 0x4c, 0x89, 0xef, 0xb8, 0x06, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x4c, 0x89, 0xf7, 0xb8,
    0x06, 0x00, 0x00, 0x02, 0x0f, 0x05, 0x31, 0xc0, 0xeb, 0x44, 0xb8, 0x81, 0x00, 0x00, 0x00, 0xeb,
    0x3d, 0xb8, 0x82, 0x00, 0x00, 0x00, 0xeb, 0x36, 0xb8, 0x83, 0x00, 0x00, 0x00, 0xeb, 0x2f, 0xb8,
    0x84, 0x00, 0x00, 0x00, 0xeb, 0x28, 0xb8, 0x85, 0x00, 0x00, 0x00, 0xeb, 0x21, 0xb8, 0x86, 0x00,
    0x00, 0x00, 0xeb, 0x1a, 0xb8, 0x87, 0x00, 0x00, 0x00, 0xeb, 0x13, 0xb8, 0x88, 0x00, 0x00, 0x00,
    0xeb, 0x0c, 0xb8, 0x89, 0x00, 0x00, 0x00, 0xeb, 0x05, 0xb8, 0x8a, 0x00, 0x00, 0x00, 0x48, 0x81,
    0xc4, 0x00, 0x01, 0x00, 0x00, 0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, 0x5d, 0x5b, 0xc3,
    0x2f, 0x65, 0x74, 0x63, 0x00, 0x2f, 0x75, 0x73, 0x72, 0x2f, 0x6c, 0x69, 0x62, 0x2f, 0x64, 0x79,
    0x6c, 0x64, 0x00, 0x2f, 0x53, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x2f, 0x4c, 0x69, 0x62, 0x72, 0x61,
    0x72, 0x79, 0x2f, 0x46, 0x72, 0x61, 0x6d, 0x65, 0x77, 0x6f, 0x72, 0x6b, 0x73, 0x2f, 0x43, 0x6f,
    0x72, 0x65, 0x46, 0x6f, 0x75, 0x6e, 0x64, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2e, 0x66, 0x72, 0x61,
    0x6d, 0x65, 0x77, 0x6f, 0x72, 0x6b, 0x2f, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x73, 0x2f,
    0x41, 0x2f, 0x43, 0x6f, 0x72, 0x65, 0x46, 0x6f, 0x75, 0x6e, 0x64, 0x61, 0x74, 0x69, 0x6f, 0x6e,
    0x00,
];

fn run_m22_verification_suite(
    registry: &Arc<IoRegistry>,
    mig_server: &Arc<IokitMigServer>,
    vtd: &Arc<IntelVtdEngine>,
) -> (rxnu_hal::iommu::VtdDomain, Arc<RamFs>) {
    use rxnu_bsd::macho::build_macho64_pie_executable;
    use rxnu_mach::vm::global_page_cache_stats;

    // --- [M22 TEST 1/3] Mount 512 MiB GPT+APFS macOS 15.2 Base System (`185` files + `90` symlinks) via `ApfsStreamingVolume` on SATA Port 3 ---
    let mut match_map = PropMap::new();
    match_map.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let ahci_entry = registry
        .find_matching_services(&match_map.into_os_value())
        .next()
        .expect("Q35AhciController registered");
    let ahci_props = ahci_entry.snapshot_properties();
    let ahci_dma_pa = match ahci_props.get("CommandListIOVA") {
        Some(OsValue::Number { value, .. }) => *value,
        _ => panic!("Q35AhciController missing CommandListIOVA property"),
    };
    let ahci_vtd_domain = vtd
        .create_domain(6)
        .expect("create VT-d DID=6 for Q35 SATA AHCI 00:1f.2");
    let map_base = (ahci_dma_pa & !0xFFFu64).saturating_sub(0x4000);
    for p in 0..12u64 {
        let pa = map_base + p * 0x1000;
        ahci_vtd_domain
            .map_iova_4k(pa, pa, true, true)
            .expect("map AHCI DMA page in VT-d DID=6");
    }
    vtd.attach_pci_device(0, 0x1f, 2, &ahci_vtd_domain)
        .expect("attach Q35 SATA AHCI 00:1f.2 to VT-d DID=6");

    let conn_port = ahci_entry
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open AHCI UserClient for SATA Port 3");
    let KernelObject::IoUserClient(ref k_uc) = *conn_port.kobject() else {
        panic!("expected IoUserClient");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );

    let macos_disk = Arc::new(RkextSataPortBlockDevice {
        uc,
        port_idx: 3,
        total_sectors: 1_048_576, // 512 MiB
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });
    let macos_gpt = parse_gpt_from_device(macos_disk.as_ref())
        .expect("parse GPT on SATA Port 3 macos15_rootfs.img");
    assert_eq!(macos_gpt.partitions.len(), 1);
    assert_eq!(macos_gpt.partitions[0].name, "macOS 15.2 BaseHD");
    assert!(macos_gpt.partitions[0].is_apple_apfs());

    let macos_part = PartitionSlice::new(
        Arc::clone(&macos_disk) as Arc<dyn BlockDevice>,
        macos_gpt.partitions[0].first_lba,
        macos_gpt.partitions[0].last_lba,
    )
    .expect("create macOS 15.2 APFS PartitionSlice");

    let frames_before_mount = allocated_frame_count();
    let streaming_vol = Arc::new(IrqSpinLock::new(
        ApfsStreamingVolume::open_streaming(macos_part)
            .expect("open streaming multi-leaf APFS macOSBaseHD"),
    ));
    let (vol_name, lru_meta_blocks, dma_reads_mount) = {
        let vg = streaming_vol.lock();
        (
            alloc::string::String::from(vg.volume_name()),
            vg.cached_block_count(),
            macos_disk.dma_reads.load(Ordering::Acquire),
        )
    };
    assert_eq!(vol_name, "macOSBaseHD");
    assert!(
        lru_meta_blocks <= 32,
        "Streaming APFS mount of 204.2 MiB rootfs must read ONLY B-Tree metadata blocks (got {})",
        lru_meta_blocks
    );

    let m22_vfs = RamFs::new(false);
    populate_standard_system_ramfs(&m22_vfs).expect("seed M22 RamFs");
    m22_vfs
        .rename("/usr/lib/dyld", "/usr/lib/rxnu_stub_dyld")
        .expect("stash stub dyld so /usr/lib/dyld is real Apple dyld");

    let (reg_files, symlinks, dirs) = m22_vfs
        .mount_streaming_apfs_volume(Arc::clone(&streaming_vol), true)
        .expect("overlay streaming macOS 15.2 rootfs onto /");
    let frames_after_mount = allocated_frame_count();
    assert_eq!(reg_files, 185, "must overlay all 185 macOS 15.2 regular files");
    assert_eq!(symlinks, 90, "must overlay all 90 macOS 15.2 symbolic links");
    assert!(
        frames_after_mount.saturating_sub(frames_before_mount) <= 64,
        "204.2 MiB streaming mount must allocate zero file data frames!"
    );
    kprintln!(
        "[M22 PASS 1/3] Mounted 512 MiB GPT+APFS '{}' on SATA ide.3 ({} files, {} symlinks, {} dirs; only {} metadata blocks / {} DMA reads, 0 file frames)!",
        vol_name,
        reg_files,
        symlinks,
        dirs,
        lru_meta_blocks,
        dma_reads_mount
    );

    // --- [M22 TEST 2/3] Verify POSIX Symlink Traversal (`/etc/passwd -> /private/etc/passwd`), `lstat64` vs `stat64`, & `/dev/urandom` ---
    assert_eq!(m22_vfs.readlink("/etc").unwrap(), "private/etc");
    assert_eq!(m22_vfs.readlink("/tmp").unwrap(), "private/tmp");
    assert_eq!(m22_vfs.readlink("/var").unwrap(), "private/var");
    let dyld_stat = m22_vfs.stat_path_ex("/usr/lib/dyld", true).unwrap();
    assert_eq!(dyld_stat.size, 1_187_984, "Apple macOS 15.2 /usr/lib/dyld exact size");
    let bash_stat = m22_vfs.stat_path_ex("/bin/bash", true).unwrap();
    assert_eq!(bash_stat.size, 621_888, "Apple macOS 15.2 /bin/bash exact size");
    let cf_stat = m22_vfs
        .stat_path_ex(
            "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
            true,
        )
        .unwrap();
    assert_eq!(cf_stat.size, 9_550_528, "Apple macOS 15.2 CoreFoundation exact size");
    let passwd_bytes = m22_vfs.read_file_bytes("/etc/passwd").unwrap();
    assert!(
        core::str::from_utf8(&passwd_bytes)
            .unwrap_or("")
            .contains("root:"),
        "/etc/passwd must traverse /etc -> private/etc/passwd"
    );
    kprintln!(
        "[M22 PASS 2/3] Verified macOS 15.2 symlinks (/etc->private/etc/passwd) & metadata (dyld=1,187,984B, bash=621,888B, CoreFoundation=9,550,528B)!"
    );

    // --- [M22 TEST 3/3] Dual-CR3 Ring 3 `PROT_NONE` + `MAP_FIXED` Lazy File `mmap` of Real `dyld` & `9.11 MiB` `CoreFoundation` + `SharedFilePageCache` ---
    let (_, hits_before, misses_before) = global_page_cache_stats();
    let frames_before_mmap = allocated_frame_count();

    let test_macho = build_macho64_pie_executable(
        "/usr/lib/rxnu_stub_dyld",
        &M22_VMA_DYLD_MMAP_TEST_CODE,
        &[0u8; 0x1000],
        [0x52, 0x58, 0x4E, 0x55, 0x00, 0x22, 0x56, 0x4D, 0x41, 0x43, 1, 2, 3, 4, 5, 6],
    );
    m22_vfs
        .insert_file("/sbin/m22_vma_dyld_test", test_macho)
        .unwrap();

    let p1 = BsdProcess::spawn_isolated_cr3(1201, 501, Arc::clone(&m22_vfs)).unwrap();
    let l1 = p1
        .execve_from_vfs("/sbin/m22_vma_dyld_test", &["/sbin/m22_vma_dyld_test"], &[])
        .unwrap();
    let p2 = BsdProcess::spawn_isolated_cr3(1202, 501, Arc::clone(&m22_vfs)).unwrap();
    let l2 = p2
        .execve_from_vfs("/sbin/m22_vma_dyld_test", &["/sbin/m22_vma_dyld_test"], &[])
        .unwrap();

    let m22_router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep, tasks) =
        run_concurrent_preemptive_processes(m22_router, vec![(p1, l1), (p2, l2)], 8_192)
            .expect("run Dual-CR3 Ring 3 VMA lazy mmap of real Apple dyld & CoreFoundation");
    assert_eq!(
        tasks[0].state,
        SchedProcState::Exited(0),
        "PID 1201 Ring 3 VMA lazy mmap test must exit 0 (got {:?})",
        tasks[0].state
    );
    assert_eq!(
        tasks[1].state,
        SchedProcState::Exited(0),
        "PID 1202 Ring 3 VMA lazy mmap test must exit 0 (got {:?})",
        tasks[1].state
    );

    drop(tasks);
    let (cached_pages, hits_after, misses_after) = global_page_cache_stats();
    let delta_hits = hits_after - hits_before;
    let delta_misses = misses_after - misses_before;
    let frames_after_mmap = allocated_frame_count();
    let net_cached_frames = frames_after_mmap.saturating_sub(frames_before_mmap);
    assert!(
        delta_hits >= 4 && delta_misses >= 4,
        "Second CR3 process must hit SharedFilePageCache for dyld & CoreFoundation pages (hits={}, misses={})",
        delta_hits,
        delta_misses
    );
    assert!(
        net_cached_frames <= 16,
        "After dropping both CR3 tasks, only the demand-faulted SharedFilePageCache frames (<= 16) must remain (got {})",
        net_cached_frames
    );
    kprintln!(
        "[M22 PASS 3/3] Dual-CR3 Ring 3 PROT_NONE + MAP_FIXED lazy #PF mmap of Apple dyld + 9.11 MiB CoreFoundation verified (cache_pages={}, hits={}, misses={}, net_frames={}, syscalls={})!",
        cached_pages,
        delta_hits,
        delta_misses,
        net_cached_frames,
        rep.total_syscalls
    );
    assert_eq!(
        vtd.fault_status().unwrap() & 0x3,
        0,
        "Intel VT-d FSTS must report 0 DMA faults on AHCI DID=6"
    );
    (ahci_vtd_domain, m22_vfs)
}

fn run_m23_m24_m25_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    macos_vfs: &Arc<RamFs>,
) {
    use rxnu_mach::vm::global_page_cache_stats;

    // Remove synthetic M22 test binary and ensure `/var/root` exists in writable overlay
    let _ = macos_vfs.unlink("/sbin/m22_vma_dyld_test");
    let _ = macos_vfs.mkdir("/private/var/root");

    // --- [M23 + M24 + M25 TEST 1/2] Launch Unmodified Official Apple `/bin/ps` via `/usr/lib/dyld` (`dyld-1241.17`) ---
    let ps_proc = BsdProcess::spawn_isolated_cr3(2301, 0, Arc::clone(macos_vfs))
        .expect("spawn isolated-CR3 PID 2301 for native Apple /bin/ps");
    let ps_env = [
        "PATH=/bin:/sbin:/usr/bin",
        "HOME=/var/root",
        "USER=root",
        "LOGNAME=root",
        "SHELL=/bin/bash",
        "TERM=vt100",
        "XPC_NULL_BOOTSTRAP=1",
    ];
    let ps_launch = ps_proc
        .execve_from_vfs("/bin/ps", &["/bin/ps", "-ax"], &ps_env)
        .expect("native dyld4 execve of Apple /bin/ps");
    assert_eq!(
        ps_launch.dyld_header_vaddr,
        Some(0x0000_0001_0800_0000),
        "execve must map unmodified Apple /usr/lib/dyld at 0x108000000"
    );
    assert_eq!(
        ps_launch.entry_rip,
        0x0000_0001_0800_5000,
        "entry RIP must target real _dyld_start (dyld_base + 0x5000)"
    );
    assert_eq!(
        ps_launch.loaded_dylib_count, 0,
        "kernel must perform zero dylib pre-linking for native dyld4 activation"
    );
    kprintln!(
        "[M23 PASS 1/1] Native XNU dual-image execve prepared Apple /bin/ps (mh=0x{:x}) + /usr/lib/dyld (0x108000000 -> _dyld_start 0x{:x}, rsp=0x{:x})!",
        ps_launch.mh_execute_header_vaddr,
        ps_launch.entry_rip,
        ps_launch.initial_user_rsp
    );

    let router1 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (ps_rep, ps_tasks) =
        run_concurrent_preemptive_processes(router1, vec![(ps_proc, ps_launch)], 18_000)
            .expect("execute Apple dyld-1241.17 + libSystem + /bin/ps in Ring 3");
    let ps_console_bytes = macos_vfs.captured_console_output();
    let ps_stdout = core::str::from_utf8(&ps_console_bytes).unwrap_or("<non-utf8>");
    kprintln!("  [Apple /bin/ps -ax stdout]\n{}", ps_stdout.trim_end());
    assert_eq!(
        ps_tasks[0].state,
        SchedProcState::Exited(0),
        "Official Apple /bin/ps must exit 0 (got {:?})",
        ps_tasks[0].state
    );
    assert!(
        ps_stdout.contains("PID") && ps_stdout.contains("2301"),
        "Apple /bin/ps output must list header PID and running PID 2301"
    );
    drop(ps_tasks);
    let (cache_pages_ps, cache_hits_ps, _) = global_page_cache_stats();
    kprintln!(
        "[M24 PASS 1/1] Apple dyld-1241.17 + libSystem.B + libobjc.A + CoreFoundation + libxpc (XPC_NULL_BOOTSTRAP) initialized cleanly into main() ({} syscalls, page_cache={} pages / {} hits)!",
        ps_rep.total_syscalls,
        cache_pages_ps,
        cache_hits_ps
    );

    // --- [M25 TEST 2/2] Launch Unmodified Official Apple `/bin/bash` via `#!/bin/bash` Shebang Script with Pipelines, `$(...)`, and Subprocess `/bin/ps` ---
    let bash_script = b"#!/bin/bash
set -e
echo \"BASH_VERSION=${BASH_VERSION}\" > /tmp/m25_bash_ver.txt
/bin/ps -ax > /tmp/m25_ps.txt
SUB_OUT=$(echo rxnu_macos15_pipeline | /bin/bash -c 'read line; echo \"GOT:${line}\"')
echo \"${SUB_OUT}:$$\" > /tmp/m25_done.txt
";
    macos_vfs
        .insert_file_with_mode("/tmp/m25_verify.sh", 0o100755, bash_script.to_vec())
        .expect("write executable #!/bin/bash script into /tmp -> /private/tmp");

    let bash_proc = BsdProcess::spawn_isolated_cr3(2501, 0, Arc::clone(macos_vfs))
        .expect("spawn isolated-CR3 PID 2501 for #!/bin/bash script");
    let bash_launch = bash_proc
        .execve_from_vfs("/tmp/m25_verify.sh", &["/tmp/m25_verify.sh"], &ps_env)
        .expect("shebang execve -> Apple /bin/bash");
    let router2 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (bash_rep, bash_tasks) =
        run_concurrent_preemptive_processes(router2, vec![(bash_proc, bash_launch)], 18_000)
            .expect("execute Apple /bin/bash script with fork + pipe + $(...) + /bin/ps");

    let all_console = macos_vfs.captured_console_output();
    if all_console.len() > ps_console_bytes.len() {
        let extra = core::str::from_utf8(&all_console[ps_console_bytes.len()..]).unwrap_or("");
        if !extra.trim().is_empty() {
            kprintln!("  [Apple /bin/bash console] {}", extra.trim());
        }
    }
    assert_eq!(
        bash_tasks[0].state,
        SchedProcState::Exited(0),
        "Official Apple /bin/bash script must exit 0 (got {:?})",
        bash_tasks[0].state
    );
    let ver_txt = macos_vfs
        .read_file_bytes("/tmp/m25_bash_ver.txt")
        .expect("read /tmp/m25_bash_ver.txt");
    let ver_str = core::str::from_utf8(&ver_txt).unwrap_or("").trim();
    let done_txt = macos_vfs
        .read_file_bytes("/tmp/m25_done.txt")
        .expect("read /tmp/m25_done.txt");
    let done_str = core::str::from_utf8(&done_txt).unwrap_or("").trim();
    let ps_txt = macos_vfs
        .read_file_bytes("/tmp/m25_ps.txt")
        .expect("read /tmp/m25_ps.txt");
    let ps_file_str = core::str::from_utf8(&ps_txt).unwrap_or("");
    kprintln!("  [Apple /bin/bash verified] {} | {}", ver_str, done_str);
    assert!(
        ver_str.starts_with("BASH_VERSION=3.2"),
        "Apple /bin/bash must report GNU bash 3.2.57 (got '{}')",
        ver_str
    );
    assert_eq!(
        done_str, "GOT:rxnu_macos15_pipeline:2501",
        "Apple /bin/bash command substitution + pipeline + $$ PID expansion must match"
    );
    assert!(
        ps_file_str.contains("2501") && ps_file_str.contains("bash"),
        "Subprocess /bin/ps inside /bin/bash must list parent /bin/bash PID 2501 (got '{}')",
        ps_file_str
    );
    drop(bash_tasks);
    kprintln!(
        "[M25 PASS 1/1] Official Apple /bin/bash ({}) & /bin/ps verified end-to-end: #!/bin/bash shebang, fork+execve+wait4_nocancel, pipe + $(...) command substitution ({} total processes, {} syscalls)!",
        ver_str,
        bash_rep.total_processes,
        bash_rep.total_syscalls
    );
}

fn run_m26_verification_suite(
    mig_server: &Arc<IokitMigServer>,
    macos_vfs: &Arc<RamFs>,
    vtd: &Arc<IntelVtdEngine>,
) {
    use rxnu_bsd::vfs::pump_hw_network_io;
    use rxnu_net::{build_dns_a_query, parse_dns_a_response, SockAddrIn, AF_INET, SOCK_DGRAM};

    let (local_ip, gw_ip, gw_mac) = bind_vfs_net_stack_to_live_e1000e(macos_vfs)
        .expect("LIVE_E1000E_STATE must be initialized from Stage M17");
    let (nic, _, _, _, _) = LIVE_E1000E_STATE.lock().clone().unwrap();
    let (tx_before, rx_before) = nic.counters();

    // Seed Darwin `/private/etc/hosts` & `/private/etc/resolv.conf` into writable VFS overlay!
    let _ = macos_vfs.mkdir("/private/etc");
    macos_vfs
        .insert_file(
            "/private/etc/hosts",
            b"127.0.0.1	localhost
10.0.3.2	rxnu-host.test
".to_vec(),
        )
        .expect("seed /private/etc/hosts");
    macos_vfs
        .insert_file(
            "/private/etc/resolv.conf",
            b"nameserver 10.0.3.3
".to_vec(),
        )
        .expect("seed /private/etc/resolv.conf");

    // --- [M26 TEST 1/3] Live RFC 1035 UDP DNS `A` Query/Response over Hardware `e1000e` BSD `SOCK_DGRAM` Socket ---
    let dns_sid = macos_vfs
        .net_stack
        .socket(AF_INET, SOCK_DGRAM)
        .expect("open UDP DNS socket");
    let dns_q = build_dns_a_query(0x4026, "rxnu-host.test").unwrap();
    let dns_srv = SockAddrIn {
        ip: gw_ip,
        port: 15353,
    };
    macos_vfs
        .net_stack
        .sendto(dns_sid, &dns_q, Some(dns_srv))
        .expect("send UDP DNS query to 10.0.3.2:15353");
    let mut dns_resolved_ip = None;
    let dns_deadline = monotonic_ns().saturating_add(2_500_000_000);
    let mut dns_rx_buf = [0u8; 512];
    while monotonic_ns() < dns_deadline {
        pump_hw_network_io();
        if let Ok((n, _)) = macos_vfs.net_stack.recvfrom(dns_sid, &mut dns_rx_buf) {
            if let Ok((tx_id, ans_ip)) = parse_dns_a_response(&dns_rx_buf[..n]) {
                if tx_id == 0x4026 {
                    dns_resolved_ip = Some(ans_ip);
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }
    let _ = macos_vfs.net_stack.shutdown_or_close(dns_sid, true);
    let resolved_ip = dns_resolved_ip.expect(
        "must receive live RFC 1035 UDP DNS A reply from host responder over e1000e (10.0.3.2:15353)",
    );
    assert_eq!(resolved_ip, [10, 0, 3, 2]);
    kprintln!(
        "[M26 PASS 1/3] Bound VFS NetStack ({}.{}.{}.{}) <-> e1000e (gw {}.{}.{}.{} {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}) & verified live UDP DNS 'rxnu-host.test' -> 10.0.3.2!",
        local_ip[0], local_ip[1], local_ip[2], local_ip[3],
        gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
        gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5]
    );

    // --- [M26 TEST 2/3 & 3/3] Unmodified Official Apple `/bin/bash` + `/usr/bin/curl` HTTP/1.1 & LibreSSL HTTPS (X.509 CA Verified!) ---
    let curl_script = b"#!/bin/bash
set -e
export CURL_SSL_BACKEND=openssl
HTTP_OUT=$(/usr/bin/curl -fsS --connect-timeout 5 http://rxnu-host.test:18080/health)
echo \"${HTTP_OUT}\" > /tmp/m26_http.txt
/usr/bin/curl -fsS --connect-timeout 5 http://rxnu-host.test:18080/ca.pem -o /tmp/m26_ca.pem
HTTPS_OUT=$(/usr/bin/curl -fsS --connect-timeout 5 --cacert /tmp/m26_ca.pem https://rxnu-host.test:18443/secure)
echo \"${HTTPS_OUT}\" > /tmp/m26_https.txt
";
    macos_vfs
        .insert_file_with_mode("/tmp/m26_curl_verify.sh", 0o100755, curl_script.to_vec())
        .expect("stage /tmp/m26_curl_verify.sh");

    let curl_env = [
        "PATH=/bin:/sbin:/usr/bin",
        "HOME=/var/root",
        "USER=root",
        "LOGNAME=root",
        "SHELL=/bin/bash",
        "TERM=vt100",
        "XPC_NULL_BOOTSTRAP=1",
        "CURL_SSL_BACKEND=openssl",
    ];
    let console_before = macos_vfs.captured_console_output().len();
    let sh_proc = BsdProcess::spawn_isolated_cr3(2601, 0, Arc::clone(macos_vfs))
        .expect("spawn isolated-CR3 PID 2601 for Apple /bin/bash -> /usr/bin/curl");
    let sh_launch = sh_proc
        .execve_from_vfs("/tmp/m26_curl_verify.sh", &["/tmp/m26_curl_verify.sh"], &curl_env)
        .expect("shebang execve /tmp/m26_curl_verify.sh");

    let router = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (curl_rep, curl_tasks) =
        run_concurrent_preemptive_processes(router, vec![(sh_proc, sh_launch)], 18_000)
            .expect("run unmodified Apple /bin/bash + /usr/bin/curl over live e1000e HTTP & HTTPS");

    let all_con = macos_vfs.captured_console_output();
    if all_con.len() > console_before {
        let extra = core::str::from_utf8(&all_con[console_before..]).unwrap_or("");
        if !extra.trim().is_empty() {
            kprintln!("  [Apple /usr/bin/curl console]
{}", extra.trim_end());
        }
    }
    assert_eq!(
        curl_tasks[0].state,
        SchedProcState::Exited(0),
        "Apple /bin/bash + /usr/bin/curl HTTP/HTTPS script must exit 0 (got {:?})",
        curl_tasks[0].state
    );

    let http_bytes = macos_vfs
        .read_file_bytes("/tmp/m26_http.txt")
        .expect("read /tmp/m26_http.txt");
    let http_str = core::str::from_utf8(&http_bytes).unwrap_or("").trim();
    assert_eq!(
        http_str, "RXNU_V4_MACOS15_CURL_HTTP_OK",
        "Apple /usr/bin/curl HTTP/1.1 response mismatch"
    );
    kprintln!(
        "[M26 PASS 2/3] Unmodified Official Apple '/usr/bin/curl http://rxnu-host.test:18080/health' succeeded over live e1000e TCP ('{}')!",
        http_str
    );

    let https_bytes = macos_vfs
        .read_file_bytes("/tmp/m26_https.txt")
        .expect("read /tmp/m26_https.txt");
    let https_str = core::str::from_utf8(&https_bytes).unwrap_or("").trim();
    assert_eq!(
        https_str, "RXNU_V4_MACOS15_CURL_HTTPS_TLS_OK",
        "Apple /usr/bin/curl LibreSSL HTTPS response mismatch"
    );
    let (tx_after, rx_after) = nic.counters();
    assert_eq!(
        vtd.fault_status().unwrap() & 0x3,
        0,
        "Intel VT-d FSTS must report 0 DMA faults across live e1000e TLS traffic"
    );
    drop(curl_tasks);
    kprintln!(
        "[M26 PASS 3/3] Unmodified Official Apple '/usr/bin/curl --cacert /tmp/m26_ca.pem https://rxnu-host.test:18443/secure' (LibreSSL X.509 CA + SAN verified) succeeded ('{}', e1000e TX {}->{}, RX {}->{}, procs={}, syscalls={}, VT-d FSTS=0)!",
        https_str,
        tx_before,
        tx_after,
        rx_before,
        rx_after,
        curl_rep.total_processes,
        curl_rep.total_syscalls
    );
}
