#![forbid(unsafe_code)]

use super::*;

#[cfg(all(not(feature = "interactive-shell"), feature = "ktest"))]
pub(super) fn run_full_ktest_verification_suite(ctx: &HalContext) -> ! {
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

    kprintln!("\n--- [Phase 22] Stage M22 VMA Interval Tree, Lazy File mmap + SharedFilePageCache & Streaming macOS 26.7.3 Tahoe Rootfs Suite ---");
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
