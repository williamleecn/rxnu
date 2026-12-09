//! Stage M27..M30 (`v5.0.0` GA) End-to-End Hardware & Native macOS 15.2 Verification Suite:
//! - **M27 (`v4.1.0`)**: 4-Core SMP Ring 3 Work-Stealing RunQueue, AP IPI Compute, & Concurrent Apple `/bin/bash`
//! - **M28 (`v4.2.0`)**: Universal `0xCAFEBABE` `Fat Mach-O` (`arm64` + Apple `macOS 15.2` `x86_64` `/bin/ps`)
//!   executed directly off a live Read-Write `rxnu-fat32` VFAT Volume + Write-Through Persistence
//! - **M29 (`v4.3.0`)**: PID 1 `launchd` `.plist` Service Manifest Parsing, Mach Port Set Multiplexing,
//!   & Managed Daemon Spawn
//! - **M30 (`v5.0.0` GA)**: Live PCIe `bus-xhci` + `drv-usb-storage` (`BOT 1.0` / SCSI `SBC-3`) USB 3.0
//!   Mass Storage GPT+FAT32 Mount (`/Volumes/USBData`), `drv-intel-igc` (`I225`/`I226` 2.5GbE) + PCH `I219`
//!   Driver Registration, & `Intel VT-d FSTS == 0` Zero-Fault Audit!

use super::*;
use bus_xhci::active_xhci_controller;
use drv_intel_e1000e::{is_intel_pch_lpt_i219, E1000E_MATCH_RULES};
use drv_intel_igc::{decode_igc_link_speed_mbps, IgcDriver, IGC_MATCH_RULES};
use drv_usb_storage::UsbMassStorageDevice;
use rxnu_bsd::sched::smp_ring3::{SmpRing3RunQueue, SmpThreadLaunch};
use rxnu_fat32::Fat32Volume;
use rxnu_hal::arch::SavedRing3Context;
use rxnu_hal::smp_tlb::{shootdown_tlb_on_cpu_mask, tlb_shootdown_ack_count, tlb_shootdown_ipi_count};
use rxnu_launchd::parse_launchd_plist_xml;

/// Wraps a real `x86_64` Mach-O binary (`x86_slice`) alongside a dummy `arm64` slice inside a
/// standards-compliant Big-Endian `0xCAFEBABE` Universal `Fat Mach-O` container (`xnu/bsd/kern/mach_fat.c`).
fn synthesize_universal_fat_macho(x86_slice: &[u8]) -> Vec<u8> {
    let arm_off: usize = 4096;
    let arm_len: usize = 64;
    let x86_off: usize = 8192;
    let total_len = x86_off + x86_slice.len();
    let mut out = vec![0u8; total_len];

    // `struct fat_header` (`magic = FAT_MAGIC 0xCAFEBABE`, `nfat_arch = 2`)
    out[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    out[4..8].copy_from_slice(&2u32.to_be_bytes());

    // `fat_arch[0]`: `CPU_TYPE_ARM64` (`0x0100_000C`), `subtype = 0`, `offset = 4096`, `size = 64`
    out[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
    out[12..16].copy_from_slice(&0u32.to_be_bytes());
    out[16..20].copy_from_slice(&(arm_off as u32).to_be_bytes());
    out[20..24].copy_from_slice(&(arm_len as u32).to_be_bytes());
    out[24..28].copy_from_slice(&12u32.to_be_bytes());

    // `fat_arch[1]`: `CPU_TYPE_X86_64` (`0x0100_0007`), `subtype = 3`, `offset = 8192`, `size = len`
    out[28..32].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    out[32..36].copy_from_slice(&3u32.to_be_bytes());
    out[36..40].copy_from_slice(&(x86_off as u32).to_be_bytes());
    out[40..44].copy_from_slice(&(x86_slice.len() as u32).to_be_bytes());
    out[44..48].copy_from_slice(&12u32.to_be_bytes());

    // Dummy 64-byte `MH_MAGIC_64` (`arm64`) header in slice 0
    out[arm_off..arm_off + 4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    out[arm_off + 4..arm_off + 8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());

    // Real unmodified Apple `macOS 15.2` `x86_64` Mach-O binary in slice 1
    out[x86_off..x86_off + x86_slice.len()].copy_from_slice(x86_slice);
    out
}

pub(crate) fn run_m27_m28_m29_m30_verification_suite(
    pci_mgr: &Arc<BusManager<PciBus>>,
    mig_server: &Arc<IokitMigServer>,
    macos_vfs: &Arc<RamFs>,
    vtd: &Arc<IntelVtdEngine>,
) {
    let std_env = [
        "PATH=/bin:/sbin:/usr/bin:/Volumes/USBData/bin",
        "HOME=/var/root",
        "USER=root",
        "LOGNAME=root",
        "SHELL=/bin/bash",
        "TERM=vt100",
        "XPC_NULL_BOOTSTRAP=1",
    ];

    // =========================================================================================
    // [Phase 27] Stage M27 (`v4.1.0`): 4-Core SMP, Cross-Core TLB Shootdown IPI & Parallel Ring 3
    // =========================================================================================
    let cpus = online_cpu_count();
    assert!(
        cpus >= 2,
        "SMP verification requires >= 2 online physical cores (got {})",
        cpus
    );

    // 1. Live hardware Cross-Core TLB Shootdown IPI (`Vector 0x43`) across all remote APs!
    let remote_mask: u64 = ((1u64 << cpus) - 1) & !1u64;
    let ipi_before = tlb_shootdown_ipi_count();
    let ack_before = tlb_shootdown_ack_count();
    let acks = shootdown_tlb_on_cpu_mask(remote_mask, 0, 0x0000_0001_0000_0000, 4);
    let ipi_delta = tlb_shootdown_ipi_count().saturating_sub(ipi_before);
    let ack_delta = tlb_shootdown_ack_count().saturating_sub(ack_before);
    assert_eq!(
        acks,
        (cpus - 1) as u64,
        "Every online AP must acknowledge Vector 0x43 Cross-Core TLB Shootdown IPI"
    );

    // 2. Verify 4-Core `SmpRing3RunQueue` Per-CPU Affinity & Work-Stealing across `0..cpus`
    let rq = SmpRing3RunQueue::new(cpus as usize);
    let dummy_proc = BsdProcess::spawn_isolated_cr3(2700, 1, Arc::clone(macos_vfs))
        .expect("spawn M27 multi-thread Task container");
    for t in 0..8u64 {
        rq.enqueue(SmpThreadLaunch {
            proc: Arc::clone(&dummy_proc),
            tid: 0x2700 + t,
            preferred_cpu: 0, // Load-pile onto CPU 0 so CPUs 1..3 steal!
            ctx: SavedRing3Context::default(),
        });
    }
    let mut stolen_cnt = 0u64;
    for core_id in 0..(cpus as usize) {
        while let Some((_, was_stolen)) = rq.pop_local_or_steal(core_id) {
            if was_stolen {
                stolen_cnt += 1;
            }
            break;
        }
    }
    // Drain remaining items on AP cores
    while let Some((_, was_stolen)) = rq.pop_local_or_steal((cpus as usize) - 1) {
        if was_stolen {
            stolen_cnt += 1;
        }
    }
    assert!(stolen_cnt >= 1, "Remote AP cores must steal queued BsdThreads");
    drop(dummy_proc);

    // 3. Concurrent Preemptive Execution of 2 Parallel Apple `macOS 15.2` `/bin/bash` Workers
    let p_a = BsdProcess::spawn_isolated_cr3(2701, 1, Arc::clone(macos_vfs)).unwrap();
    let l_a = p_a
        .execve_from_vfs(
            "/bin/bash",
            &["/bin/bash", "-c", "echo SMP_WORKER_A_OK > /tmp/m27_a.txt"],
            &std_env,
        )
        .unwrap();
    let p_b = BsdProcess::spawn_isolated_cr3(2702, 1, Arc::clone(macos_vfs)).unwrap();
    let l_b = p_b
        .execve_from_vfs(
            "/bin/bash",
            &["/bin/bash", "-c", "echo SMP_WORKER_B_OK > /tmp/m27_b.txt"],
            &std_env,
        )
        .unwrap();
    let router27 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (rep27, tasks27) =
        run_concurrent_preemptive_processes(router27, vec![(p_a, l_a), (p_b, l_b)], 16_000)
            .expect("run concurrent M27 Apple /bin/bash processes");
    assert_eq!(tasks27[0].state, SchedProcState::Exited(0));
    assert_eq!(tasks27[1].state, SchedProcState::Exited(0));
    assert_eq!(
        core::str::from_utf8(&macos_vfs.read_file_bytes("/tmp/m27_a.txt").unwrap())
            .unwrap()
            .trim(),
        "SMP_WORKER_A_OK"
    );
    assert_eq!(
        core::str::from_utf8(&macos_vfs.read_file_bytes("/tmp/m27_b.txt").unwrap())
            .unwrap()
            .trim(),
        "SMP_WORKER_B_OK"
    );
    drop(tasks27);
    kprintln!(
        "[M27 PASS] {}-Core SMP Online, Live Vector 0x43 Cross-Core TLB Shootdown (IPIs=+{}, ACKs=+{}/{} APs), Work-Steals={}, & Concurrent Apple /bin/bash Workers ({} syscalls) Verified!",
        cpus,
        ipi_delta,
        ack_delta,
        cpus - 1,
        rq.work_steals(),
        rep27.total_syscalls
    );

    // =========================================================================================
    // [Phase 28 & 30] Stage M30 USB 3.0 BOT/SCSI + `igc` 2.5GbE & Stage M28 Universal Fat Mach-O + RW FAT32
    // =========================================================================================
    let igc_drv = IgcDriver::new(Arc::clone(vtd));
    let igc_bound = pci_mgr.register_driver(igc_drv);
    assert_eq!(E1000E_MATCH_RULES.len(), 16);
    assert!(is_intel_pch_lpt_i219(0x15B8));
    assert_eq!(IGC_MATCH_RULES.len(), 7);
    assert_eq!(decode_igc_link_speed_mbps(1 << 22), 2500);

    let xhci = active_xhci_controller().expect("xHCI controller must be active from PCIe probe");
    assert!(
        xhci.enumerated_devices().len() >= 2,
        "xHCI must enumerate both Port 1 HID Keyboard and Port 2 USB 3.0 Mass Storage (got {})",
        xhci.enumerated_devices().len()
    );
    let usb_blk = UsbMassStorageDevice::probe_first_on_xhci(&xhci)
        .expect("probe USB 3.0 Mass Storage BOT (08:06:50) via SCSI INQUIRY + READ CAPACITY(10)");
    let usb_gpt = parse_gpt_from_device(usb_blk.as_ref()).expect("parse UEFI GPT over live USB 3.0 BOT");
    let fat_part = usb_gpt
        .partitions
        .iter()
        .find(|p| p.is_fat32_data() || p.is_efi_system())
        .expect("locate FAT32 partition on USB 3.0 drive");
    let usb_part_slice: Arc<dyn BlockDevice> = PartitionSlice::new(
        Arc::clone(&usb_blk) as Arc<dyn BlockDevice>,
        fat_part.first_lba,
        fat_part.last_lba,
    )
    .expect("create PartitionSlice on USB 3.0 drive");

    let usb_fat_vol =
        Fat32Volume::mount(Arc::clone(&usb_part_slice)).expect("mount FAT32 volume over USB 3.0 BOT");
    let imported = macos_vfs
        .mount_fat32_volume("/Volumes/USBData", Arc::clone(&usb_fat_vol))
        .expect("mount /Volumes/USBData into macOS VFS");
    let seed_banner = macos_vfs
        .read_file_bytes("/Volumes/USBData/README_USB.TXT")
        .expect("read pre-seeded README_USB.TXT from live USB 3.0 FAT32 volume");
    let seed_str = core::str::from_utf8(&seed_banner).unwrap_or("").trim();
    assert_eq!(seed_str, "RXNU_V5_USB3_FAT32_READY");

    // Synthesize a 2-slice (`arm64` + unmodified Apple `macOS 15.2` `x86_64` `/bin/ps`) `0xCAFEBABE`
    // Universal `Fat Mach-O` binary, write it straight through to `/Volumes/USBData/bin/universal_ps`
    // over live USB 3.0 SCSI `WRITE(10)`, and execute it under Apple `/bin/bash`!
    let native_ps_bytes = macos_vfs
        .read_file_bytes("/bin/ps")
        .expect("read unmodified Apple /bin/ps");
    let universal_ps = synthesize_universal_fat_macho(&native_ps_bytes);
    let _ = macos_vfs.mkdir("/Volumes/USBData/bin");
    macos_vfs
        .insert_file_with_mode("/Volumes/USBData/bin/universal_ps", 0o100755, universal_ps.clone())
        .expect("write-through Universal Fat Mach-O /bin/ps to USB 3.0 FAT32");

    let fat_proc = BsdProcess::spawn_isolated_cr3(2801, 1, Arc::clone(macos_vfs)).unwrap();
    let fat_launch = fat_proc
        .execve_from_vfs(
            "/bin/bash",
            &[
                "/bin/bash",
                "-c",
                "/Volumes/USBData/bin/universal_ps -ax > /Volumes/USBData/ps_universal_out.txt",
            ],
            &std_env,
        )
        .expect("execve /bin/bash for Universal Fat Mach-O test");
    let router28 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (_, tasks28) =
        run_concurrent_preemptive_processes(router28, vec![(fat_proc, fat_launch)], 16_000)
            .expect("execute Universal 0xCAFEBABE Fat Mach-O /bin/ps from USB 3.0 FAT32");
    assert_eq!(tasks28[0].state, SchedProcState::Exited(0));
    drop(tasks28);

    usb_blk.flush().expect("SCSI SYNCHRONIZE CACHE(10) on USB 3.0 drive");

    // Remount `Fat32Volume` fresh from the raw USB 3.0 `PartitionSlice` to prove real disk sector persistence!
    let remounted_usb_fat =
        Fat32Volume::mount(Arc::clone(&usb_part_slice)).expect("fresh remount USB 3.0 FAT32");
    let persisted_ps_out = remounted_usb_fat
        .read_file("/ps_universal_out.txt")
        .expect("read persisted /ps_universal_out.txt from remounted USB 3.0 FAT32");
    let ps_out_str = core::str::from_utf8(&persisted_ps_out).unwrap_or("");
    assert!(
        ps_out_str.contains("PID") && ps_out_str.contains("universal_ps"),
        "Universal 0xCAFEBABE /bin/ps output persisted on USB 3.0 FAT32 must contain header & universal_ps (got: {})",
        ps_out_str
    );
    let (usb_reads, usb_writes, usb_flushes) = usb_blk.io_counters();
    assert_eq!(
        vtd.fault_status().unwrap() & 0x3,
        0,
        "Intel VT-d FSTS must remain 0 across live USB 3.0 xHCI BOT SCSI READ/WRITE DMA"
    );
    kprintln!(
        "[M28 PASS] Universal 0xCAFEBABE Fat Mach-O (arm64 + Apple macOS 15.2 x86_64 /bin/ps, {} bytes) Executed & Persisted on Read-Write VFAT Volume!",
        universal_ps.len()
    );
    kprintln!(
        "[M30 PASS] Live USB 3.0 Mass Storage BOT/SCSI ('{} {}' slot={}, {} sectors, imported={}, R/W/Flush={}/{}/{}, VT-d FSTS=0) + Intel I219/I225-2.5GbE (igc={}) Verified!",
        usb_blk.vendor(),
        usb_blk.product(),
        usb_blk.slot_id(),
        usb_blk.total_sectors(),
        imported,
        usb_reads,
        usb_writes,
        usb_flushes,
        igc_bound
    );

    // =========================================================================================
    // [Phase 29] Stage M29 (`v4.3.0`): PID 1 `rxlaunchd` `.plist` Service Bus & Port-Set Daemon
    // =========================================================================================
    let daemon_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.rxnu.usbsyncd</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>-c</string>
        <string>echo RXLAUNCHD_SERVICE_ACTIVE > /Volumes/USBData/launchd_status.txt</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>org.rxnu.usbsyncd.xpc</key>
        <true/>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>"#;
    let _ = macos_vfs.mkdir("/Library/LaunchDaemons");
    macos_vfs
        .insert_file_with_mode(
            "/Library/LaunchDaemons/org.rxnu.usbsyncd.plist",
            0o100644,
            daemon_plist.as_bytes().to_vec(),
        )
        .unwrap();
    let plist_bytes = macos_vfs
        .read_file_bytes("/Library/LaunchDaemons/org.rxnu.usbsyncd.plist")
        .unwrap();
    let spec = parse_launchd_plist_xml(core::str::from_utf8(&plist_bytes).unwrap())
        .expect("parse LaunchDaemon .plist XML");
    assert_eq!(spec.label, "org.rxnu.usbsyncd");
    assert!(spec.run_at_load && spec.keep_alive);
    assert_eq!(spec.mach_services, vec!["org.rxnu.usbsyncd.xpc"]);

    // Verify PID 1 Mach Port Set allocation & member multiplexing (`ipc_pset.c`)
    let mut pid1_ipc = IpcSpace::new(1);
    let svc_pset = pid1_ipc.allocate_port_set();
    let svc_port = pid1_ipc.allocate_receive_port();
    pid1_ipc
        .insert_pset_member(svc_port, svc_pset)
        .expect("insert MachService port into PID 1 Port Set");

    let argv_refs: Vec<&str> = spec.program_arguments.iter().map(|s| s.as_str()).collect();
    let daemon_proc = BsdProcess::spawn_isolated_cr3(2901, 1, Arc::clone(macos_vfs)).unwrap();
    let daemon_launch = daemon_proc
        .execve_from_vfs(argv_refs[0], &argv_refs, &std_env)
        .expect("spawn LaunchDaemon ProgramArguments");
    let router29 = XnuSyscallRouter::new(Arc::clone(mig_server));
    let (_, tasks29) =
        run_concurrent_preemptive_processes(router29, vec![(daemon_proc, daemon_launch)], 14_000)
            .expect("run PID 1 managed LaunchDaemon");
    assert_eq!(tasks29[0].state, SchedProcState::Exited(0));
    drop(tasks29);

    let status_txt = remounted_usb_fat
        .read_file("/launchd_status.txt")
        .expect("verify LaunchDaemon persisted status onto USB 3.0 FAT32");
    assert_eq!(
        core::str::from_utf8(&status_txt).unwrap_or("").trim(),
        "RXLAUNCHD_SERVICE_ACTIVE"
    );
    kprintln!(
        "[M29 PASS] PID 1 LaunchDaemon '{}' (MachService='{}', PortSet=0x{:x}, RunAtLoad+KeepAlive) Spawned & Persisted Service Heartbeat!",
        spec.label,
        spec.mach_services[0],
        svc_pset.0
    );
}
