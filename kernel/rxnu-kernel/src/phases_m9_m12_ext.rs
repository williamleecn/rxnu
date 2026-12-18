#![forbid(unsafe_code)]

//! Stages M11–M12 Dual-Core SMP Work-Stealing (`IPI 0x42`), MSI-X Async Net & PCIe NVMe CoW Suites.

use crate::*;

pub(crate) static GLOBAL_SMP_STEAL_ENGINE: SmpWorkStealingEngine = SmpWorkStealingEngine::new(2);

pub(crate) fn m11_ap_work_steal_entry(apic_id: u8) {
    let _ = GLOBAL_SMP_STEAL_ENGINE.drain_worker_loop(1, apic_id);
}

pub(crate) fn run_m11_verification_suite(nic: &Arc<VirtioNetController>) {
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

pub(crate) fn run_m12_verification_suite(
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
