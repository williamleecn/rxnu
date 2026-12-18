//! Stages M7–M8 AHCI `.rkext` SATA GPT/APFS CoW & Preemptive Ring 3 `#PF` / `bsdthread` Suites.

use crate::*;

pub(crate) struct RkextSataPortBlockDevice {
    pub(crate) uc: Arc<dyn rio_kit::UserClient>,
    pub(crate) port_idx: u64,
    pub(crate) total_sectors: u64,
    pub(crate) dma_reads: AtomicU64,
    pub(crate) dma_writes: AtomicU64,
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

pub(crate) fn run_m7_verification_suite(registry: &Arc<IoRegistry>) {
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
        port_idx: 1,         // AHCI Port 1 (`ide.1` attached in QEMU)
        total_sectors: 4096, // 2 MiB raw GPT disk
        dma_reads: AtomicU64::new(0),
        dma_writes: AtomicU64::new(0),
    });

    // --- [M7 TEST 1/5] Live `.rkext` SATA Port 1 DMA Read + CRC32 UEFI GPT Partition Discovery ---
    let gpt = parse_gpt_from_device(sata_disk.as_ref())
        .expect("parse UEFI GPT over live q35_ahci.rkext SATA Port 1 DMA");
    assert_eq!(gpt.partitions.len(), 1);
    let p0 = &gpt.partitions[0];
    assert!(
        p0.is_apple_apfs(),
        "GPT partition 0 must carry Apple APFS Type GUID"
    );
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
    assert!(
        writes_done >= 9,
        "CoW commit must flush new extent + B-Tree + omap + APSB + NXSB via SATA DMA"
    );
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

pub(crate) fn run_m8_verification_suite(ctx: &HalContext, mig_server: &Arc<IokitMigServer>) {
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
    assert_eq!(
        finished_threads[0].ctx.cr3_phys,
        finished_threads[1].ctx.cr3_phys
    );
    kprintln!(
        "[M8 PASS 2/5] CPL=3 PID=301 main + worker bsdthread (shared CR3=0x{:x}) exited cleanly (switches={}, syscalls={})",
        proc.cr3_phys(),
        report.context_switches,
        report.total_syscalls
    );

    // --- [M8 TEST 3/5] Verify Hardware `#PF` Demand Paging & Copy-on-Write Frame Split ---
    {
        let vm = proc.task.vm.lock();
        assert_eq!(
            vm.demand_faults_resolved, 1,
            "only touched page +0x2000 must fault in!"
        );
        assert_eq!(
            vm.cow_faults_resolved, 1,
            "write to 0x300010000 must trigger 1 CoW split!"
        );
        assert!(
            vm.translate_vaddr(0x0000_0003_0000_0000).is_none()
                && vm.translate_vaddr(0x0000_0003_0000_2000).is_some(),
            "untouched pages in lazy region remain unallocated while +0x2000 is mapped"
        );
        let new_cow_pa = vm.translate_vaddr(0x0000_0003_0001_0000).unwrap();
        assert_ne!(
            new_cow_pa, cow_template_pa,
            "CoW write must allocate private physical frame"
        );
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
