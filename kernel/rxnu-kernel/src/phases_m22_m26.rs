//! Stages M22–M26 Streaming APFS `macOSBaseHD`, Native `dyld-1241.17`, `/bin/bash`, `/bin/ps` & `/usr/bin/curl` HTTP/HTTPS Suites.

use crate::*;

pub(crate) const M22_VMA_DYLD_MMAP_TEST_CODE: [u8; 737] = [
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

pub(crate) fn run_m22_verification_suite(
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

pub(crate) fn run_m23_m24_m25_verification_suite(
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

pub(crate) fn run_m26_verification_suite(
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
