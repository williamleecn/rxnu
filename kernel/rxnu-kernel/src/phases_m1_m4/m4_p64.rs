#![forbid(unsafe_code)]

//! Stage M4 End-to-End 64-bit Commpage, `RamFs`, PIE Mach-O + `/usr/lib/dyld` CPL=3 Ring 3 Suite.

use super::*;

pub(crate) fn run_m4_verification_suite(
    ctx: &HalContext,
    mig_server: &Arc<IokitMigServer>,
) -> MappedCommpage {
    let ram_bytes = ctx.boot_info().total_usable_ram_bytes();

    // [M4 TEST 1/5] Global 64-bit XNU `Commpage` v14 at `0x0000_7FFF_FFE0_0000`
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

    // [M4 TEST 2/5] Modular `RamFs` VFS & POSIX File Descriptor Table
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

    // [M4 TEST 3/5] Dual-Stage 64-bit `Mach-O` (`MH_EXECUTE | MH_PIE`) + `/usr/lib/dyld` `execve`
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

    // [M4 TEST 4/5] Live CPL=3 Ring 3 Execution (`/usr/lib/dyld` -> `#536` -> `LC_MAIN` -> IOKit -> `stdout`)
    let router = XnuSyscallRouter::new(Arc::clone(mig_server));
    register_syscall_handler(m4_bsd_process_syscall_dispatcher);
    router.push_active_process(Arc::clone(&proc));
    {
        let mut g = ACTIVE_BSD_SESSION.write();
        *g = Some(ActiveBsdProcessSession {
        router: Arc::clone(&router),
        stats: SyscallStats::default(),
    });
        crate::HAS_ACTIVE_BSD_SESSION.store(true, core::sync::atomic::Ordering::Release);
    }

    let exit_code = run_mapped_ring3_process(
        launch.entry_rip,
        launch.initial_user_rsp,
        launch.mh_execute_header_vaddr,
    )
    .expect("run /usr/lib/dyld -> /sbin/iokit_diag in CPL=3 Ring 3");

    let _ = router.pop_active_process();
    let final_stats = {
        let mut g = ACTIVE_BSD_SESSION.write();
        let taken = g.take();
        crate::HAS_ACTIVE_BSD_SESSION.store(false, core::sync::atomic::Ordering::Release);
        taken
        }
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

    // [M4 TEST 5/5] Audit Ring 3 `dyld`, `#536` Shared Cache Slide, TLS `%gs`, & IOKit AHCI Telemetry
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
