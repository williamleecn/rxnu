//! Darwin 144-byte `stat64`, 648-byte `kinfo_proc` & `sysctl` MIB Evaluators
//! (including macOS 15.2 `BaseSystem` `/sbin/launchd`, `logd` `bootsessionuuid`,
//! `libsystem_darwin` `os_variant`, `Seatbelt` `kern.sandbox_summary`,
//! `kern.dylib_cache_summary`, `kern.virtio_rng_summary`, `kern.fsevents_summary`,
//! & `net.inet.{tcp,udp,raw}.pcblist_n` MIBs).

use super::*;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};

static SYSCTL_INITPROC_SPAWNED: AtomicI32 = AtomicI32::new(0);
static SYSCTL_OSVARIANT_STATUS: AtomicU64 = AtomicU64::new(0);
static SYSCTL_SINGLE_USER_MODE: AtomicI32 = AtomicI32::new(0);
static SYSCTL_MINIMAL_BOOT: AtomicI32 = AtomicI32::new(0);

pub fn set_launchd_single_user_mode(enabled: bool) {
    SYSCTL_SINGLE_USER_MODE.store(i32::from(enabled), Ordering::Release);
}

fn darwin_var_folder_owner_uid(norm_path: &str) -> Option<u32> {
    const B32: &[u8; 32] = b"0123456789_bcdfghjklmnpqrstvwxyz";
    let rest = norm_path
        .strip_prefix("/private/var/folders/")
        .or_else(|| norm_path.strip_prefix("/var/folders/"))?;
    let (bucket, after_bucket) = rest.split_once('/')?;
    let leaf = after_bucket.split('/').next()?;
    if bucket.len() != 2 || leaf.len() != 30 {
        return None;
    }
    let mut v = 0u64;
    for &ch in &leaf.as_bytes()[22..30] {
        v = (v << 5) | (B32.iter().position(|&c| c == ch)? as u64);
    }
    Some((v & 0xFFFF_FFFF) as u32)
}

pub(super) fn encode_darwin_stat64_info(
    info: VfsStatInfo,
    norm_path: &str,
    dev_id: i32,
    uid: u32,
    gid: u32,
) -> [u8; 144] {
    let is_dir_or_root_sys = (info.mode & 0o170000) == 0o040000 || info.mode == 0o100600;
    let (eff_uid, eff_gid) = if let Some(owner_uid) = darwin_var_folder_owner_uid(norm_path) {
        (owner_uid, owner_uid)
    } else if is_dir_or_root_sys {
        (0, 0)
    } else {
        (uid, gid)
    };
    let norm_mode = if matches!(norm_path, "/private/var/db/mds" | "/var/db/mds") && (info.mode & 0o170000) == 0o040000 { 0o040755 } else { info.mode };
    let mut b = [0u8; 144];
    b[0..4].copy_from_slice(&dev_id.to_le_bytes());
    b[4..6].copy_from_slice(&norm_mode.to_le_bytes());
    b[6..8].copy_from_slice(&1u16.to_le_bytes());
    b[8..16].copy_from_slice(&info.ino.to_le_bytes());
    b[16..20].copy_from_slice(&eff_uid.to_le_bytes());
    b[20..24].copy_from_slice(&eff_gid.to_le_bytes());
    let rdev = crate::macos_cli_top_ps::darwin_rdev_for_dev_path(norm_path, info.ino, norm_mode);
    if rdev != 0 {
        b[24..28].copy_from_slice(&rdev.to_le_bytes());
    }
    let sec: i64 = info.mtime_sec;
    b[32..40].copy_from_slice(&sec.to_le_bytes());
    b[48..56].copy_from_slice(&sec.to_le_bytes());
    b[64..72].copy_from_slice(&sec.to_le_bytes());
    b[80..88].copy_from_slice(&sec.to_le_bytes());
    b[96..104].copy_from_slice(&(info.size as i64).to_le_bytes());
    let blocks = ((info.size + 511) / 512) as i64;
    b[104..112].copy_from_slice(&blocks.to_le_bytes());
    b[112..116].copy_from_slice(&4096i32.to_le_bytes());
    b
}

pub(super) fn resolve_dirfd_path(proc: &BsdProcess, dirfd: i32, raw_path: &str) -> BsdResult<String> {
    if raw_path.starts_with('/') {
        return resolve_cwd_path("/", raw_path);
    }
    if dirfd == AT_FDCWD_DARWIN || dirfd == -100 {
        let cwd = proc.cwd.lock().clone();
        return resolve_cwd_path(&cwd, raw_path);
    }
    let base = proc.fds.lock().get_fd_path(dirfd)?;
    resolve_cwd_path(&base, raw_path)
}

pub(super) fn map_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
    match name {
        "kern.ostype" => Some(&[1, 1]),
        "kern.osrelease" => Some(&[1, 2]),
        "kern.osrevision" => Some(&[1, 3]),
        "kern.version" => Some(&[1, 4]),
        "kern.maxvnodes" => Some(&[1, 5]),
        "kern.maxproc" => Some(&[1, 6]),
        "kern.maxfiles" => Some(&[1, 7]),
        "kern.argmax" => Some(&[1, 8]),
        "kern.securelevel" => Some(&[1, 9]),
        "kern.hostname" => Some(&[1, 10]),
        "kern.hostid" => Some(&[1, 11]),
        "kern.proc.all" => Some(&[1, 14, 0, 0]),
        "kern.ngroups" => Some(&[1, 18]),
        "kern.saved_ids" => Some(&[1, 20]),
        "kern.boottime" | "kern.waketime" => Some(&[1, 21]),
        "kern.maxfilesperproc" => Some(&[1, 29]),
        "kern.maxprocperuid" => Some(&[1, 30]),
        "kern.usrstack64" => Some(&[1, 59]),
        "kern.osversion" => Some(&[1, 65]),
        "kern.safeboot" => Some(&[1, 71]),
        "kern.osproductversion" | "kern.osproductversioncompat" => Some(&[1, 101]),
        "kern.bootargs" => Some(&[1, 102]),
        "kern.uuid"
        | "kern.bootuuid"
        | "kern.apfsprebootuuid"
        | "kern.kernelcacheuuid"
        | "kern.systemfilesetuuid"
        | "kern.auxiliaryfilesetuuid"
        | "kern.filesetuuid"
        | "kern.targetsystemvolgroupuuid" => Some(&[1, 103]),
        "kern.bootsessionuuid" => Some(&[1, 118]),
        "kern.monotonicclock_usecs" => Some(&[1, 119]),
        "kern.monotonicclock" => Some(&[1, 120]),
        "kern.sleeptime" => Some(&[1, 121]),
        "kern.userspacereboottime" => Some(&[1, 122]),
        "kern.oslog_ring" => Some(&[1, 123]),
        "kern.secure_kernel" => Some(&[1, 104]),
        "kern.singleuser" => Some(&[1, 105]),
        "kern.hv_vmm_present" => Some(&[1, 106]),
        "kern.osvariant_status" => Some(&[1, 108]),
        "kern.minimalboot" => Some(&[1, 109]),
        "kern.initproc_spawned" => Some(&[1, 110]),
        "kern.bootobjectspath" => Some(&[1, 111]),
        "kern.osreleasetype" => Some(&[1, 112]),
        "kern.iossupportversion" => Some(&[1, 113]),
        "kern.dyld_flags" => Some(&[1, 114]),
        "kern.osbuildconfig" => Some(&[1, 115]),
        "kern.msgbuf" => Some(&[1, 116]),
        "kern.oslog_msgbuf_dropped_charcount" | "debug.oslog_msgbuf_dropped_charcount" => {
            Some(&[1, 117])
        }
        "kern.netboot"
        | "kern.roots_installed"
        | "kern.serverperfmode"
        | "kern.willshutdown"
        | "kern.willuserspacereboot"
        | "kern.darkboot" => Some(&[1, 104]),
        "net.inet.ip.forwarding" => Some(&[4, 2, 0, 1]),
        "net.inet.raw.pcblist_n" | "net.inet.raw.pcblist64" | "net.inet.raw.pcblist" => {
            Some(&[4, 2, 0, 301])
        }
        "net.inet.ip.stats" => Some(&[4, 2, 0, 302]),
        "net.inet.tcp.pcblist_n" | "net.inet.tcp.pcblist64" | "net.inet.tcp.pcblist" => {
            Some(&[4, 2, 6, 301])
        }
        "net.inet.tcp.stats" => Some(&[4, 2, 6, 302]),
        "net.inet.udp.pcblist_n" | "net.inet.udp.pcblist64" | "net.inet.udp.pcblist" => {
            Some(&[4, 2, 17, 301])
        }
        "net.inet.udp.stats" => Some(&[4, 2, 17, 302]),
        "net.inet6.ip6.forwarding" => Some(&[4, 30, 0, 1]),
        "net.inet6.ip6.stats" => Some(&[4, 30, 0, 302]),
        "net.inet6.icmp6.stats" => Some(&[4, 30, 58, 302]),
        "hw.machine" => Some(&[6, 1]),
        "hw.model" | "hw.target" | "hw.product" => Some(&[6, 2]),
        "hw.ncpu" => Some(&[6, 3]),
        "hw.byteorder" => Some(&[6, 4]),
        "hw.physmem" => Some(&[6, 5]),
        "hw.usermem" => Some(&[6, 6]),
        "hw.pagesize" | "hw.pagesize_compat" | "vm.pagesize" => Some(&[6, 7]),
        "hw.tbfrequency" | "hw.tbfrequency_compat" | "machdep.tsc.frequency" => Some(&[6, 112]),
        "hw.cpufrequency" | "hw.cpufrequency_max" | "hw.cpufrequency_min"
        | "hw.busfrequency" => Some(&[6, 112]),
        "hw.memsize" => Some(&[6, 24]),
        "security.mac.asp.recovery_boot_mode" => Some(&[1, 100]),
        "hw.activecpu" | "hw.logicalcpu" | "hw.logicalcpu_max" | "hw.physicalcpu"
        | "hw.physicalcpu_max" => Some(&[6, 25]),
        "hw.cputype" => Some(&[6, 101]),
        "hw.cpusubtype" => Some(&[6, 102]),
        "hw.cpu64bit_capable" => Some(&[6, 103]),
        "hw.cpufamily" => Some(&[6, 104]),
        "hw.cachelinesize" | "hw.cachelinesize_compat" => Some(&[6, 105]),
        "hw.l1icachesize" | "hw.l1dcachesize" => Some(&[6, 106]),
        "hw.l2cachesize" => Some(&[6, 107]),
        "hw.packages" => Some(&[6, 108]),
        "hw.optional.sse2"
        | "hw.optional.sse3"
        | "hw.optional.supplementalsse3"
        | "hw.optional.sse4_1"
        | "hw.optional.sse4_2"
        | "hw.optional.x86_64"
        | "hw.optional.floatingpoint"
        | "hw.optional.mmx" => Some(&[6, 103]),
        "hw.optional.avx1_0" | "hw.optional.avx2_0" | "hw.optional.avx512f" | "hw.optional.aes"
        | "hw.optional.rdrand" | "hw.optional.bmi1" | "hw.optional.bmi2" => Some(&[6, 109]),
        "machdep.cpu.brand_string" => Some(&[6, 110]),
        "hw.targettype" => Some(&[6, 111]),
        "hw.osenvironment" => Some(&[1, 107]),
        "hw.ephemeral_storage" => Some(&[1, 106]),
        "security.mac.amfi.developer_mode_status"
        | "security.mac.amfi.developer_mode_resolved" => Some(&[1, 106]),
        "security.mac.amfi.allow_only_platform_code"
        | "security.mac.sandbox.sandcastle.enabled"
        | "security.mac.asp.willshutdown"
        | "vm.shared_region_pivot" => Some(&[1, 104]),
        "security.mac.sandbox.sentinel" => Some(&[1, 107]),
        "kern.smp_per_cpu_dispatches" => Some(&[1, 124]),
        "kern.smp_per_cpu_syscalls" => Some(&[1, 125]),
        "kern.smp_per_cpu_ticks" => Some(&[1, 126]),
        "kern.apfs_data_xid" => Some(&[1, 127]),
        "kern.hid_input_summary" => Some(&[1, 128]),
        "kern.virtio_gpu_summary" => Some(&[1, 129]),
        "kern.sandbox_summary" => Some(&[1, 130]),
        "kern.dylib_cache_summary" => Some(&[1, 131]),
        "kern.virtio_rng_summary" => Some(&[1, 132]),
        "kern.fsevents_summary" => Some(&[1, 133]),
        "kern.hda_audio_summary" => Some(&[1, 134]),
        "kern.display_edid_summary" => Some(&[1, 135]),
        "kern.rlimit_ledger_summary" => Some(&[1, 136]),
        "kern.virtio_blk_summary" => Some(&[1, 137]),
        "kern.mach_exc_summary" => Some(&[1, 138]),
        "kern.pf_firewall_summary" => Some(&[1, 139]),
        "kern.kdebug_summary" => Some(&[1, 140]),
        "kern.shared_region_shm_summary" => Some(&[1, 141]),
        "kern.nvram_summary" => Some(&[1, 142]),
        "kern.lock_stat_summary" => Some(&[1, 143]),
        "kern.ulock_turnstile_summary" => Some(&[1, 144]),
        "kern.sched_qos_summary" => Some(&[1, 145]),
        "kern.psynch_summary" => Some(&[1, 146]),
        "kern.posix_sem_shm_summary" => Some(&[1, 147]),
        "kern.work_interval_summary" => Some(&[1, 148]),
        "kern.coalition_persona_summary" => Some(&[1, 149]),
        "kern.virtio_net_summary" => Some(&[1, 150]),
        "kern.bsm_audit_summary" => Some(&[1, 151]),
        "kern.necp_summary" => Some(&[1, 152]),
        "kern.skywalk_summary" => Some(&[1, 153]),
        "kern.mach_voucher_summary" => Some(&[1, 154]),
        "kern.virtio_vsock_summary" => Some(&[1, 155]),
        "kern.guarded_fd_summary" => Some(&[1, 156]),
        "kern.proc_uuid_policy_summary" => Some(&[1, 157]),
        "kern.sfi_policy_summary" => Some(&[1, 158]),
        "kern.connectx_summary" => Some(&[1, 159]),
        "kern.virtio_console_summary" => Some(&[1, 160]),
        "kern.os_reason_summary" => Some(&[1, 161]),
        "kern.proc_fdinfo_summary" => Some(&[1, 162]),
        "kern.syscall_reject_summary" => Some(&[1, 163]),
        "kern.net_tracker_qos_summary" => Some(&[1, 164]),
        "kern.virtio_balloon_summary" => Some(&[1, 165]),
        "kern.endpoint_sec_summary" => Some(&[1, 166]),
        "kern.mach_eventlink_summary" => Some(&[1, 167]),
        "kern.sock_batch_summary" => Some(&[1, 168]),
        "kern.stackshot_summary" => Some(&[1, 169]),
        "kern.virtio_scsi_summary" => Some(&[1, 170]),
        "kern.csr_maplink_summary" => Some(&[1, 171]),
        "kern.mach_bridge_time_summary" => Some(&[1, 172]),
        "kern.mac_label_summary" => Some(&[1, 173]),
        "kern.sys_override_summary" => Some(&[1, 174]),
        "kern.virtio_crypto_summary" => Some(&[1, 175]),
        "kern.graft_pgo_summary" => Some(&[1, 176]),
        "kern.posix_aio_summary" => Some(&[1, 177]),
        "kern.sysv_msg_sendfile_summary" => Some(&[1, 178]),
        "kern.vfs_clone_usrctl_summary" => Some(&[1, 179]),
        "kern.hw_watchdog_summary" => Some(&[1, 180]),
        "kern.rxnu_centennial_summary" => Some(&[1, 181]),
        "kern.sysv_sem_summary" => Some(&[1, 182]),
        "kern.kauth_acl_ext_summary" => Some(&[1, 183]),
        "kern.vm_pressure_inherit_summary" => Some(&[1, 184]),
        "kern.pvpanic_summary" => Some(&[1, 185]),
        "kern.pid_freeze_uexc_summary" => Some(&[1, 186]),
        "kern.acct_coproc_summary" => Some(&[1, 187]),
        "kern.vfs_snapshot_summary" => Some(&[1, 188]),
        "kern.vm_madvise_mincore_summary" => Some(&[1, 189]),
        "kern.ivshmem_summary" => Some(&[1, 190]),
        "kern.fh_mac_mount_summary" => Some(&[1, 191]),
        "kern.adjtime_sigsuspend_summary" => Some(&[1, 192]),
        "kern.vfs_quota_summary" => Some(&[1, 193]),
        "kern.iopolicysys_summary" => Some(&[1, 194]),
        "kern.sdhci_summary" => Some(&[1, 195]),
        "kern.mount_privexec_summary" => Some(&[1, 196]),
        "kern.fileport_mknod_summary" => Some(&[1, 197]),
        "kern.thread_cred_ugid_summary" => Some(&[1, 198]),
        "kern.pthread_cwd_cancel_summary" => Some(&[1, 199]),
        "kern.pci_edu_dma_summary" => Some(&[1, 200]),
        "kern.mac_exec_v23_summary" => Some(&[1, 201]),
        "kern.mach_vm_mig_summary" => Some(&[1, 202]),
        "kern.mach_policy_pset_summary" => Some(&[1, 203]),
        "kern.kctl_utun_summary" => Some(&[1, 204]),
        "kern.pci_ohci_usb_summary" => Some(&[1, 205]),
        "kern.darwin24_parity_summary" => Some(&[1, 206]),
        "kern.iosurface_mig_summary" => Some(&[1, 207]),
        "kern.bpf_capture_summary" => Some(&[1, 208]),
        "kern.thread_rt_workgroup_summary" => Some(&[1, 209]),
        "kern.pci_ehci_usb2_summary" => Some(&[1, 210]),
        "kern.kqueue_gcd_v25_summary" => Some(&[1, 211]),
        "kern.mach_corpse_kcdata_summary" => Some(&[1, 212]),
        "kern.dlil_bridge_vlan_summary" => Some(&[1, 213]),
        "kern.atm_bank_voucher_summary" => Some(&[1, 214]),
        "kern.pci_vmxnet3_summary" => Some(&[1, 215]),
        "kern.hypervisor_hv_v26_summary" => Some(&[1, 216]),
        "kern.mk_timer_sem_summary" => Some(&[1, 217]),
        "kern.nstat_mptcp_summary" => Some(&[1, 218]),
        "kern.dyld_named_entry_summary" => Some(&[1, 219]),
        "kern.pci_rtl8139_summary" => Some(&[1, 220]),
        "kern.driverkit_dext_v27_summary" => Some(&[1, 221]),
        "kern.mach_clock_rpc_summary" => Some(&[1, 222]),
        "kern.bond_ipsec_esp_summary" => Some(&[1, 223]),
        "kern.iopm_smc_summary" => Some(&[1, 224]),
        "kern.pci_tulip_summary" => Some(&[1, 225]),
        "kern.content_filter_v28_summary" => Some(&[1, 226]),
        "kern.iohid_event_sys_summary" => Some(&[1, 227]),
        "kern.pf_route_ndp_summary" => Some(&[1, 228]),
        "kern.kperf_x86_state_summary" => Some(&[1, 229]),
        "kern.pci_ehci2_usb2_summary" => Some(&[1, 230]),
        "kern.trustcache_v29_summary" => Some(&[1, 231]),
        "kern.mach_audit_ool_summary" => Some(&[1, 232]),
        "kern.dummynet_fqcodel_summary" => Some(&[1, 233]),
        "kern.ioaccel_vblank_summary" => Some(&[1, 234]),
        "kern.pci_megasas_summary" => Some(&[1, 235]),
        "kern.tcc_lwcr_v30_summary" => Some(&[1, 236]),
        "kern.mach_reply_sync_summary" => Some(&[1, 237]),
        "kern.pktap_mcast_summary" => Some(&[1, 238]),
        "kern.vm_compressor_wkdm_summary" => Some(&[1, 239]),
        "kern.pci_lsi53c895a_summary" => Some(&[1, 240]),
        "kern.launch_constraints_v31_summary" => Some(&[1, 241]),
        "kern.mach_service_label_summary" => Some(&[1, 242]),
        "kern.l4s_kev_net_summary" => Some(&[1, 243]),
        "kern.vm_deferred_reclaim_summary" => Some(&[1, 244]),
        "kern.pci_rocker_summary" => Some(&[1, 245]),
        "kern.runningboard_v32_summary" => Some(&[1, 246]),
        "kern.mach_port_notify_summary" => Some(&[1, 247]),
        "kern.net_clat46_nat64_summary" => Some(&[1, 248]),
        "kern.iokit_reporter_summary" => Some(&[1, 249]),
        "kern.pci_pvscsi_summary" => Some(&[1, 250]),
        "kern.sbx_ext_v33_summary" => Some(&[1, 251]),
        "kern.mach_port_set_summary" => Some(&[1, 252]),
        "kern.net_agent_eyeballs_summary" => Some(&[1, 253]),
        "kern.vm_footprint_jetsam_summary" => Some(&[1, 254]),
        "kern.pci_cxl_type3_summary" => Some(&[1, 255]),
        "kern.addrperm_cfi_v34_summary" => Some(&[1, 256]),
        "kern.mach_workgroup_interval_summary" => Some(&[1, 257]),
        "kern.net_quic_gso_pacing_summary" => Some(&[1, 258]),
        "kern.iokit_darkwake_summary" | "kern.iokit_pm_clamshell_darkwake_summary" => Some(&[1, 259]),
        "kern.pci_virtio_mem_summary" => Some(&[1, 260]),
        "kern.kauth_cred_pac_v35_summary" => Some(&[1, 261]),
        "kern.mach_voucher_recipe_summary" => Some(&[1, 262]),
        "kern.net_mptcp_blest_summary" => Some(&[1, 263]),
        "kern.iokit_clpc_perf_summary" => Some(&[1, 264]),
        "kern.pci_virtio_pmem_summary" => Some(&[1, 265]),
        "kern.zalloc_type_guard_v36_summary" => Some(&[1, 266]),
        "kern.mach_sync_ipc_link_summary" => Some(&[1, 267]),
        "kern.net_tcp_rack_tlp_summary" => Some(&[1, 268]),
        "kern.iokit_iomem_pool_summary" => Some(&[1, 269]),
        "kern.pci_i82559c_summary" => Some(&[1, 270]),
        "kern.pac_thread_state_v37_summary" => Some(&[1, 271]),
        "kern.mach_kqueue_port_filt_summary" => Some(&[1, 272]),
        "kern.net_tcp_bbr_v3_summary" => Some(&[1, 273]),
        "kern.iokit_workloop_gate_summary" => Some(&[1, 274]),
        "kern.pci_mptsas_summary" => Some(&[1, 275]),
        "kern.vm_map_seal_v38_summary" => Some(&[1, 276]),
        "kern.mach_kmsg_sig_guard_summary" => Some(&[1, 277]),
        "kern.net_tcp_ao_paws_summary" => Some(&[1, 278]),
        "kern.iokit_connect_memmap_summary" => Some(&[1, 279]),
        "kern.pci_e1000_82545em_summary" => Some(&[1, 280]),
        "kern.ktrr_lockdown_v39_summary" => Some(&[1, 281]),
        "kern.mach_port_backpressure_summary" => Some(&[1, 282]),
        "kern.net_tcp_tfo_cookie_summary" => Some(&[1, 283]),
        "kern.iokit_dma_sg_mapper_summary" => Some(&[1, 284]),
        "kern.pci_virtio_9p_summary" => Some(&[1, 285]),
        "kern.txm_domain_guard_v40_summary" => Some(&[1, 286]),
        "sysctl.proc_cputype" => Some(&[1, 295]),
        "sysctl.proc_native" => Some(&[1, 296]),
        "vm.loadavg" => Some(&[2, 2]),
        "vm.swapusage" => Some(&[2, 5]),
        _ => None,
    }
}

pub(super) fn apply_sysctl_write_if_any(proc: &BsdProcess, mib: &[i32], newp: u64, newlen: usize) {
    if newp == 0 || newlen < 4 || mib.len() < 2 {
        return;
    }
    if (mib[0], mib[1]) == (1, 209) && newlen >= crate::thread_rt_workgroup::THREAD_RT_CTL_WIRE_LEN {
        if let Ok(raw24) = proc.task.vm.lock().read_user_bytes(newp, crate::thread_rt_workgroup::THREAD_RT_CTL_WIRE_LEN) {
            let _ = proc.vfs.phase26.thread_rt_workgroup.apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 214) && newlen >= crate::atm_bank_voucher::ATM_BANK_CTL_WIRE_LEN {
        if let Ok(raw24) = proc.task.vm.lock().read_user_bytes(newp, crate::atm_bank_voucher::ATM_BANK_CTL_WIRE_LEN) {
            let _ = proc.vfs.phase27.atm_bank_voucher.apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 217) && newlen >= crate::mk_timer_sem::MK_TIMER_SEM_CTL_WIRE_LEN {
        if let Ok(raw24) = proc.task.vm.lock().read_user_bytes(newp, crate::mk_timer_sem::MK_TIMER_SEM_CTL_WIRE_LEN) {
            let _ = proc.vfs.phase28.mk_timer_sem.apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 219) && newlen >= crate::dyld_named_entry::DYLD_NAMED_CTL_WIRE_LEN {
        if let Ok(raw24) = proc.task.vm.lock().read_user_bytes(newp, crate::dyld_named_entry::DYLD_NAMED_CTL_WIRE_LEN) {
            let _ = proc.vfs.phase28.dyld_named_entry.apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 222) && newlen >= crate::mach_clock_rpc::MACH_CLOCK_CTL_WIRE_LEN {
        if let Ok(raw24) = proc.task.vm.lock().read_user_bytes(newp, crate::mach_clock_rpc::MACH_CLOCK_CTL_WIRE_LEN) {
            let _ = proc.vfs.phase29.mach_clock_rpc.apply_sysctl_ctl_wire(proc.pid, &raw24);
        }
        return;
    }
    if (mib[0], mib[1]) == (1, 108) && newlen >= 8 && proc.pid == 1 {
        if let Ok(raw8) = proc.task.vm.lock().read_user_bytes(newp, 8) {
            let v64 = u64::from_le_bytes(raw8.try_into().unwrap());
            SYSCTL_OSVARIANT_STATUS.store(v64, Ordering::Release);
        }
        return;
    }
    let Ok(raw) = proc.task.vm.lock().read_user_bytes(newp, 4) else {
        return;
    };
    let val = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    match (mib[0], mib[1]) {
        (1, 105) if proc.pid == 1 => SYSCTL_SINGLE_USER_MODE.store(val, Ordering::Release),
        (1, 109) if proc.pid == 1 => SYSCTL_MINIMAL_BOOT.store(val, Ordering::Release),
        (1, 110) if proc.pid == 1 => SYSCTL_INITPROC_SPAWNED.store(val, Ordering::Release),
        (1, 143) if val == 1 => {
            let _ = rxnu_hal::sync::run_kernel_lock_selftest();
        }
        (1, 150) if val == 1 => {
            let _ = crate::vfs::trigger_hw_vnet_probe();
        }
        _ => {}
    }
}

pub(super) fn evaluate_sysctl_mib(proc: &BsdProcess, mib: &[i32], is_native: bool) -> BsdResult<(Vec<u8>, bool)> {
    if mib.len() < 2 {
        return Err(Errno::Einval);
    }
    match (mib[0], mib[1]) {
        (1, 1) => Ok((b"Darwin\0".to_vec(), false)),
        (1, 2) => Ok((if is_native { b"24.2.0\0".to_vec() } else { b"24.0.0\0".to_vec() }, false)),
        (1, 3) => Ok((199506i32.to_le_bytes().to_vec(), true)),
        (1, 4) => Ok((
            if is_native {
                b"Darwin Kernel Version 24.2.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0".to_vec()
            } else {
                b"RXNU Kernel Version 4.0.0: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0".to_vec()
            },
            false,
        )),
        (1, 5) => Ok((65536i32.to_le_bytes().to_vec(), true)),
        (1, 6) => Ok((1024i32.to_le_bytes().to_vec(), true)),
        (1, 7) => Ok((12288i32.to_le_bytes().to_vec(), true)),
        (1, 8) => Ok((262_144i32.to_le_bytes().to_vec(), true)),
        (1, 9) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 10) => Ok((b"rxnu-q35.local\0".to_vec(), false)),
        (1, 11) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 14) => {
            if mib.len() == 2 && !is_native {
                Ok((proc.vfs.format_proc_table(), false))
            } else {
                let what = mib.get(2).copied().unwrap_or(0);
                let arg = mib.get(3).copied().unwrap_or(0);
                Ok((crate::macos_cli_top_ps::encode_kern_proc_kinfo_list(&proc.vfs, what, arg), false))
            }
        }
        (1, 18) => Ok((16i32.to_le_bytes().to_vec(), true)),
        (1, 20) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 21) => {
            let (sec, _) = rxnu_hal::time::wall_clock_unix_us();
            let mut tv = [0u8; 16];
            tv[0..8].copy_from_slice(&sec.saturating_sub(5).to_le_bytes());
            Ok((tv.to_vec(), false))
        }
        (1, 29) => Ok((10240i32.to_le_bytes().to_vec(), true)),
        (1, 30) => Ok((512i32.to_le_bytes().to_vec(), true)),
        (1, 38) | (1, 49) => {
            let target_pid = mib.get(2).copied().unwrap_or(proc.pid as i32) as u32;
            Ok((crate::macos_cli_top_ps::encode_kern_procargs2(&proc.vfs, target_pid)?, false))
        }
        (1, 100) => Ok((b"normal\0".to_vec(), false)),
        (1, 59) => {
            let ustack = proc.user_stack_top.load(Ordering::Acquire);
            Ok((ustack.to_le_bytes().to_vec(), true))
        }
        (1, 65) => Ok((b"24C101\0".to_vec(), false)),
        (1, 71) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 101) => Ok((b"15.2\0".to_vec(), false)),
        (1, 102) => {
            if SYSCTL_SINGLE_USER_MODE.load(Ordering::Acquire) != 0 {
                Ok((b"-v -s dyld_flags=0x00000008\0".to_vec(), false))
            } else {
                Ok((b"dyld_flags=0x00000008\0".to_vec(), false))
            }
        }
        (1, 103) | (1, 118) => Ok((b"52584E55-1502-6000-8000-001122334455\0".to_vec(), false)),
        (1, 104) => Ok((0i32.to_le_bytes().to_vec(), true)),
        (1, 105) => Ok((SYSCTL_SINGLE_USER_MODE.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 106) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (1, 107) => Ok((b"\0".to_vec(), false)),
        (1, 108) => {
            let status = SYSCTL_OSVARIANT_STATUS.load(Ordering::Acquire);
            Ok((status.to_le_bytes().to_vec(), true))
        }
        (1, 109) => Ok((SYSCTL_MINIMAL_BOOT.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 110) => Ok((SYSCTL_INITPROC_SPAWNED.load(Ordering::Acquire).to_le_bytes().to_vec(), true)),
        (1, 111) => Ok((b"/\0".to_vec(), false)),
        (1, 112) => Ok((b"Release\0".to_vec(), false)),
        (1, 113) => Ok((b"18.2\0".to_vec(), false)),
        (1, 114) => {
            let flags: u64 = if proc.vfs.mounted_hfsplus_root().is_some() { 0x0000_0008 } else { 0 };
            Ok((flags.to_le_bytes().to_vec(), true))
        }
        (1, 115) => Ok((b"release\0".to_vec(), false)),
        (1, 116) => Ok((proc.vfs.oslog.msgbuf_limit_i32().to_le_bytes().to_vec(), true)),
        (1, 117) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (1, 119) => {
            let us = rxnu_hal::time::monotonic_ns() / 1_000;
            Ok((us.to_le_bytes().to_vec(), true))
        }
        (1, 120) => {
            let secs = rxnu_hal::time::monotonic_ns() / 1_000_000_000;
            Ok((secs.to_le_bytes().to_vec(), true))
        }
        (1, 121) => Ok(([0u8; 16].to_vec(), false)),
        (1, 122) => Ok((0u64.to_le_bytes().to_vec(), true)),
        (1, 123) => {
            let mut b = proc.vfs.oslog.snapshot_msgbuf_bytes();
            if !b.ends_with(&[0]) {
                b.push(0);
            }
            Ok((b, false))
        }
        (1, 124) | (1, 125) | (1, 126) => {
            let ncpus = (online_cpu_count().max(1) as usize).min(rxnu_hal::smp_tlb::MAX_SMP_CPUS);
            let mut s = alloc::string::String::new();
            for slot in 0..ncpus {
                if slot > 0 {
                    s.push(' ');
                }
                let val = match mib[1] {
                    124 => rxnu_hal::smp_tlb::cpu_ring3_dispatch_count(slot),
                    125 => rxnu_hal::smp_tlb::cpu_preempt_syscall_count(slot),
                    _ => rxnu_hal::smp_tlb::cpu_preempt_tick_count(slot),
                };
                s.push_str(&alloc::format!("cpu{}={}", slot, val));
            }
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 127) => {
            let xid = proc
                .vfs
                .apfs_data_volume_telemetry()
                .map(|(_, x, ..)| x)
                .unwrap_or(0);
            Ok((xid.to_le_bytes().to_vec(), true))
        }
        (1, 128) => {
            let mut s = crate::vfs::query_hw_hid_summary(&proc.vfs);
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 129) => {
            let mut s = crate::vfs::query_hw_gpu_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 130) => {
            let mut s = crate::sandbox::sandbox_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 131) => {
            let mut s = crate::dylib_cache::dylib_cache_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 132) => {
            let mut s = crate::vfs::query_hw_rng_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 133) => {
            let mut s = proc.vfs.fsevents.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 134) => {
            let mut s = proc.vfs.audio_dsp.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 135) => {
            let mut s = proc.vfs.display_ctl.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 136) => {
            let mut s = proc.vfs.rlimit_ledger.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 137) => {
            let mut s = crate::vfs::query_hw_vblk_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 138) => {
            let mut s = proc.vfs.mach_exc.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 139) => {
            let mut s = proc.vfs.net_stack.pf.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 140) => {
            let mut s = proc.vfs.kdebug.format_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 141) => {
            let mut s = proc
                .vfs
                .sysv_shm
                .format_combined_summary(&proc.vfs.shared_region_telemetry);
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 142) => {
            let mut s = crate::nvram::nvram_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 143) => {
            let st = rxnu_hal::sync::snapshot_lock_stats();
            let s = alloc::format!(
                "spin_fast={} spin_contended={} spin_loops={} spin_try_fails={} rw_rfast={} rw_rcont={} rw_wfast={} rw_wcont={} seq_reads={} seq_writes={} seq_retries={} sleep_cont={} active_lock_cpus={} selftest_ok={}\0",
                st.spin_fast,
                st.spin_contended,
                st.spin_wait_loops,
                st.spin_try_fails,
                st.rw_read_fast,
                st.rw_read_contended,
                st.rw_write_fast,
                st.rw_write_contended,
                st.seqlock_reads,
                st.seqlock_writes,
                st.seqlock_retries,
                st.sleep_mutex_contentions,
                st.active_lock_cpus,
                u8::from(st.selftest_passed),
            );
            Ok((s.into_bytes(), false))
        }
        (1, 144) => {
            let mut s = crate::sched::ulock_turnstile::ulock_turnstile_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 145) => {
            let mut s = crate::sched::qos_clutch::sched_qos_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 146) => {
            let mut s = crate::psynch::psynch_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 147) => {
            let mut s = proc.vfs.posix_sem.telemetry_summary(proc.vfs.active_posix_shm_count());
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 148) => {
            let mut s = proc.vfs.work_interval.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 149) => {
            let mut s = proc.vfs.coalition_persona.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 150) => {
            let mut s = crate::vfs::query_hw_vnet_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 151) => {
            let mut s = proc.vfs.bsm_audit.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 152) => {
            let mut s = proc.vfs.necp.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 153) => {
            let mut s = proc.vfs.skywalk.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 154) => {
            let mut s = rxnu_mach::voucher::voucher_telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 155) => {
            let mut s = proc.vfs.vsock.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 156) => {
            let mut s = proc.vfs.guarded_fd.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 157) => {
            let mut s = proc.vfs.uuid_policy.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 158) => {
            let mut s = proc.vfs.sfi_policy.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 159) => {
            let mut s = proc.vfs.connectx.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 160) => {
            let mut s = proc.vfs.vconsole.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 161) => {
            let mut s = proc.vfs.os_reason.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 162) => {
            let mut s = proc.vfs.fdinfo_ext.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 163) => {
            let mut s = proc.vfs.syscall_reject.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 164) => {
            let mut s = proc.vfs.net_tracker_qos.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 165) => {
            let mut s = proc.vfs.vballoon.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 166) => {
            let mut s = proc.vfs.endpoint_sec.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 167) => {
            let mut s = proc.vfs.eventlink.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 168) => {
            let mut s = proc.vfs.sock_batch.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 169) => {
            let mut s = proc.vfs.stackshot.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 170) => {
            let mut s = proc.vfs.vscsi.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 171) => {
            let mut s = proc.vfs.csr_maplink.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 172) => {
            let mut s = proc.vfs.mach_bridge_time.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 173) => {
            let mut s = proc.vfs.mac_label.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, 174) => {
            let mut s = proc.vfs.sys_override.telemetry_summary();
            s.push('\0');
            Ok((s.into_bytes(), false))
        }
        (1, leaf @ 175..=286) => {
            super::sysctl_phase25::try_resolve_phase_summary_oid(proc, leaf)
                .unwrap_or(Err(Errno::Enoent))
        }
        (1, 295) => {
            if let Some(&target_pid) = mib.get(2) {
                if target_pid < 0 {
                    return Err(Errno::Esrch);
                }
            }
            Ok((0x0100_0007u32.to_le_bytes().to_vec(), true))
        }
        (1, 296) => Ok((1i32.to_le_bytes().to_vec(), true)),
        (2, 2) => {
            let mut la = [0u8; 24];
            la[0..4].copy_from_slice(&450u32.to_le_bytes());
            la[4..8].copy_from_slice(&368u32.to_le_bytes());
            la[8..12].copy_from_slice(&307u32.to_le_bytes());
            la[16..24].copy_from_slice(&2048u64.to_le_bytes());
            Ok((la.to_vec(), false))
        }
        (2, 5) => {
            let mut sw = [0u8; 32];
            sw[24..28].copy_from_slice(&4096u32.to_le_bytes());
            sw[28..32].copy_from_slice(&1u32.to_le_bytes());
            Ok((sw.to_vec(), false))
        }
        (3, 1) => Ok((proc.vfs.format_df_table(), false)),
        (4, 2) => {
            let proto = mib.get(2).copied().unwrap_or(0);
            let leaf = mib.get(3).copied().unwrap_or(0);
            match (proto, leaf) {
                (6, 301) => Ok((proc.vfs.net_stack.encode_pcblist_n(rxnu_net::IPPROTO_TCP), false)),
                (17, 301) => Ok((proc.vfs.net_stack.encode_pcblist_n(rxnu_net::IPPROTO_UDP), false)),
                (0, 301) => Ok((proc.vfs.net_stack.encode_pcblist_n(rxnu_net::IPPROTO_ICMP), false)),
                (6, 302) | (17, 302) | (0, 302) => Ok((vec![0u8; 512], false)),
                (0, 1) => Ok((0i32.to_le_bytes().to_vec(), true)),
                _ => Err(Errno::Enoent),
            }
        }
        (4, 17) => {
            if !is_native && mib.len() == 2 {
                Ok((query_hw_ifconfig(), false))
            } else {
                let af = mib.get(3).copied().unwrap_or(0);
                let op = mib.get(4).copied().unwrap_or(rxnu_net::NET_RT_IFLIST2);
                let if_idx = mib.get(5).copied().unwrap_or(0).max(0) as u16;
                Ok((proc.vfs.net_stack.encode_net_rt_sysctl_filtered(op, af, if_idx), false))
            }
        }
        (4, 18) => {
            let ip = if mib.len() >= 3 {
                (mib[2] as u32).to_be_bytes()
            } else {
                [10, 0, 3, 2]
            };
            let seq = if mib.len() >= 4 { mib[3] as u16 } else { 1 };
            let (ok, rtt_us) = execute_hw_ping(ip, seq);
            let mut b = Vec::with_capacity(16);
            b.extend_from_slice(&ok.to_le_bytes());
            b.extend_from_slice(&rtt_us.to_le_bytes());
            Ok((b, false))
        }
        (4, 30) => {
            let leaf = mib.get(3).copied().unwrap_or(0);
            match leaf {
                1 => Ok((0i32.to_le_bytes().to_vec(), true)),
                302 => Ok((vec![0u8; 512], false)),
                _ => Err(Errno::Enoent),
            }
        }
        (6, 1) => Ok((b"x86_64\0".to_vec(), false)),
        (6, 2) => Ok((b"MacPro7,1\0".to_vec(), false)),
        (6, 3) | (6, 25) => {
            let cpus = (online_cpu_count().max(1) as i32).to_le_bytes();
            Ok((cpus.to_vec(), true))
        }
        (6, 4) => Ok((1234i32.to_le_bytes().to_vec(), true)),
        (6, 5) | (6, 6) => Ok(((2048u64 * 1024 * 1024).to_le_bytes().to_vec(), true)),
        (6, 7) => Ok((4096u64.to_le_bytes().to_vec(), true)),
        (6, 24) | (6, 240) => {
            Ok((crate::macos_cli_top_ps::live_hw_memsize_bytes().to_le_bytes().to_vec(), true))
        }
        (6, 101) => Ok((0x0100_0007u32.to_le_bytes().to_vec(), true)),
        (6, 102) => Ok((3u32.to_le_bytes().to_vec(), true)),
        (6, 103) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 104) => Ok((0x6B5A_4CD2u32.to_le_bytes().to_vec(), true)),
        (6, 105) => Ok((64u64.to_le_bytes().to_vec(), true)),
        (6, 106) => Ok((32768u64.to_le_bytes().to_vec(), true)),
        (6, 107) => Ok((262144u64.to_le_bytes().to_vec(), true)),
        (6, 108) => Ok((1u32.to_le_bytes().to_vec(), true)),
        (6, 109) => Ok((0u32.to_le_bytes().to_vec(), true)),
        (6, 110) => Ok((b"RXNU Virtual x86_64 CPU\0".to_vec(), false)),
        (6, 111) => Ok((b"Mac\0".to_vec(), false)),
        (6, 112) => Ok((1_000_000_000u64.to_le_bytes().to_vec(), true)),
        _ => Err(Errno::Enoent),
    }
}

pub(super) fn write_sysctl_output(
    proc: &BsdProcess,
    oldp: u64,
    oldlenp: u64,
    val_bytes: &[u8],
    is_numeric: bool,
) -> BsdResult<i64> {
    if oldp == 0 && oldlenp == 0 {
        return Ok(0);
    }
    let mut vm = proc.task.vm.lock();
    let caller_cap = if oldlenp != 0 {
        let b = vm
            .read_user_bytes(oldlenp, 8)
            .map_err(Errno::from_kern_return)?;
        Some(u64::from_le_bytes(b.try_into().unwrap()) as usize)
    } else {
        None
    };

    if oldp == 0 {
        let reported = if is_numeric {
            if let Some(cap) = caller_cap {
                if cap == 4 || cap == 8 {
                    cap
                } else {
                    val_bytes.len()
                }
            } else {
                val_bytes.len()
            }
        } else {
            val_bytes.len()
        };
        if oldlenp != 0 {
            vm.write_user_bytes(oldlenp, &(reported as u64).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        return Ok(0);
    }

    if is_numeric {
        let cap = caller_cap.unwrap_or(val_bytes.len());
        if cap == 4 && val_bytes.len() >= 4 {
            vm.write_user_bytes(oldp, &val_bytes[0..4])
                .map_err(Errno::from_kern_return)?;
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &4u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        } else if cap == 8 && val_bytes.len() == 4 {
            let mut ext = [0u8; 8];
            ext[0..4].copy_from_slice(val_bytes);
            vm.write_user_bytes(oldp, &ext)
                .map_err(Errno::from_kern_return)?;
            if oldlenp != 0 {
                vm.write_user_bytes(oldlenp, &8u64.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
    }

    let copy_len = match caller_cap {
        Some(cap) => val_bytes.len().min(cap),
        None => val_bytes.len(),
    };
    if copy_len > 0 {
        vm.write_user_bytes(oldp, &val_bytes[..copy_len])
            .map_err(Errno::from_kern_return)?;
    }
    if oldlenp != 0 {
        vm.write_user_bytes(oldlenp, &(val_bytes.len() as u64).to_le_bytes())
            .map_err(Errno::from_kern_return)?;
    }
    if let Some(cap) = caller_cap {
        if cap < val_bytes.len() {
            return Err(Errno::Enomem);
        }
    }
    Ok(0)
}
