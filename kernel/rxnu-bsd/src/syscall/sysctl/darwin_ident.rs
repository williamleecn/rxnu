#![forbid(unsafe_code)]

//! Mounted APFS `SystemVersion.plist` Darwin OS Identity Resolver, 144-byte `stat64`
//! Wire Encoder, `dirfd` Path Resolver, and `sysctlbyname` Name-to-MIB Lookup Table.

use crate::errno::BsdResult;
use crate::proc::BsdProcess;
use crate::syscall::consts::AT_FDCWD_DARWIN;
use crate::vfs::{resolve_cwd_path, VfsStatInfo};
use alloc::string::String;
use alloc::vec::Vec;

const SYSTEM_VERSION_PLIST_PATH: &str = "/System/Library/CoreServices/SystemVersion.plist";

#[derive(Clone)]
pub(super) struct DynamicDarwinOsIdentity {
    pub(super) osrelease_nul: Vec<u8>,
    pub(super) osversion_nul: Vec<u8>,
    pub(super) osproductversion_nul: Vec<u8>,
    pub(super) kern_version_nul: Vec<u8>,
    pub(super) iossupportversion_nul: Option<Vec<u8>>,
}

static APFS_ROOT_OS_IDENTITY_CACHE: rxnu_hal::sync::IrqSpinLock<
    alloc::collections::BTreeMap<u64, Option<DynamicDarwinOsIdentity>>,
> = rxnu_hal::sync::IrqSpinLock::new(alloc::collections::BTreeMap::new());

fn derive_darwin_osrelease_from_build(build_ver: &str) -> Option<String> {
    let bytes = build_ver.as_bytes();
    let digit_len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    let major: u32 = build_ver[..digit_len].parse().ok()?;
    let minor: u32 = match bytes.get(digit_len) {
        Some(&ch) if ch.is_ascii_alphabetic() => (ch.to_ascii_uppercase() - b'A') as u32,
        _ => 0,
    };
    Some(alloc::format!("{}.{}.0", major, minor))
}

fn extract_plist_xml_key_string<'a>(xml: &'a str, target_key: &str) -> Option<&'a str> {
    let mut cursor = xml;
    while let Some(k_pos) = cursor.find("<key>") {
        let after_k = &cursor[k_pos + 5..];
        let k_end = after_k.find("</key>")?;
        let found_key = after_k[..k_end].trim();
        let rest = after_k[k_end + 6..].trim_start();
        if found_key == target_key {
            let after_s = rest.strip_prefix("<string>")?;
            let s_end = after_s.find("</string>")?;
            return Some(after_s[..s_end].trim());
        }
        cursor = rest;
    }
    None
}

fn parse_darwin_system_version_plist(raw: &[u8]) -> Option<DynamicDarwinOsIdentity> {
    let clean = match raw.iter().position(|&b| b == 0) {
        Some(end) => &raw[..end],
        None => raw,
    };
    let xml = core::str::from_utf8(clean)
        .ok()?
        .trim_start_matches('\u{feff}')
        .trim();
    let parsed_dict = rxnu_osserialize::decode_xml_subset(xml).ok();
    let lookup_field = |key: &str| -> Option<String> {
        if let Some(ref d) = parsed_dict {
            if let Some(v) = d.dict_get(key).and_then(|v| v.as_str()) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(String::from(t));
                }
            }
        }
        extract_plist_xml_key_string(xml, key)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };

    let product_ver =
        lookup_field("ProductVersion").or_else(|| lookup_field("ProductUserVisibleVersion"))?;
    if product_ver.starts_with("15.") {
        return None;
    }
    let build_ver = lookup_field("ProductBuildVersion")?;
    let osrelease = derive_darwin_osrelease_from_build(&build_ver)?;
    let ios_ver = lookup_field("iOSSupportVersion");

    Some(DynamicDarwinOsIdentity {
        osrelease_nul: alloc::format!("{}\0", osrelease).into_bytes(),
        osversion_nul: alloc::format!("{}\0", build_ver).into_bytes(),
        osproductversion_nul: alloc::format!("{}\0", product_ver).into_bytes(),
        kern_version_nul: alloc::format!(
            "Darwin Kernel Version {}: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0",
            osrelease
        )
        .into_bytes(),
        iossupportversion_nul: ios_ver.map(|v| alloc::format!("{}\0", v).into_bytes()),
    })
}

pub(super) fn resolve_mounted_apfs_os_identity(vfs: &crate::vfs::RamFs) -> Option<DynamicDarwinOsIdentity> {
    let apfs_root = vfs.mounted_apfs_root()?;
    let ns = apfs_root.volume_cache_ns;
    if let Some(cached) = APFS_ROOT_OS_IDENTITY_CACHE.lock().get(&ns).cloned() {
        return cached;
    }
    let parsed = vfs
        .read_file_bytes(SYSTEM_VERSION_PLIST_PATH)
        .ok()
        .and_then(|bytes| parse_darwin_system_version_plist(&bytes));
    let mut cache = APFS_ROOT_OS_IDENTITY_CACHE.lock();
    if cache.len() >= 64 && !cache.contains_key(&ns) {
        cache.clear();
    }
    cache.insert(ns, parsed.clone());
    parsed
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

pub(in crate::syscall) fn encode_darwin_stat64_info(
    info: VfsStatInfo,
    norm_path: &str,
    dev_id: i32,
    uid: u32,
    gid: u32,
    st_flags: u32,
) -> [u8; 144] {
    let is_dir_or_root_sys = (info.mode & 0o170000) == 0o040000 || info.mode == 0o100600;
    let (eff_uid, eff_gid) = if let Some(owner_uid) = darwin_var_folder_owner_uid(norm_path) {
        (owner_uid, owner_uid)
    } else if is_dir_or_root_sys {
        (0, 0)
    } else {
        (uid, gid)
    };
    let norm_mode = if matches!(norm_path, "/private/var/db/mds" | "/var/db/mds")
        && (info.mode & 0o170000) == 0o040000
    {
        0o040755
    } else {
        info.mode
    };
    let mut b = [0u8; 144];
    b[0..4].copy_from_slice(&dev_id.to_le_bytes());
    b[4..6].copy_from_slice(&norm_mode.to_le_bytes());
    let default_nlink: u16 = if (norm_mode & 0o170000) == 0o040000 { 2 } else { 1 };
    b[6..8].copy_from_slice(&default_nlink.to_le_bytes());
    b[8..16].copy_from_slice(&info.ino.to_le_bytes());
    b[16..20].copy_from_slice(&eff_uid.to_le_bytes());
    b[20..24].copy_from_slice(&eff_gid.to_le_bytes());
    let rdev = crate::macos_cli_top_ps::darwin_rdev_for_dev_path(norm_path, info.ino, norm_mode);
    if rdev != 0 {
        b[24..28].copy_from_slice(&rdev.to_le_bytes());
    }
    let sec: i64 = info.mtime_sec;
    let nsec: i64 = info.mtime_nsec.clamp(0, 999_999_999);
    b[32..40].copy_from_slice(&sec.to_le_bytes());
    b[40..48].copy_from_slice(&nsec.to_le_bytes());
    b[48..56].copy_from_slice(&sec.to_le_bytes());
    b[56..64].copy_from_slice(&nsec.to_le_bytes());
    b[64..72].copy_from_slice(&sec.to_le_bytes());
    b[72..80].copy_from_slice(&nsec.to_le_bytes());
    b[80..88].copy_from_slice(&sec.to_le_bytes());
    b[88..96].copy_from_slice(&nsec.to_le_bytes());
    b[96..104].copy_from_slice(&(info.size as i64).to_le_bytes());
    let blocks = ((info.size + 511) / 512) as i64;
    b[104..112].copy_from_slice(&blocks.to_le_bytes());
    b[112..116].copy_from_slice(&4096i32.to_le_bytes());
    b[116..120].copy_from_slice(&st_flags.to_le_bytes());
    b
}

pub(in crate::syscall) fn resolve_dirfd_path(
    proc: &BsdProcess,
    dirfd: i32,
    raw_path: &str,
) -> BsdResult<String> {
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

pub(in crate::syscall) fn map_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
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
        | "kern.willuserspacereboot"
        | "kern.darkboot"
        | "kern.system_version_compat"
        | "vm.memory_pressure"
        | "vm.shared_region_pivot" => Some(&[1, 104]),
        "kern.willshutdown" => Some(&[1, 299]),
        "kern.memorystatus_vm_pressure_level" => Some(&[1, 296]),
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
        "hw.cpufrequency" | "hw.cpufrequency_max" | "hw.cpufrequency_min" | "hw.busfrequency" => {
            Some(&[6, 112])
        }
        "hw.memsize" => Some(&[6, 24]),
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
        "hw.targettype" => Some(&[6, 111]),
        "hw.osenvironment" => Some(&[1, 107]),
        "hw.ephemeral_storage" => Some(&[1, 106]),
        "hw.use_kernelmanagerd" => Some(&[6, 113]),
        "hw.mempath" => Some(&[6, 114]),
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
        "kern.iokit_darkwake_summary" | "kern.iokit_pm_clamshell_darkwake_summary" => {
            Some(&[1, 259])
        }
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
        "kern.rxnu_sched_dump" => Some(&[1, 287]),
        "kern.rxnu_sched_exit_summary" => Some(&[1, 288]),
        "kern.imgsrcinfo" => Some(&[1, 289]),
        "sysctl.proc_cputype" => Some(&[1, 295]),
        "sysctl.proc_native" => Some(&[1, 296]),
        "kern.tty_nin" => Some(&[1, 297]),
        "kern.tty_nout" => Some(&[1, 298]),
        "sysctl.proc_translated" => Some(&[0, 100]),
        "vm.loadavg" => Some(&[2, 2]),
        "vm.swapusage" => Some(&[2, 5]),
        "security.mac.amfi.allow_any_signature" => Some(&[9, 1, 1, 8]),
        "security.mac.amfi.dyld_policy_allow_all" => Some(&[9, 1, 1, 9]),
        _ => crate::syscall::sysctl_phase25::map_wave13_sysctl_name_to_mib(name),
    }
}
