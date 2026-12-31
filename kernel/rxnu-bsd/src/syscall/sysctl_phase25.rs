//! Phase XIX..XLIX (`CTL_KERN = 1` Telemetry Summaries, Live NVRAM `kern.bootargs`,
//! `machdep.cpu.*` & `security.mac.*` `sysctl` Resolver).

use crate::errno::BsdResult;
use crate::proc::BsdProcess;
use alloc::string::String;
use alloc::vec::Vec;

const MACHDEP_CPU_FEATURES: &[u8] = b"FPU VME DE PSE TSC MSR PAE MCE CX8 APIC SEP MTRR PGE MCA CMOV PAT PSE36 CLFSH MMX FXSR SSE SSE2 SS HTT SSE3 PCLMULQDQ SSSE3 CX16 SSE4.1 SSE4.2 MOVBE POPCNT AES XSAVE OSXSAVE AVX1.0 RDRAND\0";
const MACHDEP_CPU_LEAF7_FEATURES: &[u8] =
    b"SMEP ERMS FSGSBASE BMI1 AVX2 BMI2 INVPCID SMAP RDSEED\0";
const MACHDEP_CPU_EXTFEATURES: &[u8] = b"SYSCALL XD 1GBPAGE EM64T LAHF LZCNT RDTSCP TSCI\0";

/// Resolves live `kern.bootargs` (`[1, 102]`) from `IODTNVRAM` (`"boot-args"`), falling back to
/// `"dyld_flags=0x00000008"` and prepending `"-v -s "` when single-user mode is active without `"-s"`.
pub(super) fn resolve_live_kern_bootargs(single_user_mode: bool) -> Vec<u8> {
    let mut s = crate::nvram::get_kernel_nvram_string("boot-args")
        .unwrap_or_else(|| String::from("dyld_flags=0x00000008"));
    while s.ends_with('\0') {
        s.pop();
    }
    if single_user_mode && !s.split_whitespace().any(|tok| tok == "-s") {
        let mut prefixed = String::from("-v -s ");
        prefixed.push_str(&s);
        s = prefixed;
    }
    s.push('\0');
    s.into_bytes()
}

/// Maps `machdep.cpu.*`, `security.mac.*`, and top-level/subtree node names to canonical MIBs.
pub(super) fn map_wave13_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
    match name {
        "sysctl" => Some(&[0]),
        "kern" => Some(&[1]),
        "vm" => Some(&[2]),
        "vfs" => Some(&[3]),
        "net" => Some(&[4]),
        "debug" => Some(&[5]),
        "hw" => Some(&[6]),
        "machdep" => Some(&[7]),
        "user" => Some(&[8]),
        "security" => Some(&[9]),
        "machdep.cpu" => Some(&[7, 1]),
        "machdep.cpu.brand_string" => Some(&[7, 1, 0]),
        "machdep.cpu.vendor" => Some(&[7, 1, 1]),
        "machdep.cpu.family" => Some(&[7, 1, 2]),
        "machdep.cpu.model" => Some(&[7, 1, 3]),
        "machdep.cpu.extmodel" => Some(&[7, 1, 4]),
        "machdep.cpu.extfamily" => Some(&[7, 1, 5]),
        "machdep.cpu.stepping" => Some(&[7, 1, 6]),
        "machdep.cpu.core_count" => Some(&[7, 1, 7]),
        "machdep.cpu.thread_count" => Some(&[7, 1, 8]),
        "machdep.cpu.cores_per_package" => Some(&[7, 1, 9]),
        "machdep.cpu.logical_per_package" => Some(&[7, 1, 10]),
        "machdep.cpu.features" => Some(&[7, 1, 11]),
        "machdep.cpu.leaf7_features" => Some(&[7, 1, 12]),
        "machdep.cpu.extfeatures" => Some(&[7, 1, 13]),
        "machdep.cpu.feature_bits" => Some(&[7, 1, 14]),
        "machdep.cpu.leaf7_feature_bits" => Some(&[7, 1, 15]),
        "machdep.cpu.extfeature_bits" => Some(&[7, 1, 16]),
        "machdep.cpu.address_bits" => Some(&[7, 1, 17]),
        "machdep.cpu.address_bits.physical" => Some(&[7, 1, 17, 1]),
        "machdep.cpu.address_bits.virtual" => Some(&[7, 1, 17, 2]),
        "security.mac" => Some(&[9, 1]),
        "security.mac.amfi" => Some(&[9, 1, 1]),
        "security.mac.amfi.allow_only_platform_code" => Some(&[9, 1, 1, 1]),
        "security.mac.amfi.developer_mode_resolved" => Some(&[9, 1, 1, 2]),
        "security.mac.amfi.developer_mode_status" => Some(&[9, 1, 1, 3]),
        "security.mac.amfi.force_policy" => Some(&[9, 1, 1, 4]),
        "security.mac.amfi.qa_root_certs_allowed" => Some(&[9, 1, 1, 5]),
        "security.mac.amfi.unsigned_code_policy" => Some(&[9, 1, 1, 6]),
        "security.mac.amfi.verbose_cs" => Some(&[9, 1, 1, 7]),
        "security.mac.asp" => Some(&[9, 1, 2]),
        "security.mac.asp.active" => Some(&[9, 1, 2, 1]),
        "security.mac.asp.bastion_profile_hash" => Some(&[9, 1, 2, 2]),
        "security.mac.asp.recovery_boot_mode" => Some(&[9, 1, 2, 3]),
        "security.mac.asp.willshutdown" => Some(&[9, 1, 2, 4]),
        "security.mac.endpointsecurity" => Some(&[9, 1, 3]),
        "security.mac.endpointsecurity.log_level" => Some(&[9, 1, 3, 1]),
        "security.mac.sandbox" => Some(&[9, 1, 4]),
        "security.mac.sandbox.sandcastle.enabled" => Some(&[9, 1, 4, 1]),
        "security.mac.sandbox.sentinel" => Some(&[9, 1, 4, 2]),
        "security.mac.vnode_enforce" => Some(&[9, 1, 8]),
        "security.mac.proc_enforce" => Some(&[9, 1, 9]),
        "security.mac.device_enforce" => Some(&[9, 1, 10]),
        _ => None,
    }
}

/// Evaluates `CTL_MACHDEP` (`[7, 1, ...]`) and `security.mac.*` (`[9, 1, ...]`) leaf MIBs.
pub(super) fn try_evaluate_wave13_sysctl_mib(mib: &[i32]) -> Option<BsdResult<(Vec<u8>, bool)>> {
    let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as i32;
    let res = match mib {
        [7, 1, 0] => {
            let (brand, len) = rxnu_hal::arch::query_cpu_brand_string();
            let mut out = Vec::with_capacity(len + 1);
            out.extend_from_slice(&brand[..len]);
            out.push(0);
            (out, false)
        }
        [7, 1, 1] => (b"GenuineIntel\0".to_vec(), false),
        [7, 1, 2] => (6i32.to_le_bytes().to_vec(), true),
        [7, 1, 3] => (158i32.to_le_bytes().to_vec(), true),
        [7, 1, 4] => (9i32.to_le_bytes().to_vec(), true),
        [7, 1, 5] => (0i32.to_le_bytes().to_vec(), true),
        [7, 1, 6] => (13i32.to_le_bytes().to_vec(), true),
        [7, 1, 7] | [7, 1, 8] | [7, 1, 9] | [7, 1, 10] => (ncpus.to_le_bytes().to_vec(), true),
        [7, 1, 11] => (MACHDEP_CPU_FEATURES.to_vec(), false),
        [7, 1, 12] => (MACHDEP_CPU_LEAF7_FEATURES.to_vec(), false),
        [7, 1, 13] => (MACHDEP_CPU_EXTFEATURES.to_vec(), false),
        [7, 1, 14] => (0x7FFAFBBF_BFEBFBFFu64.to_le_bytes().to_vec(), true),
        [7, 1, 15] => (0x001007ABu64.to_le_bytes().to_vec(), true),
        [7, 1, 16] => (0x2C100800_00000021u64.to_le_bytes().to_vec(), true),
        [7, 1, 17, 1] | [7, 1, 17, 2] => (48i32.to_le_bytes().to_vec(), true),
        [9, 1, 1, 1] => (0i32.to_le_bytes().to_vec(), true),
        [9, 1, 1, 2] | [9, 1, 1, 3] => (1i32.to_le_bytes().to_vec(), true),
        [9, 1, 1, 4] => (0i32.to_le_bytes().to_vec(), true),
        [9, 1, 1, 5] => (1i32.to_le_bytes().to_vec(), true),
        [9, 1, 1, 6] | [9, 1, 1, 7] => (0i32.to_le_bytes().to_vec(), true),
        [9, 1, 2, 1] => (1i32.to_le_bytes().to_vec(), true),
        [9, 1, 2, 2] => (b"\0".to_vec(), false),
        [9, 1, 2, 3] => (b"normal\0".to_vec(), false),
        [9, 1, 2, 4] => (0i32.to_le_bytes().to_vec(), true),
        [9, 1, 3, 1] => (0i32.to_le_bytes().to_vec(), true),
        [9, 1, 4, 1] => (0i32.to_le_bytes().to_vec(), true),
        [9, 1, 4, 2] => (b"\0".to_vec(), false),
        [9, 1, 8] | [9, 1, 9] => (1i32.to_le_bytes().to_vec(), true),
        [9, 1, 10] => (0i32.to_le_bytes().to_vec(), true),
        _ => return None,
    };
    Some(Ok(res))
}

pub(super) fn try_resolve_phase_summary_oid(
    proc: &BsdProcess,
    leaf: i32,
) -> Option<BsdResult<(Vec<u8>, bool)>> {
    let mut s = match leaf {
        128 => crate::vfs::query_hw_hid_summary(&proc.vfs),
        129 => crate::vfs::query_hw_gpu_summary(),
        130 => crate::sandbox::sandbox_telemetry_summary(),
        131 => crate::dylib_cache::dylib_cache_telemetry_summary(),
        132 => crate::vfs::query_hw_rng_summary(),
        133 => proc.vfs.fsevents.format_summary(),
        134 => proc.vfs.audio_dsp.format_summary(),
        135 => proc.vfs.display_ctl.format_summary(),
        136 => proc.vfs.rlimit_ledger.format_summary(),
        137 => crate::vfs::query_hw_vblk_summary(),
        138 => proc.vfs.mach_exc.format_summary(),
        139 => proc.vfs.net_stack.pf.format_summary(),
        140 => proc.vfs.kdebug.format_summary(),
        141 => proc
            .vfs
            .sysv_shm
            .format_combined_summary(&proc.vfs.shared_region_telemetry),
        142 => crate::nvram::nvram_telemetry_summary(),
        143 => {
            let st = rxnu_hal::sync::snapshot_lock_stats();
            alloc::format!(
                "spin_fast={} spin_contended={} spin_loops={} spin_try_fails={} rw_rfast={} rw_rcont={} rw_wfast={} rw_wcont={} seq_reads={} seq_writes={} seq_retries={} sleep_cont={} active_lock_cpus={} selftest_ok={}",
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
            )
        }
        144 => crate::sched::ulock_turnstile::ulock_turnstile_telemetry_summary(),
        145 => crate::sched::qos_clutch::sched_qos_telemetry_summary(),
        146 => crate::psynch::psynch_telemetry_summary(),
        147 => proc
            .vfs
            .posix_sem
            .telemetry_summary(proc.vfs.active_posix_shm_count()),
        148 => proc.vfs.work_interval.telemetry_summary(),
        149 => proc.vfs.coalition_persona.telemetry_summary(),
        150 => crate::vfs::query_hw_vnet_summary(),
        151 => proc.vfs.bsm_audit.telemetry_summary(),
        152 => proc.vfs.necp.telemetry_summary(),
        153 => proc.vfs.skywalk.telemetry_summary(),
        154 => rxnu_mach::voucher::voucher_telemetry_summary(),
        155 => proc.vfs.vsock.telemetry_summary(),
        156 => proc.vfs.guarded_fd.telemetry_summary(),
        157 => proc.vfs.uuid_policy.telemetry_summary(),
        158 => proc.vfs.sfi_policy.telemetry_summary(),
        159 => proc.vfs.connectx.telemetry_summary(),
        160 => proc.vfs.vconsole.telemetry_summary(),
        161 => proc.vfs.os_reason.telemetry_summary(),
        162 => proc.vfs.fdinfo_ext.telemetry_summary(),
        163 => proc.vfs.syscall_reject.telemetry_summary(),
        164 => proc.vfs.net_tracker_qos.telemetry_summary(),
        165 => proc.vfs.vballoon.telemetry_summary(),
        166 => proc.vfs.endpoint_sec.telemetry_summary(),
        167 => proc.vfs.eventlink.telemetry_summary(),
        168 => proc.vfs.sock_batch.telemetry_summary(),
        169 => proc.vfs.stackshot.telemetry_summary(),
        170 => proc.vfs.vscsi.telemetry_summary(),
        171 => proc.vfs.csr_maplink.telemetry_summary(),
        172 => proc.vfs.mach_bridge_time.telemetry_summary(),
        173 => proc.vfs.mac_label.telemetry_summary(),
        174 => proc.vfs.sys_override.telemetry_summary(),
        175 => proc.vfs.vcrypto.telemetry_summary(),
        176 => proc.vfs.graft_pgo.telemetry_summary(),
        177 => proc.vfs.phase20.posix_aio.telemetry_summary(),
        178 => proc.vfs.phase20.sysv_msg_sendfile.telemetry_summary(),
        179 => proc.vfs.phase20.vfs_clone_usrctl.telemetry_summary(),
        180 => proc.vfs.phase20.hw_watchdog.telemetry_summary(),
        181 => proc.vfs.phase20.centennial.telemetry_summary(),
        182 => proc.vfs.phase21.sysv_sem.format_summary(),
        183 => proc.vfs.phase21.kauth_acl_ext.format_summary(),
        184 => proc.vfs.phase21.vm_pressure_inherit.format_summary(),
        185 => proc.vfs.phase21.pvpanic.format_summary(),
        186 => proc.vfs.phase21.pid_freeze_uexc.format_summary(),
        187 => proc.vfs.phase22.acct_coproc.format_summary(),
        188 => proc.vfs.phase22.vfs_snapshot.format_summary(),
        189 => proc.vfs.phase22.vm_madvise_mincore.format_summary(),
        190 => proc.vfs.phase22.ivshmem.format_summary(),
        191 => proc.vfs.phase22.fh_mac_mount.format_summary(),
        192 => proc.vfs.phase23.adjtime_sigsuspend.format_summary(),
        193 => proc.vfs.phase23.vfs_quota.format_summary(),
        194 => proc.vfs.phase23.iopolicysys.format_summary(),
        195 => proc.vfs.phase23.sdhci_mmc.format_summary(),
        196 => proc.vfs.phase23.mount_privexec.format_summary(),
        197 => proc.vfs.phase24.fileport_mknod.format_summary(),
        198 => proc.vfs.phase24.thread_cred_ugid.format_summary(),
        199 => proc.vfs.phase24.pthread_cwd_cancel.format_summary(),
        200 => proc.vfs.phase24.pci_edu.format_summary(),
        201 => proc.vfs.phase24.mac_exec_v23.format_summary(),
        202 => proc.vfs.phase25.mach_vm_purgable.format_summary(),
        203 => proc.vfs.phase25.mach_policy_pset.format_summary(),
        204 => proc.vfs.phase25.kctl_utun.format_summary(),
        205 => proc.vfs.phase25.pci_ohci.format_summary(),
        206 => proc.vfs.phase25.darwin24_parity.format_summary(),
        207 => proc.vfs.phase26.iosurface_mig.format_summary(),
        208 => proc.vfs.phase26.bpf_filter.format_summary(),
        209 => proc.vfs.phase26.thread_rt_workgroup.format_summary(),
        210 => proc.vfs.phase26.pci_ehci.format_summary(),
        211 => proc.vfs.phase26.kqueue_gcd_v25.format_summary(),
        212 => proc.vfs.phase27.mach_corpse_kcdata.format_summary(),
        213 => proc.vfs.phase27.dlil_bridge_vlan.format_summary(),
        214 => proc.vfs.phase27.atm_bank_voucher.format_summary(),
        215 => proc.vfs.phase27.pci_vmxnet3.format_summary(),
        216 => proc.vfs.phase27.hypervisor_hv.format_summary(),
        217 => proc.vfs.phase28.mk_timer_sem.format_summary(),
        218 => proc.vfs.phase28.nstat_mptcp.format_summary(),
        219 => proc.vfs.phase28.dyld_named_entry.format_summary(),
        220 => proc.vfs.phase28.pci_rtl8139.format_summary(),
        221 => proc.vfs.phase28.driverkit_dext.format_summary(),
        222 => proc.vfs.phase29.mach_clock_rpc.format_summary(),
        223 => proc.vfs.phase29.bond_ipsec_esp.format_summary(),
        224 => proc.vfs.phase29.iopm_smc.format_summary(),
        225 => proc.vfs.phase29.pci_tulip.format_summary(),
        226 => proc.vfs.phase29.content_filter_cfil.format_summary(),
        227 => proc.vfs.phase30.iohid_event_sys.format_summary(),
        228 => proc.vfs.phase30.pf_route_ndp.format_summary(),
        229 => proc.vfs.phase30.kperf_x86_state.format_summary(),
        230 => proc.vfs.phase30.pci_ehci2.format_summary(),
        231 => proc.vfs.phase30.trustcache_execpol.format_summary(),
        232 => proc.vfs.phase31.mach_audit_ool.format_summary(),
        233 => proc.vfs.phase31.dummynet_fqcodel.format_summary(),
        234 => proc.vfs.phase31.ioaccel_vblank.format_summary(),
        235 => proc.vfs.phase31.pci_megasas.format_summary(),
        236 => proc.vfs.phase31.tcc_lwcr_v30.format_summary(),
        237 => proc.vfs.phase32.mach_reply_sync.format_summary(),
        238 => proc.vfs.phase32.pktap_mcast.format_summary(),
        239 => proc.vfs.phase32.vm_compressor_wkdm.format_summary(),
        240 => proc.vfs.phase32.pci_lsi53c895a.format_summary(),
        241 => proc.vfs.phase32.launch_constraints_v31.format_summary(),
        242 => proc.vfs.phase33.mach_service_label.format_summary(),
        243 => proc.vfs.phase33.l4s_kev_net.format_summary(),
        244 => proc.vfs.phase33.vm_deferred_reclaim.format_summary(),
        245 => proc.vfs.phase33.pci_rocker.format_summary(),
        246 => proc.vfs.phase33.runningboard_v32.format_summary(),
        247 => proc.vfs.phase34.mach_port_notify.format_summary(),
        248 => proc.vfs.phase34.net_clat46_nat64.format_summary(),
        249 => proc.vfs.phase34.iokit_reporter.format_summary(),
        250 => proc.vfs.phase34.pci_pvscsi.format_summary(),
        251 => proc.vfs.phase34.sbx_ext_v33.format_summary(),
        252 => proc.vfs.phase35.mach_port_set.format_summary(),
        253 => proc.vfs.phase35.net_agent_eyeballs.format_summary(),
        254 => proc.vfs.phase35.vm_footprint_jetsam.format_summary(),
        255 => proc.vfs.phase35.pci_cxl_type3.format_summary(),
        256 => proc.vfs.phase35.addrperm_cfi_v34.format_summary(),
        257 => proc.vfs.phase36.mach_workgroup_interval.format_summary(),
        258 => proc.vfs.phase36.net_quic_gso_pacing.format_summary(),
        259 => proc.vfs.phase36.iokit_darkwake.format_summary(),
        260 => proc.vfs.phase36.pci_virtio_mem.format_summary(),
        261 => proc.vfs.phase36.kauth_cred_pac_v35.format_summary(),
        262 => proc.vfs.phase37.mach_voucher_recipe.format_summary(),
        263 => proc.vfs.phase37.net_mptcp_blest.format_summary(),
        264 => proc.vfs.phase37.iokit_clpc_perf.format_summary(),
        265 => proc.vfs.phase37.pci_virtio_pmem.format_summary(),
        266 => proc.vfs.phase37.zalloc_type_guard_v36.format_summary(),
        267 => proc.vfs.phase38.mach_sync_ipc_link.format_summary(),
        268 => proc.vfs.phase38.net_tcp_rack_tlp.format_summary(),
        269 => proc.vfs.phase38.iokit_iomem_pool.format_summary(),
        270 => proc.vfs.phase38.pci_i82559c.format_summary(),
        271 => proc.vfs.phase38.pac_thread_state_v37.format_summary(),
        272 => proc.vfs.phase39.mach_kqueue_port_filt.format_summary(),
        273 => proc.vfs.phase39.net_tcp_bbr_v3.format_summary(),
        274 => proc.vfs.phase39.iokit_workloop_gate.format_summary(),
        275 => proc.vfs.phase39.pci_mptsas.format_summary(),
        276 => proc.vfs.phase39.vm_map_seal_v38.format_summary(),
        277 => proc.vfs.phase40.mach_kmsg_sig_guard.format_summary(),
        278 => proc.vfs.phase40.net_tcp_ao_paws.format_summary(),
        279 => proc.vfs.phase40.iokit_connect_memmap.format_summary(),
        280 => proc.vfs.phase40.pci_e1000_82545em.format_summary(),
        281 => proc.vfs.phase40.ktrr_lockdown_v39.format_summary(),
        282 => proc.vfs.phase41.mach_port_backpressure.format_summary(),
        283 => proc.vfs.phase41.net_tcp_tfo_cookie.format_summary(),
        284 => proc.vfs.phase41.iokit_dma_sg_mapper.format_summary(),
        285 => proc.vfs.phase41.pci_virtio_9p.format_summary(),
        286 => proc.vfs.phase41.txm_domain_guard_v40.format_summary(),
        287 => crate::sched::ap_preempt::format_rxnu_sched_dump(),
        288 => crate::sched::ap_preempt::format_rxnu_sched_exit_summary_for_proc(Some(proc)),
        _ => return None,
    };
    s.push('\0');
    Some(Ok((s.into_bytes(), false)))
}
