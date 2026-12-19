//! Stage M37 (`v6.2.0`) .. Phase XLIX (`v48.0.0`) —
//! Darwin `CTL_SYSCTL` (`[0, 1..4]`) Tree Introspection (`sysctl -a`, `sysctl.name`, `sysctl.next`,
//! `sysctl.name2oid`, `sysctl.oidfmt`) (`xnu/bsd/kern/kern_newsysctl.c`, `xnu/bsd/sys/sysctl.h`).

use super::*;

pub const CTLTYPE_NODE: u32 = 1;
pub const CTLTYPE_INT: u32 = 2;
pub const CTLTYPE_STRING: u32 = 3;
pub const CTLTYPE_QUAD: u32 = 4;
pub const CTLTYPE_OPAQUE: u32 = 5;
pub const CTLTYPE_STRUCT: u32 = 5;
pub const CTLFLAG_RD: u32 = 0x8000_0000;
pub const CTLFLAG_WR: u32 = 0x4000_0000;

pub struct SysctlOidMeta {
    pub mib: &'static [i32],
    pub name: &'static str,
    pub kind: u32,
    pub fmt: &'static str,
}

/// Lexicographically sorted by `mib` so `sysctl.next` (`[0, 2, ...]`) walks all leaf nodes in order!
pub static SORTED_SYSCTL_LEAF_OIDS: &[SysctlOidMeta] = &[
    SysctlOidMeta { mib: &[0, 100], name: "sysctl.proc_translated", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 1], name: "kern.ostype", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 2], name: "kern.osrelease", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 3], name: "kern.osrevision", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 4], name: "kern.version", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 5], name: "kern.maxvnodes", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 6], name: "kern.maxproc", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 7], name: "kern.maxfiles", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 8], name: "kern.argmax", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 9], name: "kern.securelevel", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 10], name: "kern.hostname", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 11], name: "kern.hostid", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 18], name: "kern.ngroups", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 20], name: "kern.saved_ids", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 21], name: "kern.boottime", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,timeval" },
    SysctlOidMeta { mib: &[1, 29], name: "kern.maxfilesperproc", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 30], name: "kern.maxprocperuid", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 59], name: "kern.usrstack64", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 65], name: "kern.osversion", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 71], name: "kern.safeboot", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 101], name: "kern.osproductversion", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 102], name: "kern.bootargs", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 103], name: "kern.uuid", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 105], name: "kern.singleuser", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 106], name: "kern.hv_vmm_present", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 108], name: "kern.osvariant_status", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 112], name: "kern.osreleasetype", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 114], name: "kern.dyld_flags", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 115], name: "kern.osbuildconfig", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 116], name: "kern.msgbuf", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[1, 117], name: "kern.oslog_msgbuf_dropped_charcount", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "IU" },
    SysctlOidMeta { mib: &[1, 118], name: "kern.bootsessionuuid", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 119], name: "kern.monotonicclock_usecs", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 120], name: "kern.monotonicclock", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 123], name: "kern.oslog_ring", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 124], name: "kern.smp_per_cpu_dispatches", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 125], name: "kern.smp_per_cpu_syscalls", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 126], name: "kern.smp_per_cpu_ticks", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 127], name: "kern.apfs_data_xid", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[1, 128], name: "kern.hid_input_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 129], name: "kern.virtio_gpu_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 130], name: "kern.sandbox_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 131], name: "kern.dylib_cache_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 132], name: "kern.virtio_rng_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 133], name: "kern.fsevents_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 134], name: "kern.hda_audio_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 135], name: "kern.display_edid_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 136], name: "kern.rlimit_ledger_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 137], name: "kern.virtio_blk_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 138], name: "kern.mach_exc_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 139], name: "kern.pf_firewall_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 140], name: "kern.kdebug_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 141], name: "kern.shared_region_shm_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 142], name: "kern.nvram_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 143], name: "kern.lock_stat_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 144], name: "kern.ulock_turnstile_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 145], name: "kern.sched_qos_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 146], name: "kern.psynch_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 147], name: "kern.posix_sem_shm_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 148], name: "kern.work_interval_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 149], name: "kern.coalition_persona_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 150], name: "kern.virtio_net_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 151], name: "kern.bsm_audit_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 152], name: "kern.necp_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 153], name: "kern.skywalk_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 154], name: "kern.mach_voucher_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 155], name: "kern.virtio_vsock_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 156], name: "kern.guarded_fd_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 157], name: "kern.proc_uuid_policy_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 158], name: "kern.sfi_policy_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 159], name: "kern.connectx_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 160], name: "kern.virtio_console_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 161], name: "kern.os_reason_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 162], name: "kern.proc_fdinfo_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 163], name: "kern.syscall_reject_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 164], name: "kern.net_tracker_qos_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 165], name: "kern.virtio_balloon_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 166], name: "kern.endpoint_sec_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 167], name: "kern.mach_eventlink_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 168], name: "kern.sock_batch_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 169], name: "kern.stackshot_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 170], name: "kern.virtio_scsi_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 171], name: "kern.csr_maplink_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 172], name: "kern.mach_bridge_time_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 173], name: "kern.mac_label_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 174], name: "kern.sys_override_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 175], name: "kern.virtio_crypto_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 176], name: "kern.graft_pgo_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 177], name: "kern.posix_aio_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 178], name: "kern.sysv_msg_sendfile_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 179], name: "kern.vfs_clone_usrctl_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 180], name: "kern.hw_watchdog_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 181], name: "kern.rxnu_centennial_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 182], name: "kern.sysv_sem_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 183], name: "kern.kauth_acl_ext_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 184], name: "kern.vm_pressure_inherit_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 185], name: "kern.pvpanic_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 186], name: "kern.pid_freeze_uexc_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 187], name: "kern.acct_coproc_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 188], name: "kern.vfs_snapshot_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 189], name: "kern.vm_madvise_mincore_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 190], name: "kern.ivshmem_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 191], name: "kern.fh_mac_mount_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 192], name: "kern.adjtime_sigsuspend_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 193], name: "kern.vfs_quota_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 194], name: "kern.iopolicysys_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 195], name: "kern.sdhci_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 196], name: "kern.mount_privexec_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 197], name: "kern.fileport_mknod_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 198], name: "kern.thread_cred_ugid_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 199], name: "kern.pthread_cwd_cancel_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 200], name: "kern.pci_edu_dma_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 201], name: "kern.mac_exec_v23_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 202], name: "kern.mach_vm_mig_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 203], name: "kern.mach_policy_pset_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 204], name: "kern.kctl_utun_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 205], name: "kern.pci_ohci_usb_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 206], name: "kern.darwin24_parity_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 207], name: "kern.iosurface_mig_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 208], name: "kern.bpf_capture_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 209], name: "kern.thread_rt_workgroup_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 210], name: "kern.pci_ehci_usb2_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 211], name: "kern.kqueue_gcd_v25_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 212], name: "kern.mach_corpse_kcdata_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 213], name: "kern.dlil_bridge_vlan_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 214], name: "kern.atm_bank_voucher_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 215], name: "kern.pci_vmxnet3_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 216], name: "kern.hypervisor_hv_v26_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 217], name: "kern.mk_timer_sem_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 218], name: "kern.nstat_mptcp_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 219], name: "kern.dyld_named_entry_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 220], name: "kern.pci_rtl8139_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 221], name: "kern.driverkit_dext_v27_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 222], name: "kern.mach_clock_rpc_summary", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 223], name: "kern.bond_ipsec_esp_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 224], name: "kern.iopm_smc_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 225], name: "kern.pci_tulip_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 226], name: "kern.content_filter_v28_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 227], name: "kern.iohid_event_sys_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 228], name: "kern.pf_route_ndp_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 229], name: "kern.kperf_x86_state_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 230], name: "kern.pci_ehci2_usb2_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 231], name: "kern.trustcache_v29_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 232], name: "kern.mach_audit_ool_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 233], name: "kern.dummynet_fqcodel_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 234], name: "kern.ioaccel_vblank_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 235], name: "kern.pci_megasas_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 236], name: "kern.tcc_lwcr_v30_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 237], name: "kern.mach_reply_sync_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 238], name: "kern.pktap_mcast_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 239], name: "kern.vm_compressor_wkdm_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 240], name: "kern.pci_lsi53c895a_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 241], name: "kern.launch_constraints_v31_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 242], name: "kern.mach_service_label_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 243], name: "kern.l4s_kev_net_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 244], name: "kern.vm_deferred_reclaim_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 245], name: "kern.pci_rocker_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 246], name: "kern.runningboard_v32_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 247], name: "kern.mach_port_notify_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 248], name: "kern.net_clat46_nat64_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 249], name: "kern.iokit_reporter_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 250], name: "kern.pci_pvscsi_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 251], name: "kern.sbx_ext_v33_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 252], name: "kern.mach_port_set_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 253], name: "kern.net_agent_eyeballs_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 254], name: "kern.vm_footprint_jetsam_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 255], name: "kern.pci_cxl_type3_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 256], name: "kern.addrperm_cfi_v34_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 257], name: "kern.mach_workgroup_interval_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 258], name: "kern.net_quic_gso_pacing_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 259], name: "kern.iokit_darkwake_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 260], name: "kern.pci_virtio_mem_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 261], name: "kern.kauth_cred_pac_v35_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 262], name: "kern.mach_voucher_recipe_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 263], name: "kern.net_mptcp_blest_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 264], name: "kern.iokit_clpc_perf_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 265], name: "kern.pci_virtio_pmem_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 266], name: "kern.zalloc_type_guard_v36_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 267], name: "kern.mach_sync_ipc_link_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 268], name: "kern.net_tcp_rack_tlp_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 269], name: "kern.iokit_iomem_pool_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 270], name: "kern.pci_i82559c_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 271], name: "kern.pac_thread_state_v37_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 272], name: "kern.mach_kqueue_port_filt_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 273], name: "kern.net_tcp_bbr_v3_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 274], name: "kern.iokit_workloop_gate_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 275], name: "kern.pci_mptsas_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 276], name: "kern.vm_map_seal_v38_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 277], name: "kern.mach_kmsg_sig_guard_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 278], name: "kern.net_tcp_ao_paws_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 279], name: "kern.iokit_connect_memmap_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 280], name: "kern.pci_e1000_82545em_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 281], name: "kern.ktrr_lockdown_v39_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 282], name: "kern.mach_port_backpressure_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 283], name: "kern.net_tcp_tfo_cookie_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 284], name: "kern.iokit_dma_sg_mapper_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 285], name: "kern.pci_virtio_9p_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 286], name: "kern.txm_domain_guard_v40_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 287], name: "kern.rxnu_sched_dump", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 288], name: "kern.rxnu_sched_exit_summary", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[1, 289], name: "kern.imgsrcinfo", kind: CTLFLAG_RD | CTLTYPE_OPAQUE, fmt: "S,imgsrcinfo" },
    SysctlOidMeta { mib: &[2, 2], name: "vm.loadavg", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,loadavg" },
    SysctlOidMeta { mib: &[2, 5], name: "vm.swapusage", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,xsw_usage" },
    SysctlOidMeta { mib: &[4, 2, 0, 1], name: "net.inet.ip.forwarding", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[4, 2, 0, 301], name: "net.inet.raw.pcblist_n", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,xinpcb_n" },
    SysctlOidMeta { mib: &[4, 2, 6, 301], name: "net.inet.tcp.pcblist_n", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,xinpcb_n" },
    SysctlOidMeta { mib: &[4, 2, 17, 301], name: "net.inet.udp.pcblist_n", kind: CTLFLAG_RD | CTLTYPE_STRUCT, fmt: "S,xinpcb_n" },
    SysctlOidMeta { mib: &[4, 30, 0, 1], name: "net.inet6.ip6.forwarding", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 1], name: "hw.machine", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[6, 2], name: "hw.model", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[6, 3], name: "hw.ncpu", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 4], name: "hw.byteorder", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 5], name: "hw.physmem", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[6, 6], name: "hw.usermem", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[6, 7], name: "hw.pagesize", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "Q" },
    SysctlOidMeta { mib: &[6, 24], name: "hw.memsize", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[6, 25], name: "hw.activecpu", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 101], name: "hw.cputype", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 102], name: "hw.cpusubtype", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 103], name: "hw.cpu64bit_capable", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 104], name: "hw.cpufamily", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 105], name: "hw.cachelinesize", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "Q" },
    SysctlOidMeta { mib: &[6, 106], name: "hw.l1icachesize", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "Q" },
    SysctlOidMeta { mib: &[6, 107], name: "hw.l2cachesize", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "Q" },
    SysctlOidMeta { mib: &[6, 108], name: "hw.packages", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[6, 111], name: "hw.targettype", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[6, 112], name: "hw.tbfrequency", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[7, 1, 0], name: "machdep.cpu.brand_string", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[7, 1, 1], name: "machdep.cpu.vendor", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[7, 1, 2], name: "machdep.cpu.family", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 3], name: "machdep.cpu.model", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 4], name: "machdep.cpu.extmodel", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 5], name: "machdep.cpu.extfamily", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 6], name: "machdep.cpu.stepping", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 7], name: "machdep.cpu.core_count", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 8], name: "machdep.cpu.thread_count", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 9], name: "machdep.cpu.cores_per_package", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 10], name: "machdep.cpu.logical_per_package", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 11], name: "machdep.cpu.features", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[7, 1, 12], name: "machdep.cpu.leaf7_features", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[7, 1, 13], name: "machdep.cpu.extfeatures", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[7, 1, 14], name: "machdep.cpu.feature_bits", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[7, 1, 15], name: "machdep.cpu.leaf7_feature_bits", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[7, 1, 16], name: "machdep.cpu.extfeature_bits", kind: CTLFLAG_RD | CTLTYPE_QUAD, fmt: "QU" },
    SysctlOidMeta { mib: &[7, 1, 17, 1], name: "machdep.cpu.address_bits.physical", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[7, 1, 17, 2], name: "machdep.cpu.address_bits.virtual", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 1], name: "security.mac.amfi.allow_only_platform_code", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 2], name: "security.mac.amfi.developer_mode_resolved", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 3], name: "security.mac.amfi.developer_mode_status", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 4], name: "security.mac.amfi.force_policy", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 5], name: "security.mac.amfi.qa_root_certs_allowed", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 6], name: "security.mac.amfi.unsigned_code_policy", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 7], name: "security.mac.amfi.verbose_cs", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 8], name: "security.mac.amfi.allow_any_signature", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 1, 9], name: "security.mac.amfi.dyld_policy_allow_all", kind: CTLFLAG_RD | CTLFLAG_WR | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 2, 1], name: "security.mac.asp.active", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 2, 2], name: "security.mac.asp.bastion_profile_hash", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[9, 1, 2, 3], name: "security.mac.asp.recovery_boot_mode", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[9, 1, 2, 4], name: "security.mac.asp.willshutdown", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 3, 1], name: "security.mac.endpointsecurity.log_level", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 4, 1], name: "security.mac.sandbox.sandcastle.enabled", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 4, 2], name: "security.mac.sandbox.sentinel", kind: CTLFLAG_RD | CTLTYPE_STRING, fmt: "A" },
    SysctlOidMeta { mib: &[9, 1, 8], name: "security.mac.vnode_enforce", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 9], name: "security.mac.proc_enforce", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
    SysctlOidMeta { mib: &[9, 1, 10], name: "security.mac.device_enforce", kind: CTLFLAG_RD | CTLTYPE_INT, fmt: "I" },
];

const fn mib_strictly_less(a: &[i32], b: &[i32]) -> bool {
    let min_len = if a.len() < b.len() { a.len() } else { b.len() };
    let mut i = 0;
    while i < min_len {
        if a[i] < b[i] {
            return true;
        }
        if a[i] > b[i] {
            return false;
        }
        i += 1;
    }
    a.len() < b.len()
}

const _: () = {
    let mut idx = 1;
    while idx < SORTED_SYSCTL_LEAF_OIDS.len() {
        assert!(
            mib_strictly_less(
                SORTED_SYSCTL_LEAF_OIDS[idx - 1].mib,
                SORTED_SYSCTL_LEAF_OIDS[idx].mib
            ),
            "SORTED_SYSCTL_LEAF_OIDS must remain strictly sorted by mib"
        );
        idx += 1;
    }
};

fn lookup_top_node_name(top: i32) -> Option<&'static str> {
    match top {
        0 => Some("sysctl"),
        1 => Some("kern"),
        2 => Some("vm"),
        3 => Some("vfs"),
        4 => Some("net"),
        5 => Some("debug"),
        6 => Some("hw"),
        7 => Some("machdep"),
        8 => Some("user"),
        9 => Some("security"),
        _ => None,
    }
}

fn is_interior_node_prefix(target: &[i32]) -> bool {
    if target.is_empty() {
        return false;
    }
    if target.len() == 1 && lookup_top_node_name(target[0]).is_some() {
        return true;
    }
    SORTED_SYSCTL_LEAF_OIDS
        .iter()
        .any(|e| e.mib.len() > target.len() && e.mib.starts_with(target))
}

/// Handles `CTL_SYSCTL` (`mib[0] == 0`) meta-queries (`[0, 1]` `name`, `[0, 2]` `next`, `[0, 4]` `oidfmt`, `[0, 5]` `oiddescr`).
pub(super) fn try_handle_ctl_sysctl_meta(
    proc: &BsdProcess,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
) -> Option<BsdResult<i64>> {
    if mib.len() < 2 || mib[0] != 0 {
        return None;
    }
    let sub = mib[1];
    let target = &mib[2..];
    match sub {
        1 => {
            if target.is_empty() {
                return Some(Err(Errno::Enoent));
            }
            if let Some(ent) = SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let mut b = ent.name.as_bytes().to_vec();
                b.push(0);
                return Some(super::sysctl::write_sysctl_output(proc, oldp, oldlenp, &b, false));
            }
            if target.len() == 1 {
                if let Some(top_name) = lookup_top_node_name(target[0]) {
                    let mut b = top_name.as_bytes().to_vec();
                    b.push(0);
                    return Some(super::sysctl::write_sysctl_output(
                        proc, oldp, oldlenp, &b, false,
                    ));
                }
            }
            Some(Err(Errno::Enoent))
        }
        2 => {
            let next_opt = if target.is_empty() {
                SORTED_SYSCTL_LEAF_OIDS.first()
            } else if target.len() == 1 {
                SORTED_SYSCTL_LEAF_OIDS
                    .iter()
                    .find(|e| e.mib[0] >= target[0])
            } else {
                SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib > target)
            };
            let Some(next_ent) = next_opt else {
                return Some(Err(Errno::Enoent));
            };
            let mut oid_bytes = Vec::with_capacity(next_ent.mib.len() * 4);
            for &v in next_ent.mib {
                oid_bytes.extend_from_slice(&v.to_le_bytes());
            }
            Some(super::sysctl::write_sysctl_output(
                proc,
                oldp,
                oldlenp,
                &oid_bytes,
                false,
            ))
        }
        4 => {
            if let Some(ent) = SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let mut out = Vec::with_capacity(4 + ent.fmt.len() + 1);
                out.extend_from_slice(&ent.kind.to_le_bytes());
                out.extend_from_slice(ent.fmt.as_bytes());
                out.push(0);
                return Some(super::sysctl::write_sysctl_output(
                    proc, oldp, oldlenp, &out, false,
                ));
            }
            if is_interior_node_prefix(target) {
                let mut out = Vec::with_capacity(6);
                out.extend_from_slice(&(CTLFLAG_RD | CTLTYPE_NODE).to_le_bytes());
                out.extend_from_slice(b"N\0");
                return Some(super::sysctl::write_sysctl_output(
                    proc, oldp, oldlenp, &out, false,
                ));
            }
            Some(Err(Errno::Enoent))
        }
        5 => Some(super::sysctl::write_sysctl_output(
            proc, oldp, oldlenp, b"\0", false,
        )),
        _ => None,
    }
}
