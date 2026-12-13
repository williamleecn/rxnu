//! Phase XIX..XXIX (`CTL_KERN = 1`, leaf OIDs `175..=226`) Telemetry Summary `sysctl` Resolver.

use crate::errno::BsdResult;
use crate::proc::BsdProcess;
use alloc::vec::Vec;

pub(super) fn try_resolve_phase_summary_oid(
    proc: &BsdProcess,
    leaf: i32,
) -> Option<BsdResult<(Vec<u8>, bool)>> {
    let mut s = match leaf {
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
        _ => return None,
    };
    s.push('\0');
    Some(Ok((s.into_bytes(), false)))
}
