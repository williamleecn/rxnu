//! Darwin Device, Pseudo-TTY, Disk, Unified Logging (`/dev/oslog`), & `/dev/fsevents` `SYS_IOCTL` (`#54`) Handler.
//! Extracted from `net_kq.rs` so all syscall modules remain well below the 1,000-line Rule 2 ceiling.

use super::*;
use crate::tty_consts::{FIODTYPE, TIOCGSID, TIOCSTART, TIOCSTAT, TIOCSTOP};

pub(super) fn handle_sys_ioctl(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: u64,
    arg_uptr: u64,
) -> BsdResult<i64> {
    if let Some(disk_dev) = proc.fds.lock().get_disk_device(fd) {
        if (cmd & 0xFF00) == 0x6400 {
            return disk_dev.handle_ioctl(proc, cmd, arg_uptr);
        }
    }
    if proc.fds.lock().get_oslog_kind(fd).is_some()
        && matches!(
            cmd,
            crate::vfs::oslog_consts::LOGBUFFERMAP_DARWIN
                | crate::vfs::oslog_consts::LOGREGISTER_DARWIN
                | crate::vfs::oslog_consts::LOGFLUSHED_DARWIN
        )
    {
        return proc.vfs.oslog.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_vsock_dev_fd(fd) {
        return proc.vfs.vsock.ioctl_dev_vsock(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_vconsole_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.vconsole.ioctl_dev_hvc0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_vballoon_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.vballoon.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_endpoint_sec_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.endpoint_sec.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_eventlink_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.eventlink.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_vscsi_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.vscsi.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_vcrypto_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.vcrypto.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_watchdog_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase20.hw_watchdog.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_pvpanic_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase21.pvpanic.ioctl_dev_pvpanic0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_ivshmem_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase22.ivshmem.ioctl_dev_ivshmem0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_sdhci_mmc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase23.sdhci_mmc.ioctl_dev_mmcblk0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_edu_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase24.pci_edu.ioctl_dev_edu0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_ohci_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase25.pci_ohci.ioctl_dev_ohci0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_iosurface_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase26.iosurface_mig.ioctl_dev_iosurface(cmd, arg_uptr, proc);
    }
    if let Some(bpf_slot) = proc.fds.lock().bpf_dev_slot(fd) {
        if !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD) {
            return proc.vfs.phase26.bpf_filter.ioctl_dev_bpf(bpf_slot, cmd, arg_uptr, proc);
        }
    }
    if proc.fds.lock().is_pci_ehci_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase26.pci_ehci.ioctl_dev_ehci0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_corpse_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase27.mach_corpse_kcdata.ioctl_dev_corpse(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_dlil_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase27.dlil_bridge_vlan.ioctl_dev_dlil(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_vmxnet3_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase27.pci_vmxnet3.ioctl_dev_vmxnet0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_hypervisor_hv_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase27.hypervisor_hv.ioctl_dev_hv(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_nstat_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase28.nstat_mptcp.ioctl_dev_nstat(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_rtl8139_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase28.pci_rtl8139.ioctl_dev_rtl8139(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_driverkit_dext_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase28.driverkit_dext.ioctl_dev_dext(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_ipsec_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase29.bond_ipsec_esp.ioctl_dev_ipsec(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_smc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase29.iopm_smc.ioctl_dev_smc0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_tulip_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase29.pci_tulip.ioctl_dev_tulip0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_content_filter_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase29.content_filter_cfil.ioctl_dev_cfil(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_iohid_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase30.iohid_event_sys.ioctl_dev_iohid(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pfroute_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase30.pf_route_ndp.ioctl_dev_pfroute(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_kperf_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase30.kperf_x86_state.ioctl_dev_kperf(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_ehci2_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase30.pci_ehci2.ioctl_dev_ehci1(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_trustcache_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase30.trustcache_execpol.ioctl_dev_trustcache(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machboot_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase31.mach_audit_ool.ioctl_dev_machboot(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_dummynet_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase31.dummynet_fqcodel.ioctl_dev_dummynet(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_ioaccel_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase31.ioaccel_vblank.ioctl_dev_ioaccel0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_megasas_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase31.pci_megasas.ioctl_dev_megasas0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_tcc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase31.tcc_lwcr_v30.ioctl_dev_tcc(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machreply_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase32.mach_reply_sync.ioctl_dev_machreply(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pktap_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase32.pktap_mcast.ioctl_dev_pktap(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_vmcomp_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase32.vm_compressor_wkdm.ioctl_dev_vmcomp(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_lsi53c_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase32.pci_lsi53c895a.ioctl_dev_lsi0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_launchcons_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase32.launch_constraints_v31.ioctl_dev_launchcons(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machlabel_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase33.mach_service_label.ioctl_dev_machlabel(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_l4skev_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase33.l4s_kev_net.ioctl_dev_l4skev(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_vmreclaim_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase33.vm_deferred_reclaim.ioctl_dev_vmreclaim(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_rocker_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase33.pci_rocker.ioctl_dev_rocker0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_runningboard_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase33.runningboard_v32.ioctl_dev_runningboard(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machnotify_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase34.mach_port_notify.ioctl_dev_machnotify(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_clat46_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase34.net_clat46_nat64.ioctl_dev_clat46(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_ioreport_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase34.iokit_reporter.ioctl_dev_ioreport(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_pvscsi_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase34.pci_pvscsi.ioctl_dev_pvscsi0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_sbxext_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase34.sbx_ext_v33.ioctl_dev_sbxext(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machportset_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase35.mach_port_set.ioctl_dev_machportset(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_netagent_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase35.net_agent_eyeballs.ioctl_dev_netagent(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_vmledger_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase35.vm_footprint_jetsam.ioctl_dev_vmledger(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_cxl_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase35.pci_cxl_type3.ioctl_dev_cxl0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_krngguard_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase35.addrperm_cfi_v34.ioctl_dev_krngguard(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machwg_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase36.mach_workgroup_interval.ioctl_dev_machwg(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_quicpace_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase36.net_quic_gso_pacing.ioctl_dev_quicpace(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_darkwake_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase36.iokit_darkwake.ioctl_dev_darkwake(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_vmem_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase36.pci_virtio_mem.ioctl_dev_vmem0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_credguard_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase36.kauth_cred_pac_v35.ioctl_dev_credguard(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machvoucher_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase37.mach_voucher_recipe.ioctl_dev_machvoucher(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_mptcpsched_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase37.net_mptcp_blest.ioctl_dev_mptcpsched(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_clpc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase37.iokit_clpc_perf.ioctl_dev_clpc0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_vpmem_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase37.pci_virtio_pmem.ioctl_dev_vpmem0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_zoneguard_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase37.zalloc_type_guard_v36.ioctl_dev_zoneguard(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machsynclink_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase38.mach_sync_ipc_link.ioctl_dev_machsynclink(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_tcprack_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase38.net_tcp_rack_tlp.ioctl_dev_tcprack(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_iomempool_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase38.iokit_iomem_pool.ioctl_dev_iomempool(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_fxp_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase38.pci_i82559c.ioctl_dev_fxp0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_thstatepac_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase38.pac_thread_state_v37.ioctl_dev_thstatepac(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machknote_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase39.mach_kqueue_port_filt.ioctl_dev_machknote(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_bbrpace_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase39.net_tcp_bbr_v3.ioctl_dev_bbrpace(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_iocommandgate_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase39.iokit_workloop_gate.ioctl_dev_iocommandgate(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_mptsas_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase39.pci_mptsas.ioctl_dev_mptsas0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_vmmapseal_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase39.vm_map_seal_v38.ioctl_dev_vmmapseal(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machkmsgsig_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase40.mach_kmsg_sig_guard.ioctl_dev_machkmsgsig(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_tcpao_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase40.net_tcp_ao_paws.ioctl_dev_tcpao(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_iomemmap_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase40.iokit_connect_memmap.ioctl_dev_iomemmap(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_em82545_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase40.pci_e1000_82545em.ioctl_dev_em0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_ktrrseal_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase40.ktrr_lockdown_v39.ioctl_dev_ktrrseal(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_machqlim_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase41.mach_port_backpressure.ioctl_dev_machqlim(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_tcptfo_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase41.net_tcp_tfo_cookie.ioctl_dev_tcptfo(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_iodmasg_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase41.iokit_dma_sg_mapper.ioctl_dev_iodmasg(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pci_v9p_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase41.pci_virtio_9p.ioctl_dev_v9p0(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_txmguard_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return proc.vfs.phase41.txm_domain_guard_v40.ioctl_dev_txmguard(cmd, arg_uptr, proc);
    }
    if proc.fds.lock().is_pf_device_fd(fd) {
        return crate::vfs::pf_dev::handle_pf_device_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_display_control_fd(fd) && (cmd & 0xFF00) == 0x4400 {
        return proc
            .vfs
            .display_ctl
            .handle_ioctl(proc, &proc.vfs.default_hid, cmd, arg_uptr);
    }
    if proc.fds.lock().is_audio_dsp_fd(fd) && (cmd & 0xFF00) == 0x5000 {
        return proc.vfs.audio_dsp.handle_ioctl(proc, cmd, arg_uptr);
    }
    if proc.fds.lock().is_fsevents_control_fd(fd) {
        return proc.vfs.fsevents.handle_control_ioctl(proc, cmd, arg_uptr);
    }
    if let Some(watcher) = proc.fds.lock().get_fsevents_clone(fd) {
        if (cmd & 0xFF00) == 0x7300 {
            return proc
                .vfs
                .fsevents
                .handle_clone_ioctl(proc, &watcher, cmd, arg_uptr);
        }
    }

    match cmd {
        FIOCLEX => {
            proc.fds
                .lock()
                .set_cloexec_flags(fd, crate::vfs::FD_CLOEXEC)?;
            return Ok(0);
        }
        FIONCLEX => {
            proc.fds.lock().set_cloexec_flags(fd, 0)?;
            return Ok(0);
        }
        FIODTYPE => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let dtype = proc.fds.lock().fiodtype_code(fd)?;
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &dtype.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            return Ok(0);
        }
        crate::ipc_tty::TIOCPTYGRANT | crate::ipc_tty::TIOCPTYUNLK => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            return Ok(0);
        }
        crate::ipc_tty::TIOCPTYGNAME => {
            let name128 = proc.fds.lock().ioctl_pty_slave_name_128(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &name128)
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        FIONBIO => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let nb = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
            let mut fg = proc.fds.lock();
            let cur = fg.get_fd_flags(fd)?;
            let next = if nb { cur | 0x0004 } else { cur & !0x0004 };
            fg.set_fd_flags(fd, next)?;
            return Ok(0);
        }
        FIONREAD => {
            pump_hw_network_io();
            let rd = proc.fds.lock().fionread_bytes(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &(rd as i32).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        TIOCSCTTY => {
            let (pty_opt, dev_path) = {
                let fg = proc.fds.lock();
                (fg.get_tty_pty(fd)?, fg.get_fd_path(fd).ok())
            };
            if let Some(pty) = pty_opt {
                pty.set_controlling_session(
                    proc.sid.load(Ordering::Acquire),
                    proc.pgid.load(Ordering::Acquire),
                );
            }
            *proc.ctty_dev.lock() = dev_path;
            return Ok(0);
        }
        TIOCNOTTY => {
            let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
            if let Some(pty) = pty_opt {
                pty.clear_controlling_session(proc.sid.load(Ordering::Acquire));
            }
            *proc.ctty_dev.lock() = None;
            return Ok(0);
        }
        TIOCFLUSH => {
            let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
            let rw = if arg_uptr != 0 {
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(arg_uptr, 4)
                    .map_err(Errno::from_kern_return)?;
                i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])
            } else {
                0
            };
            if let Some(pty) = pty_opt {
                pty.flush_queues(rw);
            }
            return Ok(0);
        }
        TIOCDRAIN | TIOCSBRK | TIOCCBRK | TIOCSETD | TIOCPKT | TIOCSTART | TIOCSTOP | TIOCSTAT => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            return Ok(0);
        }
        TIOCGETD => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        TIOCOUTQ => {
            let _ = proc.fds.lock().get_tty_pty(fd)?;
            if arg_uptr != 0 {
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg_uptr, &0i32.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            return Ok(0);
        }
        _ => {
            if let Some(res) = super::net_ioctl::try_handle_socket_ioctl(proc, fd, cmd, arg_uptr) {
                return res;
            }
        }
    }

    let pty_opt = proc.fds.lock().get_tty_pty(fd)?;
    match cmd {
        TIOCGSID => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let sid = match pty_opt {
                Some(p) => p.controlling_session().or_else(|| {
                    (p.tty_index() >= 998).then(|| proc.sid.load(Ordering::Acquire))
                }),
                None => Some(proc.sid.load(Ordering::Acquire)),
            }
            .ok_or(Errno::Enotty)?;
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &(sid as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCGWINSZ => {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            let out = crate::macos_cli_top_ps::encode_safe_winsize_bytes(
                pty_opt.map(|pty| pty.winsize_bytes()),
            );
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSWINSZ => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 8)
                .map_err(Errno::from_kern_return)?;
            if let Some(pty) = pty_opt {
                if let Some(fg_pgid) = pty.set_winsize_bytes(&raw)? {
                    let _ = proc
                        .vfs
                        .signal_process_group(fg_pgid, crate::signal::SIGWINCH);
                }
            }
            Ok(0)
        }
        TIOCGETA => {
            let t = pty_opt.map(|p| p.get_termios()).unwrap_or_default();
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &t.encode())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSETA | TIOCSETAW | TIOCSETAF => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, DarwinTermios::SIZE)
                .map_err(Errno::from_kern_return)?;
            let decoded = DarwinTermios::decode(&raw)?;
            if let Some(pty) = pty_opt {
                pty.set_termios(decoded, cmd == TIOCSETAF);
            }
            Ok(0)
        }
        TIOCGPGRP => {
            let caller_pg = proc.pgid.load(Ordering::Acquire);
            let fg = match pty_opt {
                Some(p) => {
                    let cur = p.foreground_pgid();
                    if (cur <= 1 || !proc.vfs.is_pgid_alive(cur)) && caller_pg > 1 {
                        p.set_foreground_pgid(caller_pg);
                        caller_pg
                    } else {
                        cur
                    }
                }
                None => caller_pg,
            };
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &(fg as i32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        TIOCSPGRP => {
            let raw = proc
                .task
                .vm
                .lock()
                .read_user_bytes(arg_uptr, 4)
                .map_err(Errno::from_kern_return)?;
            let pgid = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if pgid <= 0 {
                return Err(Errno::Einval);
            }
            if let Some(pty) = pty_opt {
                pty.set_foreground_pgid(pgid as u32);
            }
            Ok(0)
        }
        _ => Err(Errno::Enotty),
    }
}
