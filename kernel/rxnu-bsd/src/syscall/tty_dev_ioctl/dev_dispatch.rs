#![forbid(unsafe_code)]

//! Special Character, Disk, Unified Logging, PCI, & Phase 20..41 Device `SYS_IOCTL` Dispatch.

#[path = "dev_dispatch_p64.rs"]
mod dev_dispatch_p64;

use super::super::*;

pub(super) fn try_handle_special_device_ioctl(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: u64,
    arg_uptr: u64,
) -> Option<BsdResult<i64>> {
    let disk_dev_opt = proc.fds.lock().get_disk_device(fd);
    if let Some(disk_dev) = disk_dev_opt {
        if (cmd & 0xFF00) == 0x6400 {
            return Some(disk_dev.handle_ioctl(proc, cmd, arg_uptr));
        }
    }
    let is_oslog = proc.fds.lock().get_oslog_kind(fd).is_some();
    if is_oslog
        && matches!(
            cmd,
            crate::vfs::oslog_consts::LOGBUFFERMAP_DARWIN
                | crate::vfs::oslog_consts::LOGREGISTER_DARWIN
                | crate::vfs::oslog_consts::LOGFLUSHED_DARWIN
        )
    {
        return Some(proc.vfs.oslog.handle_ioctl(proc, cmd, arg_uptr));
    }
    let is_vsock = proc.fds.lock().is_vsock_dev_fd(fd);
    if is_vsock {
        return Some(proc.vfs.vsock.ioctl_dev_vsock(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_vconsole_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.vconsole.ioctl_dev_hvc0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_vballoon_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.vballoon.handle_ioctl(proc, cmd, arg_uptr));
    }
    if proc.fds.lock().is_endpoint_sec_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.endpoint_sec.handle_ioctl(proc, cmd, arg_uptr));
    }
    if proc.fds.lock().is_eventlink_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.eventlink.handle_ioctl(proc, cmd, arg_uptr));
    }
    if proc.fds.lock().is_vscsi_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.vscsi.handle_ioctl(proc, cmd, arg_uptr));
    }
    if proc.fds.lock().is_vcrypto_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.vcrypto.handle_ioctl(proc, cmd, arg_uptr));
    }
    if proc.fds.lock().is_watchdog_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase20.hw_watchdog.handle_ioctl(proc, cmd, arg_uptr));
    }
    if proc.fds.lock().is_pvpanic_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase21.pvpanic.ioctl_dev_pvpanic0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_ivshmem_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase22.ivshmem.ioctl_dev_ivshmem0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_sdhci_mmc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase23.sdhci_mmc.ioctl_dev_mmcblk0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_edu_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase24.pci_edu.ioctl_dev_edu0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_ohci_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase25.pci_ohci.ioctl_dev_ohci0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_iosurface_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase26.iosurface_mig.ioctl_dev_iosurface(cmd, arg_uptr, proc));
    }
    if let Some(bpf_slot) = proc.fds.lock().bpf_dev_slot(fd) {
        if !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD) {
            return Some(proc.vfs.phase26.bpf_filter.ioctl_dev_bpf(bpf_slot, cmd, arg_uptr, proc));
        }
    }
    if proc.fds.lock().is_pci_ehci_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase26.pci_ehci.ioctl_dev_ehci0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_corpse_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase27.mach_corpse_kcdata.ioctl_dev_corpse(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_dlil_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase27.dlil_bridge_vlan.ioctl_dev_dlil(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_vmxnet3_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase27.pci_vmxnet3.ioctl_dev_vmxnet0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_hypervisor_hv_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase27.hypervisor_hv.ioctl_dev_hv(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_nstat_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase28.nstat_mptcp.ioctl_dev_nstat(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_rtl8139_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase28.pci_rtl8139.ioctl_dev_rtl8139(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_driverkit_dext_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase28.driverkit_dext.ioctl_dev_dext(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_ipsec_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase29.bond_ipsec_esp.ioctl_dev_ipsec(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_smc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase29.iopm_smc.ioctl_dev_smc0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_tulip_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase29.pci_tulip.ioctl_dev_tulip0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_content_filter_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase29.content_filter_cfil.ioctl_dev_cfil(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_iohid_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase30.iohid_event_sys.ioctl_dev_iohid(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pfroute_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase30.pf_route_ndp.ioctl_dev_pfroute(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_kperf_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase30.kperf_x86_state.ioctl_dev_kperf(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_ehci2_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase30.pci_ehci2.ioctl_dev_ehci1(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_trustcache_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase30.trustcache_execpol.ioctl_dev_trustcache(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_machboot_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase31.mach_audit_ool.ioctl_dev_machboot(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_dummynet_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase31.dummynet_fqcodel.ioctl_dev_dummynet(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_ioaccel_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase31.ioaccel_vblank.ioctl_dev_ioaccel0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_megasas_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase31.pci_megasas.ioctl_dev_megasas0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_tcc_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase31.tcc_lwcr_v30.ioctl_dev_tcc(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_machreply_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase32.mach_reply_sync.ioctl_dev_machreply(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pktap_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase32.pktap_mcast.ioctl_dev_pktap(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_vmcomp_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase32.vm_compressor_wkdm.ioctl_dev_vmcomp(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_lsi53c_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase32.pci_lsi53c895a.ioctl_dev_lsi0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_launchcons_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase32.launch_constraints_v31.ioctl_dev_launchcons(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_machlabel_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase33.mach_service_label.ioctl_dev_machlabel(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_l4skev_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase33.l4s_kev_net.ioctl_dev_l4skev(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_vmreclaim_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase33.vm_deferred_reclaim.ioctl_dev_vmreclaim(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_pci_rocker_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase33.pci_rocker.ioctl_dev_rocker0(cmd, arg_uptr, proc));
    }
    if proc.fds.lock().is_runningboard_dev_fd(fd)
        && !matches!(cmd, FIOCLEX | FIONCLEX | FIONBIO | FIONREAD)
    {
        return Some(proc.vfs.phase33.runningboard_v32.ioctl_dev_runningboard(cmd, arg_uptr, proc));
    }
    dev_dispatch_p64::try_handle_phase34_to_41_and_media_ioctl(proc, fd, cmd, arg_uptr)
}
