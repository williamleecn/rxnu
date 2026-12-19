#![forbid(unsafe_code)]

//! Phase XV (`v13.1.0 -> v14.0.0` GA) `FdTable` Descriptor Extensions:
//! - Stage M71 (`v13.1.0`): `VfsEntry::NecpHandle(u64)` (`#501 necp_open`, `#522 necp_session_open`)

#[path = "fd_phase15_ext.rs"]
mod fd_phase15_ext;

use super::*;

impl FdTable {
    pub fn alloc_necp_fd(&mut self, handle_id: u64) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::NecpHandle(handle_id), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, true));
        Ok(fd)
    }

    pub fn get_necp_handle(&self, fd: i32) -> BsdResult<u64> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match entry.file.entry {
            VfsEntry::NecpHandle(hid) => Ok(hid),
            _ => Err(Errno::Einval),
        }
    }

    pub fn alloc_skywalk_ctl_fd(&mut self, ctl_handle: u64) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::SkywalkCtl(ctl_handle), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, true));
        Ok(fd)
    }

    pub fn alloc_skywalk_channel_fd(&mut self, chan_handle: u64) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::SkywalkChannel(chan_handle), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, true));
        Ok(fd)
    }

    pub fn get_skywalk_handle(&self, fd: i32) -> BsdResult<u64> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match entry.file.entry {
            VfsEntry::SkywalkCtl(hid) | VfsEntry::SkywalkChannel(hid) => Ok(hid),
            _ => Err(Errno::Einval),
        }
    }

    pub fn alloc_vsock_fd(&mut self, vsock_id: u32) -> BsdResult<i32> {
        let fd = self.alloc_free_fd_from(0)?;
        let file = OpenFile::new(VfsEntry::Vsock(vsock_id), O_RDWR, 0, &self.vfs);
        self.table.insert(fd, FdEntry::new(file, false));
        Ok(fd)
    }

    pub fn get_vsock_id(&self, fd: i32) -> Option<u32> {
        match self.table.get(&fd)?.file.entry {
            VfsEntry::Vsock(vid) => Some(vid),
            _ => None,
        }
    }

    pub fn is_vsock_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VsockDev))
            .unwrap_or(false)
    }

    pub fn is_vconsole_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioConsole))
            .unwrap_or(false)
    }

    pub fn is_vballoon_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioBalloon))
            .unwrap_or(false)
    }

    pub fn is_endpoint_sec_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::EndpointSec))
            .unwrap_or(false)
    }

    pub fn is_eventlink_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::EventlinkDev))
            .unwrap_or(false)
    }

    pub fn is_vscsi_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioScsi))
            .unwrap_or(false)
    }

    pub fn is_vcrypto_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::VirtioCrypto))
            .unwrap_or(false)
    }

    pub fn is_watchdog_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::WatchdogDev))
            .unwrap_or(false)
    }

    pub fn is_pvpanic_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::PvPanicDev))
            .unwrap_or(false)
    }

    pub fn is_ivshmem_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::IvshmemDev))
            .unwrap_or(false)
    }

    pub fn is_sdhci_mmc_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::SdhciMmcDev))
            .unwrap_or(false)
    }

    pub fn is_pci_edu_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::PciEduDev))
            .unwrap_or(false)
    }

    pub fn is_pci_ohci_dev_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::PciOhciDev))
            .unwrap_or(false)
    }

    pub fn is_iosurface_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoSurfaceDev)).unwrap_or(false)
    }

    pub fn bpf_dev_slot(&self, fd: i32) -> Option<usize> {
        self.table.get(&fd).and_then(|e| match e.file.entry {
            VfsEntry::BpfDev(s) => Some(s as usize),
            _ => None,
        })
    }

    pub fn is_pci_ehci_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciEhciDev)).unwrap_or(false)
    }

    pub fn is_corpse_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::CorpseDev)).unwrap_or(false)
    }

    pub fn is_dlil_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::DlilDev)).unwrap_or(false)
    }

    pub fn is_pci_vmxnet3_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciVmxnet3Dev)).unwrap_or(false)
    }

    pub fn is_hypervisor_hv_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::HypervisorHvDev)).unwrap_or(false)
    }

    pub fn is_nstat_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::NstatDev)).unwrap_or(false)
    }

    pub fn is_pci_rtl8139_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciRtl8139Dev)).unwrap_or(false)
    }

    pub fn is_driverkit_dext_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::DriverKitDextDev)).unwrap_or(false)
    }

    pub fn is_ipsec_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IpsecDev)).unwrap_or(false)
    }

    pub fn is_smc_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::SmcDev)).unwrap_or(false)
    }

    pub fn is_pci_tulip_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciTulipDev)).unwrap_or(false)
    }

    pub fn is_content_filter_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::ContentFilterDev)).unwrap_or(false)
    }

    pub fn is_iohid_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IohidDev)).unwrap_or(false)
    }

    pub fn is_pfroute_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PfRouteDev)).unwrap_or(false)
    }

    pub fn is_kperf_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::KperfDev)).unwrap_or(false)
    }

    pub fn is_pci_ehci2_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciEhci2Dev)).unwrap_or(false)
    }

    pub fn is_trustcache_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::TrustCacheDev)).unwrap_or(false)
    }

    pub fn is_machboot_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachBootDev)).unwrap_or(false)
    }

    pub fn is_dummynet_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::DummynetDev)).unwrap_or(false)
    }

    pub fn is_ioaccel_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoAccelDev)).unwrap_or(false)
    }

    pub fn is_pci_megasas_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciMegasasDev)).unwrap_or(false)
    }

    pub fn is_tcc_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::TccDev)).unwrap_or(false)
    }

    pub fn is_machreply_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachReplyDev)).unwrap_or(false)
    }

    pub fn is_pktap_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PktapDev)).unwrap_or(false)
    }

    pub fn is_vmcomp_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::VmCompDev)).unwrap_or(false)
    }

    pub fn is_pci_lsi53c_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciLsi53cDev)).unwrap_or(false)
    }

    pub fn is_launchcons_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::LaunchConsDev)).unwrap_or(false)
    }

    pub fn is_machlabel_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachLabelDev)).unwrap_or(false)
    }

    pub fn is_l4skev_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::L4sKevDev)).unwrap_or(false)
    }

    pub fn is_vmreclaim_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::VmReclaimDev)).unwrap_or(false)
    }

    pub fn is_pci_rocker_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciRockerDev)).unwrap_or(false)
    }

    pub fn is_runningboard_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::RunningBoardDev)).unwrap_or(false)
    }
}
