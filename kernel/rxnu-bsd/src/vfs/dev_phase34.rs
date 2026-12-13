#![forbid(unsafe_code)]

//! Phase XXIII..XXXIV (`/dev/*` Character Node Seeding, Offset-Read Delegation & Phase XXXIV FD Predicates).
//! Extracted from `vfs/mod.rs` and `vfs/fd_table.rs` so both stay well below the 1,000-line Rule 2 cap.

use alloc::collections::BTreeMap;
use alloc::string::String;

use crate::errno::{BsdResult, Errno};
use super::{FdTable, RamFs, VfsEntry};

/// Seeds all Phase XI..XXXIV `/dev/*` character device nodes (plus `/dev/bpf0..3`) into `RamFs`.
pub(super) fn seed_all_phase_dev_nodes(g: &mut BTreeMap<String, VfsEntry>) {
    for (p, e) in [
        ("/dev/fsevents", VfsEntry::FsEventsControl),
        ("/dev/dsp", VfsEntry::AudioDsp),
        ("/dev/audio", VfsEntry::AudioDsp),
        ("/dev/display0", VfsEntry::DisplayControl),
        ("/dev/pf", VfsEntry::PacketFilter),
        ("/dev/vsock", VfsEntry::VsockDev),
        ("/dev/hvc0", VfsEntry::VirtioConsole),
        ("/dev/vballoon0", VfsEntry::VirtioBalloon),
        ("/dev/es", VfsEntry::EndpointSec),
        ("/dev/eventlink", VfsEntry::EventlinkDev),
        ("/dev/vscsi0", VfsEntry::VirtioScsi),
        ("/dev/vcrypto0", VfsEntry::VirtioCrypto),
        ("/dev/watchdog0", VfsEntry::WatchdogDev),
        ("/dev/pvpanic0", VfsEntry::PvPanicDev),
        ("/dev/ivshmem0", VfsEntry::IvshmemDev),
        ("/dev/mmcblk0", VfsEntry::SdhciMmcDev),
        ("/dev/edu0", VfsEntry::PciEduDev),
        ("/dev/ohci0", VfsEntry::PciOhciDev),
        ("/dev/iosurface", VfsEntry::IoSurfaceDev),
        ("/dev/ehci0", VfsEntry::PciEhciDev),
        ("/dev/corpse", VfsEntry::CorpseDev),
        ("/dev/dlil", VfsEntry::DlilDev),
        ("/dev/vmxnet0", VfsEntry::PciVmxnet3Dev),
        ("/dev/hv", VfsEntry::HypervisorHvDev),
        ("/dev/nstat", VfsEntry::NstatDev),
        ("/dev/rtl8139_0", VfsEntry::PciRtl8139Dev),
        ("/dev/dext", VfsEntry::DriverKitDextDev),
        ("/dev/ipsec", VfsEntry::IpsecDev),
        ("/dev/smc0", VfsEntry::SmcDev),
        ("/dev/tulip0", VfsEntry::PciTulipDev),
        ("/dev/cfil", VfsEntry::ContentFilterDev),
        ("/dev/iohid", VfsEntry::IohidDev),
        ("/dev/pfroute", VfsEntry::PfRouteDev),
        ("/dev/kperf", VfsEntry::KperfDev),
        ("/dev/ehci1", VfsEntry::PciEhci2Dev),
        ("/dev/trustcache", VfsEntry::TrustCacheDev),
        ("/dev/machboot", VfsEntry::MachBootDev),
        ("/dev/dummynet", VfsEntry::DummynetDev),
        ("/dev/ioaccel0", VfsEntry::IoAccelDev),
        ("/dev/megasas0", VfsEntry::PciMegasasDev),
        ("/dev/tcc", VfsEntry::TccDev),
        ("/dev/machreply", VfsEntry::MachReplyDev),
        ("/dev/pktap", VfsEntry::PktapDev),
        ("/dev/vmcomp", VfsEntry::VmCompDev),
        ("/dev/lsi0", VfsEntry::PciLsi53cDev),
        ("/dev/launchcons", VfsEntry::LaunchConsDev),
        ("/dev/machlabel", VfsEntry::MachLabelDev),
        ("/dev/l4skev", VfsEntry::L4sKevDev),
        ("/dev/vmreclaim", VfsEntry::VmReclaimDev),
        ("/dev/rocker0", VfsEntry::PciRockerDev),
        ("/dev/runningboard", VfsEntry::RunningBoardDev),
        ("/dev/machnotify", VfsEntry::MachNotifyDev),
        ("/dev/clat46", VfsEntry::Clat46Dev),
        ("/dev/ioreport", VfsEntry::IoReportDev),
        ("/dev/pvscsi0", VfsEntry::PciPvscsiDev),
        ("/dev/sbxext", VfsEntry::SbxExtDev),
        ("/dev/machportset", VfsEntry::MachPortSetDev),
        ("/dev/netagent", VfsEntry::NetAgentDev),
        ("/dev/vmledger", VfsEntry::VmLedgerDev),
        ("/dev/cxl0", VfsEntry::PciCxlDev),
        ("/dev/krngguard", VfsEntry::KrngGuardDev),
        ("/dev/machwg", VfsEntry::MachWgDev),
        ("/dev/quicpace", VfsEntry::QuicPaceDev),
        ("/dev/darkwake", VfsEntry::DarkWakeDev),
        ("/dev/vmem0", VfsEntry::PciVmemDev),
        ("/dev/credguard", VfsEntry::CredGuardDev),
        ("/dev/machvoucher", VfsEntry::MachVoucherDev),
        ("/dev/mptcpsched", VfsEntry::MptcpSchedDev),
        ("/dev/clpc0", VfsEntry::ClpcDev),
        ("/dev/vpmem0", VfsEntry::PciVpmemDev),
        ("/dev/zoneguard", VfsEntry::ZoneGuardDev),
        ("/dev/machsynclink", VfsEntry::MachSyncLinkDev),
        ("/dev/tcprack", VfsEntry::TcpRackDev),
        ("/dev/iomempool", VfsEntry::IoMemPoolDev),
        ("/dev/fxp0", VfsEntry::PciFxpDev),
        ("/dev/thstatepac", VfsEntry::ThStatePacDev),
        ("/dev/machknote", VfsEntry::MachKnoteDev),
        ("/dev/bbrpace", VfsEntry::BbrPaceDev),
        ("/dev/iocommandgate", VfsEntry::IoCommandGateDev),
        ("/dev/mptsas0", VfsEntry::PciMptsasDev),
        ("/dev/vmmapseal", VfsEntry::VmMapSealDev),
        ("/dev/machkmsgsig", VfsEntry::MachKmsgSigDev),
        ("/dev/tcpao", VfsEntry::TcpAoDev),
        ("/dev/iomemmap", VfsEntry::IoMemMapDev),
        ("/dev/em0", VfsEntry::PciEm82545Dev),
        ("/dev/ktrrseal", VfsEntry::KtrrSealDev),
        ("/dev/machqlim", VfsEntry::MachQlimDev),
        ("/dev/tcptfo", VfsEntry::TcpTfoDev),
        ("/dev/iodmasg", VfsEntry::IoDmaSgDev),
        ("/dev/v9p0", VfsEntry::PciVirtio9pDev),
        ("/dev/txmguard", VfsEntry::TxmGuardDev),
    ] {
        g.insert(String::from(p), e);
    }
    for s in 0..4u8 {
        g.insert(alloc::format!("/dev/bpf{}", s), VfsEntry::BpfDev(s));
    }
}

/// Returns `true` if `entry` is a Phase XXIII..XXXIV offset-readable character device.
#[inline]
pub(super) fn is_phase_char_read_dev(entry: &VfsEntry) -> bool {
    matches!(
        entry,
        VfsEntry::SdhciMmcDev
            | VfsEntry::PciEduDev
            | VfsEntry::PciOhciDev
            | VfsEntry::PciEhciDev
            | VfsEntry::PciVmxnet3Dev
            | VfsEntry::HypervisorHvDev
            | VfsEntry::PciRtl8139Dev
            | VfsEntry::DriverKitDextDev
            | VfsEntry::SmcDev
            | VfsEntry::PciTulipDev
            | VfsEntry::ContentFilterDev
            | VfsEntry::IohidDev
            | VfsEntry::KperfDev
            | VfsEntry::PciEhci2Dev
            | VfsEntry::TrustCacheDev
            | VfsEntry::MachBootDev
            | VfsEntry::IoAccelDev
            | VfsEntry::PciMegasasDev
            | VfsEntry::TccDev
            | VfsEntry::MachReplyDev
            | VfsEntry::PktapDev
            | VfsEntry::VmCompDev
            | VfsEntry::PciLsi53cDev
            | VfsEntry::LaunchConsDev
            | VfsEntry::MachLabelDev
            | VfsEntry::L4sKevDev
            | VfsEntry::VmReclaimDev
            | VfsEntry::PciRockerDev
            | VfsEntry::RunningBoardDev
            | VfsEntry::MachNotifyDev
            | VfsEntry::Clat46Dev
            | VfsEntry::IoReportDev
            | VfsEntry::PciPvscsiDev
            | VfsEntry::SbxExtDev
            | VfsEntry::MachPortSetDev
            | VfsEntry::NetAgentDev
            | VfsEntry::VmLedgerDev
            | VfsEntry::PciCxlDev
            | VfsEntry::KrngGuardDev
            | VfsEntry::MachWgDev
            | VfsEntry::QuicPaceDev
            | VfsEntry::DarkWakeDev
            | VfsEntry::PciVmemDev
            | VfsEntry::CredGuardDev
            | VfsEntry::MachVoucherDev
            | VfsEntry::MptcpSchedDev
            | VfsEntry::ClpcDev
            | VfsEntry::PciVpmemDev
            | VfsEntry::ZoneGuardDev
            | VfsEntry::MachSyncLinkDev
            | VfsEntry::TcpRackDev
            | VfsEntry::IoMemPoolDev
            | VfsEntry::PciFxpDev
            | VfsEntry::ThStatePacDev
            | VfsEntry::MachKnoteDev
            | VfsEntry::BbrPaceDev
            | VfsEntry::IoCommandGateDev
            | VfsEntry::PciMptsasDev
            | VfsEntry::VmMapSealDev
            | VfsEntry::MachKmsgSigDev
            | VfsEntry::TcpAoDev
            | VfsEntry::IoMemMapDev
            | VfsEntry::PciEm82545Dev
            | VfsEntry::KtrrSealDev
            | VfsEntry::MachQlimDev
            | VfsEntry::TcpTfoDev
            | VfsEntry::IoDmaSgDev
            | VfsEntry::PciVirtio9pDev
            | VfsEntry::TxmGuardDev
    )
}

/// Dispatches `read` / `pread` at `offset` across Phase XXIII..XXXIV character devices.
pub(super) fn read_phase_char_dev(
    vfs: &RamFs,
    entry: &VfsEntry,
    offset: usize,
    dst: &mut [u8],
) -> BsdResult<usize> {
    match entry {
        VfsEntry::SdhciMmcDev => vfs.phase23.sdhci_mmc.read_at(offset, dst),
        VfsEntry::PciEduDev => vfs.phase24.pci_edu.read_at(offset, dst),
        VfsEntry::PciOhciDev => vfs.phase25.pci_ohci.read_topology_bytes(offset, dst),
        VfsEntry::PciEhciDev => vfs.phase26.pci_ehci.read_topology_bytes(offset, dst),
        VfsEntry::PciVmxnet3Dev => vfs.phase27.pci_vmxnet3.read_status_bytes(offset, dst),
        VfsEntry::HypervisorHvDev => vfs.phase27.hypervisor_hv.read_at(offset, dst),
        VfsEntry::PciRtl8139Dev => vfs.phase28.pci_rtl8139.read_status_bytes(offset, dst),
        VfsEntry::DriverKitDextDev => vfs.phase28.driverkit_dext.read_at(offset, dst),
        VfsEntry::SmcDev => vfs.phase29.iopm_smc.read_at(offset, dst),
        VfsEntry::PciTulipDev => vfs.phase29.pci_tulip.read_status_bytes(offset, dst),
        VfsEntry::ContentFilterDev => vfs.phase29.content_filter_cfil.read_at(offset, dst),
        VfsEntry::IohidDev => vfs.phase30.iohid_event_sys.read_at(offset, dst),
        VfsEntry::KperfDev => vfs.phase30.kperf_x86_state.read_at(offset, dst),
        VfsEntry::PciEhci2Dev => vfs.phase30.pci_ehci2.read_topology_bytes(offset, dst),
        VfsEntry::TrustCacheDev => vfs.phase30.trustcache_execpol.read_at(offset, dst),
        VfsEntry::MachBootDev => vfs.phase31.mach_audit_ool.read_at(offset, dst),
        VfsEntry::IoAccelDev => vfs.phase31.ioaccel_vblank.read_at(offset, dst),
        VfsEntry::PciMegasasDev => vfs.phase31.pci_megasas.read_status_bytes(offset, dst),
        VfsEntry::TccDev => vfs.phase31.tcc_lwcr_v30.read_at(offset, dst),
        VfsEntry::MachReplyDev => vfs.phase32.mach_reply_sync.read_at(offset, dst),
        VfsEntry::PktapDev => vfs.phase32.pktap_mcast.read_at(offset, dst),
        VfsEntry::VmCompDev => vfs.phase32.vm_compressor_wkdm.read_at(offset, dst),
        VfsEntry::PciLsi53cDev => vfs.phase32.pci_lsi53c895a.read_status_bytes(offset, dst),
        VfsEntry::LaunchConsDev => vfs.phase32.launch_constraints_v31.read_at(offset, dst),
        VfsEntry::MachLabelDev => vfs.phase33.mach_service_label.read_at(offset, dst),
        VfsEntry::L4sKevDev => vfs.phase33.l4s_kev_net.read_at(offset, dst),
        VfsEntry::VmReclaimDev => vfs.phase33.vm_deferred_reclaim.read_at(offset, dst),
        VfsEntry::PciRockerDev => vfs.phase33.pci_rocker.read_status_bytes(offset, dst),
        VfsEntry::RunningBoardDev => vfs.phase33.runningboard_v32.read_at(offset, dst),
        VfsEntry::MachNotifyDev => vfs.phase34.mach_port_notify.read_at(offset, dst),
        VfsEntry::Clat46Dev => vfs.phase34.net_clat46_nat64.read_at(offset, dst),
        VfsEntry::IoReportDev => vfs.phase34.iokit_reporter.read_at(offset, dst),
        VfsEntry::PciPvscsiDev => vfs.phase34.pci_pvscsi.read_status_bytes(offset, dst),
        VfsEntry::SbxExtDev => vfs.phase34.sbx_ext_v33.read_at(offset, dst),
        VfsEntry::MachPortSetDev => vfs.phase35.mach_port_set.read_at(offset, dst),
        VfsEntry::NetAgentDev => vfs.phase35.net_agent_eyeballs.read_at(offset, dst),
        VfsEntry::VmLedgerDev => vfs.phase35.vm_footprint_jetsam.read_at(offset, dst),
        VfsEntry::PciCxlDev => vfs.phase35.pci_cxl_type3.read_status_bytes(offset, dst),
        VfsEntry::KrngGuardDev => vfs.phase35.addrperm_cfi_v34.read_at(offset, dst),
        VfsEntry::MachWgDev => vfs.phase36.mach_workgroup_interval.read_at(offset, dst),
        VfsEntry::QuicPaceDev => vfs.phase36.net_quic_gso_pacing.read_at(offset, dst),
        VfsEntry::DarkWakeDev => vfs.phase36.iokit_darkwake.read_at(offset, dst),
        VfsEntry::PciVmemDev => vfs.phase36.pci_virtio_mem.read_status_bytes(offset, dst),
        VfsEntry::CredGuardDev => vfs.phase36.kauth_cred_pac_v35.read_at(offset, dst),
        VfsEntry::MachVoucherDev => vfs.phase37.mach_voucher_recipe.read_at(offset, dst),
        VfsEntry::MptcpSchedDev => vfs.phase37.net_mptcp_blest.read_at(offset, dst),
        VfsEntry::ClpcDev => vfs.phase37.iokit_clpc_perf.read_at(offset, dst),
        VfsEntry::PciVpmemDev => vfs.phase37.pci_virtio_pmem.read_status_bytes(offset, dst),
        VfsEntry::ZoneGuardDev => vfs.phase37.zalloc_type_guard_v36.read_at(offset, dst),
        VfsEntry::MachSyncLinkDev => vfs.phase38.mach_sync_ipc_link.read_at(offset, dst),
        VfsEntry::TcpRackDev => vfs.phase38.net_tcp_rack_tlp.read_at(offset, dst),
        VfsEntry::IoMemPoolDev => vfs.phase38.iokit_iomem_pool.read_at(offset, dst),
        VfsEntry::PciFxpDev => vfs.phase38.pci_i82559c.read_status_bytes(offset, dst),
        VfsEntry::ThStatePacDev => vfs.phase38.pac_thread_state_v37.read_at(offset, dst),
        VfsEntry::MachKnoteDev => vfs.phase39.mach_kqueue_port_filt.read_at(offset, dst),
        VfsEntry::BbrPaceDev => vfs.phase39.net_tcp_bbr_v3.read_at(offset, dst),
        VfsEntry::IoCommandGateDev => vfs.phase39.iokit_workloop_gate.read_at(offset, dst),
        VfsEntry::PciMptsasDev => vfs.phase39.pci_mptsas.read_status_bytes(offset, dst),
        VfsEntry::VmMapSealDev => vfs.phase39.vm_map_seal_v38.read_at(offset, dst),
        VfsEntry::MachKmsgSigDev => vfs.phase40.mach_kmsg_sig_guard.read_at(offset, dst),
        VfsEntry::TcpAoDev => vfs.phase40.net_tcp_ao_paws.read_at(offset, dst),
        VfsEntry::IoMemMapDev => vfs.phase40.iokit_connect_memmap.read_at(offset, dst),
        VfsEntry::PciEm82545Dev => vfs.phase40.pci_e1000_82545em.read_status_bytes(offset, dst),
        VfsEntry::KtrrSealDev => vfs.phase40.ktrr_lockdown_v39.read_at(offset, dst),
        VfsEntry::MachQlimDev => vfs.phase41.mach_port_backpressure.read_at(offset, dst),
        VfsEntry::TcpTfoDev => vfs.phase41.net_tcp_tfo_cookie.read_at(offset, dst),
        VfsEntry::IoDmaSgDev => vfs.phase41.iokit_dma_sg_mapper.read_at(offset, dst),
        VfsEntry::PciVirtio9pDev => vfs.phase41.pci_virtio_9p.read_status_bytes(offset, dst),
        VfsEntry::TxmGuardDev => vfs.phase41.txm_domain_guard_v40.read_at(offset, dst),
        _ => Err(Errno::Einval),
    }
}

impl FdTable {
    pub fn is_machnotify_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachNotifyDev)).unwrap_or(false)
    }

    pub fn is_clat46_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::Clat46Dev)).unwrap_or(false)
    }

    pub fn is_ioreport_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoReportDev)).unwrap_or(false)
    }

    pub fn is_pci_pvscsi_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciPvscsiDev)).unwrap_or(false)
    }

    pub fn is_sbxext_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::SbxExtDev)).unwrap_or(false)
    }

    pub fn is_machportset_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachPortSetDev)).unwrap_or(false)
    }

    pub fn is_netagent_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::NetAgentDev)).unwrap_or(false)
    }

    pub fn is_vmledger_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::VmLedgerDev)).unwrap_or(false)
    }

    pub fn is_pci_cxl_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciCxlDev)).unwrap_or(false)
    }

    pub fn is_krngguard_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::KrngGuardDev)).unwrap_or(false)
    }

    pub fn is_machwg_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachWgDev)).unwrap_or(false)
    }

    pub fn is_quicpace_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::QuicPaceDev)).unwrap_or(false)
    }

    pub fn is_darkwake_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::DarkWakeDev)).unwrap_or(false)
    }

    pub fn is_pci_vmem_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciVmemDev)).unwrap_or(false)
    }

    pub fn is_credguard_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::CredGuardDev)).unwrap_or(false)
    }

    pub fn is_machvoucher_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachVoucherDev)).unwrap_or(false)
    }

    pub fn is_mptcpsched_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MptcpSchedDev)).unwrap_or(false)
    }

    pub fn is_clpc_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::ClpcDev)).unwrap_or(false)
    }

    pub fn is_pci_vpmem_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciVpmemDev)).unwrap_or(false)
    }

    pub fn is_zoneguard_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::ZoneGuardDev)).unwrap_or(false)
    }

    pub fn is_machsynclink_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachSyncLinkDev)).unwrap_or(false)
    }

    pub fn is_tcprack_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::TcpRackDev)).unwrap_or(false)
    }

    pub fn is_iomempool_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoMemPoolDev)).unwrap_or(false)
    }

    pub fn is_pci_fxp_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciFxpDev)).unwrap_or(false)
    }

    pub fn is_thstatepac_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::ThStatePacDev)).unwrap_or(false)
    }

    pub fn is_machknote_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachKnoteDev)).unwrap_or(false)
    }

    pub fn is_bbrpace_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::BbrPaceDev)).unwrap_or(false)
    }

    pub fn is_iocommandgate_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoCommandGateDev)).unwrap_or(false)
    }

    pub fn is_pci_mptsas_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciMptsasDev)).unwrap_or(false)
    }

    pub fn is_vmmapseal_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::VmMapSealDev)).unwrap_or(false)
    }

    pub fn is_machkmsgsig_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachKmsgSigDev)).unwrap_or(false)
    }

    pub fn is_tcpao_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::TcpAoDev)).unwrap_or(false)
    }

    pub fn is_iomemmap_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoMemMapDev)).unwrap_or(false)
    }

    pub fn is_pci_em82545_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciEm82545Dev)).unwrap_or(false)
    }

    pub fn is_ktrrseal_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::KtrrSealDev)).unwrap_or(false)
    }

    pub fn is_machqlim_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::MachQlimDev)).unwrap_or(false)
    }

    pub fn is_tcptfo_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::TcpTfoDev)).unwrap_or(false)
    }

    pub fn is_iodmasg_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::IoDmaSgDev)).unwrap_or(false)
    }

    pub fn is_pci_v9p_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::PciVirtio9pDev)).unwrap_or(false)
    }

    pub fn is_txmguard_dev_fd(&self, fd: i32) -> bool {
        self.table.get(&fd).map(|e| matches!(e.file.entry, VfsEntry::TxmGuardDev)).unwrap_or(false)
    }
}
