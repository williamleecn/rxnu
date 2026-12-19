#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — Phase XXXIV FdTable device predicates.

use super::*;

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
