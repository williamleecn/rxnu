#![no_std]
#![forbid(unsafe_code)]

//! `drv-q35-ahci-rkext` (Stages M7 & M36) — Dynamically loaded `#![forbid(unsafe_code)]` `.rkext` PCIe SATA AHCI driver
//! supporting:
//! - Selector `0`: Sync scalar controller info (`IOConnectCallScalarMethod`)
//! - Selector `1`: Sync live `ABAR` register read
//! - Selector `2`: Async port status scan (`IOConnectCallAsyncMethod` -> `KernelExecutor` -> `wake_port`)
//! - Selector `3`: Bulk `> 4096B` OOL zero-copy FNV-1a checksum & variable-length telemetry output (`2865` / `2872`)
//! - Selector `4`: Live SATA H2D FIS (`0x27`) + 16-entry `64 KiB` Multi-PRDT Scatter-Gather DMA Sector Read (`0x25`)
//! - Selector `5`: Live SATA H2D FIS (`0x27`) + 16-entry `64 KiB` Multi-PRDT Scatter-Gather DMA Sector Write (`0x35` + `0xEA`)
//! - `IOConnectMapMemory64` (MIG `2863`): Direct 4KiB physical telemetry page shared into user Ring 3!
//! - Mach Trap `#100` (`call_trap`): Direct Ring 3 -> Ring 0 hardware register fast path!

extern crate alloc;

pub mod consts;
mod hw;

mod user_client_p65;
use self::user_client_p65::AhciUserClient;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::hw::{AhciDmaRing, AhciHwState};
use bus_pcie::{PciBus, PciDevice, PciMatchRule, PciRkextKernelApi};
pub use consts::*;
use rio_kit::{
    AsyncResult, CountSpec, Driver, MethodArgs, MethodSpec, OwnedMethodArgs, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient, RIO_KIT_ABI_FINGERPRINT,
};
use rxnu_hal::executor::YieldOnce;
use rxnu_hal::io::DmaCoherent;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::{declare_rkext_module, kprintln};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

static AHCI_MATCH_RULES: [PciMatchRule; 1] = [PciMatchRule::class(0x01, 0x06, 0x01)];

static AHCI_USER_CLIENT_METHODS: [MethodSpec; 6] = [
    MethodSpec {
        selector: K_AHCI_METHOD_GET_INFO,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(4),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_AHCI_METHOD_READ_REG,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_AHCI_METHOD_ASYNC_PORT_SCAN,
        scalar_in: CountSpec::Exact(1),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(3),
        struct_out: SizeSpec::Exact(0),
        allow_async: true,
    },
    MethodSpec {
        selector: K_AHCI_METHOD_BULK_OOL_CHECKSUM,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Exact(2),
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: K_AHCI_METHOD_READ_SECTORS_DMA,
        scalar_in: CountSpec::Exact(3), // [port_idx, lba_512, byte_len (512..=65536)]
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(1), // [bytes_transferred]
        struct_out: SizeSpec::Any,
        allow_async: false,
    },
    MethodSpec {
        selector: K_AHCI_METHOD_WRITE_SECTORS_DMA,
        scalar_in: CountSpec::Exact(2), // [port_idx, lba_512]
        struct_in: SizeSpec::Any,        // raw sector payload (512..=65536B)
        scalar_out: CountSpec::Exact(1), // [bytes_written]
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct Q35AhciDriver;

impl Driver<PciBus> for Q35AhciDriver {
    fn driver_name(&self) -> &'static str {
        "Q35AhciController"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.Q35AhciRkext"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &AHCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::IoNoDevice)?;

        let bar5_meta = dev.bars[5].ok_or(KernReturn::IoNoDevice)?;
        let abar = dev.map_bar_mmio(5).map_err(|_| KernReturn::IoNoDevice)?;

        let (cap, ghc, pi, vs) = {
            let guard = abar.try_access().ok_or(KernReturn::IoNoDevice)?;
            let initial_ghc = guard
                .read_u32(AHCI_REG_GHC)
                .map_err(|_| KernReturn::Failure)?;
            guard
                .write_u32(AHCI_REG_GHC, initial_ghc | (1 << 31))
                .map_err(|_| KernReturn::Failure)?;

            let cap = guard
                .read_u32(AHCI_REG_CAP)
                .map_err(|_| KernReturn::Failure)?;
            let ghc = guard
                .read_u32(AHCI_REG_GHC)
                .map_err(|_| KernReturn::Failure)?;
            let pi = guard
                .read_u32(AHCI_REG_PI)
                .map_err(|_| KernReturn::Failure)?;
            let vs = guard
                .read_u32(AHCI_REG_VS)
                .map_err(|_| KernReturn::Failure)?;
            (cap, ghc, pi, vs)
        };

        let cmd_fis_page: DmaCoherent<[u8; 4096]> =
            DmaCoherent::alloc_zeroed().map_err(|_| KernReturn::ResourceShortage)?;
        let dma_iova = cmd_fis_page.iova();

        let mut data_pages = Vec::with_capacity(AHCI_SG_MAX_PRDT_ENTRIES);
        let mut data_page_iovas = Vec::with_capacity(AHCI_SG_MAX_PRDT_ENTRIES);
        for _ in 0..AHCI_SG_MAX_PRDT_ENTRIES {
            let pg: DmaCoherent<[u8; 4096]> =
                DmaCoherent::alloc_zeroed().map_err(|_| KernReturn::ResourceShortage)?;
            data_page_iovas.push(pg.iova());
            data_pages.push(pg);
        }

        let shm_page: DmaCoherent<[u64; 8]> =
            DmaCoherent::alloc_zeroed().map_err(|_| KernReturn::ResourceShortage)?;
        let shm_phys = shm_page.iova();

        let hw = Arc::new(AhciHwState {
            abar_phys: bar5_meta.phys_addr,
            abar,
            cap,
            ghc,
            pi,
            vs,
            dma_iova,
            data_page_iovas,
            dma_ring: IrqSpinLock::new(AhciDmaRing {
                cmd_fis_page,
                data_pages,
                initialized_ports_mask: 0,
            }),
            shared_telemetry_page: IrqSpinLock::new(shm_page),
            shared_telemetry_phys: shm_phys,
            sync_calls: AtomicU64::new(0),
            closed_sessions: AtomicU32::new(0),
        });
        hw.sync_telemetry_page();

        kprintln!(
            "Q35AhciDriver (.rkext M36) bound {:04x}:{:04x} ABAR=0x{:x} VS=0x{:08x} PI=0x{:x} DMA=0x{:x} (SG={} KiB)",
            dev.vendor_id,
            dev.device_id,
            bar5_meta.phys_addr,
            vs,
            pi,
            dma_iova,
            AHCI_SG_MAX_BYTES / 1024
        );

        Ok(Arc::new(AhciControllerService { hw }))
    }
}

struct AhciControllerService {
    hw: Arc<AhciHwState>,
}

impl ServiceInstance for AhciControllerService {
    fn class_name(&self) -> &'static str {
        "Q35AhciController"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("ABARPhysicalAddress", OsValue::u64(self.hw.abar_phys));
        out.insert("AHCIVersion", OsValue::u32(self.hw.vs));
        out.insert("HostCapabilities", OsValue::u32(self.hw.cap));
        out.insert("GlobalHostControl", OsValue::u32(self.hw.ghc));
        out.insert("PortsImplemented", OsValue::u32(self.hw.pi));
        out.insert("CommandListIOVA", OsValue::u64(self.hw.dma_iova));
        out.insert("SharedTelemetryPhys", OsValue::u64(self.hw.shared_telemetry_phys));
        out.insert(
            "MaxTransferBytes",
            OsValue::u64(AHCI_SG_MAX_BYTES as u64),
        );
        let iova_vals: Vec<OsValue> = self
            .hw
            .data_page_iovas
            .iter()
            .map(|&pa| OsValue::u64(pa))
            .collect();
        out.insert("DataPagesIOVA", OsValue::Array(iova_vals));
        out.insert(
            "ClosedClientSessions",
            OsValue::u32(self.hw.closed_sessions.load(Ordering::Acquire)),
        );
    }

    fn new_user_client(
        &self,
        creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(AhciUserClient {
            hw: Arc::clone(&self.hw),
            is_privileged: creds.is_root || creds.uid == 0,
        }))
    }
}


fn rkext_init(api: &PciRkextKernelApi) -> Result<(), i32> {
    let bound = (api.register_pci_driver)(&api.pci_manager, Arc::new(Q35AhciDriver));
    kprintln!(
        "drv-q35-ahci-rkext (M36) initialized via ELF relocation (bound {} AHCI device(s))",
        bound
    );
    Ok(())
}

declare_rkext_module!(
    RIO_KIT_ABI_FINGERPRINT,
    "drv_q35_ahci",
    "org.rxnu.driver.Q35AhciRkext",
    PciRkextKernelApi,
    rkext_init
);
