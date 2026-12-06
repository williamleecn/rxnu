#![no_std]
#![forbid(unsafe_code)]

//! `drv-q35-ahci-rkext` (Stage M3) — Dynamically loaded `#![forbid(unsafe_code)]` `.rkext` PCIe driver
//! supporting:
//! - Selector `0`: Sync scalar controller info (`IOConnectCallScalarMethod`)
//! - Selector `1`: Sync live `ABAR` register read
//! - Selector `2`: Async port status scan (`IOConnectCallAsyncMethod` -> `KernelExecutor` -> `wake_port`)
//! - Selector `3`: Bulk `> 4096B` OOL zero-copy FNV-1a checksum & variable-length telemetry output (`2865` / `2872`)
//! - `IOConnectMapMemory64` (MIG `2863`): Direct 4KiB physical telemetry page shared into user Ring 3!
//! - Mach Trap `#100` (`call_trap`): Direct Ring 3 -> Ring 0 hardware register fast path!

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use bus_pcie::{PciBus, PciDevice, PciMatchRule, PciRkextKernelApi};
use rio_kit::{
    AsyncResult, CountSpec, Driver, MethodArgs, MethodSpec, OwnedMethodArgs, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient, RIO_KIT_ABI_FINGERPRINT,
};
use rxnu_hal::executor::YieldOnce;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_hal::{declare_rkext_module, kprintln};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

const AHCI_REG_CAP: usize = 0x00;
const AHCI_REG_GHC: usize = 0x04;
const AHCI_REG_PI: usize = 0x0C;
const AHCI_REG_VS: usize = 0x10;
const AHCI_PORT0_SSTS: usize = 0x128; // Port 0 Serial ATA Status

/// `"AHCISHM3"` magic written at offset 0 of the shared `IOConnectMapMemory64` page!
pub const AHCI_SHARED_MEM_MAGIC: u64 = 0x4148_4349_5348_4D33;

pub const K_AHCI_METHOD_GET_INFO: u32 = 0;
pub const K_AHCI_METHOD_READ_REG: u32 = 1;
pub const K_AHCI_METHOD_ASYNC_PORT_SCAN: u32 = 2;
pub const K_AHCI_METHOD_BULK_OOL_CHECKSUM: u32 = 3;

static AHCI_MATCH_RULES: [PciMatchRule; 1] = [PciMatchRule::class(0x01, 0x06, 0x01)];

static AHCI_USER_CLIENT_METHODS: [MethodSpec; 4] = [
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
];

struct AhciHwState {
    abar_phys: u64,
    abar: Revocable<IoMem>,
    cap: u32,
    ghc: u32,
    pi: u32,
    vs: u32,
    dma_iova: u64,
    _cmd_list_dma: DmaCoherent<[u64; 32]>,
    shared_telemetry_page: IrqSpinLock<DmaCoherent<[u64; 8]>>,
    shared_telemetry_phys: u64,
    sync_calls: AtomicU64,
    closed_sessions: AtomicU32,
}

impl AhciHwState {
    fn sync_telemetry_page(&self) {
        let count = self.sync_calls.load(Ordering::Acquire);
        self.shared_telemetry_page.lock().write([
            AHCI_SHARED_MEM_MAGIC,
            self.vs as u64,
            self.cap as u64,
            self.pi as u64,
            self.abar_phys,
            self.dma_iova,
            count,
            0x5258_4E55_4D33_0001,
        ]);
    }
}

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
            let initial_ghc = guard.read_u32(AHCI_REG_GHC).map_err(|_| KernReturn::Failure)?;
            guard
                .write_u32(AHCI_REG_GHC, initial_ghc | (1 << 31))
                .map_err(|_| KernReturn::Failure)?;

            let cap = guard.read_u32(AHCI_REG_CAP).map_err(|_| KernReturn::Failure)?;
            let ghc = guard.read_u32(AHCI_REG_GHC).map_err(|_| KernReturn::Failure)?;
            let pi = guard.read_u32(AHCI_REG_PI).map_err(|_| KernReturn::Failure)?;
            let vs = guard.read_u32(AHCI_REG_VS).map_err(|_| KernReturn::Failure)?;
            (cap, ghc, pi, vs)
        };

        let cmd_list_dma: DmaCoherent<[u64; 32]> =
            DmaCoherent::alloc_zeroed().map_err(|_| KernReturn::ResourceShortage)?;
        let dma_iova = cmd_list_dma.iova();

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
            _cmd_list_dma: cmd_list_dma,
            shared_telemetry_page: IrqSpinLock::new(shm_page),
            shared_telemetry_phys: shm_phys,
            sync_calls: AtomicU64::new(0),
            closed_sessions: AtomicU32::new(0),
        });
        hw.sync_telemetry_page();

        kprintln!(
            "Q35AhciDriver (.rkext M3) bound {:04x}:{:04x} ABAR=0x{:x} VS=0x{:08x} SHM=0x{:x}",
            dev.vendor_id,
            dev.device_id,
            bar5_meta.phys_addr,
            vs,
            shm_phys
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
            "ClosedClientSessions",
            OsValue::u32(self.hw.closed_sessions.load(Ordering::Acquire)),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(AhciUserClient {
            hw: Arc::clone(&self.hw),
        }))
    }
}

struct AhciUserClient {
    hw: Arc<AhciHwState>,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

impl UserClient for AhciUserClient {
    fn client_class_name(&self) -> &'static str {
        "AppleAHCIUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &AHCI_USER_CLIENT_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        self.hw.sync_calls.fetch_add(1, Ordering::AcqRel);
        self.hw.sync_telemetry_page();

        match selector {
            K_AHCI_METHOD_GET_INFO => {
                args.scalars_out.push(self.hw.vs as u64);
                args.scalars_out.push(self.hw.cap as u64);
                args.scalars_out.push(self.hw.pi as u64);
                args.scalars_out.push(self.hw.dma_iova);
                Ok(())
            }
            K_AHCI_METHOD_READ_REG => {
                let offset = args.scalars_in[0] as usize;
                if offset > 0x180 || (offset & 3) != 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                let guard = self.hw.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
                let val = guard.read_u32(offset).map_err(|_| KernReturn::Failure)?;
                args.scalars_out.push(val as u64);
                Ok(())
            }
            K_AHCI_METHOD_BULK_OOL_CHECKSUM => {
                let hash = fnv1a_64(args.struct_in);
                args.scalars_out.push(hash);
                args.scalars_out.push(args.struct_in.len() as u64);
                // Emit 5120-byte (`> 4096B`) variable-length diagnostic report for MIG 2872 / OOL output!
                let mut report = vec![0xA5u8; 5120];
                report[0..8].copy_from_slice(&hash.to_le_bytes());
                report[8..16].copy_from_slice(&(self.hw.vs as u64).to_le_bytes());
                args.struct_out.extend_from_slice(&report);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn call_async<'a>(
        &'a self,
        selector: u32,
        args: OwnedMethodArgs,
    ) -> Pin<Box<dyn Future<Output = Result<AsyncResult, KernReturn>> + Send + 'a>> {
        let hw = Arc::clone(&self.hw);
        Box::pin(async move {
            if selector != K_AHCI_METHOD_ASYNC_PORT_SCAN {
                return Err(KernReturn::IoUnsupported);
            }
            let port_idx = (args.scalars_in[0] as usize).min(5);
            // Cooperatively yield on `KernelExecutor` simulating hardware IRQ wait!
            YieldOnce::new().await;

            let guard = hw.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
            let pi = guard.read_u32(AHCI_REG_PI).map_err(|_| KernReturn::Failure)?;
            let ssts_off = AHCI_PORT0_SSTS + port_idx * 0x80;
            let ssts = guard.read_u32(ssts_off).map_err(|_| KernReturn::Failure)?;
            Ok(AsyncResult {
                scalars_out: vec![hw.vs as u64, pi as u64, ssts as u64],
                struct_out: Vec::new(),
            })
        })
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type == 0 {
            self.hw.sync_telemetry_page();
            Ok(SharedMemGrant {
                phys_frames: vec![self.hw.shared_telemetry_phys],
                writable: false,
            })
        } else {
            Err(KernReturn::IoBadArgument)
        }
    }

    fn call_trap(
        &self,
        index: u32,
        p1: u64,
        _p2: u64,
        _p3: u64,
        _p4: u64,
        _p5: u64,
        _p6: u64,
    ) -> Result<u64, KernReturn> {
        if index == 0 {
            let guard = self.hw.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
            let vs = guard.read_u32(AHCI_REG_VS).map_err(|_| KernReturn::Failure)?;
            Ok((vs as u64) ^ p1)
        } else {
            Err(KernReturn::IoUnsupported)
        }
    }

    fn client_close(&self) {
        self.hw.closed_sessions.fetch_add(1, Ordering::AcqRel);
    }
}

fn rkext_init(api: &PciRkextKernelApi) -> Result<(), i32> {
    let bound = (api.register_pci_driver)(&api.pci_manager, Arc::new(Q35AhciDriver));
    kprintln!(
        "drv-q35-ahci-rkext (M3) initialized via ELF relocation (bound {} AHCI device(s))",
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
