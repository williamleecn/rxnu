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

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use bus_pcie::{PciBus, PciDevice, PciMatchRule, PciRkextKernelApi};
pub use consts::*;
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

struct AhciDmaRing {
    /// `[0..1024]`: Command List (`PxCLB`), `[1024..1280]`: Received FIS (`PxFB`),
    /// `[2048..2176]`: Command Table 0 `CFIS`, `[2176..2432]`: `PRDT[0..16]` (`64 KiB` SG-DMA).
    cmd_fis_page: DmaCoherent<[u8; 4096]>,
    data_pages: Vec<DmaCoherent<[u8; 4096]>>,
    initialized_ports_mask: u32,
}

struct AhciHwState {
    abar_phys: u64,
    abar: Revocable<IoMem>,
    cap: u32,
    ghc: u32,
    pi: u32,
    vs: u32,
    dma_iova: u64,
    data_page_iovas: Vec<u64>,
    dma_ring: IrqSpinLock<AhciDmaRing>,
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
            0x5258_4E55_4D36_0010,
        ]);
    }

    fn ensure_port_rebased(
        &self,
        abar_io: &IoMem,
        ring: &mut AhciDmaRing,
        port: usize,
    ) -> Result<(), KernReturn> {
        if port >= 6 || (self.pi & (1 << port)) == 0 {
            return Err(KernReturn::IoNoDevice);
        }
        let pbase = 0x100 + port * 0x80;
        let ssts = abar_io
            .read_u32(pbase + PX_SSTS)
            .map_err(|_| KernReturn::IoNoDevice)?;
        if (ssts & 0x0F) != 0x03 {
            return Err(KernReturn::IoNoDevice);
        }
        if (ring.initialized_ports_mask & (1 << port)) != 0 {
            return Ok(());
        }

        let mut cmd = abar_io
            .read_u32(pbase + PX_CMD)
            .map_err(|_| KernReturn::Failure)?;
        cmd &= !(PX_CMD_ST | PX_CMD_FRE);
        abar_io
            .write_u32(pbase + PX_CMD, cmd)
            .map_err(|_| KernReturn::Failure)?;
        for _ in 0..200_000 {
            let c = abar_io
                .read_u32(pbase + PX_CMD)
                .map_err(|_| KernReturn::Failure)?;
            if (c & (PX_CMD_CR | PX_CMD_FR)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        let clb_pa = ring.cmd_fis_page.iova();
        let fb_pa = clb_pa + 1024;
        abar_io
            .write_u32(pbase + PX_CLB, clb_pa as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_CLBU, (clb_pa >> 32) as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_FB, fb_pa as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_FBU, (fb_pa >> 32) as u32)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_SERR, 0xFFFF_FFFF)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_IS, 0xFFFF_FFFF)
            .map_err(|_| KernReturn::Failure)?;

        let new_cmd = abar_io
            .read_u32(pbase + PX_CMD)
            .map_err(|_| KernReturn::Failure)?
            | PX_CMD_FRE
            | PX_CMD_ST;
        abar_io
            .write_u32(pbase + PX_CMD, new_cmd)
            .map_err(|_| KernReturn::Failure)?;
        ring.initialized_ports_mask |= 1 << port;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn exec_sata_dma_cmd(
        &self,
        port: usize,
        ata_cmd: u8,
        lba: u64,
        sector_count: u16,
        is_write: bool,
        byte_len: usize,
        write_payload: Option<&[u8]>,
        read_out: Option<&mut Vec<u8>>,
    ) -> Result<(), KernReturn> {
        if byte_len > AHCI_SG_MAX_BYTES {
            return Err(KernReturn::IoBadArgument);
        }
        let abar_io = self.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
        let mut ring = self.dma_ring.lock();
        self.ensure_port_rebased(&abar_io, &mut ring, port)?;

        let pbase = 0x100 + port * 0x80;
        for _ in 0..500_000 {
            let tfd = abar_io
                .read_u32(pbase + PX_TFD)
                .map_err(|_| KernReturn::Failure)?;
            if (tfd & 0x88) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        let num_prdt = if byte_len == 0 {
            0
        } else {
            (byte_len + AHCI_SG_PAGE_BYTES - 1) / AHCI_SG_PAGE_BYTES
        };

        if let Some(src) = write_payload {
            let mut rem = src.len();
            let mut off = 0usize;
            for pg_idx in 0..num_prdt {
                let take = rem.min(AHCI_SG_PAGE_BYTES);
                let mut dpage = [0u8; AHCI_SG_PAGE_BYTES];
                dpage[..take].copy_from_slice(&src[off..off + take]);
                ring.data_pages[pg_idx].write(dpage);
                off += take;
                rem -= take;
            }
        }

        let clb_pa = ring.cmd_fis_page.iova();
        let ctba_pa = clb_pa + 2048;

        let mut cpage = [0u8; 4096];
        let prdtl = num_prdt as u32;
        let w_bit: u32 = if is_write { 1 << 6 } else { 0 };
        let hdr_dw0: u32 = 5u32 | w_bit | (prdtl << 16);
        cpage[0..4].copy_from_slice(&hdr_dw0.to_le_bytes());
        cpage[4..8].copy_from_slice(&0u32.to_le_bytes());
        cpage[8..16].copy_from_slice(&ctba_pa.to_le_bytes());

        let cfis = &mut cpage[2048..2068];
        cfis[0] = FIS_TYPE_REG_H2D;
        cfis[1] = 0x80;
        cfis[2] = ata_cmd;
        cfis[3] = 0;
        cfis[4] = (lba & 0xFF) as u8;
        cfis[5] = ((lba >> 8) & 0xFF) as u8;
        cfis[6] = ((lba >> 16) & 0xFF) as u8;
        cfis[7] = 1 << 6;
        cfis[8] = ((lba >> 24) & 0xFF) as u8;
        cfis[9] = ((lba >> 32) & 0xFF) as u8;
        cfis[10] = ((lba >> 40) & 0xFF) as u8;
        cfis[11] = 0;
        cfis[12] = (sector_count & 0xFF) as u8;
        cfis[13] = ((sector_count >> 8) & 0xFF) as u8;

        let mut rem_bytes = byte_len;
        for pg_idx in 0..num_prdt {
            let seg_len = rem_bytes.min(AHCI_SG_PAGE_BYTES);
            let data_pa = ring.data_pages[pg_idx].iova();
            let p_off = 2048 + 0x80 + pg_idx * 16;
            let prdt_e = &mut cpage[p_off..p_off + 16];
            prdt_e[0..8].copy_from_slice(&data_pa.to_le_bytes());
            prdt_e[8..12].copy_from_slice(&0u32.to_le_bytes());
            prdt_e[12..16].copy_from_slice(&((seg_len - 1) as u32).to_le_bytes());
            rem_bytes -= seg_len;
        }
        ring.cmd_fis_page.write(cpage);

        abar_io
            .write_u32(pbase + PX_IS, 0xFFFF_FFFF)
            .map_err(|_| KernReturn::Failure)?;
        abar_io
            .write_u32(pbase + PX_CI, 1)
            .map_err(|_| KernReturn::Failure)?;

        let mut completed = false;
        for _ in 0..5_000_000 {
            let is = abar_io
                .read_u32(pbase + PX_IS)
                .map_err(|_| KernReturn::Failure)?;
            if (is & PX_IS_TFES) != 0 {
                return Err(KernReturn::Failure);
            }
            let ci = abar_io
                .read_u32(pbase + PX_CI)
                .map_err(|_| KernReturn::Failure)?;
            if (ci & 1) == 0 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            return Err(KernReturn::Failure);
        }

        if let Some(out_vec) = read_out {
            out_vec.reserve(byte_len);
            let mut rem = byte_len;
            for pg_idx in 0..num_prdt {
                let take = rem.min(AHCI_SG_PAGE_BYTES);
                let dpage = ring.data_pages[pg_idx].read();
                out_vec.extend_from_slice(&dpage[..take]);
                rem -= take;
            }
        }

        Ok(())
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

struct AhciUserClient {
    hw: Arc<AhciHwState>,
    is_privileged: bool,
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
                let reg_off = args.scalars_in[0] as usize;
                let guard = self.hw.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
                let val = guard
                    .read_u32(reg_off)
                    .map_err(|_| KernReturn::IoBadArgument)?;
                args.scalars_out.push(val as u64);
                Ok(())
            }
            K_AHCI_METHOD_BULK_OOL_CHECKSUM => {
                if args.struct_in.len() <= 4096 {
                    return Err(KernReturn::IoBadArgument);
                }
                let hash = fnv1a_64(args.struct_in);
                args.scalars_out.push(hash);
                args.scalars_out.push(args.struct_in.len() as u64);

                let mut report = vec![0u8; 5120];
                report[0..8].copy_from_slice(&AHCI_SHARED_MEM_MAGIC.to_le_bytes());
                report[8..16].copy_from_slice(&hash.to_le_bytes());
                report[16..24].copy_from_slice(&(self.hw.vs as u64).to_le_bytes());
                report[24..32].copy_from_slice(&(args.struct_in.len() as u64).to_le_bytes());
                args.struct_out.extend_from_slice(&report);
                Ok(())
            }
            K_AHCI_METHOD_READ_SECTORS_DMA => {
                if !self.is_privileged {
                    return Err(KernReturn::IoNotPrivileged);
                }
                let port = args.scalars_in[0] as usize;
                let lba = args.scalars_in[1];
                let byte_len = args.scalars_in[2] as usize;
                if byte_len == 0 || byte_len > AHCI_SG_MAX_BYTES || (byte_len % 512) != 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                let sec_cnt = (byte_len / 512) as u16;
                self.hw.exec_sata_dma_cmd(
                    port,
                    ATA_CMD_READ_DMA_EXT,
                    lba,
                    sec_cnt,
                    false,
                    byte_len,
                    None,
                    Some(args.struct_out),
                )?;
                args.scalars_out.push(byte_len as u64);
                Ok(())
            }
            K_AHCI_METHOD_WRITE_SECTORS_DMA => {
                if !self.is_privileged {
                    return Err(KernReturn::IoNotPrivileged);
                }
                let port = args.scalars_in[0] as usize;
                let lba = args.scalars_in[1];
                let byte_len = args.struct_in.len();
                if byte_len == 0 || byte_len > AHCI_SG_MAX_BYTES || (byte_len % 512) != 0 {
                    return Err(KernReturn::IoBadArgument);
                }
                let sec_cnt = (byte_len / 512) as u16;
                self.hw.exec_sata_dma_cmd(
                    port,
                    ATA_CMD_WRITE_DMA_EXT,
                    lba,
                    sec_cnt,
                    true,
                    byte_len,
                    Some(args.struct_in),
                    None,
                )?;
                self.hw.exec_sata_dma_cmd(
                    port,
                    ATA_CMD_FLUSH_CACHE_EXT,
                    0,
                    0,
                    false,
                    0,
                    None,
                    None,
                )?;
                args.scalars_out.push(byte_len as u64);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn call_async(
        &self,
        selector: u32,
        args: OwnedMethodArgs,
    ) -> Pin<Box<dyn Future<Output = Result<AsyncResult, KernReturn>> + Send>> {
        let hw = Arc::clone(&self.hw);
        Box::pin(async move {
            if selector != K_AHCI_METHOD_ASYNC_PORT_SCAN {
                return Err(KernReturn::IoUnsupported);
            }
            let _port_idx = *args.scalars_in.first().ok_or(KernReturn::IoBadArgument)?;
            YieldOnce::new().await;
            let ssts = {
                let guard = hw.abar.try_access().ok_or(KernReturn::IoNoDevice)?;
                guard.read_u32(AHCI_PORT0_SSTS).unwrap_or(0)
            };
            Ok(AsyncResult {
                scalars_out: vec![hw.vs as u64, hw.pi as u64, ssts as u64],
                struct_out: Vec::new(),
            })
        })
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(SharedMemGrant {
            phys_frames: vec![self.hw.shared_telemetry_phys],
            writable: false,
        })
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
        if index != 0 {
            return Err(KernReturn::IoUnsupported);
        }
        Ok((self.hw.vs as u64) ^ p1)
    }

    fn client_close(&self) {
        self.hw.closed_sessions.fetch_add(1, Ordering::AcqRel);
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
