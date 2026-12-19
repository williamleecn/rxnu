#![forbid(unsafe_code)]

use super::*;

pub(super) struct AhciUserClient {
    pub(super) hw: Arc<AhciHwState>,
    pub(super) is_privileged: bool,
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
