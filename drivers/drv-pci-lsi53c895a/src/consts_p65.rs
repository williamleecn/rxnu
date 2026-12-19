#![forbid(unsafe_code)]
use crate::{LSI53C_DMA_IOVA_BASE, LSI_SCRIPTS_DBC_MASK, LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD, SCSI_INQUIRY_DEFAULT_ALLOC_LEN, SCSI_OP_INQUIRY, VTD_LSI53C_DOMAIN_ID};
// Phase LXV (`M325`) modularity split extracted from `consts.rs`.

pub const IOREG_LSI53C_CLASS: &str = "AppleLsi53c895aSCSI";
pub const IOREG_LSI53C_DRIVER_NAME: &str = "drv-pci-lsi53c895a";
pub const IOREG_LSI53C_BUNDLE_ID: &str = "com.rxnu.driver.AppleLsi53c895aSCSI";
pub const IOREG_LSI53C_TRANSPORT: &str = "PCIe-MMIO-DMA-SCRIPTS-Ultra2WideSCSI";

// ---------------------------------------------------------------------------
// `8B` `LsiScriptsInsnWire` & `16B` `LsiScsiCdbWire` Bus-Master DMA Wire Codecs
// ---------------------------------------------------------------------------

/// 8-byte LSI 53C895A RISC SCRIPTS DMA instruction word pair (`DCMD|DBC` + `DSPS` address).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct LsiScriptsInsnWire {
    pub dcmd_dbc: u32,
    pub dsps_addr: u32,
}

impl LsiScriptsInsnWire {
    pub const SIZE: usize = 8;

    #[inline]
    pub const fn new(dcmd_dbc: u32, dsps_addr: u32) -> Self {
        Self {
            dcmd_dbc,
            dsps_addr,
        }
    }

    /// Packs an 8-bit `DCMD` (`[31:24]`), 24-bit `DBC` byte count (`[23:0]`), and 32-bit `DSPS` IOVA.
    #[inline]
    pub const fn from_dcmd_dbc(dcmd: u8, dbc24: u32, dsps_addr: u32) -> Self {
        Self {
            dcmd_dbc: ((dcmd as u32) << 24) | (dbc24 & LSI_SCRIPTS_DBC_MASK),
            dsps_addr,
        }
    }

    /// Constructs a `CMD`-phase Block Move SCRIPTS instruction targeting a 16-byte `LsiScsiCdbWire` IOVA.
    #[inline]
    pub const fn new_cmd_move(cdb_iova32: u32, cdb_len: u32) -> Self {
        Self::from_dcmd_dbc(LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD, cdb_len, cdb_iova32)
    }

    #[inline]
    pub const fn dcmd(&self) -> u8 {
        (self.dcmd_dbc >> 24) as u8
    }

    #[inline]
    pub const fn dbc(&self) -> u32 {
        self.dcmd_dbc & LSI_SCRIPTS_DBC_MASK
    }

    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.dcmd_dbc.to_le_bytes());
        out[4..8].copy_from_slice(&self.dsps_addr.to_le_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            dcmd_dbc: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            dsps_addr: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// 16-byte padded SCSI Command Descriptor Block (`CDB`) staged in VT-d Domain `32` DMA memory.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct LsiScsiCdbWire {
    pub cdb: [u8; 16],
}

impl LsiScsiCdbWire {
    pub const SIZE: usize = 16;

    /// Constructs a 16-byte padded SPC-3 `INQUIRY` (`0x12`) CDB with `alloc_len` at `cdb[4]`.
    #[inline]
    pub const fn new_inquiry(alloc_len: u8) -> Self {
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_INQUIRY;
        cdb[4] = alloc_len;
        Self { cdb }
    }

    /// Constructs a 16-byte padded CDB for `scsi_opcode` (populating default `36B` `alloc_len` for `INQUIRY`).
    #[inline]
    pub const fn for_opcode(scsi_opcode: u8) -> Self {
        if scsi_opcode == SCSI_OP_INQUIRY {
            Self::new_inquiry(SCSI_INQUIRY_DEFAULT_ALLOC_LEN)
        } else {
            let mut cdb = [0u8; 16];
            cdb[0] = scsi_opcode;
            Self { cdb }
        }
    }

    #[inline]
    pub const fn opcode(&self) -> u8 {
        self.cdb[0]
    }

    pub fn encode(&self) -> [u8; 16] {
        self.cdb
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::SIZE {
            return None;
        }
        let mut cdb = [0u8; 16];
        cdb.copy_from_slice(&raw[0..16]);
        Some(Self { cdb })
    }
}

/// Lock-free `SeqLock`-published telemetry snapshot for `AppleLsi53c895aSCSI`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Lsi53cTelemetry {
    pub online: bool,
    pub vtd_domain_id: u16,
    pub iova_base: u64,
    pub initiator_id: u8,
    pub scratcha_sig: u32,
    pub sram_bytes: u32,
    pub scripts_probes: u64,
}

impl Lsi53cTelemetry {
    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            online: false,
            vtd_domain_id: VTD_LSI53C_DOMAIN_ID,
            iova_base: LSI53C_DMA_IOVA_BASE,
            initiator_id: 0,
            scratcha_sig: 0,
            sram_bytes: 0,
            scripts_probes: 0,
        }
    }
}
