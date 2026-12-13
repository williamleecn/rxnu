#![forbid(unsafe_code)]

//! Stage M159 (`v30.4.0`) — LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI I/O Processor
//! (`-device lsi53c895a,id=lsi0`, PCI `1000:0012`, Class `0x0100`), Intel VT-d IOMMU Domain `32`
//! (`IOVA = 0x4900_0000`), `BAR1` `1 KiB` (`0x400`) 32-Bit MMIO Operating Register Map & `BAR2`
//! `8 KiB` (`0x2000`) 32-Bit MMIO RISC SCRIPTS SRAM (`QEMU hw/scsi/lsi53c895a.c`), `8B`
//! `LsiScriptsInsnWire` & `16B` `LsiScsiCdbWire` Bus-Master DMA Wire Codecs, and Lock-Free
//! `Lsi53cTelemetry` Snapshot.

/// LSI / Symbios Logic (formerly NCR Microelectronics) PCI Vendor ID (`1000:0012`).
pub const LSI53C_PCI_VENDOR_ID: u16 = 0x1000;

/// LSI / Symbios Logic `53C895A` Ultra2 Wide SCSI I/O Processor PCI Device ID (`1000:0012`).
pub const LSI53C_PCI_DEVICE_ID: u16 = 0x0012;

/// PCI Base Class Code for Mass Storage Controllers (`0x01`).
pub const LSI53C_PCI_CLASS: u8 = 0x01;

/// PCI Subclass Code for SCSI Bus Controllers (`0x00`).
pub const LSI53C_PCI_SUBCLASS: u8 = 0x00;

/// PCI Programming Interface for Parallel / Ultra2 Wide SCSI Controllers (`0x00`).
pub const LSI53C_PCI_PROG_IF: u8 = 0x00;

/// Isolated Intel VT-d IOMMU Domain ID assigned to `drv-pci-lsi53c895a` (`Domain 32`).
pub const VTD_LSI53C_DOMAIN_ID: u16 = 32;

/// Base Intel VT-d IOVA (`0x4900_0000 < 4 GiB`) mapped in Domain `32` for the `8 KiB` (`2`-page)
/// `DmaCoherent` region (RISC SCRIPTS instruction ring + 16-byte SCSI CDB table + 4 KiB data buffer).
pub const LSI53C_DMA_IOVA_BASE: u64 = 0x0000_0000_4900_0000;

/// Byte size of each 4 KiB `DmaCoherent` page mapped under VT-d Domain `32`.
pub const LSI53C_DMA_PAGE_BYTES: usize = 4096;

/// Number of 4 KiB `DmaCoherent` pages (`2` pages = `8 KiB`) mapped in VT-d Domain `32`.
pub const LSI53C_DMA_NUM_PAGES: usize = 2;

/// Total byte size (`8 KiB` = `8192` bytes) of the `drv-pci-lsi53c895a` VT-d Domain `32` DMA region.
pub const LSI53C_DMA_REGION_BYTES: usize = LSI53C_DMA_PAGE_BYTES * LSI53C_DMA_NUM_PAGES;

/// Page index (`0`, `+0x0000`) holding the `8B` `LsiScriptsInsnWire` + `16B` `LsiScsiCdbWire` rings.
pub const LSI53C_DMA_SCRIPTS_PAGE_IDX: usize = 0;

/// Page index (`1`, `+0x1000`) holding the 4 KiB SCSI INQUIRY / data transfer DMA buffer (`0x4900_1000`).
pub const LSI53C_DMA_DATA_PAGE_IDX: usize = 1;

/// Number of rotating SCRIPTS / SCSI CDB probe slots (`8`) staged in DMA Page `0` and `BAR2` SRAM.
pub const LSI53C_SCRIPTS_RING_SLOTS: usize = 8;

/// Byte offset (`0x0000`) in DMA Page `0` / `BAR2` SRAM of the `8 x 8B` `LsiScriptsInsnWire` ring.
pub const LSI53C_SCRIPTS_RING_OFFSET: usize = 0x0000;

/// Byte offset (`0x0100`) in DMA Page `0` / `BAR2` SRAM of the `8 x 16B` `LsiScsiCdbWire` table.
pub const LSI53C_CDB_RING_OFFSET: usize = 0x0100;

/// Base VT-d IOVA (`0x4900_0000`) of the `LsiScriptsInsnWire` ring.
pub const LSI53C_SCRIPTS_RING_IOVA_BASE: u64 =
    LSI53C_DMA_IOVA_BASE + (LSI53C_SCRIPTS_RING_OFFSET as u64);

/// Base VT-d IOVA (`0x4900_0100`) of the `LsiScsiCdbWire` SCSI CDB table.
pub const LSI53C_CDB_RING_IOVA_BASE: u64 = LSI53C_DMA_IOVA_BASE + (LSI53C_CDB_RING_OFFSET as u64);

/// Byte offset (`0x1000`) from `LSI53C_DMA_IOVA_BASE` to the 4 KiB SCSI data buffer (`0x4900_1000`).
pub const LSI53C_DATA_BUF_OFFSET: usize = 0x1000;

/// Base VT-d IOVA (`0x4900_1000`) of the 4 KiB SCSI data transfer buffer.
pub const LSI53C_DATA_BUF_IOVA: u64 = LSI53C_DMA_IOVA_BASE + (LSI53C_DATA_BUF_OFFSET as u64);

/// Byte capacity (`4096` bytes) of the SCSI data transfer buffer at `0x4900_1000`.
pub const LSI53C_DATA_BUF_BYTES: usize = 4096;

// ---------------------------------------------------------------------------
// Authentic QEMU `hw/scsi/lsi53c895a.c` `BAR1` (`0x400`) & `BAR2` (`0x2000`) MMIO Map
// ---------------------------------------------------------------------------

/// Primary PCI BAR index (`BAR1`, `1 KiB` 32-bit MMIO) exposing LSI 53C895A Operating Registers.
pub const LSI53C_BAR1_MMIO_INDEX: usize = 1;

/// Full byte size (`1 KiB` = `0x400`) of the QEMU `lsi53c895a` `BAR1` Operating Register MMIO window.
pub const LSI53C_BAR1_MMIO_BYTES: usize = 0x0400;

/// Minimum MMIO BAR aperture (`0x80` = `128` bytes) covering all LSI 53C895A Operating Registers.
pub const LSI53C_MIN_MMIO_BYTES: usize = 0x0080;

/// Secondary PCI BAR index (`BAR2`, `8 KiB` 32-bit MMIO) exposing on-chip RISC SCRIPTS SRAM.
pub const LSI53C_BAR2_SRAM_INDEX: usize = 2;

/// Byte capacity (`8192` bytes = `8 KiB`) of the `BAR2` on-chip RISC SCRIPTS SRAM (`ram_io`).
pub const LSI_SCRIPTS_SRAM_BYTES: u32 = 8192;

/// BAR1 `+0x00`: SCSI Control Zero (`SCNTL0` — Arbitration, Start, Parity).
pub const LSI_REG_SCNTL0: usize = 0x00;

/// BAR1 `+0x01`: SCSI Control One (`SCNTL1` — Connected, SCSI Bus Reset, Extra Clock Cycle).
pub const LSI_REG_SCNTL1: usize = 0x01;

/// BAR1 `+0x02`: SCSI Control Two (`SCNTL2` — Wide SCSI Send/Receive, Disconnect).
pub const LSI_REG_SCNTL2: usize = 0x02;

/// BAR1 `+0x03`: SCSI Control Three (`SCNTL3` — Ultra2 Clock Conversion Factor).
pub const LSI_REG_SCNTL3: usize = 0x03;

/// BAR1 `+0x04`: SCSI Chip ID (`SCID` — Host Initiator SCSI ID & Reselection Enable).
pub const LSI_REG_SCID: usize = 0x04;

/// Default LSI 53C895A Host Initiator SCSI Bus ID (`7` on 16-target Ultra2 Wide SCSI bus).
pub const LSI_INITIATOR_ID_DEFAULT: u8 = 7;

/// Bit mask (`0x0F`) extracting the 4-bit Ultra2 Wide SCSI Initiator ID (`0..=15`) from `LSI_REG_SCID`.
pub const LSI_INITIATOR_ID_MASK: u8 = 0x0F;

/// `LSI_REG_SCID` bit `6` (`0x40`): Enable Response to Reselection (`RRE`).
pub const SCID_RRE: u8 = 0x40;

/// `LSI_REG_SCID` bit `5` (`0x20`): Enable Response to Selection (`SRE`).
pub const SCID_SRE: u8 = 0x20;

/// BAR1 `+0x05`: SCSI Transfer (`SXFER`).
pub const LSI_REG_SXFER: usize = 0x05;

/// BAR1 `+0x06`: SCSI Destination ID (`SDID`).
pub const LSI_REG_SDID: usize = 0x06;

/// BAR1 `+0x07`: General Purpose (`GPREG`).
pub const LSI_REG_GPREG: usize = 0x07;

/// BAR1 `+0x0A`: SCSI Selector ID (`SSID`).
pub const LSI_REG_SSID: usize = 0x0A;

/// BAR1 `+0x0B`: SCSI Bus Control Lines (`SBCL`).
pub const LSI_REG_SBCL: usize = 0x0B;

/// BAR1 `+0x0C`: DMA Status (`DSTAT`).
pub const LSI_REG_DSTAT: usize = 0x0C;

/// BAR1 `+0x0D`: SCSI Status Zero (`SSTAT0`).
pub const LSI_REG_SSTAT0: usize = 0x0D;

/// BAR1 `+0x0E`: SCSI Status One (`SSTAT1`).
pub const LSI_REG_SSTAT1: usize = 0x0E;

/// BAR1 `+0x0F`: SCSI Status Two (`SSTAT2`).
pub const LSI_REG_SSTAT2: usize = 0x0F;

/// BAR1 `+0x10`: Data Structure Address (`DSA`, 32-bit Table Indirect base pointer).
pub const LSI_REG_DSA: usize = 0x10;

/// BAR1 `+0x14`: Interrupt Status (`ISTAT` — Software Reset, Abort, Signal Process, SIP/DIP).
pub const LSI_REG_ISTAT: usize = 0x14;

/// `LSI_REG_ISTAT` bit `7` (`0x80`): Abort Current Operation (`ABRT`).
pub const LSI_ISTAT_ABRT: u8 = 0x80;

/// `LSI_REG_ISTAT` bit `6` (`0x40`): Software Reset (`SRST` — triggers QEMU `lsi_soft_reset`).
pub const LSI_ISTAT_SRST: u8 = 0x40;

/// `LSI_REG_ISTAT` bit `5` (`0x20`): Signal Process (`SIGP`).
pub const LSI_ISTAT_SIGP: u8 = 0x20;

/// `LSI_REG_ISTAT` bit `3` (`0x08`): Connected to SCSI Target (`CON`).
pub const LSI_ISTAT_CON: u8 = 0x08;

/// `LSI_REG_ISTAT` bit `2` (`0x04`): Interrupt-on-the-Fly (`INTF`).
pub const LSI_ISTAT_INTF: u8 = 0x04;

/// `LSI_REG_ISTAT` bit `1` (`0x02`): SCSI Interrupt Pending (`SIP`).
pub const LSI_ISTAT_SIP: u8 = 0x02;

/// `LSI_REG_ISTAT` bit `0` (`0x01`): DMA Interrupt Pending (`DIP`).
pub const LSI_ISTAT_DIP: u8 = 0x01;

/// BAR1 `+0x18`: Chip Test Zero (`CTEST0`).
pub const LSI_REG_CTEST0: usize = 0x18;

/// BAR1 `+0x19`: Chip Test One (`CTEST1`).
pub const LSI_REG_CTEST1: usize = 0x19;

/// BAR1 `+0x1A`: Chip Test Two (`CTEST2`).
pub const LSI_REG_CTEST2: usize = 0x1A;

/// BAR1 `+0x1B`: Chip Test Three (`CTEST3`).
pub const LSI_REG_CTEST3: usize = 0x1B;

/// BAR1 `+0x1C`: Temporary Stack (`TEMP`, 32-bit SCRIPTS `CALL`/`RETURN` register).
pub const LSI_REG_TEMP: usize = 0x1C;

/// BAR1 `+0x20`: DMA FIFO (`DFIFO`).
pub const LSI_REG_DFIFO: usize = 0x20;

/// BAR1 `+0x24`: DMA Byte Counter (`DBC`, 24-bit `[23:0]`).
pub const LSI_REG_DBC: usize = 0x24;

/// BAR1 `+0x27`: DMA Command (`DCMD`, `[31:24]` top byte of first SCRIPTS word).
pub const LSI_REG_DCMD: usize = 0x27;

/// BAR1 `+0x28`: DMA Next Address for Data (`DNAD`, 32-bit).
pub const LSI_REG_DNAD: usize = 0x28;

/// BAR1 `+0x2C`: DMA SCRIPTS Pointer (`DSP`, 32-bit).
///
/// SAFETY NOTE: Writing `LSI_REG_DSP` (`0x2C..=0x2F`) immediately triggers QEMU's synchronous
/// `lsi_execute_script()` RISC SCRIPTS execution loop; drivers MUST NOT write `LSI_REG_DSP` during
/// bounded initialization or offline SCRIPTS staging probes.
pub const LSI_REG_DSP: usize = 0x2C;

/// BAR1 `+0x30`: DMA SCRIPTS Pointer Save (`DSPS`, 32-bit second SCRIPTS word).
pub const LSI_REG_DSPS: usize = 0x30;

/// BAR1 `+0x34`: General Purpose Scratchpad A (`SCRATCHA`, 32-bit RW register).
pub const LSI_REG_SCRATCHA: usize = 0x34;

/// Canonical 32-bit `"SCSI"` signature (`0x5343_5349`) written to and verified via `LSI_REG_SCRATCHA`.
pub const LSI_SCRATCHA_MAGIC: u32 = 0x5343_5349;

/// BAR1 `+0x38`: DMA Mode (`DMODE`).
pub const LSI_REG_DMODE: usize = 0x38;

/// BAR1 `+0x39`: DMA Interrupt Enable (`DIEN` — `0x00` masks all DMA interrupts).
pub const LSI_REG_DIEN: usize = 0x39;

/// BAR1 `+0x3A`: DMA Watchdog Timer (`DWT`).
pub const LSI_REG_DWT: usize = 0x3A;

/// BAR1 `+0x3B`: DMA Control (`DCNTL`).
pub const LSI_REG_DCNTL: usize = 0x3B;

/// BAR1 `+0x40`: SCSI Interrupt Enable Zero (`SIEN0` — `0x00` masks all SCSI group-0 interrupts).
pub const LSI_REG_SIEN0: usize = 0x40;

/// BAR1 `+0x41`: SCSI Interrupt Enable One (`SIEN1` — `0x00` masks all SCSI group-1 interrupts).
pub const LSI_REG_SIEN1: usize = 0x41;

/// BAR1 `+0x42`: SCSI Interrupt Status Zero (`SIST0`).
pub const LSI_REG_SIST0: usize = 0x42;

/// BAR1 `+0x43`: SCSI Interrupt Status One (`SIST1`).
pub const LSI_REG_SIST1: usize = 0x43;

/// BAR1 `+0x4C`: SCSI Test Zero (`STEST0`).
pub const LSI_REG_STEST0: usize = 0x4C;

/// BAR1 `+0x4D`: SCSI Test One (`STEST1`).
pub const LSI_REG_STEST1: usize = 0x4D;

/// BAR1 `+0x4E`: SCSI Test Two (`STEST2`).
pub const LSI_REG_STEST2: usize = 0x4E;

/// BAR1 `+0x4F`: SCSI Test Three (`STEST3`).
pub const LSI_REG_STEST3: usize = 0x4F;

/// BAR1 `+0x5C`: General Purpose Scratchpad B (`SCRATCHB`, 32-bit RW register).
pub const LSI_REG_SCRATCHB: usize = 0x5C;

// ---------------------------------------------------------------------------
// SCSI Command Descriptor Block (CDB) Opcodes & LSI RISC SCRIPTS `DCMD` Encodings
// ---------------------------------------------------------------------------

/// SCSI Primary Command `0x00`: `TEST UNIT READY` (6-byte CDB).
pub const SCSI_OP_TEST_UNIT_READY: u8 = 0x00;

/// SCSI Primary Command `0x03`: `REQUEST SENSE` (6-byte CDB).
pub const SCSI_OP_REQUEST_SENSE: u8 = 0x03;

/// SCSI Primary Command `0x12`: `INQUIRY` (6-byte CDB, standard 36-byte allocation length).
pub const SCSI_OP_INQUIRY: u8 = 0x12;

/// SCSI Primary Command `0x1A`: `MODE SENSE (6)` (6-byte CDB).
pub const SCSI_OP_MODE_SENSE_6: u8 = 0x1A;

/// SCSI Block Command `0x25`: `READ CAPACITY (10)` (10-byte CDB).
pub const SCSI_OP_READ_CAPACITY_10: u8 = 0x25;

/// SCSI Block Command `0x28`: `READ (10)` (10-byte CDB).
pub const SCSI_OP_READ_10: u8 = 0x28;

/// SCSI Block Command `0x2A`: `WRITE (10)` (10-byte CDB).
pub const SCSI_OP_WRITE_10: u8 = 0x2A;

/// SCSI Primary Command `0xA0`: `REPORT LUNS` (12-byte CDB).
pub const SCSI_OP_REPORT_LUNS: u8 = 0xA0;

/// Reserved invalid SCSI opcode (`0xFF`) rejected by `stage_scripts_probe` with `InvalidArgument`.
pub const SCSI_OP_INVALID: u8 = 0xFF;

/// Standard 36-byte allocation length (`0x24`) for SPC-3 `INQUIRY` CDBs.
pub const SCSI_INQUIRY_DEFAULT_ALLOC_LEN: u8 = 36;

/// LSI RISC SCRIPTS `DCMD` (`[31:24]`) for Block Move in `DATA IN` phase (`0x01`).
pub const LSI_SCRIPTS_DCMD_BLOCK_MOVE_DATA_IN: u8 = 0x01;

/// LSI RISC SCRIPTS `DCMD` (`[31:24]`) for Block Move in `CMD` phase (`0x02`).
pub const LSI_SCRIPTS_DCMD_BLOCK_MOVE_CMD: u8 = 0x02;

/// LSI RISC SCRIPTS `DCMD` (`[31:24]`) for Transfer Control Jump / NOP (`0x80`).
pub const LSI_SCRIPTS_DCMD_JUMP_NOP: u8 = 0x80;

/// 24-bit mask (`0x00FF_FFFF`) extracting `DBC` from `LsiScriptsInsnWire::dcmd_dbc`.
pub const LSI_SCRIPTS_DBC_MASK: u32 = 0x00FF_FFFF;

// ---------------------------------------------------------------------------
// IORegistry Metadata Constants (`AppleLsi53c895aSCSI`)
// ---------------------------------------------------------------------------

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
