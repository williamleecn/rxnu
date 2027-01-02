#![forbid(unsafe_code)]

//! Wave 28 Track 4 (Phase 171) — Broadcom/LSI MegaRAID SAS (`0x1000:0x0060` /
//! `0x0079` / `0x005B`) complete MFI frame opcodes, `MR_DCMD_*` management opcodes,
//! and firmware state helpers.

/// Broadcom/LSI MegaRAID SAS 1078 (`0x1000:0x0060`), 2108 (`0x0079`), and 2208 (`0x005B`).
pub const MEGASAS_PCI_DEVICE_ID_1078: u16 = 0x0060;
pub const MEGASAS_PCI_DEVICE_ID_2108: u16 = crate::MEGASAS_PCI_DEVICE_ID;
pub const MEGASAS_PCI_DEVICE_ID_2208: u16 = 0x005B;

/// Additional MFI frame opcodes (`0x07..=0x09`).
pub const MFI_CMD_SMP: u8 = 0x07;
pub const MFI_CMD_STP: u8 = 0x08;
pub const MFI_CMD_NVME: u8 = 0x09;

/// Standard MFI command frame byte size (`64` bytes).
pub const MFI_FRAME_SIZE: usize = 64;

/// MegaRAID `MR_DCMD_*` management command opcodes.
pub const MR_DCMD_CTRL_GET_INFO: u32 = crate::MFI_DCMD_CTRL_GET_INFO;
pub const MR_DCMD_LD_GET_LIST: u32 = crate::MFI_DCMD_LD_GET_LIST;
pub const MR_DCMD_CTRL_CACHE_FLUSH: u32 = 0x0110_1000;
pub const MR_DCMD_CTRL_SHUTDOWN: u32 = 0x0105_0000;
pub const MFI_DCMD_CTRL_CACHE_FLUSH: u32 = MR_DCMD_CTRL_CACHE_FLUSH;
pub const MFI_DCMD_CTRL_SHUTDOWN: u32 = MR_DCMD_CTRL_SHUTDOWN;

/// Extracts the 4-bit MFI firmware state (`bits 31:28`) from `OSP0`.
#[inline]
pub const fn mfi_fw_state(osp0: u32) -> u32 {
    osp0 & crate::MFI_STATE_MASK
}

/// Returns `true` when `OSP0` indicates `MFI_STATE_OPERATIONAL`.
#[inline]
pub const fn mfi_is_operational(osp0: u32) -> bool {
    mfi_fw_state(osp0) == crate::MFI_STATE_OPERATIONAL
}

/// Returns `true` when `OSP0` indicates `MFI_STATE_FAULT`.
#[inline]
pub const fn mfi_is_fault(osp0: u32) -> bool {
    mfi_fw_state(osp0) == crate::MFI_STATE_FAULT
}

/// Returns `true` when `opcode` is a valid MFI frame command opcode (`0x00..=0x09`).
#[inline]
pub const fn mfi_is_valid_cmd(opcode: u8) -> bool {
    opcode <= MFI_CMD_NVME
}

/// Constructs a 16-byte `MfiSge64Wire` using the spec `(phys_addr, length, reserved)` tuple.
#[inline]
pub const fn mfi_sge64_from_parts(phys_addr: u64, length: u32, reserved: u32) -> crate::MfiSge64Wire {
    crate::MfiSge64Wire::new(phys_addr, length, reserved)
}
