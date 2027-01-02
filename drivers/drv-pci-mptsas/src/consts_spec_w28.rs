#![forbid(unsafe_code)]

//! Wave 28 Track 4 (Phase 171) — LSI Fusion-MPT SAS (`0x1000:0x0054`) MPI / MPI 2.0
//! additional function codes and Simple 64-bit SGE flags-length encoder/decoder.

/// Additional MPI / MPI 2.0 message function codes.
pub const MPI_FUNCTION_EVENT_ACK: u8 = 0x08;
pub const MPI_FUNCTION_FW_DOWNLOAD: u8 = 0x09;
pub const MPI_FUNCTION_SAS_IO_UNIT_CONTROL: u8 = 0x1B;

/// Bit shift of the 8-bit `Flags` field inside a 32-bit `FlagsLength` word.
pub const MPI_SGE_FLAGS_SHIFT: u32 = 24;

/// Packs 8-bit `flags` and 24-bit `length` into a Fusion-MPT `FlagsLength` word.
#[inline]
pub const fn mpi_encode_sge_flags_length(flags: u8, length: u32) -> u32 {
    ((flags as u32) << MPI_SGE_FLAGS_SHIFT) | (length & crate::MPI_SGE_LENGTH_MASK)
}

/// Unpacks a Fusion-MPT `FlagsLength` word into `(flags, length_24bit)`.
#[inline]
pub const fn mpi_decode_sge_flags_length(flags_length: u32) -> (u8, u32) {
    (
        (flags_length >> MPI_SGE_FLAGS_SHIFT) as u8,
        flags_length & crate::MPI_SGE_LENGTH_MASK,
    )
}

/// Extracts the 4-bit IOC state (`bits 31:28`) from the `DOORBELL` register value.
#[inline]
pub const fn mpi_ioc_state(doorbell: u32) -> u32 {
    doorbell & crate::MPI_IOC_STATE_MASK
}

/// Masks off the `IOCStatus` log-info bit (`bit 15`).
#[inline]
pub const fn mpi_ioc_status_code(raw: u16) -> u16 {
    raw & crate::MPI_IOCSTATUS_MASK
}
