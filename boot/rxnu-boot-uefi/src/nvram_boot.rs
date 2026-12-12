//! Stage M61 (`v11.1.0`) — UEFI Runtime Services NVRAM Harvester & `RXNV` Handoff Packer.
//!
//! Before `ExitBootServices`, harvests live UEFI Runtime variables from Apple NVRAM GUID
//! (`7C436110-AB2A-4BBB-A880-FE41995C9F82`), Apple System Boot GUID
//! (`40A0DDD2-77F8-4392-B4A3-1E7304206516`), and UEFI Global Variable GUID
//! (`8BE4DF61-93CA-11D2-AA0D-00E098032B8C`), or loads `\EFI\RXNU\NVRAM.BIN` from the ESP if present,
//! packing an IEEE CRC-32 authenticated `RXNV` binary image into `PlatformTables.apple_device_tree_phys`.

use crate::uefi_raw::*;

pub const RXNV_MAGIC: [u8; 4] = *b"RXNV";
pub const RXNV_VERSION: u32 = 1;
pub const RXNV_HEADER_SIZE: usize = 20;
pub const RXNV_HANDOFF_PAGES: usize = 2; // 8 KiB physical handoff buffer
pub const RXNV_HANDOFF_CAP: usize = RXNV_HANDOFF_PAGES * 4096;

pub const RXNV_TYPE_DATA: u8 = 0;
pub const RXNV_TYPE_STRING: u8 = 1;

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn append_rxnv_record(
    buf: &mut [u8],
    cursor: &mut usize,
    count: &mut u32,
    val_type: u8,
    key: &[u8],
    val: &[u8],
) -> bool {
    if key.is_empty() || key.len() > 255 || val.len() > 2048 {
        return false;
    }
    let rec_len = 8 + key.len() + val.len();
    if *cursor + rec_len > buf.len() {
        return false;
    }
    let pos = *cursor;
    buf[pos] = val_type;
    buf[pos + 1] = 0;
    buf[pos + 2..pos + 4].copy_from_slice(&(key.len() as u16).to_le_bytes());
    buf[pos + 4..pos + 8].copy_from_slice(&(val.len() as u32).to_le_bytes());
    buf[pos + 8..pos + 8 + key.len()].copy_from_slice(key);
    buf[pos + 8 + key.len()..pos + rec_len].copy_from_slice(val);
    *cursor += rec_len;
    *count += 1;
    true
}

fn ascii_to_utf16_nul(ascii: &[u8], out: &mut [u16; 64]) -> usize {
    let take = ascii.len().min(63);
    for i in 0..take {
        out[i] = ascii[i] as u16;
    }
    out[take] = 0;
    take
}

/// Harvests UEFI Runtime variables (and optional `\EFI\RXNU\NVRAM.BIN` override) into a physical
/// `RXNV` page allocation, returning `(phys_addr, byte_size)`.
pub unsafe fn harvest_uefi_nvram(
    bs: *mut EfiBootServices,
    st: *mut EfiSystemTable,
    esp_root: *mut EfiFileProtocol,
    mem_type: u32,
) -> Option<(u64, u32)> {
    // 1. Check if `\EFI\RXNU\NVRAM.BIN` exists on ESP with a valid `RXNV` header.
    let nvram_path: [u16; 20] = [
        b'\\' as u16,
        b'E' as u16,
        b'F' as u16,
        b'I' as u16,
        b'\\' as u16,
        b'R' as u16,
        b'X' as u16,
        b'N' as u16,
        b'U' as u16,
        b'\\' as u16,
        b'N' as u16,
        b'V' as u16,
        b'R' as u16,
        b'A' as u16,
        b'M' as u16,
        b'.' as u16,
        b'B' as u16,
        b'I' as u16,
        b'N' as u16,
        0,
    ];
    if !esp_root.is_null() {
        if let Some((ptr, len)) = crate::read_esp_file(bs, esp_root, &nvram_path) {
            if len >= RXNV_HEADER_SIZE && len <= RXNV_HANDOFF_CAP {
                let slice = core::slice::from_raw_parts(ptr, len);
                if slice[0..4] == RXNV_MAGIC {
                    return Some((ptr as u64, len as u32));
                }
            }
        }
    }

    // 2. Allocate physical buffer and harvest live UEFI Runtime Services variables.
    let phys = crate::alloc_pages_checked(bs, mem_type, RXNV_HANDOFF_PAGES).ok()?;
    let out = core::slice::from_raw_parts_mut(phys as *mut u8, RXNV_HANDOFF_CAP);
    out.fill(0);

    let mut cursor = RXNV_HEADER_SIZE;
    let mut count = 0u32;
    let rs = (*st).runtime_services;

    if !rs.is_null() {
        let mut u16_name = [0u16; 64];
        let mut val_buf = [0u8; 512];

        // Probe Apple Common NVRAM GUID variables if pre-populated in OVMF/firmware
        for &(ascii_key, vtype) in &[
            (&b"boot-args"[..], RXNV_TYPE_STRING),
            (&b"csr-active-config"[..], RXNV_TYPE_DATA),
            (&b"SystemAudioVolume"[..], RXNV_TYPE_DATA),
            (&b"prev-lang:kbd"[..], RXNV_TYPE_DATA),
        ] {
            ascii_to_utf16_nul(ascii_key, &mut u16_name);
            let mut attrs = 0u32;
            let mut dsz = val_buf.len();
            if ((*rs).get_variable)(
                u16_name.as_ptr(),
                &APPLE_NVRAM_VARIABLE_GUID,
                &mut attrs,
                &mut dsz,
                val_buf.as_mut_ptr(),
            ) == EFI_SUCCESS
                && dsz > 0
                && dsz <= val_buf.len()
            {
                let clean_len = if vtype == RXNV_TYPE_STRING && val_buf[dsz - 1] == 0 {
                    dsz - 1
                } else {
                    dsz
                };
                let _ = append_rxnv_record(
                    out,
                    &mut cursor,
                    &mut count,
                    vtype,
                    ascii_key,
                    &val_buf[..clean_len],
                );
            }
        }

        // Probe standard UEFI `BootCurrent` (`8BE4DF61-93CA-11D2-AA0D-00E098032B8C`) so real OVMF
        // UEFI Runtime Services data is genuinely imported on every cold boot!
        ascii_to_utf16_nul(b"BootCurrent", &mut u16_name);
        let mut attrs = 0u32;
        let mut dsz = val_buf.len();
        if ((*rs).get_variable)(
            u16_name.as_ptr(),
            &EFI_GLOBAL_VARIABLE_GUID,
            &mut attrs,
            &mut dsz,
            val_buf.as_mut_ptr(),
        ) == EFI_SUCCESS
            && dsz > 0
            && dsz <= 16
        {
            let _ = append_rxnv_record(
                out,
                &mut cursor,
                &mut count,
                RXNV_TYPE_DATA,
                b"8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent",
                &val_buf[..dsz],
            );
        }

        // Probe Apple System Variable GUID `boot-volume` if present
        ascii_to_utf16_nul(b"boot-volume", &mut u16_name);
        let mut sys_dsz = val_buf.len();
        if ((*rs).get_variable)(
            u16_name.as_ptr(),
            &APPLE_SYSTEM_VARIABLE_GUID,
            &mut attrs,
            &mut sys_dsz,
            val_buf.as_mut_ptr(),
        ) == EFI_SUCCESS
            && sys_dsz > 0
            && sys_dsz <= val_buf.len()
        {
            let _ = append_rxnv_record(
                out,
                &mut cursor,
                &mut count,
                RXNV_TYPE_DATA,
                b"40A0DDD2-77F8-4392-B4A3-1E7304206516:boot-volume",
                &val_buf[..sys_dsz],
            );
        }
    }

    let payload_len = (cursor - RXNV_HEADER_SIZE) as u32;
    let crc = crc32_ieee(&out[RXNV_HEADER_SIZE..cursor]);
    out[0..4].copy_from_slice(&RXNV_MAGIC);
    out[4..8].copy_from_slice(&RXNV_VERSION.to_le_bytes());
    out[8..12].copy_from_slice(&count.to_le_bytes());
    out[12..16].copy_from_slice(&payload_len.to_le_bytes());
    out[16..20].copy_from_slice(&crc.to_le_bytes());

    Some((phys, cursor as u32))
}
