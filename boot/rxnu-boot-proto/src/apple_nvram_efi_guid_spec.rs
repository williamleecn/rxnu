#![forbid(unsafe_code)]

//! Apple EFI / NVRAM Runtime Variable GUIDs, UEFI 2.10 variable attributes,
//! `csr-active-config` SIP flags, and zero-allocation `boot-args` tokenizer.
//!
//! All GUID byte arrays use UEFI mixed-endian wire layout:
//! `Data1: u32 LE`, `Data2: u16 LE`, `Data3: u16 LE`, `Data4: [u8; 8] BE`.

/// `7C436110-AB2A-4BBB-A880-FE41995C9F82` — Apple Boot Variable Namespace.
///
/// Hosts `boot-args`, `csr-active-config`, `prev-lang:kbd`, `SystemAudioVolume`,
/// `efi-boot-device`, and `fmm-computer-name`.
pub const APPLE_BOOT_VARIABLE_GUID: [u8; 16] = [
    0x10, 0x61, 0x43, 0x7C, 0x2A, 0xAB, 0xBB, 0x4B, 0xA8, 0x80, 0xFE, 0x41, 0x99, 0x5C, 0x9F, 0x82,
];

/// `4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14` — Apple Firmware Variable Namespace.
///
/// Hosts `MLB`, `ROM`, `FirmwareFeatures`, and `FirmwareFeaturesMask`.
pub const APPLE_FIRMWARE_VARIABLE_GUID: [u8; 16] = [
    0x05, 0xDE, 0x1E, 0x4D, 0xC7, 0x38, 0x6A, 0x4A, 0x9C, 0xC6, 0x4B, 0xCC, 0xA8, 0xB3, 0x8C, 0x14,
];

/// `4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102` — Apple NVRAM Reset / OpenCore Namespace.
///
/// Hosts `opencore-version` and `rtc-blacklist`.
pub const APPLE_NVRAM_RESET_GUID: [u8; 16] = [
    0x02, 0xDA, 0x1F, 0x4D, 0xC7, 0x38, 0x6A, 0x4A, 0x9C, 0xC6, 0x4B, 0xCC, 0xA8, 0xB3, 0x01, 0x02,
];

/// `8BE4DF61-93CA-11D2-AA0D-00E098032B8C` — UEFI Global Variable Namespace.
///
/// Hosts `BootOrder`, `BootCurrent`, `SecureBoot`, and `SetupMode`.
pub const EFI_GLOBAL_VARIABLE_GUID: [u8; 16] = [
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
];

// Canonical variable names under APPLE_BOOT_VARIABLE_GUID.
pub const NV_BOOT_ARGS: &str = "boot-args";
pub const NV_CSR_ACTIVE_CONFIG: &str = "csr-active-config";
pub const NV_PREV_LANG_KBD: &str = "prev-lang:kbd";
pub const NV_SYSTEM_AUDIO_VOLUME: &str = "SystemAudioVolume";
pub const NV_EFI_BOOT_DEVICE: &str = "efi-boot-device";
pub const NV_FMM_COMPUTER_NAME: &str = "fmm-computer-name";

// Canonical variable names under APPLE_FIRMWARE_VARIABLE_GUID.
pub const NV_MLB: &str = "MLB";
pub const NV_ROM: &str = "ROM";
pub const NV_FIRMWARE_FEATURES: &str = "FirmwareFeatures";
pub const NV_FIRMWARE_FEATURES_MASK: &str = "FirmwareFeaturesMask";

// Canonical variable names under APPLE_NVRAM_RESET_GUID.
pub const NV_OPENCORE_VERSION: &str = "opencore-version";
pub const NV_RTC_BLACKLIST: &str = "rtc-blacklist";

// Canonical variable names under EFI_GLOBAL_VARIABLE_GUID.
pub const NV_BOOT_ORDER: &str = "BootOrder";
pub const NV_BOOT_CURRENT: &str = "BootCurrent";
pub const NV_SECURE_BOOT: &str = "SecureBoot";
pub const NV_SETUP_MODE: &str = "SetupMode";

// UEFI 2.10 §8.2 `EFI_VARIABLE_*` attribute bits.
pub const EFI_VARIABLE_NON_VOLATILE: u32 = 0x0000_0001;
pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x0000_0002;
pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x0000_0004;
pub const EFI_VARIABLE_HARDWARE_ERROR_RECORD: u32 = 0x0000_0008;
pub const EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS: u32 = 0x0000_0020;
pub const EFI_VARIABLE_APPEND_WRITE: u32 = 0x0000_0040;

/// Bitmask of all UEFI `EFI_VARIABLE_*` attribute flags defined in this module.
pub const EFI_VARIABLE_KNOWN_ATTR_MASK: u32 = EFI_VARIABLE_NON_VOLATILE
    | EFI_VARIABLE_BOOTSERVICE_ACCESS
    | EFI_VARIABLE_RUNTIME_ACCESS
    | EFI_VARIABLE_HARDWARE_ERROR_RECORD
    | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS
    | EFI_VARIABLE_APPEND_WRITE;

/// Standard `NV | BS | RT` attribute set for Apple NVRAM variables.
pub const EFI_VARIABLE_NV_BS_RT: u32 =
    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS;

// XNU `csr.h` SIP (`csr-active-config`) bits.
pub const CSR_ALLOW_UNTRUSTED_KEXTS: u32 = 1 << 0;
pub const CSR_ALLOW_UNRESTRICTED_FS: u32 = 1 << 1;
pub const CSR_ALLOW_TASK_FOR_PID: u32 = 1 << 2;
pub const CSR_ALLOW_KERNEL_DEBUGGER: u32 = 1 << 3;
pub const CSR_ALLOW_APPLE_INTERNAL: u32 = 1 << 4;
pub const CSR_ALLOW_UNRESTRICTED_DTRACE: u32 = 1 << 5;
pub const CSR_ALLOW_UNRESTRICTED_NVRAM: u32 = 1 << 6;
pub const CSR_ALLOW_DEVICE_CONFIGURATION: u32 = 1 << 7;
pub const CSR_ALLOW_ANY_RECOVERY_OS: u32 = 1 << 8;
pub const CSR_ALLOW_UNAPPROVED_KEXTS: u32 = 1 << 9;

/// Validates UEFI 2.10 §8.2 `EFI_VARIABLE_*` attribute combinations.
///
/// Rejects zero masks, unknown attribute bits, and `RUNTIME_ACCESS` without
/// `BOOTSERVICE_ACCESS`.
#[inline]
pub const fn validate_efi_variable_attrs(attrs: u32) -> bool {
    if attrs == 0 {
        return false;
    }
    if (attrs & !EFI_VARIABLE_KNOWN_ATTR_MASK) != 0 {
        return false;
    }
    if (attrs & EFI_VARIABLE_RUNTIME_ACCESS) != 0
        && (attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS) == 0
    {
        return false;
    }
    true
}

/// Returns a human-readable namespace label for known Apple / EFI variable GUIDs.
pub const fn apple_nvram_guid_name(guid: &[u8; 16]) -> &'static str {
    match *guid {
        APPLE_BOOT_VARIABLE_GUID => "AppleBootVariable",
        APPLE_FIRMWARE_VARIABLE_GUID => "AppleFirmwareVariable",
        APPLE_NVRAM_RESET_GUID => "AppleNvramReset",
        EFI_GLOBAL_VARIABLE_GUID => "EfiGlobalVariable",
        _ => "Unknown",
    }
}

/// Decodes a 4-byte little-endian `csr-active-config` NVRAM payload.
#[inline]
pub fn parse_csr_active_config_le(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 4 {
        return None;
    }
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Converts a single ASCII hex digit to its `0..=15` nibble value.
#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses two consecutive ASCII hex characters at `bytes[off..off + 2]` into a byte.
#[inline]
const fn hex_byte(bytes: &[u8], off: usize) -> Option<u8> {
    match (hex_nibble(bytes[off]), hex_nibble(bytes[off + 1])) {
        (Some(hi), Some(lo)) => Some((hi << 4) | lo),
        _ => None,
    }
}

/// Parses a canonical `8-4-4-4-12` GUID string into mixed-endian 16-byte UEFI wire format.
pub const fn parse_efi_guid_str(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return None;
    }
    if b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return None;
    }
    let mut out = [0u8; 16];
    // Data1 (u32 LE) from chars 0..8
    let mut i = 0;
    while i < 4 {
        match hex_byte(b, (3 - i) * 2) {
            Some(v) => out[i] = v,
            None => return None,
        }
        i += 1;
    }
    // Data2 (u16 LE) from chars 9..13
    match (hex_byte(b, 11), hex_byte(b, 9)) {
        (Some(lo), Some(hi)) => {
            out[4] = lo;
            out[5] = hi;
        }
        _ => return None,
    }
    // Data3 (u16 LE) from chars 14..18
    match (hex_byte(b, 16), hex_byte(b, 14)) {
        (Some(lo), Some(hi)) => {
            out[6] = lo;
            out[7] = hi;
        }
        _ => return None,
    }
    // Data4[0..2] (BE) from chars 19..23
    match (hex_byte(b, 19), hex_byte(b, 21)) {
        (Some(b0), Some(b1)) => {
            out[8] = b0;
            out[9] = b1;
        }
        _ => return None,
    }
    // Data4[2..8] (BE) from chars 24..36
    let mut j = 0;
    while j < 6 {
        match hex_byte(b, 24 + j * 2) {
            Some(v) => out[10 + j] = v,
            None => return None,
        }
        j += 1;
    }
    Some(out)
}

#[inline]
const fn nibble_to_upper_hex(n: u8) -> u8 {
    let v = n & 0x0F;
    if v < 10 {
        b'0' + v
    } else {
        b'A' + (v - 10)
    }
}

#[inline]
fn write_hex_byte(dst: &mut [u8], off: usize, val: u8) {
    dst[off] = nibble_to_upper_hex(val >> 4);
    dst[off + 1] = nibble_to_upper_hex(val);
}

/// Formats a mixed-endian 16-byte UEFI wire GUID into canonical uppercase `8-4-4-4-12` ASCII.
pub fn format_efi_guid_upper<'a>(guid: &[u8; 16], out: &'a mut [u8; 36]) -> &'a str {
    // Data1 (LE -> BE hex)
    write_hex_byte(out, 0, guid[3]);
    write_hex_byte(out, 2, guid[2]);
    write_hex_byte(out, 4, guid[1]);
    write_hex_byte(out, 6, guid[0]);
    out[8] = b'-';
    // Data2 (LE -> BE hex)
    write_hex_byte(out, 9, guid[5]);
    write_hex_byte(out, 11, guid[4]);
    out[13] = b'-';
    // Data3 (LE -> BE hex)
    write_hex_byte(out, 14, guid[7]);
    write_hex_byte(out, 16, guid[6]);
    out[18] = b'-';
    // Data4[0..2] (BE)
    write_hex_byte(out, 19, guid[8]);
    write_hex_byte(out, 21, guid[9]);
    out[23] = b'-';
    // Data4[2..8] (BE)
    for j in 0..6 {
        write_hex_byte(out, 24 + j * 2, guid[10 + j]);
    }
    core::str::from_utf8(out).unwrap_or("")
}

/// Zero-allocation tokenizer for XNU `boot-args` strings.
///
/// - For `key=value` tokens (e.g. `keepsyms=1`, `amfi_get_out_of_my_way=1`,
///   `cs_enforcement_disable=1`), returns `Some("value")`.
/// - For bare flag tokens (e.g. `-v`, `debug=0x100`), returns `Some("")` when the
///   whole token equals `key`.
/// - Returns `None` if `key` is empty or absent.
pub fn find_boot_arg_value<'a>(boot_args: &'a str, key: &str) -> Option<&'a str> {
    if key.is_empty() {
        return None;
    }
    for token in boot_args.split_ascii_whitespace() {
        if token == key {
            return Some("");
        }
        if let Some(rest) = token.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val);
            }
        }
    }
    None
}
