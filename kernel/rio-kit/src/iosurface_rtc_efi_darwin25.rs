#![forbid(unsafe_code)]

//! Wave 32 Track 3 (Phase 201): Darwin 25 `IOSurfaceRootUserClient`, `AppleRTC`,
//! `AppleEFIRuntime` / `AppleEFINVRAM`, and `AppleKeyStore` (`AKS`) specs and
//! pure-Rust `#![no_std]` codecs/calculators.

// ============================================================================
// IOSurfaceRootUserClient: External Method Selectors, Flags & Pixel Formats
// ============================================================================

pub const IOSURFACE_ROOT_CLASS: &str = "IOSurfaceRoot";
pub const IOSURFACE_ROOT_USER_CLIENT_CLASS: &str = "IOSurfaceRootUserClient";

pub const IOSURFACE_SEL_CREATE: u32 = 0;
pub const IOSURFACE_SEL_RELEASE: u32 = 1;
pub const IOSURFACE_SEL_LOCK: u32 = 2;
pub const IOSURFACE_SEL_UNLOCK: u32 = 3;
pub const IOSURFACE_SEL_LOOKUP: u32 = 4;
pub const IOSURFACE_SEL_SET_VALUE: u32 = 9;
pub const IOSURFACE_SEL_COPY_VALUE: u32 = 10;
pub const IOSURFACE_SEL_REMOVE_VALUE: u32 = 11;
pub const IOSURFACE_SEL_INCREMENT_USE_COUNT: u32 = 14;
pub const IOSURFACE_SEL_DECREMENT_USE_COUNT: u32 = 15;
pub const IOSURFACE_SEL_IS_IN_USE: u32 = 16;
pub const IOSURFACE_SEL_SET_PURGEABLE: u32 = 17;
pub const IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT: u32 = 21;
pub const IOSURFACE_SEL_CREATE_MACH_PORT: u32 = 22;
pub const IOSURFACE_SEL_SET_BULK_VALUES: u32 = 27;
pub const IOSURFACE_SEL_COPY_ALL_VALUES: u32 = 28;
pub const IOSURFACE_SEL_REMOVE_ALL_VALUES: u32 = 29;
pub const IOSURFACE_SEL_SET_OWNERSHIP_IDENTITY: u32 = 34;
pub const IOSURFACE_SEL_SET_COLORSPACE: u32 = 39;
pub const IOSURFACE_SEL_GET_PROTECTION_OPTIONS: u32 = 43;

/// Returns the canonical Darwin `IOSurfaceRootUserClient` selector name.
pub const fn iosurface_selector_name(selector: u32) -> Option<&'static str> {
    match selector {
        IOSURFACE_SEL_CREATE => Some("create_surface"),
        IOSURFACE_SEL_RELEASE => Some("release_surface"),
        IOSURFACE_SEL_LOCK => Some("lock_surface"),
        IOSURFACE_SEL_UNLOCK => Some("unlock_surface"),
        IOSURFACE_SEL_LOOKUP => Some("lookup_surface"),
        IOSURFACE_SEL_SET_VALUE => Some("set_value"),
        IOSURFACE_SEL_COPY_VALUE => Some("copy_value"),
        IOSURFACE_SEL_REMOVE_VALUE => Some("remove_value"),
        IOSURFACE_SEL_INCREMENT_USE_COUNT => Some("increment_use_count"),
        IOSURFACE_SEL_DECREMENT_USE_COUNT => Some("decrement_use_count"),
        IOSURFACE_SEL_IS_IN_USE => Some("is_in_use"),
        IOSURFACE_SEL_SET_PURGEABLE => Some("set_purgeable"),
        IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT => Some("lookup_from_mach_port"),
        IOSURFACE_SEL_CREATE_MACH_PORT => Some("create_mach_port"),
        IOSURFACE_SEL_SET_BULK_VALUES => Some("set_bulk_values"),
        IOSURFACE_SEL_COPY_ALL_VALUES => Some("copy_all_values"),
        IOSURFACE_SEL_REMOVE_ALL_VALUES => Some("remove_all_values"),
        IOSURFACE_SEL_SET_OWNERSHIP_IDENTITY => Some("set_ownership_identity"),
        IOSURFACE_SEL_SET_COLORSPACE => Some("set_colorspace"),
        IOSURFACE_SEL_GET_PROTECTION_OPTIONS => Some("get_protection_options"),
        _ => None,
    }
}

/// `IOSurfaceLock` option bits.
pub const IOSURFACE_LOCK_READ_ONLY: u32 = 0x0000_0001;
pub const IOSURFACE_LOCK_AVOID_SYNC: u32 = 0x0000_0002;

/// `IOSurfaceSetPurgeable` state values.
pub const IOSURFACE_PURGEABLE_NON_VOLATILE: u32 = 0;
pub const IOSURFACE_PURGEABLE_VOLATILE: u32 = 1;
pub const IOSURFACE_PURGEABLE_EMPTY: u32 = 2;
pub const IOSURFACE_PURGEABLE_KEEP_CURRENT: u32 = 3;

/// Common CoreVideo / IOSurface 4CC pixel format codes (`u32` big-endian FourCC).
pub const IOSURFACE_PIXFMT_BGRA: u32 = u32::from_be_bytes(*b"BGRA");
pub const IOSURFACE_PIXFMT_RGBA: u32 = u32::from_be_bytes(*b"RGBA");
pub const IOSURFACE_PIXFMT_2VUY: u32 = u32::from_be_bytes(*b"2vuy");
pub const IOSURFACE_PIXFMT_420V: u32 = u32::from_be_bytes(*b"420v");
pub const IOSURFACE_PIXFMT_420F: u32 = u32::from_be_bytes(*b"420f");
pub const IOSURFACE_PIXFMT_W30R: u32 = u32::from_be_bytes(*b"w30r");
pub const IOSURFACE_PIXFMT_RGHA: u32 = u32::from_be_bytes(*b"RGhA");
pub const IOSURFACE_PIXFMT_L008: u32 = u32::from_be_bytes(*b"L008");
pub const IOSURFACE_PIXFMT_L010: u32 = u32::from_be_bytes(*b"L010");

/// Calculated memory layout for a single `IOSurface` plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoSurfacePlaneLayout {
    pub width: u32,
    pub height: u32,
    pub bytes_per_element: u32,
    pub bytes_per_row: u64,
    pub offset: u64,
    pub size: u64,
}

/// Complete single- or bi-planar `IOSurface` allocation descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoSurfaceAllocation {
    pub pixel_format: u32,
    pub width: u32,
    pub height: u32,
    pub plane_count: usize,
    pub planes: [Option<IoSurfacePlaneLayout>; 2],
    pub alloc_size: u64,
}

/// Errors returned by [`compute_iosurface_allocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoSurfaceLayoutError {
    ZeroDimension,
    UnsupportedPixelFormat,
    InvalidAlignment,
    ArithmeticOverflow,
}

#[inline]
fn align_up_u64(val: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        return Some(val);
    }
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

fn compute_plane(
    width: u32,
    height: u32,
    bytes_per_element: u32,
    offset: u64,
    align: u64,
) -> Result<IoSurfacePlaneLayout, IoSurfaceLayoutError> {
    let raw_row = (width as u64)
        .checked_mul(bytes_per_element as u64)
        .ok_or(IoSurfaceLayoutError::ArithmeticOverflow)?;
    let bytes_per_row =
        align_up_u64(raw_row, align).ok_or(IoSurfaceLayoutError::ArithmeticOverflow)?;
    let size = bytes_per_row
        .checked_mul(height as u64)
        .ok_or(IoSurfaceLayoutError::ArithmeticOverflow)?;
    Ok(IoSurfacePlaneLayout {
        width,
        height,
        bytes_per_element,
        bytes_per_row,
        offset,
        size,
    })
}

/// Computes an overflow-safe single- or bi-planar `IOSurface` memory layout.
///
/// `row_align` of `0` is treated as `1` (unaligned); otherwise it must be a power of two.
pub fn compute_iosurface_allocation(
    width: u32,
    height: u32,
    pixel_format: u32,
    row_align: u32,
) -> Result<IoSurfaceAllocation, IoSurfaceLayoutError> {
    if width == 0 || height == 0 {
        return Err(IoSurfaceLayoutError::ZeroDimension);
    }
    if row_align != 0 && !row_align.is_power_of_two() {
        return Err(IoSurfaceLayoutError::InvalidAlignment);
    }
    let align = if row_align == 0 { 1 } else { row_align as u64 };

    match pixel_format {
        IOSURFACE_PIXFMT_BGRA | IOSURFACE_PIXFMT_RGBA | IOSURFACE_PIXFMT_W30R => {
            let p0 = compute_plane(width, height, 4, 0, align)?;
            Ok(IoSurfaceAllocation {
                pixel_format,
                width,
                height,
                plane_count: 1,
                planes: [Some(p0), None],
                alloc_size: p0.size,
            })
        }
        IOSURFACE_PIXFMT_2VUY | IOSURFACE_PIXFMT_L010 => {
            let p0 = compute_plane(width, height, 2, 0, align)?;
            Ok(IoSurfaceAllocation {
                pixel_format,
                width,
                height,
                plane_count: 1,
                planes: [Some(p0), None],
                alloc_size: p0.size,
            })
        }
        IOSURFACE_PIXFMT_RGHA => {
            let p0 = compute_plane(width, height, 8, 0, align)?;
            Ok(IoSurfaceAllocation {
                pixel_format,
                width,
                height,
                plane_count: 1,
                planes: [Some(p0), None],
                alloc_size: p0.size,
            })
        }
        IOSURFACE_PIXFMT_L008 => {
            let p0 = compute_plane(width, height, 1, 0, align)?;
            Ok(IoSurfaceAllocation {
                pixel_format,
                width,
                height,
                plane_count: 1,
                planes: [Some(p0), None],
                alloc_size: p0.size,
            })
        }
        IOSURFACE_PIXFMT_420V | IOSURFACE_PIXFMT_420F => {
            let p0 = compute_plane(width, height, 1, 0, align)?;
            let p1_offset =
                align_up_u64(p0.size, align).ok_or(IoSurfaceLayoutError::ArithmeticOverflow)?;
            let uv_w = width.div_ceil(2);
            let uv_h = height.div_ceil(2);
            let p1 = compute_plane(uv_w, uv_h, 2, p1_offset, align)?;
            let total = p1
                .offset
                .checked_add(p1.size)
                .ok_or(IoSurfaceLayoutError::ArithmeticOverflow)?;
            Ok(IoSurfaceAllocation {
                pixel_format,
                width,
                height,
                plane_count: 2,
                planes: [Some(p0), Some(p1)],
                alloc_size: total,
            })
        }
        _ => Err(IoSurfaceLayoutError::UnsupportedPixelFormat),
    }
}

// ============================================================================
// AppleRTC: MC146818 CMOS Registers, BCD Codec & RtcDateTime
// ============================================================================

pub const RTC_REG_SECONDS: u8 = 0x00;
pub const RTC_REG_SECONDS_ALARM: u8 = 0x01;
pub const RTC_REG_MINUTES: u8 = 0x02;
pub const RTC_REG_MINUTES_ALARM: u8 = 0x03;
pub const RTC_REG_HOURS: u8 = 0x04;
pub const RTC_REG_HOURS_ALARM: u8 = 0x05;
pub const RTC_REG_DAY_OF_WEEK: u8 = 0x06;
pub const RTC_REG_DAY_OF_MONTH: u8 = 0x07;
pub const RTC_REG_MONTH: u8 = 0x08;
pub const RTC_REG_YEAR: u8 = 0x09;
pub const RTC_REG_STATUS_A: u8 = 0x0A;
pub const RTC_REG_STATUS_B: u8 = 0x0B;
pub const RTC_REG_STATUS_C: u8 = 0x0C;
pub const RTC_REG_STATUS_D: u8 = 0x0D;
pub const RTC_REG_CENTURY: u8 = 0x32;

pub const RTC_STATUS_A_UIP: u8 = 0x80;
pub const RTC_STATUS_B_24HOUR: u8 = 0x02;
pub const RTC_STATUS_B_BINARY: u8 = 0x04;
pub const RTC_HOURS_PM_BIT: u8 = 0x80;

/// Returns `true` if both nibbles of `val` are valid decimal digits (`0..=9`).
#[inline]
pub const fn is_valid_bcd(val: u8) -> bool {
    (val & 0x0F) <= 9 && ((val >> 4) & 0x0F) <= 9
}

/// Converts a packed BCD byte (`0x00..=0x99`) to binary (`0..=99`).
#[inline]
pub const fn bcd_to_bin(val: u8) -> u8 {
    ((val >> 4) & 0x0F) * 10 + (val & 0x0F)
}

/// Converts a binary value (`0..=99`) to packed BCD (`0x00..=0x99`).
#[inline]
pub const fn bin_to_bcd(val: u8) -> u8 {
    ((val / 10) << 4) | (val % 10)
}

/// Decoded calendar date/time from an MC146818-compatible `AppleRTC` device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub day_of_week: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl RtcDateTime {
    /// Decodes raw CMOS registers (`0x00`, `0x02`, `0x04`, `0x06..=0x09`, `0x32`)
    /// honoring `RTC_STATUS_B_BINARY` and `RTC_STATUS_B_24HOUR` flags.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_cmos(
        sec: u8,
        min: u8,
        hour: u8,
        dow: u8,
        dom: u8,
        month: u8,
        year: u8,
        century: u8,
        status_b: u8,
    ) -> Option<Self> {
        let is_binary = (status_b & RTC_STATUS_B_BINARY) != 0;
        let is_24h = (status_b & RTC_STATUS_B_24HOUR) != 0;

        let decode = |raw: u8| -> Option<u8> {
            if is_binary {
                Some(raw)
            } else if is_valid_bcd(raw) {
                Some(bcd_to_bin(raw))
            } else {
                None
            }
        };

        let second = decode(sec)?;
        let minute = decode(min)?;
        let is_pm = !is_24h && (hour & RTC_HOURS_PM_BIT) != 0;
        let raw_hour = if is_24h { hour } else { hour & !RTC_HOURS_PM_BIT };
        let mut h = decode(raw_hour)?;
        if !is_24h {
            if !(1..=12).contains(&h) {
                return None;
            }
            h = match (is_pm, h) {
                (false, 12) => 0,
                (false, v) => v,
                (true, 12) => 12,
                (true, v) => v + 12,
            };
        }

        let day_of_week = decode(dow)?;
        let day = decode(dom)?;
        let month = decode(month)?;
        let y_low = decode(year)?;
        let cent = if century == 0 { 20 } else { decode(century)? };
        let full_year = (cent as u16) * 100 + (y_low as u16);

        if second > 59 || minute > 59 || h > 23 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }

        Some(Self {
            year: full_year,
            month,
            day,
            day_of_week,
            hour: h,
            minute,
            second,
        })
    }

    /// Encodes this date/time back to `[sec, min, hour, dow, dom, month, year, century]`.
    pub fn encode_cmos(&self, status_b: u8) -> Option<[u8; 8]> {
        if self.second > 59
            || self.minute > 59
            || self.hour > 23
            || !(1..=12).contains(&self.month)
            || !(1..=31).contains(&self.day)
            || self.year > 9999
        {
            return None;
        }
        let is_binary = (status_b & RTC_STATUS_B_BINARY) != 0;
        let is_24h = (status_b & RTC_STATUS_B_24HOUR) != 0;
        let encode = |v: u8| -> u8 { if is_binary { v } else { bin_to_bcd(v) } };

        let enc_hour = if is_24h {
            encode(self.hour)
        } else {
            let (is_pm, h12) = match self.hour {
                0 => (false, 12),
                1..=11 => (false, self.hour),
                12 => (true, 12),
                13..=23 => (true, self.hour - 12),
                _ => return None,
            };
            let raw = encode(h12);
            if is_pm { raw | RTC_HOURS_PM_BIT } else { raw }
        };

        let cent = (self.year / 100) as u8;
        let y_low = (self.year % 100) as u8;
        Some([
            encode(self.second),
            encode(self.minute),
            enc_hour,
            encode(self.day_of_week),
            encode(self.day),
            encode(self.month),
            encode(y_low),
            encode(cent),
        ])
    }
}

// ============================================================================
// AppleEFIRuntime / AppleEFINVRAM: GUID:<var_name> Parser & Selectors
// ============================================================================

pub const APPLE_EFI_RUNTIME_CLASS: &str = "AppleEFIRuntime";
pub const APPLE_EFI_NVRAM_CLASS: &str = "AppleEFINVRAM";

pub const EFI_GLOBAL_VARIABLE_GUID: &str = "8BE4DF61-93CA-11D2-AA0D-00E098032B8C";
pub const APPLE_VENDOR_VARIABLE_GUID: &str = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14";
pub const APPLE_BOOT_VARIABLE_GUID: &str = "7C436110-AB2A-4BBB-A880-FE41995C9F82";
pub const APPLE_SECURE_BOOT_GUID: &str = "94B73556-2197-4702-82A8-3E1337DAFBFB";

pub const EFI_RT_SEL_GET_VARIABLE: u32 = 0;
pub const EFI_RT_SEL_SET_VARIABLE: u32 = 1;
pub const EFI_RT_SEL_GET_NEXT_VARIABLE_NAME: u32 = 2;
pub const EFI_RT_SEL_QUERY_VARIABLE_INFO: u32 = 3;

/// Validates an canonical `8-4-4-4-12` hexadecimal EFI GUID string.
pub fn is_valid_efi_guid(guid: &str) -> bool {
    let bytes = guid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Parses a canonical `<8-4-4-4-12-GUID>:<var_name>` `AppleEFINVRAM` variable key.
pub fn parse_efi_nvram_key(key: &str) -> Option<(&str, &str)> {
    let (guid, var_name) = key.split_once(':')?;
    if !is_valid_efi_guid(guid) || var_name.is_empty() {
        return None;
    }
    Some((guid, var_name))
}

// ============================================================================
// AppleKeyStore (AKS): Bag & Persona Command Selectors
// (Selectors 0, 30, 31 are defined in `crate::apple_keystore`.)
// ============================================================================

pub const AKS_SEL_CREATE_BAG: u32 = 2;
pub const AKS_SEL_DESTROY_BAG: u32 = 3;
pub const AKS_SEL_LOAD_BAG: u32 = 4;
pub const AKS_SEL_UNLOAD_BAG: u32 = 5;
pub const AKS_SEL_LOCK_BAG: u32 = 6;
pub const AKS_SEL_UNLOCK_BAG: u32 = 7;
pub const AKS_SEL_GET_LOCK_STATE: u32 = 8;
pub const AKS_SEL_CHANGE_SECRET: u32 = 9;
pub const AKS_SEL_WRAP_KEY: u32 = 14;
pub const AKS_SEL_UNWRAP_KEY: u32 = 15;
pub const AKS_SEL_CREATE_PERSONA: u32 = 36;
pub const AKS_SEL_DESTROY_PERSONA: u32 = 37;
pub const AKS_SEL_LIST_PERSONAS: u32 = 38;
pub const AKS_SEL_BAG_KEYBAG_INFO: u32 = 40;

pub const AKS_BAG_TYPE_SYSTEM: i32 = -1;
pub const AKS_BAG_TYPE_BACKUP: i32 = -2;
pub const AKS_BAG_TYPE_DEVICE: i32 = -3;
pub const AKS_BAG_TYPE_ESCROW: i32 = -4;

/// Returns the canonical name for an `AppleKeyStoreUserClient` selector.
pub const fn aks_selector_name(selector: u32) -> Option<&'static str> {
    match selector {
        crate::apple_keystore::AKS_SELECTOR_OPEN => Some("aks_open"),
        AKS_SEL_CREATE_BAG => Some("aks_create_bag"),
        AKS_SEL_DESTROY_BAG => Some("aks_destroy_bag"),
        AKS_SEL_LOAD_BAG => Some("aks_load_bag"),
        AKS_SEL_UNLOAD_BAG => Some("aks_unload_bag"),
        AKS_SEL_LOCK_BAG => Some("aks_lock_bag"),
        AKS_SEL_UNLOCK_BAG => Some("aks_unlock_bag"),
        AKS_SEL_GET_LOCK_STATE => Some("aks_get_lock_state"),
        AKS_SEL_CHANGE_SECRET => Some("aks_change_secret"),
        AKS_SEL_WRAP_KEY => Some("aks_wrap_key"),
        AKS_SEL_UNWRAP_KEY => Some("aks_unwrap_key"),
        crate::apple_keystore::AKS_SELECTOR_SET_CONFIGURATION => Some("aks_set_configuration"),
        crate::apple_keystore::AKS_SELECTOR_GET_CONFIGURATION => Some("aks_get_configuration"),
        AKS_SEL_CREATE_PERSONA => Some("aks_create_persona"),
        AKS_SEL_DESTROY_PERSONA => Some("aks_destroy_persona"),
        AKS_SEL_LIST_PERSONAS => Some("aks_list_personas"),
        AKS_SEL_BAG_KEYBAG_INFO => Some("aks_bag_keybag_info"),
        _ => None,
    }
}
