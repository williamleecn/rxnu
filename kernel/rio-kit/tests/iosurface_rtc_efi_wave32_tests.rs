#![forbid(unsafe_code)]

//! Wave 32 Track 3 (Phase 201) integration tests for `rio_kit::iosurface_rtc_efi_darwin25`.

use rio_kit::apple_keystore::{
    AKS_SELECTOR_GET_CONFIGURATION, AKS_SELECTOR_OPEN, AKS_SELECTOR_SET_CONFIGURATION,
};
use rio_kit::iosurface_rtc_efi_darwin25::*;

#[test]
fn iosurface_selectors_lock_options_and_purgeable_states() {
    assert_eq!(IOSURFACE_SEL_CREATE, 0);
    assert_eq!(IOSURFACE_SEL_RELEASE, 1);
    assert_eq!(IOSURFACE_SEL_LOCK, 2);
    assert_eq!(IOSURFACE_SEL_UNLOCK, 3);
    assert_eq!(IOSURFACE_SEL_LOOKUP, 4);
    assert_eq!(IOSURFACE_SEL_SET_VALUE, 9);
    assert_eq!(IOSURFACE_SEL_COPY_VALUE, 10);
    assert_eq!(IOSURFACE_SEL_REMOVE_VALUE, 11);
    assert_eq!(IOSURFACE_SEL_INCREMENT_USE_COUNT, 14);
    assert_eq!(IOSURFACE_SEL_DECREMENT_USE_COUNT, 15);
    assert_eq!(IOSURFACE_SEL_IS_IN_USE, 16);
    assert_eq!(IOSURFACE_SEL_SET_PURGEABLE, 17);
    assert_eq!(IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT, 21);
    assert_eq!(IOSURFACE_SEL_CREATE_MACH_PORT, 22);
    assert_eq!(IOSURFACE_SEL_SET_BULK_VALUES, 27);
    assert_eq!(IOSURFACE_SEL_COPY_ALL_VALUES, 28);
    assert_eq!(IOSURFACE_SEL_REMOVE_ALL_VALUES, 29);
    assert_eq!(IOSURFACE_SEL_SET_OWNERSHIP_IDENTITY, 34);
    assert_eq!(IOSURFACE_SEL_SET_COLORSPACE, 39);
    assert_eq!(IOSURFACE_SEL_GET_PROTECTION_OPTIONS, 43);

    assert_eq!(iosurface_selector_name(IOSURFACE_SEL_CREATE), Some("create_surface"));
    assert_eq!(
        iosurface_selector_name(IOSURFACE_SEL_GET_PROTECTION_OPTIONS),
        Some("get_protection_options")
    );
    assert_eq!(iosurface_selector_name(999), None);

    assert_eq!(IOSURFACE_LOCK_READ_ONLY, 0x1);
    assert_eq!(IOSURFACE_LOCK_AVOID_SYNC, 0x2);
    assert_eq!(IOSURFACE_PURGEABLE_NON_VOLATILE, 0);
    assert_eq!(IOSURFACE_PURGEABLE_VOLATILE, 1);
    assert_eq!(IOSURFACE_PURGEABLE_EMPTY, 2);
    assert_eq!(IOSURFACE_PURGEABLE_KEEP_CURRENT, 3);
}

#[test]
fn iosurface_single_planar_layouts_and_alignment() {
    let bgra = compute_iosurface_allocation(1920, 1080, IOSURFACE_PIXFMT_BGRA, 64).unwrap();
    assert_eq!(bgra.plane_count, 1);
    let p0 = bgra.planes[0].unwrap();
    assert_eq!(p0.bytes_per_element, 4);
    assert_eq!(p0.bytes_per_row, 7680); // 1920 * 4 is already 64-byte aligned
    assert_eq!(p0.offset, 0);
    assert_eq!(p0.size, 7680 * 1080);
    assert_eq!(bgra.alloc_size, p0.size);
    assert!(bgra.planes[1].is_none());

    let l008 = compute_iosurface_allocation(100, 10, IOSURFACE_PIXFMT_L008, 16).unwrap();
    assert_eq!(l008.planes[0].unwrap().bytes_per_row, 112);
    assert_eq!(l008.alloc_size, 1120);

    let rgha = compute_iosurface_allocation(10, 4, IOSURFACE_PIXFMT_RGHA, 0).unwrap();
    assert_eq!(rgha.planes[0].unwrap().bytes_per_row, 80);
    assert_eq!(rgha.alloc_size, 320);

    let vuy = compute_iosurface_allocation(32, 16, IOSURFACE_PIXFMT_2VUY, 64).unwrap();
    assert_eq!(vuy.planes[0].unwrap().bytes_per_element, 2);
    assert_eq!(vuy.planes[0].unwrap().bytes_per_row, 64);

    let w30r = compute_iosurface_allocation(16, 16, IOSURFACE_PIXFMT_W30R, 32).unwrap();
    assert_eq!(w30r.planes[0].unwrap().bytes_per_element, 4);
    assert_eq!(w30r.alloc_size, 64 * 16);

    let l010 = compute_iosurface_allocation(16, 16, IOSURFACE_PIXFMT_L010, 32).unwrap();
    assert_eq!(l010.planes[0].unwrap().bytes_per_element, 2);
    assert_eq!(l010.alloc_size, 32 * 16);
}

#[test]
fn iosurface_biplanar_420_and_error_cases() {
    let nv12 = compute_iosurface_allocation(19, 11, IOSURFACE_PIXFMT_420V, 16).unwrap();
    assert_eq!(nv12.plane_count, 2);
    let y = nv12.planes[0].unwrap();
    let uv = nv12.planes[1].unwrap();
    assert_eq!(y.bytes_per_row, 32); // 19 rounded up to 16
    assert_eq!(y.size, 32 * 11);
    assert_eq!(uv.width, 10); // ceil(19/2)
    assert_eq!(uv.height, 6); // ceil(11/2)
    assert_eq!(uv.bytes_per_row, 32); // 20 rounded up to 16
    assert_eq!(uv.offset, 352); // 352 already 16-byte aligned
    assert_eq!(uv.size, 32 * 6);
    assert_eq!(nv12.alloc_size, 352 + 192);

    let f420 = compute_iosurface_allocation(16, 16, IOSURFACE_PIXFMT_420F, 16).unwrap();
    assert_eq!(f420.plane_count, 2);
    assert_eq!(f420.alloc_size, 256 + 128);

    assert_eq!(
        compute_iosurface_allocation(0, 16, IOSURFACE_PIXFMT_RGBA, 16),
        Err(IoSurfaceLayoutError::ZeroDimension)
    );
    assert_eq!(
        compute_iosurface_allocation(16, 16, 0xDEAD_BEEF, 16),
        Err(IoSurfaceLayoutError::UnsupportedPixelFormat)
    );
    assert_eq!(
        compute_iosurface_allocation(16, 16, IOSURFACE_PIXFMT_RGBA, 3),
        Err(IoSurfaceLayoutError::InvalidAlignment)
    );
}

#[test]
fn rtc_registers_bcd_and_datetime_codec() {
    assert_eq!(RTC_REG_SECONDS, 0x00);
    assert_eq!(RTC_REG_STATUS_A, 0x0A);
    assert_eq!(RTC_REG_STATUS_B, 0x0B);
    assert_eq!(RTC_REG_STATUS_C, 0x0C);
    assert_eq!(RTC_REG_STATUS_D, 0x0D);
    assert_eq!(RTC_REG_CENTURY, 0x32);

    assert!(is_valid_bcd(0x59));
    assert!(!is_valid_bcd(0x5A));
    assert_eq!(bcd_to_bin(0x27), 27);
    assert_eq!(bin_to_bcd(27), 0x27);

    // 24h BCD: 2027-01-02 16:43:05 (dow=7)
    let dt = RtcDateTime::decode_cmos(
        0x05,
        0x43,
        0x16,
        0x07,
        0x02,
        0x01,
        0x27,
        0x20,
        RTC_STATUS_B_24HOUR,
    )
    .unwrap();
    assert_eq!(
        dt,
        RtcDateTime {
            year: 2027,
            month: 1,
            day: 2,
            day_of_week: 7,
            hour: 16,
            minute: 43,
            second: 5,
        }
    );
    let encoded_24_bcd = dt.encode_cmos(RTC_STATUS_B_24HOUR).unwrap();
    assert_eq!(encoded_24_bcd, [0x05, 0x43, 0x16, 0x07, 0x02, 0x01, 0x27, 0x20]);

    // 12h BCD PM (4:43 PM) -> 16:43
    let dt_pm = RtcDateTime::decode_cmos(0x05, 0x43, 0x84, 0x07, 0x02, 0x01, 0x27, 0x20, 0).unwrap();
    assert_eq!(dt_pm.hour, 16);
    assert_eq!(dt_pm.encode_cmos(0).unwrap()[2], 0x84);

    // 12h binary AM midnight (12 AM -> 0)
    let dt_mid = RtcDateTime::decode_cmos(0, 0, 12, 1, 1, 1, 27, 20, RTC_STATUS_B_BINARY).unwrap();
    assert_eq!(dt_mid.hour, 0);
    assert_eq!(dt_mid.encode_cmos(RTC_STATUS_B_BINARY).unwrap()[2], 12);

    // Invalid BCD rejected
    assert!(RtcDateTime::decode_cmos(0x0A, 0, 0, 1, 1, 1, 27, 20, RTC_STATUS_B_24HOUR).is_none());
}

#[test]
fn efi_nvram_guid_parser_and_selectors() {
    assert_eq!(EFI_RT_SEL_GET_VARIABLE, 0);
    assert_eq!(EFI_RT_SEL_SET_VARIABLE, 1);
    assert_eq!(EFI_RT_SEL_GET_NEXT_VARIABLE_NAME, 2);
    assert_eq!(EFI_RT_SEL_QUERY_VARIABLE_INFO, 3);

    assert!(is_valid_efi_guid(EFI_GLOBAL_VARIABLE_GUID));
    assert!(is_valid_efi_guid(APPLE_VENDOR_VARIABLE_GUID));
    assert!(is_valid_efi_guid(APPLE_BOOT_VARIABLE_GUID));
    assert!(is_valid_efi_guid(APPLE_SECURE_BOOT_GUID));
    assert!(!is_valid_efi_guid("not-a-guid"));

    let key = format!("{}:boot-args", APPLE_BOOT_VARIABLE_GUID);
    assert_eq!(
        parse_efi_nvram_key(&key),
        Some((APPLE_BOOT_VARIABLE_GUID, "boot-args"))
    );
    assert_eq!(parse_efi_nvram_key("7C436110-AB2A-4BBB-A880-FE41995C9F82:"), None);
    assert_eq!(parse_efi_nvram_key("boot-args"), None);
    assert_eq!(
        parse_efi_nvram_key("ZZZZ6110-AB2A-4BBB-A880-FE41995C9F82:boot-args"),
        None
    );
}

#[test]
fn aks_bag_and_persona_selectors_match_darwin25() {
    assert_eq!(aks_selector_name(AKS_SELECTOR_OPEN), Some("aks_open"));
    assert_eq!(
        aks_selector_name(AKS_SELECTOR_SET_CONFIGURATION),
        Some("aks_set_configuration")
    );
    assert_eq!(
        aks_selector_name(AKS_SELECTOR_GET_CONFIGURATION),
        Some("aks_get_configuration")
    );
    assert_eq!(aks_selector_name(AKS_SEL_CREATE_BAG), Some("aks_create_bag"));
    assert_eq!(aks_selector_name(AKS_SEL_UNLOCK_BAG), Some("aks_unlock_bag"));
    assert_eq!(aks_selector_name(AKS_SEL_WRAP_KEY), Some("aks_wrap_key"));
    assert_eq!(aks_selector_name(AKS_SEL_UNWRAP_KEY), Some("aks_unwrap_key"));
    assert_eq!(
        aks_selector_name(AKS_SEL_CREATE_PERSONA),
        Some("aks_create_persona")
    );
    assert_eq!(
        aks_selector_name(AKS_SEL_LIST_PERSONAS),
        Some("aks_list_personas")
    );
    assert_eq!(aks_selector_name(AKS_SEL_BAG_KEYBAG_INFO), Some("aks_bag_keybag_info"));
    assert_eq!(aks_selector_name(999), None);

    assert_eq!(AKS_BAG_TYPE_SYSTEM, -1);
    assert_eq!(AKS_BAG_TYPE_BACKUP, -2);
    assert_eq!(AKS_BAG_TYPE_DEVICE, -3);
    assert_eq!(AKS_BAG_TYPE_ESCROW, -4);
}
