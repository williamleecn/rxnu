#![forbid(unsafe_code)]

use rxnu_boot_proto::apple_nvram_efi_guid_spec::{
    apple_nvram_guid_name, find_boot_arg_value, format_efi_guid_upper,
    parse_csr_active_config_le, parse_efi_guid_str, validate_efi_variable_attrs,
    APPLE_BOOT_VARIABLE_GUID, APPLE_FIRMWARE_VARIABLE_GUID, APPLE_NVRAM_RESET_GUID,
    CSR_ALLOW_APPLE_INTERNAL, CSR_ALLOW_TASK_FOR_PID, CSR_ALLOW_UNRESTRICTED_FS,
    CSR_ALLOW_UNTRUSTED_KEXTS, EFI_GLOBAL_VARIABLE_GUID, EFI_VARIABLE_APPEND_WRITE,
    EFI_VARIABLE_BOOTSERVICE_ACCESS, EFI_VARIABLE_HARDWARE_ERROR_RECORD,
    EFI_VARIABLE_NON_VOLATILE, EFI_VARIABLE_NV_BS_RT, EFI_VARIABLE_RUNTIME_ACCESS,
    EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS, NV_BOOT_ARGS, NV_BOOT_CURRENT,
    NV_BOOT_ORDER, NV_CSR_ACTIVE_CONFIG, NV_EFI_BOOT_DEVICE, NV_FIRMWARE_FEATURES,
    NV_FIRMWARE_FEATURES_MASK, NV_FMM_COMPUTER_NAME, NV_MLB, NV_OPENCORE_VERSION,
    NV_PREV_LANG_KBD, NV_ROM, NV_RTC_BLACKLIST, NV_SECURE_BOOT, NV_SETUP_MODE,
    NV_SYSTEM_AUDIO_VOLUME,
};

#[test]
fn canonical_apple_and_efi_guids_roundtrip() {
    let cases = [
        (
            APPLE_BOOT_VARIABLE_GUID,
            "7C436110-AB2A-4BBB-A880-FE41995C9F82",
            "AppleBootVariable",
        ),
        (
            APPLE_FIRMWARE_VARIABLE_GUID,
            "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14",
            "AppleFirmwareVariable",
        ),
        (
            APPLE_NVRAM_RESET_GUID,
            "4D1FDA02-38C7-4A6A-9CC6-4BCCA8B30102",
            "AppleNvramReset",
        ),
        (
            EFI_GLOBAL_VARIABLE_GUID,
            "8BE4DF61-93CA-11D2-AA0D-00E098032B8C",
            "EfiGlobalVariable",
        ),
    ];

    for (expected_bytes, text, label) in cases {
        let parsed = parse_efi_guid_str(text).expect("canonical GUID must parse");
        assert_eq!(parsed, expected_bytes);
        assert_eq!(apple_nvram_guid_name(&parsed), label);

        let mut buf = [0u8; 36];
        let formatted = format_efi_guid_upper(&parsed, &mut buf);
        assert_eq!(formatted, text);
    }
}

#[test]
fn guid_parser_handles_lowercase_and_rejects_malformed() {
    let lower = parse_efi_guid_str("7c436110-ab2a-4bbb-a880-fe41995c9f82")
        .expect("lowercase GUID should parse");
    assert_eq!(lower, APPLE_BOOT_VARIABLE_GUID);

    assert!(parse_efi_guid_str("").is_none());
    assert!(parse_efi_guid_str("7C436110AB2A4BBBA880FE41995C9F82").is_none());
    assert!(parse_efi_guid_str("7C436110-AB2A-4BBB-A880-FE41995C9F8Z").is_none());
    assert!(parse_efi_guid_str("7C436110_AB2A-4BBB-A880-FE41995C9F82").is_none());
}

#[test]
fn efi_variable_attr_validator_enforces_uefi_2_10_rules() {
    assert!(!validate_efi_variable_attrs(0));
    assert!(validate_efi_variable_attrs(EFI_VARIABLE_BOOTSERVICE_ACCESS));
    assert!(validate_efi_variable_attrs(
        EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS
    ));
    assert!(validate_efi_variable_attrs(EFI_VARIABLE_NV_BS_RT));
    assert!(validate_efi_variable_attrs(
        EFI_VARIABLE_NV_BS_RT
            | EFI_VARIABLE_HARDWARE_ERROR_RECORD
            | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS
            | EFI_VARIABLE_APPEND_WRITE
    ));

    // RUNTIME_ACCESS without BOOTSERVICE_ACCESS is forbidden per UEFI 2.10 §8.2.
    assert!(!validate_efi_variable_attrs(EFI_VARIABLE_RUNTIME_ACCESS));
    assert!(!validate_efi_variable_attrs(
        EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_RUNTIME_ACCESS
    ));
    // Unknown high bit rejected.
    assert!(!validate_efi_variable_attrs(
        EFI_VARIABLE_BOOTSERVICE_ACCESS | 0x8000_0000
    ));
}

#[test]
fn boot_args_tokenizer_finds_flags_and_key_values() {
    let args = "-v keepsyms=1 amfi_get_out_of_my_way=1 cs_enforcement_disable=1 debug=0x100";

    assert_eq!(find_boot_arg_value(args, "-v"), Some(""));
    assert_eq!(find_boot_arg_value(args, "keepsyms"), Some("1"));
    assert_eq!(
        find_boot_arg_value(args, "amfi_get_out_of_my_way"),
        Some("1")
    );
    assert_eq!(
        find_boot_arg_value(args, "cs_enforcement_disable"),
        Some("1")
    );
    assert_eq!(find_boot_arg_value(args, "debug"), Some("0x100"));

    // Must not match prefix substrings or missing/empty keys.
    assert_eq!(find_boot_arg_value(args, "keep"), None);
    assert_eq!(find_boot_arg_value(args, "amfi"), None);
    assert_eq!(find_boot_arg_value(args, ""), None);
    assert_eq!(find_boot_arg_value("", "-v"), None);
}

#[test]
fn csr_active_config_le_decoding_and_bits() {
    let cfg = CSR_ALLOW_UNTRUSTED_KEXTS
        | CSR_ALLOW_UNRESTRICTED_FS
        | CSR_ALLOW_TASK_FOR_PID
        | CSR_ALLOW_APPLE_INTERNAL;
    let raw = cfg.to_le_bytes();
    assert_eq!(parse_csr_active_config_le(&raw), Some(cfg));
    assert_eq!(parse_csr_active_config_le(&[0x67, 0x00, 0x00, 0x00]), Some(0x67));
    assert_eq!(parse_csr_active_config_le(&[0x67, 0x00]), None);
    assert_eq!(parse_csr_active_config_le(&[0; 8]), None);
}

#[test]
fn canonical_nvram_variable_names_are_defined() {
    assert_eq!(NV_BOOT_ARGS, "boot-args");
    assert_eq!(NV_CSR_ACTIVE_CONFIG, "csr-active-config");
    assert_eq!(NV_PREV_LANG_KBD, "prev-lang:kbd");
    assert_eq!(NV_SYSTEM_AUDIO_VOLUME, "SystemAudioVolume");
    assert_eq!(NV_EFI_BOOT_DEVICE, "efi-boot-device");
    assert_eq!(NV_FMM_COMPUTER_NAME, "fmm-computer-name");

    assert_eq!(NV_MLB, "MLB");
    assert_eq!(NV_ROM, "ROM");
    assert_eq!(NV_FIRMWARE_FEATURES, "FirmwareFeatures");
    assert_eq!(NV_FIRMWARE_FEATURES_MASK, "FirmwareFeaturesMask");

    assert_eq!(NV_OPENCORE_VERSION, "opencore-version");
    assert_eq!(NV_RTC_BLACKLIST, "rtc-blacklist");

    assert_eq!(NV_BOOT_ORDER, "BootOrder");
    assert_eq!(NV_BOOT_CURRENT, "BootCurrent");
    assert_eq!(NV_SECURE_BOOT, "SecureBoot");
    assert_eq!(NV_SETUP_MODE, "SetupMode");
}
