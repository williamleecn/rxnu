#![forbid(unsafe_code)]

//! Phase LXII (`M306`, `v61.0.0` GA) — Darwin 25 `AppleMobileFileIntegrity` (`AMFI`)
//! Boot-Args, `security.mac.amfi.*` Sysctl Policy Overrides, & XML Entitlement Dyld Mask Engine
//! for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use crate::amfi_consts::{
    AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK, AMFI_DYLD_OUTPUT_ALLOW_AT_PATH,
    AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION, AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING,
};
use crate::codesign::{CSMAGIC_EMBEDDED_ENTITLEMENTS, CS_RESTRICT, CS_RUNTIME};
use crate::proc::BsdProcess;
use core::sync::atomic::{AtomicBool, Ordering};

/// Entitlement allowing `DYLD_*` environment variables under hardened runtime (`CS_RUNTIME`).
pub const ENTITLEMENT_ALLOW_DYLD_ENV_VARS: &str =
    "com.apple.security.cs.allow-dyld-environment-variables";

/// Debugger / development task entitlement also relaxing `AMFI` dyld environment policy in Darwin 25.
pub const ENTITLEMENT_GET_TASK_ALLOW: &str = "com.apple.security.get-task-allow";

/// Full Darwin 25 `AMFI` dyld policy output mask when boot-args, `sysctl`, or entitlements allow all
/// `dyld` environment variables, failed library insertion fallbacks, and library interposing.
pub const AMFI_DYLD_FULL_ALLOW_ALL_MASK: u64 = AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK
    | AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION
    | AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING;

/// Global atomic backing `security.mac.amfi.allow_any_signature` (`default = false`).
pub static AMFI_ALLOW_ANY_SIGNATURE: AtomicBool = AtomicBool::new(false);

/// Global atomic backing `security.mac.amfi.dyld_policy_allow_all` (`default = false`).
pub static AMFI_DYLD_POLICY_ALLOW_ALL: AtomicBool = AtomicBool::new(false);

/// Updates `AMFI_ALLOW_ANY_SIGNATURE` (`security.mac.amfi.allow_any_signature`).
#[inline]
pub fn set_amfi_allow_any_signature(allow: bool) {
    AMFI_ALLOW_ANY_SIGNATURE.store(allow, Ordering::Release);
}

/// Reads `AMFI_ALLOW_ANY_SIGNATURE` (`security.mac.amfi.allow_any_signature`).
#[inline]
pub fn is_amfi_allow_any_signature() -> bool {
    AMFI_ALLOW_ANY_SIGNATURE.load(Ordering::Acquire)
}

/// Updates `AMFI_DYLD_POLICY_ALLOW_ALL` (`security.mac.amfi.dyld_policy_allow_all`).
#[inline]
pub fn set_amfi_dyld_policy_allow_all(allow: bool) {
    AMFI_DYLD_POLICY_ALLOW_ALL.store(allow, Ordering::Release);
}

/// Reads `AMFI_DYLD_POLICY_ALLOW_ALL` (`security.mac.amfi.dyld_policy_allow_all`).
#[inline]
pub fn is_amfi_dyld_policy_allow_all() -> bool {
    AMFI_DYLD_POLICY_ALLOW_ALL.load(Ordering::Acquire)
}

/// Parses whitespace-delimited Darwin `boot-args` tokens and returns
/// `(amfi_get_out_of_my_way_enabled, amfi_allow_any_signature_enabled)`.
pub fn parse_bootargs_amfi_override(bootargs: &str) -> (bool, bool) {
    let clean = bootargs.trim_matches('\0');
    let mut get_out_of_way = false;
    let mut allow_any_sig = false;
    for tok in clean.split_ascii_whitespace() {
        if let Some(val) = tok.strip_prefix("amfi_get_out_of_my_way=") {
            if matches!(val, "1" | "0x1" | "0X1" | "true") {
                get_out_of_way = true;
            }
        } else if let Some(val) = tok.strip_prefix("amfi_allow_any_signature=") {
            if matches!(val, "1" | "0x1" | "0X1" | "true") {
                allow_any_sig = true;
            }
        }
    }
    (get_out_of_way, allow_any_sig)
}

/// Inspects live NVRAM `boot-args` (default `"dyld_flags=0x00000008"` has neither flag set)
/// and returns `true` when `amfi_get_out_of_my_way=1` or `amfi_allow_any_signature=1` is present.
pub fn live_bootargs_allow_amfi_dyld_override() -> bool {
    let Some(raw) = crate::nvram::get_kernel_nvram_string("boot-args") else {
        return false;
    };
    let (get_out, allow_any) = parse_bootargs_amfi_override(&raw);
    get_out || allow_any
}

/// Checks whether an XML plist contains `<key>target_key</key>` followed by `<true/>` or `<true>`.
pub fn xml_plist_has_true_boolean_key(xml: &str, target_key: &str) -> bool {
    let mut cursor = xml;
    while let Some(k_pos) = cursor.find("<key>") {
        let after_k = &cursor[k_pos + 5..];
        let Some(k_end) = after_k.find("</key>") else {
            return false;
        };
        let key_name = after_k[..k_end].trim();
        let rest = after_k[k_end + 6..].trim_start();
        if key_name == target_key {
            return rest.starts_with("<true/>") || rest.starts_with("<true>");
        }
        cursor = rest;
    }
    false
}

/// Inspects an embedded `0xFADE7171` XML entitlements blob (with or without 8-byte `CS_GenericBlob`
/// header) for `com.apple.security.cs.allow-dyld-environment-variables` or
/// `com.apple.security.get-task-allow` set to `<true/>`.
pub fn xml_entitlements_allow_dyld_env(xml_blob: &[u8]) -> bool {
    let payload = if xml_blob.len() >= 8
        && u32::from_be_bytes([xml_blob[0], xml_blob[1], xml_blob[2], xml_blob[3]])
            == CSMAGIC_EMBEDDED_ENTITLEMENTS
    {
        &xml_blob[8..]
    } else {
        xml_blob
    };
    let xml = alloc::string::String::from_utf8_lossy(payload);
    xml_plist_has_true_boolean_key(&xml, ENTITLEMENT_ALLOW_DYLD_ENV_VARS)
        || xml_plist_has_true_boolean_key(&xml, ENTITLEMENT_GET_TASK_ALLOW)
}

/// Evaluates Darwin 25 `AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF` (`#90`) output bitmask for `proc`.
///
/// Preserves strict `AMFI_DYLD_OUTPUT_ALLOW_AT_PATH` restriction under `CS_RESTRICT | CS_RUNTIME`
/// when all overrides are disabled, while returning `AMFI_DYLD_FULL_ALLOW_ALL_MASK` whenever
/// `AMFI_ALLOW_ANY_SIGNATURE`, `AMFI_DYLD_POLICY_ALLOW_ALL`, live `kern.bootargs`
/// (`amfi_get_out_of_my_way=1` / `amfi_allow_any_signature=1`), or process XML entitlements apply.
pub fn compute_amfi_dyld_policy_self_mask(proc: &BsdProcess) -> u64 {
    let (cs_flags, has_dyld_entitlement) = {
        let sig = proc.code_sig.lock();
        let ent = sig
            .xml_entitlements_blob
            .as_deref()
            .is_some_and(xml_entitlements_allow_dyld_env);
        (sig.status_flags, ent)
    };
    if is_amfi_allow_any_signature()
        || is_amfi_dyld_policy_allow_all()
        || has_dyld_entitlement
        || live_bootargs_allow_amfi_dyld_override()
    {
        return AMFI_DYLD_FULL_ALLOW_ALL_MASK;
    }
    if (cs_flags & (CS_RESTRICT | CS_RUNTIME)) != 0 {
        AMFI_DYLD_OUTPUT_ALLOW_AT_PATH
    } else {
        AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK
    }
}
