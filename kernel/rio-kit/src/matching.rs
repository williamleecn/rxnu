#![forbid(unsafe_code)]

//! XNU IOKit `IOService::passiveMatch` / `OSObject::isEqualTo` property & dictionary matching helpers.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rxnu_osserialize::{OsValue, PropMap};

use crate::RegistryEntry;

pub(crate) fn collect_matches_dfs(
    node: &Arc<RegistryEntry>,
    matching: &OsValue,
    out: &mut Vec<Arc<RegistryEntry>>,
) {
    if entry_matches_dict(node, matching) {
        out.push(Arc::clone(node));
    }
    for child in node.children() {
        collect_matches_dfs(&child, matching, out);
    }
}

/// Compares a candidate `IORegistry` property value against a matching criterion using XNU IOKit
/// `OSObject::isEqualTo` / `IOService::passiveMatch` semantics:
/// - Width-agnostic `Number` comparison (`u32` == `u64` when numeric values match),
/// - `Str` == `Symbol` equivalence (`OSString` vs `OSSymbol`),
/// - Recursive subset `Dict` matching (every key in `match_val` exists in `prop_val` and matches).
pub fn os_value_matches(prop_val: &OsValue, match_val: &OsValue) -> bool {
    match (prop_val, match_val) {
        (OsValue::Number { value: a, .. }, OsValue::Number { value: b, .. }) => a == b,
        (OsValue::Str(a) | OsValue::Symbol(a), OsValue::Str(b) | OsValue::Symbol(b)) => a == b,
        (OsValue::Dict(target), OsValue::Dict(sub)) => sub.iter().all(|(sk, sv)| {
            target
                .iter()
                .find(|(tk, _)| tk == sk)
                .is_some_and(|(_, tv)| os_value_matches(tv, sv))
        }),
        (OsValue::Array(pa), OsValue::Array(ma)) | (OsValue::Set(pa), OsValue::Set(ma)) => {
            pa.len() == ma.len()
                && pa
                    .iter()
                    .zip(ma.iter())
                    .all(|(p_it, m_it)| os_value_matches(p_it, m_it))
        }
        _ => prop_val == match_val,
    }
}

fn entry_matches_dict_props(props: &PropMap, sub: &[(String, OsValue)]) -> bool {
    sub.iter()
        .all(|(sk, sv)| props.get(sk).is_some_and(|pv| os_value_matches(pv, sv)))
}

pub(crate) fn entry_matches_dict(node: &RegistryEntry, matching: &OsValue) -> bool {
    let OsValue::Dict(criteria) = matching else {
        return false;
    };
    if criteria.is_empty() {
        return false;
    }
    let props = node.snapshot_properties();

    for (k, v) in criteria {
        match k.as_str() {
            "IORegistryEntryID" => {
                if v.as_u64() != Some(node.entry_id()) {
                    return false;
                }
            }
            "IOProviderClass" | "IOClass" => {
                let Some(target_cls) = v.as_str() else {
                    return false;
                };
                if !node.conforms_to(target_cls) {
                    return false;
                }
            }
            "IONameMatch" => {
                let ioname_prop = props.get("IOName").and_then(|p| p.as_str());
                let matched = match v {
                    OsValue::Str(s) | OsValue::Symbol(s) => {
                        node.name() == s.as_str() || ioname_prop == Some(s.as_str())
                    }
                    OsValue::Array(items) => items.iter().any(|item| {
                        item.as_str()
                            .is_some_and(|s| node.name() == s || ioname_prop == Some(s))
                    }),
                    _ => false,
                };
                if !matched {
                    return false;
                }
            }
            "IOPCIMatch" | "IOPCIPrimaryMatch" => {
                let Some(mask_str) = v.as_str() else {
                    return false;
                };
                let Some(vendor) = prop_u64_or_le_bytes(props.get("vendor-id")) else {
                    return false;
                };
                let Some(device) = prop_u64_or_le_bytes(props.get("device-id")) else {
                    return false;
                };
                let combined = ((device & 0xFFFF) << 16) | (vendor & 0xFFFF);
                if !pci_match_token_list(combined as u32, mask_str) {
                    return false;
                }
            }
            "IOPropertyMatch" => {
                let matched = match v {
                    OsValue::Dict(sub) => entry_matches_dict_props(&props, sub),
                    OsValue::Array(items) => items.iter().any(|item| {
                        matches!(item, OsValue::Dict(sub) if entry_matches_dict_props(&props, sub))
                    }),
                    _ => false,
                };
                if !matched {
                    return false;
                }
            }
            _ => {
                if !props.get(k).is_some_and(|pv| os_value_matches(pv, v)) {
                    return false;
                }
            }
        }
    }
    true
}

fn prop_u64_or_le_bytes(val: Option<&OsValue>) -> Option<u64> {
    match val? {
        OsValue::Number { value, .. } => Some(*value),
        OsValue::Data(b) if b.len() >= 4 => {
            Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
        }
        OsValue::Data(b) if b.len() == 2 => Some(u16::from_le_bytes([b[0], b[1]]) as u64),
        _ => None,
    }
}

fn pci_match_token_list(dev_vendor_id: u32, expr: &str) -> bool {
    for token in expr.split_whitespace() {
        let mut parts = token.split('&');
        let Some(val_s) = parts.next() else {
            continue;
        };
        let mask_s = parts.next();
        let Some(target) = parse_hex_u32(val_s) else {
            continue;
        };
        let mask = mask_s.and_then(parse_hex_u32).unwrap_or(0xFFFF_FFFF);
        if (dev_vendor_id & mask) == (target & mask) {
            return true;
        }
    }
    false
}

fn parse_hex_u32(s: &str) -> Option<u32> {
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u32::from_str_radix(hex, 16).ok()
}
