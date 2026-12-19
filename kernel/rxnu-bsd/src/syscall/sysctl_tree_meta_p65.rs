#![forbid(unsafe_code)]

//! Phase LXV (`M322`, `v64.0.0` GA) Split Module — `CTL_SYSCTL` (`[0, 1..5]`) Meta-Query Handlers.
//! Extracted from `syscall/sysctl_tree.rs` so both files stay strictly `<= 380` lines while
//! keeping `SORTED_SYSCTL_LEAF_OIDS` in one contiguous compile-time-sorted slice.

use super::*;
use alloc::vec::Vec;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

fn lookup_top_node_name(top: i32) -> Option<&'static str> {
    match top {
        0 => Some("sysctl"),
        1 => Some("kern"),
        2 => Some("vm"),
        3 => Some("vfs"),
        4 => Some("net"),
        5 => Some("debug"),
        6 => Some("hw"),
        7 => Some("machdep"),
        8 => Some("user"),
        9 => Some("security"),
        _ => None,
    }
}

fn is_interior_node_prefix(target: &[i32]) -> bool {
    if target.is_empty() {
        return false;
    }
    if target.len() == 1 && lookup_top_node_name(target[0]).is_some() {
        return true;
    }
    SORTED_SYSCTL_LEAF_OIDS
        .iter()
        .any(|e| e.mib.len() > target.len() && e.mib.starts_with(target))
}

/// Handles `CTL_SYSCTL` (`mib[0] == 0`) meta-queries (`[0, 1]` `name`, `[0, 2]` `next`,
/// `[0, 4]` `oidfmt`, `[0, 5]` `oiddescr`).
pub(crate) fn try_handle_ctl_sysctl_meta(
    proc: &BsdProcess,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
) -> Option<BsdResult<i64>> {
    if mib.len() < 2 || mib[0] != 0 {
        return None;
    }
    let sub = mib[1];
    let target = &mib[2..];
    match sub {
        1 => {
            if target.is_empty() {
                return Some(Err(Errno::Enoent));
            }
            if let Some(ent) = SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let mut b = ent.name.as_bytes().to_vec();
                b.push(0);
                return Some(crate::syscall::sysctl::write_sysctl_output(proc, oldp, oldlenp, &b, false));
            }
            if target.len() == 1 {
                if let Some(top_name) = lookup_top_node_name(target[0]) {
                    let mut b = top_name.as_bytes().to_vec();
                    b.push(0);
                    return Some(crate::syscall::sysctl::write_sysctl_output(proc, oldp, oldlenp, &b, false));
                }
            }
            Some(Err(Errno::Enoent))
        }
        2 => {
            let next_opt = if target.is_empty() {
                SORTED_SYSCTL_LEAF_OIDS.first()
            } else if target.len() == 1 {
                SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib[0] >= target[0])
            } else {
                SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib > target)
            };
            let Some(next_ent) = next_opt else {
                return Some(Err(Errno::Enoent));
            };
            let mut oid_bytes = Vec::with_capacity(next_ent.mib.len() * 4);
            for &v in next_ent.mib {
                oid_bytes.extend_from_slice(&v.to_le_bytes());
            }
            Some(crate::syscall::sysctl::write_sysctl_output(proc, oldp, oldlenp, &oid_bytes, false))
        }
        4 => {
            if let Some(ent) = SORTED_SYSCTL_LEAF_OIDS.iter().find(|e| e.mib == target) {
                let mut out = Vec::with_capacity(4 + ent.fmt.len() + 1);
                out.extend_from_slice(&ent.kind.to_le_bytes());
                out.extend_from_slice(ent.fmt.as_bytes());
                out.push(0);
                return Some(crate::syscall::sysctl::write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            if is_interior_node_prefix(target) {
                let mut out = Vec::with_capacity(6);
                out.extend_from_slice(&(CTLFLAG_RD | CTLTYPE_NODE).to_le_bytes());
                out.extend_from_slice(b"N\0");
                return Some(crate::syscall::sysctl::write_sysctl_output(proc, oldp, oldlenp, &out, false));
            }
            Some(Err(Errno::Enoent))
        }
        5 => Some(crate::syscall::sysctl::write_sysctl_output(proc, oldp, oldlenp, b"\0", false)),
        _ => None,
    }
}
