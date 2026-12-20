#![forbid(unsafe_code)]

//! Phase LXXIV (`M367`, `v73.0.0` GA — 56-Stage Tahoe Aqua Desktop & `138/138` Darwin 25 CLIs):
//! Darwin 25 `CTL_KERN` `[1, 355..=360]` live introspection summary leaves and `name2oid` map.
//!
//! Directly consumes `crate::fd_dup_close_range_p74::p74_fd_dup_metrics()` (`M366`).
//! All leaves are `CTLFLAG_RD | CTLTYPE_STRING` (`"A"`) returning NUL-terminated UTF-8 strings.
//! Zero inline `#[test]`; integration coverage lives in `tests/phase74_sysctl_kern_tests.rs`.

use alloc::format;
use alloc::vec::Vec;

use crate::errno::{BsdResult, Errno};
use crate::fd_dup_close_range_p74::{p74_fd_dup_metrics, DARWIN_MAXFILESPERPROC_P74};
use crate::proc::BsdProcess;

pub(super) const P74_KIM_EXT_APPEX_SUMMARY: &[u8] =
    b"stage=54 app=KIM_Extension.appex status=ready\0";
pub(super) const P74_VIM_EXT_APPEX_SUMMARY: &[u8] =
    b"stage=55 app=VIM_Extension.appex status=ready\0";
pub(super) const P74_TAHOE_138CLI_SUMMARY: &[u8] =
    b"phase=74 clis=138 darwin=25.6.0 build=25G342\0";
pub(super) const P74_V73_RELEASE_READINESS: &[u8] =
    b"version=73.0.0 stages=56 clis=138 lt400=1 ready=1\0";

/// `name2oid` lookup helper for Phase LXXIV (`M367`) `CTL_KERN [1, 355..=360]` leaves.
pub(super) fn map_p74_sysctl_name_to_mib(name: &str) -> Option<&'static [i32]> {
    match name {
        "kern.rxnu_p74_fd_dup_cloexec_summary" => Some(&[1, 355]),
        "kern.rxnu_p74_dtablesize_nofile_summary" => Some(&[1, 356]),
        "kern.rxnu_p74_kim_ext_appex_summary" => Some(&[1, 357]),
        "kern.rxnu_p74_vim_ext_appex_summary" => Some(&[1, 358]),
        "kern.rxnu_p74_tahoe_138cli_summary" => Some(&[1, 359]),
        "kern.rxnu_p74_v73_release_readiness" => Some(&[1, 360]),
        _ => None,
    }
}

/// Evaluates `CTL_KERN` string summary leaves `355..=360` added in Phase LXXIV (`M367`).
///
/// Returns `(payload_with_trailing_nul, is_numeric=false)`.
pub(super) fn try_evaluate_kern_p74(_proc: &BsdProcess, leaf: i32) -> BsdResult<(Vec<u8>, bool)> {
    let bytes = match leaf {
        355 => {
            let (d0, d1, d2, _) = p74_fd_dup_metrics();
            let dup_ops = d0.saturating_add(d1);
            format!("dup_ops={dup_ops} cloexec_ops={d2} status=ready\0").into_bytes()
        }
        356 => {
            let (_, _, _, d3) = p74_fd_dup_metrics();
            format!("dtablesize={DARWIN_MAXFILESPERPROC_P74} queries={d3} status=ready\0")
                .into_bytes()
        }
        357 => P74_KIM_EXT_APPEX_SUMMARY.to_vec(),
        358 => P74_VIM_EXT_APPEX_SUMMARY.to_vec(),
        359 => P74_TAHOE_138CLI_SUMMARY.to_vec(),
        360 => P74_V73_RELEASE_READINESS.to_vec(),
        _ => return Err(Errno::Enoent),
    };
    Ok((bytes, false))
}
