#![forbid(unsafe_code)]

//! Phase LXXIV (`M366`, `v73.0.0` GA) — Darwin 25 XNU `F_DUP2FD`,
//! `F_DUP2FD_CLOEXEC`, `dup`, and `SYS_GETDTABLESIZE` Integration Tests (16).

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::fd_dup_close_range_p74::{
    bsd_dup2_cloexec_bridge, bsd_dup_p74, bsd_fcntl_dup2fd_p74, bsd_getdtablesize_p74,
    clamp_dtablesize_p74, p74_fd_dup_metrics, validate_fd_range_p74,
    DARWIN_DTABLESIZE_MAX_I32, DARWIN_DTABLESIZE_MIN_I32, DARWIN_MAXFILESPERPROC_P74, F_DUP2FD,
    F_DUP2FD_CLOEXEC,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::consts::FD_CLOEXEC;
use rxnu_bsd::vfs::RamFs;

fn spawn_env(pid: u32) -> Arc<BsdProcess> {
    let vfs = RamFs::new(false);
    BsdProcess::spawn_new(pid, 501, vfs, false)
}

#[test]
fn p74_01_constants_match_darwin_xnu() {
    assert_eq!(F_DUP2FD, 135);
    assert_eq!(F_DUP2FD_CLOEXEC, 136);
    assert_eq!(DARWIN_MAXFILESPERPROC_P74, 1024);
    assert_eq!(DARWIN_DTABLESIZE_MIN_I32, 1);
    assert_eq!(DARWIN_DTABLESIZE_MAX_I32, i32::MAX);
}

#[test]
fn p74_02_validate_fd_range_accepts_bounds() {
    assert_eq!(validate_fd_range_p74(0, 64), Ok(()));
    assert_eq!(validate_fd_range_p74(63, 64), Ok(()));
    assert_eq!(validate_fd_range_p74(-1, 64), Err(Errno::Ebadf));
    assert_eq!(validate_fd_range_p74(64, 64), Err(Errno::Ebadf));
    assert_eq!(validate_fd_range_p74(0, 0), Err(Errno::Ebadf));
}

#[test]
fn p74_03_clamp_dtablesize_enforces_positive_i32_and_cap() {
    assert_eq!(clamp_dtablesize_p74(0, 1024), 1);
    assert_eq!(clamp_dtablesize_p74(256, 1024), 256);
    assert_eq!(clamp_dtablesize_p74(4096, 1024), 1024);
    assert_eq!(clamp_dtablesize_p74(usize::MAX, usize::MAX), i32::MAX);
}

#[test]
fn p74_04_dup2fd_duplicates_and_clears_cloexec() {
    let proc = spawn_env(7404);
    proc.fds.lock().set_cloexec_flags(0, FD_CLOEXEC).unwrap();
    let new_fd = bsd_dup2_cloexec_bridge(&proc, 0, 10, false).unwrap();
    assert_eq!(new_fd, 10);
    assert_eq!(proc.fds.lock().get_cloexec_flags(10).unwrap(), 0);
}

#[test]
fn p74_05_dup2fd_cloexec_duplicates_and_sets_cloexec() {
    let proc = spawn_env(7405);
    let new_fd = bsd_dup2_cloexec_bridge(&proc, 0, 11, true).unwrap();
    assert_eq!(new_fd, 11);
    assert_eq!(proc.fds.lock().get_cloexec_flags(11).unwrap(), FD_CLOEXEC);
}

#[test]
fn p74_06_dup2fd_same_fd_preserves_existing_cloexec() {
    let proc = spawn_env(7406);
    proc.fds.lock().set_cloexec_flags(0, FD_CLOEXEC).unwrap();
    let res = bsd_dup2_cloexec_bridge(&proc, 0, 0, false).unwrap();
    assert_eq!(res, 0);
    assert_eq!(proc.fds.lock().get_cloexec_flags(0).unwrap(), FD_CLOEXEC);
}

#[test]
fn p74_07_dup2fd_cloexec_same_fd_sets_cloexec() {
    let proc = spawn_env(7407);
    proc.fds.lock().set_cloexec_flags(0, 0).unwrap();
    let res = bsd_dup2_cloexec_bridge(&proc, 0, 0, true).unwrap();
    assert_eq!(res, 0);
    assert_eq!(proc.fds.lock().get_cloexec_flags(0).unwrap(), FD_CLOEXEC);
}

#[test]
fn p74_08_dup2fd_rejects_negative_fds() {
    let proc = spawn_env(7408);
    assert_eq!(bsd_dup2_cloexec_bridge(&proc, -1, 5, false), Err(Errno::Ebadf));
    assert_eq!(bsd_dup2_cloexec_bridge(&proc, 0, -5, false), Err(Errno::Ebadf));
    assert_eq!(bsd_dup2_cloexec_bridge(&proc, 0, -1, true), Err(Errno::Ebadf));
}

#[test]
fn p74_09_dup2fd_rejects_out_of_range_target() {
    let proc = spawn_env(7409);
    let limit = bsd_getdtablesize_p74(&proc).unwrap() as i32;
    assert_eq!(
        bsd_dup2_cloexec_bridge(&proc, 0, limit, false),
        Err(Errno::Ebadf)
    );
    assert_eq!(
        bsd_dup2_cloexec_bridge(&proc, 0, limit + 100, true),
        Err(Errno::Ebadf)
    );
}

#[test]
fn p74_10_dup2fd_rejects_closed_source_fd() {
    let proc = spawn_env(7410);
    assert_eq!(bsd_dup2_cloexec_bridge(&proc, 42, 43, false), Err(Errno::Ebadf));
    assert_eq!(bsd_dup2_cloexec_bridge(&proc, 42, 42, true), Err(Errno::Ebadf));
}

#[test]
fn p74_11_dup2fd_overwrites_open_target_fd() {
    let proc = spawn_env(7411);
    let first = bsd_dup2_cloexec_bridge(&proc, 0, 12, true).unwrap();
    assert_eq!(first, 12);
    assert_eq!(proc.fds.lock().get_cloexec_flags(12).unwrap(), FD_CLOEXEC);
    let second = bsd_dup2_cloexec_bridge(&proc, 1, 12, false).unwrap();
    assert_eq!(second, 12);
    assert_eq!(proc.fds.lock().get_cloexec_flags(12).unwrap(), 0);
}

#[test]
fn p74_12_fcntl_dispatcher_routes_dup2fd_and_rejects_unknown() {
    let proc = spawn_env(7412);
    let a = bsd_fcntl_dup2fd_p74(&proc, 0, F_DUP2FD, 15).unwrap();
    assert_eq!(a, 15);
    assert_eq!(proc.fds.lock().get_cloexec_flags(15).unwrap(), 0);

    let b = bsd_fcntl_dup2fd_p74(&proc, 0, F_DUP2FD_CLOEXEC, 16).unwrap();
    assert_eq!(b, 16);
    assert_eq!(proc.fds.lock().get_cloexec_flags(16).unwrap(), FD_CLOEXEC);

    assert_eq!(bsd_fcntl_dup2fd_p74(&proc, 0, 999, 17), Err(Errno::Einval));
}

#[test]
fn p74_13_bsd_dup_p74_allocates_lowest_free_fd() {
    let proc = spawn_env(7413);
    let fd = bsd_dup_p74(&proc, 0).unwrap() as i32;
    assert!(fd >= 3);
    assert_eq!(proc.fds.lock().get_cloexec_flags(fd).unwrap(), 0);
}

#[test]
fn p74_14_bsd_dup_p74_rejects_invalid_source() {
    let proc = spawn_env(7414);
    assert_eq!(bsd_dup_p74(&proc, -3), Err(Errno::Ebadf));
    assert_eq!(bsd_dup_p74(&proc, 2000), Err(Errno::Ebadf));
}

#[test]
fn p74_15_getdtablesize_matches_live_rlimit_ledger() {
    let proc = spawn_env(7415);
    let expected = proc
        .vfs
        .rlimit_ledger
        .effective_nofile_limit(proc.pid)
        .min(DARWIN_MAXFILESPERPROC_P74) as i64;
    let got = bsd_getdtablesize_p74(&proc).unwrap();
    assert_eq!(got, expected);
    assert!(got >= 1);
}

#[test]
fn p74_16_telemetry_counters_increment_monotonically() {
    let proc = spawn_env(7416);
    let (d0, d20, dc0, g0) = p74_fd_dup_metrics();
    let _ = bsd_dup_p74(&proc, 0).unwrap();
    let _ = bsd_dup2_cloexec_bridge(&proc, 0, 20, false).unwrap();
    let _ = bsd_dup2_cloexec_bridge(&proc, 0, 21, true).unwrap();
    let _ = bsd_getdtablesize_p74(&proc).unwrap();
    let (d1, d21, dc1, g1) = p74_fd_dup_metrics();
    assert!(d1 >= d0 + 1);
    assert!(d21 >= d20 + 1);
    assert!(dc1 >= dc0 + 1);
    assert!(g1 >= g0 + 1);
}
