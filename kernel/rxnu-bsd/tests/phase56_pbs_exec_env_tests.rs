#![forbid(unsafe_code)]

//! Phase LVI (`M278-pbs` & `M280-A`) — External Verification of Darwin LaunchAgent Server-Mode
//! `NSRunningFromLaunchd=1` Default Environment Injection for `/System/Library/CoreServices/pbs`.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use rxnu_bsd::amfi::{
    build_adhoc_signed_static_exit0_macho, verify_and_cache_macho_path,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;

const PBS_PATH: &str = "/System/Library/CoreServices/pbs";

fn install_signed_pbs_fixture() -> Arc<RamFs> {
    let vfs = RamFs::new(false);
    let signed_pbs = build_adhoc_signed_static_exit0_macho("com.apple.pbs").expect("build pbs");
    vfs.insert_file_with_mode(PBS_PATH, 0o100755, signed_pbs)
        .expect("insert pbs");
    verify_and_cache_macho_path(&vfs, PBS_PATH).expect("cache pbs cdhash");

    vfs
}

fn read_stack_envp_strings(proc: &BsdProcess, initial_rsp: u64) -> Vec<String> {
    let mut vm = proc.task.vm.lock();
    let _mh_hdr = vm.read_user_u64(initial_rsp).expect("read mh_execute_header");
    let argc = vm.read_user_u64(initial_rsp + 8).expect("read argc");
    let argv_null = vm
        .read_user_u64(initial_rsp + 16 + argc * 8)
        .expect("read argv terminator");
    assert_eq!(argv_null, 0, "argv array must be NULL-terminated");

    let mut cursor = initial_rsp + 24 + argc * 8;
    let mut out = Vec::new();
    loop {
        let ptr = vm.read_user_u64(cursor).expect("read envp pointer");
        if ptr == 0 {
            break;
        }
        let s = vm.read_user_cstring(ptr, 256).expect("read envp cstring");
        out.push(s);
        cursor += 8;
    }
    out
}

#[test]
fn test_pbs_daemon_launch_without_cli_flags_injects_nsrunningfromlaunchd_1() {
    let vfs = install_signed_pbs_fixture();

    // Case A: `execve_from_vfs` (`posix_spawn` launchd path) with `argc == 1` and empty `envp`.
    let proc_spawn = BsdProcess::spawn_new(5601, 501, Arc::clone(&vfs), false);
    let launch_a = proc_spawn
        .execve_from_vfs(PBS_PATH, &[PBS_PATH], &[])
        .expect("execve_from_vfs pbs");
    let env_a = read_stack_envp_strings(&proc_spawn, launch_a.initial_user_rsp);
    assert_eq!(env_a, vec![String::from("NSRunningFromLaunchd=1")]);

    // Case B: `execve_replace_image` (`#59 execve` / `POSIX_SPAWN_SETEXEC`) preserves existing env + appends default.
    let proc_exec = BsdProcess::spawn_new(5602, 501, Arc::clone(&vfs), false);
    let launch_b = proc_exec
        .execve_replace_image(PBS_PATH, &[PBS_PATH], &["PATH=/usr/bin:/bin"])
        .expect("execve_replace_image pbs");
    let env_b = read_stack_envp_strings(&proc_exec, launch_b.initial_user_rsp);
    assert_eq!(
        env_b,
        vec![
            String::from("PATH=/usr/bin:/bin"),
            String::from("NSRunningFromLaunchd=1"),
        ]
    );
}

#[test]
fn test_pbs_cli_flags_and_explicit_nsrunningfromlaunchd_override_are_preserved() {
    let vfs = install_signed_pbs_fixture();

    // Case A: Direct CLI invocation (`argc > 1`, e.g. `pbs -dump`) must NOT inject server-mode env.
    let proc_cli = BsdProcess::spawn_new(5603, 501, Arc::clone(&vfs), false);
    let launch_cli = proc_cli
        .execve_from_vfs(PBS_PATH, &[PBS_PATH, "-dump"], &["HOME=/var/root"])
        .expect("execve_from_vfs pbs -dump");
    let env_cli = read_stack_envp_strings(&proc_cli, launch_cli.initial_user_rsp);
    assert_eq!(env_cli, vec![String::from("HOME=/var/root")]);

    // Case B: Explicit `NSRunningFromLaunchd=0` in `envp` is respected verbatim without duplication.
    let proc_override = BsdProcess::spawn_new(5604, 501, Arc::clone(&vfs), false);
    let launch_ovr = proc_override
        .execve_from_vfs(PBS_PATH, &[PBS_PATH], &["NSRunningFromLaunchd=0"])
        .expect("execve_from_vfs pbs explicit override");
    let env_ovr = read_stack_envp_strings(&proc_override, launch_ovr.initial_user_rsp);
    assert_eq!(env_ovr, vec![String::from("NSRunningFromLaunchd=0")]);
}
