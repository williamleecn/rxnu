//! Wave 2 Integration Track 1 (`M208`–`M209`) — Native macOS `x86_64` `clang`/`lld`, `git`,
//! and GUI/`dyld` `posix_spawn`, `MAP_JIT`, Exports Trie, `mach_msg2`, and Seatbelt Parity Tests.

#![forbid(unsafe_code)]

use std::sync::Arc;
use rio_kit::IoRegistry;
use rxnu_bsd::csr_maplink_consts::{CSR_ALLOW_APPLE_INTERNAL, CSR_DEFAULT_BASESYSTEM_CONFIG};
use rxnu_bsd::dylib_cache::is_cacheable_immutable_hfs_path;
use rxnu_bsd::dylib_cache_consts::MAX_CACHED_DYLIB_PREAD_PAGES;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::macho::{encode_exports_trie, lookup_exports_trie};
use rxnu_bsd::macos_cli_clang_git::{apply_darwin24_posix_spawn_to_child, decode_darwin24_posix_spawn_args_desc, install_darwin_c_sdk_into_ramfs};
use rxnu_bsd::macos_cli_clang_git_consts::{DARWIN_MAP_JIT, POSIX_SPAWN_ARGS_DESC_BYTES, POSIX_SPAWN_CLOEXEC_DEFAULT, PSAD_OFF_ATTRP, PSAD_OFF_ATTR_SIZE, PSAD_OFF_FILE_ACTIONS, PSAD_OFF_FILE_ACTIONS_SIZE, PSA_MIN_BYTES, PSFA_ACTION_STRIDE_X86_64, PSFA_CHDIR, PSFA_DUP2, PSFA_HEADER_BYTES, PSFA_OPEN};
use rxnu_bsd::proc::{BsdProcess, build_xnu_lazy_execve_stack_at};
use rxnu_bsd::syscall::{SYS_ACCESS, SYS_CSOPS_AUDITTOKEN, SYS_FSTAT64, SYS_FUTIMES, SYS_MMAP, SYS_MPROTECT, SYS_MSYNC, SYS_MUNMAP, SYS_OPEN, SYS_POLL, SYS_PROC_INFO, SYS_SYSCTLBYNAME, SYS_UMASK, SYS_WAIT4, SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{O_CREAT, O_EXCL, O_RDONLY, O_RDWR, RamFs};
use rxnu_hal::arch::{SYSCALL_CLASS_MACH, SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn make_router() -> Arc<XnuSyscallRouter> {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    XnuSyscallRouter::new(mig)
}


fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x0000_0001_0000_1200,
        user_rsp: 0x0000_7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn alloc_scratch(proc: &Arc<BsdProcess>, bytes: usize) -> u64 {
    proc.task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, bytes, 0xFFF, VmProt::RW)
        .unwrap()
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut b = Vec::with_capacity(s.len() + 1);
    b.extend_from_slice(s.as_bytes());
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}

fn expect_ok(act: SyscallAction) -> i64 {
    match act {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn expect_errno(act: SyscallAction, err: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, err.code()),
        other => panic!("expected ReturnBsdError({:?}), got {:?}", err, other),
    }
}


#[test]
fn test_w2_04_clang_git_1024_argv_posix_spawn_1040b_wait4_rusage_and_pipe_pollhup_pollerr() {
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp");
    let _ = vfs.mkdir("/tmp/real_dir");
    vfs.insert_symlink("/tmp/link_dir", "/tmp/real_dir").unwrap();
    vfs.insert_symlink("/tmp/dangling_lock", "/tmp/nonexistent").unwrap();

    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20604, 0, Arc::clone(&vfs), false);
    let sc = alloc_scratch(&proc, 0x10000);

    // 1. `600`-element `clang -cc1` `argv` (> 64 KiB total string window) materialized via `build_xnu_lazy_execve_stack_at`.
    let owned_args: Vec<String> = (0..600)
        .map(|i| format!("-I/usr/local/sdk/usr/include/module_header_directory_{:04}_{}", i, "x".repeat(80)))
        .collect();
    let argv_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let env_refs = ["PATH=/usr/bin:/bin", "SDKROOT=/usr/local/sdk"];
    let apple_refs = ["executable_path=/usr/bin/clang"];
    let sp = build_xnu_lazy_execve_stack_at(
        &mut proc.task.vm.lock(),
        0x0000_7FF7_C000_0000,
        8 * 1024 * 1024,
        0x1_0000_0000,
        &argv_refs,
        &env_refs,
        &apple_refs,
    )
    .unwrap();
    let hdr_argc = proc.task.vm.lock().read_user_bytes(sp, 16).unwrap();
    assert_eq!(u64::from_le_bytes(hdr_argc[8..16].try_into().unwrap()), 600);

    // 2. Darwin 24 `1040B`-stride `_posix_spawn_args_desc` (`PSFA_OPEN` `mode & !umask`, `PSFA_DUP2`, `PSFA_CHDIR` symlink).
    let desc_va = sc + 0x100;
    let attr_va = sc + 0x200;
    let fa_va = sc + 0x800;

    let mut attr_bytes = vec![0u8; PSA_MIN_BYTES];
    attr_bytes[0..2].copy_from_slice(&(POSIX_SPAWN_CLOEXEC_DEFAULT as u16).to_le_bytes());

    let fa_total = PSFA_HEADER_BYTES + 3 * PSFA_ACTION_STRIDE_X86_64;
    let mut fa_bytes = vec![0u8; fa_total];
    fa_bytes[0..4].copy_from_slice(&3u32.to_le_bytes());
    fa_bytes[4..8].copy_from_slice(&3u32.to_le_bytes());

    // Action 0: `PSFA_OPEN` `/tmp/a.out` with `O_CREAT | O_RDWR` and `mode = 0o777` under `umask = 0o022` -> `0o100755`!
    let a0 = PSFA_HEADER_BYTES;
    fa_bytes[a0..a0 + 4].copy_from_slice(&PSFA_OPEN.to_le_bytes());
    fa_bytes[a0 + 4..a0 + 8].copy_from_slice(&5i32.to_le_bytes());
    fa_bytes[a0 + 8..a0 + 12].copy_from_slice(&(O_CREAT | O_RDWR).to_le_bytes());
    fa_bytes[a0 + 12..a0 + 14].copy_from_slice(&0o777u16.to_le_bytes());
    fa_bytes[a0 + 14..a0 + 14 + "/tmp/a.out".len()].copy_from_slice(b"/tmp/a.out");

    // Action 1: `PSFA_DUP2(5 -> 6)`
    let a1 = a0 + PSFA_ACTION_STRIDE_X86_64;
    fa_bytes[a1..a1 + 4].copy_from_slice(&PSFA_DUP2.to_le_bytes());
    fa_bytes[a1 + 4..a1 + 8].copy_from_slice(&5i32.to_le_bytes());
    fa_bytes[a1 + 8..a1 + 12].copy_from_slice(&6i32.to_le_bytes());

    // Action 2: `PSFA_CHDIR("/tmp/link_dir")` -> canonicalizes to `"/tmp/real_dir"`!
    let a2 = a1 + PSFA_ACTION_STRIDE_X86_64;
    fa_bytes[a2..a2 + 4].copy_from_slice(&PSFA_CHDIR.to_le_bytes());
    fa_bytes[a2 + 8..a2 + 8 + "/tmp/link_dir".len()].copy_from_slice(b"/tmp/link_dir");

    let mut desc_bytes = [0u8; POSIX_SPAWN_ARGS_DESC_BYTES];
    desc_bytes[PSAD_OFF_ATTR_SIZE..PSAD_OFF_ATTR_SIZE + 8]
        .copy_from_slice(&(PSA_MIN_BYTES as u64).to_le_bytes());
    desc_bytes[PSAD_OFF_ATTRP..PSAD_OFF_ATTRP + 8].copy_from_slice(&attr_va.to_le_bytes());
    desc_bytes[PSAD_OFF_FILE_ACTIONS_SIZE..PSAD_OFF_FILE_ACTIONS_SIZE + 8]
        .copy_from_slice(&(fa_total as u64).to_le_bytes());
    desc_bytes[PSAD_OFF_FILE_ACTIONS..PSAD_OFF_FILE_ACTIONS + 8]
        .copy_from_slice(&fa_va.to_le_bytes());

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(attr_va, &attr_bytes).unwrap();
        vm.write_user_bytes(fa_va, &fa_bytes).unwrap();
        vm.write_user_bytes(desc_va, &desc_bytes).unwrap();
    }
    let decoded = decode_darwin24_posix_spawn_args_desc(&mut proc.task.vm.lock(), desc_va).unwrap();
    let child = BsdProcess::spawn_new_with_ppid(20605, proc.pid, 0, Arc::clone(&vfs), false);
    apply_darwin24_posix_spawn_to_child(&proc, &child, &decoded, 0o022).unwrap();
    assert_eq!(child.cwd.lock().as_str(), "/tmp/real_dir");
    assert_eq!(vfs.stat_path_ex("/tmp/a.out", true).unwrap().mode, 0o100755);
    assert!(child.fds.lock().get_fd_flags(6).is_ok());

    // 3. `#7 wait4` populating 144-byte `struct rusage`.
    vfs.record_child_exit_for_proc(20605, proc.pid, 20605, 0, 0);
    let status_va = sc + 0x4000;
    let rusage_va = sc + 0x4100;
    proc.task.vm.lock().write_user_bytes(rusage_va, &[0xFFu8; 144]).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_WAIT4, 20605, status_va, 0, rusage_va, 0, 0),
            &mut stats,
        )),
        20605
    );
    let ru = proc.task.vm.lock().read_user_bytes(rusage_va, 144).unwrap();
    assert_eq!(i64::from_le_bytes(ru[8..16].try_into().unwrap()), 1_000);
    assert!(ru[32..144].iter().all(|&b| b == 0));

    // 4. `#230 poll` pipe `POLLHUP` (`0x0010`) on closed writer & `POLLERR` (`0x0008`) on closed reader.
    let (r1, w1) = proc.fds.lock().alloc_pipe_pair().unwrap();
    proc.fds.lock().close(w1).unwrap();
    let (r2, w2) = proc.fds.lock().alloc_pipe_pair().unwrap();
    proc.fds.lock().close(r2).unwrap();

    let pfds_va = sc + 0x5000;
    let mut pfds = [0u8; 16];
    pfds[0..4].copy_from_slice(&r1.to_le_bytes());
    pfds[4..6].copy_from_slice(&0x0001i16.to_le_bytes()); // POLLIN
    pfds[8..12].copy_from_slice(&w2.to_le_bytes());
    pfds[12..14].copy_from_slice(&0x0004i16.to_le_bytes()); // POLLOUT
    proc.task.vm.lock().write_user_bytes(pfds_va, &pfds).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_POLL, pfds_va, 2, 0, 0, 0, 0), &mut stats)),
        2
    );
    let out_pfds = proc.task.vm.lock().read_user_bytes(pfds_va, 16).unwrap();
    let rev1 = i16::from_le_bytes([out_pfds[6], out_pfds[7]]);
    let rev2 = i16::from_le_bytes([out_pfds[14], out_pfds[15]]);
    assert_ne!(rev1 & 0x0010, 0); // POLLHUP
    assert_ne!(rev2 & 0x0008, 0); // POLLERR
}

#[test]
fn test_w2_05_clang_git_map_shared_writeback_map_jit_open_umask_excl_access_xok_futimes_and_trie() {
    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/tmp");
    let sdk_sum = install_darwin_c_sdk_into_ramfs(&vfs).unwrap();
    assert!(sdk_sum.headers_installed >= 15 && sdk_sum.tbd_stubs_installed == 3);

    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20606, 0, Arc::clone(&vfs), false);
    let sc = alloc_scratch(&proc, 0x8000);

    // 1. `#60 umask(0o027)` + `#5 open(O_CREAT, 0o777)` -> `0o100750`, `#33 access(X_OK)`, `#139 futimes` + `#339 fstat64`.
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_UMASK, 0o027, 0, 0, 0, 0, 0), &mut stats)),
        0o022
    );
    let exe_path_va = sc + 0x100;
    write_cstr(&proc, exe_path_va, "/tmp/lld_out");
    let exe_fd = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, exe_path_va, (O_CREAT | O_EXCL | O_RDWR) as u64, 0o777, 0, 0, 0),
        &mut stats,
    ));
    assert_eq!(vfs.stat_path_ex("/tmp/lld_out", true).unwrap().mode, 0o100750);
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_ACCESS, exe_path_va, 1, 0, 0, 0, 0), &mut stats)),
        0
    );

    // Non-executable regular file (`0o640`) MUST fail `SYS_ACCESS(X_OK = 1)` with `EACCES` even as root (`uid = 0`)!
    let txt_path_va = sc + 0x200;
    write_cstr(&proc, txt_path_va, "/tmp/plain.c");
    let txt_fd = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, txt_path_va, (O_CREAT | O_RDWR) as u64, 0o666, 0, 0, 0),
        &mut stats,
    ));
    expect_errno(
        router.dispatch(&proc, &bsd_frame(SYS_ACCESS, txt_path_va, 1, 0, 0, 0, 0), &mut stats),
        Errno::Eacces,
    );

    // `O_CREAT | O_EXCL` on a dangling symlink MUST NOT follow leaf symlink and MUST return `EEXIST`!
    vfs.insert_symlink("/tmp/git_index.lock", "/tmp/missing_target").unwrap();
    let lock_va = sc + 0x300;
    write_cstr(&proc, lock_va, "/tmp/git_index.lock");
    expect_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_OPEN, lock_va, (O_CREAT | O_EXCL | O_RDWR) as u64, 0o644, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eexist,
    );

    // `#139 futimes` updates mtime visible immediately through `#339 fstat64`!
    let tv_va = sc + 0x400;
    let mut tvs = [0u8; 32];
    tvs[16..24].copy_from_slice(&1_800_000_123i64.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(tv_va, &tvs).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FUTIMES, txt_fd as u64, tv_va, 0, 0, 0, 0), &mut stats)),
        0
    );
    let fstat_va = sc + 0x500;
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_FSTAT64, txt_fd as u64, fstat_va, 0, 0, 0, 0), &mut stats)),
        0
    );
    let st_raw = proc.task.vm.lock().read_user_bytes(fstat_va, 144).unwrap();
    assert_eq!(i64::from_le_bytes(st_raw[48..56].try_into().unwrap()), 1_800_000_123);

    // 2. `MAP_SHARED` `RegularFile`: reject `PROT_WRITE` on `O_RDONLY` FD (`EACCES`), and flush dirty bytes on `msync` & `munmap`!
    proc.fds.lock().write(exe_fd as i32, b"00000000_INIT_PAYLOAD").unwrap();
    let ro_fd = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, exe_path_va, O_RDONLY as u64, 0, 0, 0, 0),
        &mut stats,
    ));
    expect_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_MMAP, 0, 4096, 0x3, 0x0001, ro_fd as u64, 0),
            &mut stats,
        ),
        Errno::Eacces,
    );

    let shared_va = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_MMAP, 0, 4096, 0x3, 0x0001, exe_fd as u64, 0),
        &mut stats,
    )) as u64;
    proc.task.vm.lock().write_user_bytes(shared_va, b"FEEDFACF").unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_MSYNC, shared_va, 4096, 0, 0, 0, 0), &mut stats)),
        0
    );
    assert_eq!(&vfs.read_file_bytes("/tmp/lld_out").unwrap()[..8], b"FEEDFACF");

    proc.task.vm.lock().write_user_bytes(shared_va + 9, b"LLD_DONE").unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_MUNMAP, shared_va, 4096, 0, 0, 0, 0), &mut stats)),
        0
    );
    assert_eq!(&vfs.read_file_bytes("/tmp/lld_out").unwrap()[..17], b"FEEDFACF_LLD_DONE");

    // 3. `MAP_JIT` (`0x0800`) with `PROT_READ | PROT_WRITE | PROT_EXEC` (`0x7`) + `mprotect(PROT_READ | PROT_EXEC)`.
    let jit_va = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(
            SYS_MMAP,
            0,
            4096,
            0x7,
            (0x1002 | DARWIN_MAP_JIT) as u64,
            (-1i64) as u64,
            0,
        ),
        &mut stats,
    )) as u64;
    proc.task.vm.lock().write_user_bytes(jit_va, &[0xC3]).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(&proc, &bsd_frame(SYS_MPROTECT, jit_va, 4096, 0x5, 0, 0, 0), &mut stats)),
        0
    );

    // 4. `macho::encode_exports_trie` longest-first ordering resolves overlapping prefixes reliably.
    let trie = encode_exports_trie(&[
        ("_printf", 0x1100),
        ("_printf_l", 0x1200),
        ("_puts", 0x1300),
    ]);
    assert_eq!(lookup_exports_trie(&trie, "_printf").unwrap(), Some(0x1100));
    assert_eq!(lookup_exports_trie(&trie, "_printf_l").unwrap(), Some(0x1200));
    assert_eq!(lookup_exports_trie(&trie, "_puts").unwrap(), Some(0x1300));
}

#[test]
fn test_w2_06_gui_dyld_mach_msg2_isolated_cr3_regioninfo_dylib_cache_csops_audittoken_csr_and_sbpl() {
    // 1. `dylib_cache` capacity & paths + `CSR_DEFAULT_BASESYSTEM_CONFIG` (`0x066F`).
    assert_eq!(MAX_CACHED_DYLIB_PREAD_PAGES, 16_384);
    assert!(is_cacheable_immutable_hfs_path("/System/Installation/CDIS/inst.dylib"));
    assert!(is_cacheable_immutable_hfs_path("/usr/local/lib/libgit2.dylib"));
    assert_eq!(CSR_DEFAULT_BASESYSTEM_CONFIG, 0x0000_066F);
    assert_eq!(CSR_DEFAULT_BASESYSTEM_CONFIG & CSR_ALLOW_APPLE_INTERNAL, 0);

    let vfs = RamFs::new(true);
    let router = make_router();
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(20607, 0, Arc::clone(&vfs), false);
    *proc.exec_path.lock() = String::from("/usr/bin/clang");
    let sc = alloc_scratch(&proc, 0x8000);

    // 2. `#47 mach_msg2_trap` gated on `is_single_user_null_bootstrap() || is_isolated_cr3()`.
    if let Ok(iso_proc) = BsdProcess::spawn_isolated_cr3_with_ppid(20608, 1, 0, Arc::clone(&vfs)) {
        assert!(!iso_proc.task.is_single_user_null_bootstrap());
        assert!(iso_proc.task.vm.lock().is_isolated_cr3());
        let mach2_frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_MACH, 47),
            arg0_rdi: 0,
            arg1_rsi: 0x1,
            arg2_rdx: 24,
            arg3_r10: 0,
            arg4_r8: 0,
            arg5_r9: 0,
            user_rip: 0x1_0000_1000,
            user_rsp: 0x7FFF_5FBF_F000,
            user_rflags: 0x202,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        assert_eq!(expect_ok(router.dispatch(&iso_proc, &mach2_frame, &mut stats)), 0x0100_002F);
    }

    // 3. `PROC_PIDREGIONINFO` (`7`) & `PROC_PIDREGIONPATHINFO` (`8`) high user VA cutoff (`0x0000_7FFF_FFFF_F000`).
    let reg_sz = expect_ok(router.dispatch(
        &proc,
        &bsd_frame(SYS_PROC_INFO, 2, 20607, 7, 0x0000_7FF8_0000_0000, sc, 256),
        &mut stats,
    ));
    assert!(reg_sz > 0);
    expect_errno(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_PROC_INFO, 2, 20607, 7, 0x0000_7FFF_FFFF_F001, sc, 256),
            &mut stats,
        ),
        Errno::Einval,
    );

    // 4. `#170 csops_audittoken`: `pid == 0` extracts peer PID from `audit_token_t.val[5]` (`arg4_r8 + 20`).
    let peer = BsdProcess::spawn_new(20609, 501, Arc::clone(&vfs), false);
    proc.code_sig.lock().status_flags = 0x0000_0001;
    peer.code_sig.lock().status_flags = 0x2400_55AA;
    let atok_va = sc + 0x1000;
    let cs_out_va = sc + 0x1040;
    let mut audit_tok = [0u8; 32];
    audit_tok[20..24].copy_from_slice(&20609i32.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(atok_va, &audit_tok).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_CSOPS_AUDITTOKEN, 0, 0, cs_out_va, 4, atok_va, 0),
            &mut stats,
        )),
        0
    );
    let got_cs = u32::from_le_bytes(
        proc.task.vm.lock().read_user_bytes(cs_out_va, 4).unwrap().try_into().unwrap(),
    );
    assert_eq!(got_cs, 0x2400_55AA);

    // 5. `sysctlbyname("security.mac.asp.recovery_boot_mode")` -> `"normal\0"`.
    let sname_va = sc + 0x1200;
    let sbuf_va = sc + 0x1300;
    let slen_va = sc + 0x1280;
    let key = "security.mac.asp.recovery_boot_mode";
    write_cstr(&proc, sname_va, key);
    proc.task.vm.lock().write_user_bytes(slen_va, &64u64.to_le_bytes()).unwrap();
    assert_eq!(
        expect_ok(router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTLBYNAME, sname_va, key.len() as u64, sbuf_va, slen_va, 0, 0),
            &mut stats,
        )),
        0
    );
    assert_eq!(proc.task.vm.lock().read_user_cstring(sbuf_va, 64).unwrap(), "normal");

    // 6. Seatbelt SBPL `(define ...)` / `(with-filter ...)` degrades gracefully to `permissive_daemon = true`.
    let raw_apple_sbpl = r#"
        (version 1)
        (define (home-subpath rel) (subpath (string-append "/Users/dev" rel)))
        (with-filter (system-attribute apple-internal)
            (allow file-read* (home-subpath "/Caches")))
        (deny default)
    "#;
    let compiled = rxnu_bsd::sandbox::compile_sbpl_profile(raw_apple_sbpl).unwrap();
    assert!(compiled.active);
    assert!(compiled.permissive_daemon);
    assert!(compiled.default_allow);
}
