#![forbid(unsafe_code)]

//! Phase LII (`Wave 16` — macOS 26.7.3 / Darwin 25.6.0 / `25G342` Desktop GUI Parity)
//! Host Integration Test Suite (Part 1: `01..02`):
//! 2. `Activity Monitor.app` & `sysmond` BSD syscalls (`#336 proc_info`, `#453 memorystatus_get_level`,
//!    `#169 csops`, `#381 __mac_syscall("Sandbox", 2)` & `22`).

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::codesign_consts::{CS_OPS_IDENTITY, CS_OPS_STATUS, CS_VALID};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox_consts::{
    SANDBOX_FILTER_PATH, SANDBOX_SYSCALL_APPLY, SANDBOX_SYSCALL_CHECK,
};
use rxnu_bsd::syscall::consts::{
    MAP_ANON, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, SYS_CLOSE, SYS_CSOPS, SYS_FTRUNCATE,
    SYS_GUARDED_OPEN_DPROTECTED_NP, SYS_MAC_SYSCALL, SYS_MEMORYSTATUS_GET_LEVEL, SYS_MMAP,
    SYS_MUNMAP, SYS_OPENAT_DPROTECTED_NP, SYS_OPEN_DPROTECTED_NP, SYS_OPEN_EXTENDED, SYS_PREAD,
    SYS_PROC_INFO, SYS_PWRITE, SYS_RENAME,
};
use rxnu_bsd::vfs::{O_CREAT, O_RDONLY, O_RDWR, O_TRUNC};
use rxnu_bsd::syscall::proc_info_consts::{
    PROC_DIRTYCONTROL_CLEAR, PROC_DIRTYCONTROL_GET, PROC_DIRTYCONTROL_SET, PROC_DIRTYCONTROL_TRACK,
    PROC_DIRTY_ALLOWS_IDLE_EXIT, PROC_DIRTY_ALLOW_IDLE_EXIT, PROC_DIRTY_IS_DIRTY, PROC_DIRTY_TRACK,
    PROC_DIRTY_TRACKED, PROC_INFO_CALL_DIRTYCONTROL, PROC_INFO_CALL_LISTPIDS,
    PROC_INFO_CALL_PIDINFO, PROC_INFO_CALL_PIDRUSAGE, PROC_PIDPATHINFO, PROC_PIDTASKINFO,
    PROC_PIDTBSDINFO,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn call_ok(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> i64 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("expected ReturnToUser, got {other:?}"),
    }
}

fn new_router_and_proc(vfs: Arc<RamFs>, pid: u32) -> (Arc<XnuSyscallRouter>, Arc<BsdProcess>, u64) {
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(pid, 1, vfs, false);
    proc.task.set_single_user_null_bootstrap(true);
    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x8000, 0, VmProt::RW)
        .unwrap();
    (router, proc, sc)
}

fn vm_write(proc: &BsdProcess, va: u64, bytes: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, bytes).unwrap();
}

fn vm_read(proc: &BsdProcess, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).unwrap()
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    vm_write(proc, va, &b);
}

#[test]
fn test_p52_02_activity_monitor_and_sysmond_proc_info_memorystatus_csops_and_sandbox() {
    let vfs = RamFs::new(true);
    let (router, proc, sc) = new_router_and_proc(vfs, 5202);
    let exec_p = "/Applications/Utilities/Activity Monitor.app/Contents/MacOS/Activity Monitor";
    *proc.comm.lock() = String::from("Activity Monito");
    *proc.exec_path.lock() = String::from(exec_p);
    proc.code_sig.lock().status_flags |= CS_VALID;
    proc.code_sig.lock().identity = String::from("com.apple.ActivityMonitor");
    let mut st = SyscallStats::default();

    // 1. `#336 proc_info` — `LISTPIDS`, `PIDTBSDINFO`, `PIDTASKINFO`, `PIDPATHINFO`, `PIDRUSAGE`, `DIRTYCONTROL`
    assert!(
        call_ok(&router, &proc, bsd(SYS_PROC_INFO, PROC_INFO_CALL_LISTPIDS as u64, 1, 0, 0, 0, 0), &mut st) >= 4
    );
    let got_list = call_ok(
        &router,
        &proc,
        bsd(SYS_PROC_INFO, PROC_INFO_CALL_LISTPIDS as u64, 1, 0, 0, sc, 256),
        &mut st,
    ) as usize;
    let pids: Vec<u32> = vm_read(&proc, sc, got_list)
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert!(pids.contains(&5202));

    let f_bsd = bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDTBSDINFO as u64, 0, sc, 136);
    assert_eq!(call_ok(&router, &proc, f_bsd, &mut st), 136);
    let bsd_info = vm_read(&proc, sc, 136);
    assert_eq!(u32::from_le_bytes(bsd_info[12..16].try_into().unwrap()), 5202);
    assert_eq!(&bsd_info[48..63], b"Activity Monito");

    let f_task = bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDINFO as u64, 5202, PROC_PIDTASKINFO as u64, 0, sc, 96);
    assert_eq!(call_ok(&router, &proc, f_task, &mut st), 96);
    let task_info = vm_read(&proc, sc, 96);
    assert!(u64::from_le_bytes(task_info[0..8].try_into().unwrap()) > 0);
    assert!(u64::from_le_bytes(task_info[8..16].try_into().unwrap()) > 0);
    assert!(i32::from_le_bytes(task_info[84..88].try_into().unwrap()) >= 1);

    let f_path = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_PIDINFO as u64,
        5202,
        PROC_PIDPATHINFO as u64,
        0,
        sc + 0x1000,
        4096,
    );
    let path_len = call_ok(&router, &proc, f_path, &mut st) as usize;
    assert_eq!(path_len, exec_p.len());
    assert_eq!(vm_read(&proc, sc + 0x1000, path_len).as_slice(), exec_p.as_bytes());

    let f_ru = bsd(SYS_PROC_INFO, PROC_INFO_CALL_PIDRUSAGE as u64, 5202, 4, 0, sc + 0x2000, 296);
    assert_eq!(call_ok(&router, &proc, f_ru, &mut st), 0);
    let rusage_v4 = vm_read(&proc, sc + 0x2000, 296);
    assert!(u64::from_le_bytes(rusage_v4[56..64].try_into().unwrap()) > 0);
    assert!(u64::from_le_bytes(rusage_v4[72..80].try_into().unwrap()) > 0);

    let track_flags = (PROC_DIRTY_TRACK | PROC_DIRTY_ALLOW_IDLE_EXIT) as u64;
    let f_dt = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_TRACK as u64,
        track_flags,
        0,
        0,
    );
    assert_eq!(call_ok(&router, &proc, f_dt, &mut st), 0);
    let f_ds = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_SET as u64,
        1,
        0,
        0,
    );
    assert_eq!(call_ok(&router, &proc, f_ds, &mut st), 0);
    let f_dg = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_GET as u64,
        0,
        0,
        0,
    );
    let dirty_bits = call_ok(&router, &proc, f_dg, &mut st) as u32;
    assert_eq!(dirty_bits, PROC_DIRTY_TRACKED | PROC_DIRTY_ALLOWS_IDLE_EXIT | PROC_DIRTY_IS_DIRTY);
    let f_dc = bsd(
        SYS_PROC_INFO,
        PROC_INFO_CALL_DIRTYCONTROL as u64,
        5202,
        PROC_DIRTYCONTROL_CLEAR as u64,
        PROC_DIRTY_IS_DIRTY as u64,
        0,
        0,
    );
    assert_eq!(call_ok(&router, &proc, f_dc, &mut st), 0);

    // 2. `#453 memorystatus_get_level` & `#169 csops`
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MEMORYSTATUS_GET_LEVEL, sc, 0, 0, 0, 0, 0), &mut st), 0);
    let mem_level = u32::from_le_bytes(vm_read(&proc, sc, 4).try_into().unwrap());
    assert!((1..=100).contains(&mem_level), "expected 1..=100 memory level, got {mem_level}");

    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_CSOPS, 5202, CS_OPS_STATUS as u64, sc + 0x10, 4, 0, 0), &mut st),
        0
    );
    assert_ne!(u32::from_le_bytes(vm_read(&proc, sc + 0x10, 4).try_into().unwrap()) & CS_VALID, 0);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_CSOPS, 5202, CS_OPS_IDENTITY as u64, sc + 0x40, 128, 0, 0), &mut st),
        0
    );
    assert!(vm_read(&proc, sc + 0x40, 64)
        .windows(b"com.apple.ActivityMonitor".len())
        .any(|w| w == b"com.apple.ActivityMonitor"));

    // 3. `#381 __mac_syscall("Sandbox", 2)` & `22`
    let (pol_va, op_va, item_va, prof_va, arg_va) =
        (sc + 0x300, sc + 0x340, sc + 0x380, sc + 0x400, sc + 0x480);
    write_cstr(&proc, pol_va, "Sandbox");
    write_cstr(&proc, op_va, "file-write-data");
    write_cstr(&proc, item_va, "/System/Library/blocked.plist");
    let mut chk = [0u8; 24];
    chk[0..4].copy_from_slice(&5202i32.to_le_bytes());
    chk[4..8].copy_from_slice(&SANDBOX_FILTER_PATH.to_le_bytes());
    chk[8..16].copy_from_slice(&op_va.to_le_bytes());
    chk[16..24].copy_from_slice(&item_va.to_le_bytes());
    vm_write(&proc, arg_va, &chk);

    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, arg_va, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 22, arg_va, 0, 0, 0), &mut st), 0);

    write_cstr(&proc, prof_va, "no-write");
    let mut apply_arg = [0u8; 24];
    apply_arg[0..8].copy_from_slice(&prof_va.to_le_bytes());
    vm_write(&proc, sc + 0x500, &apply_arg);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_APPLY as u64, sc + 0x500, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, arg_va, 0, 0, 0), &mut st),
        1
    );
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, 22, arg_va, 0, 0, 0), &mut st), 0);

    // 4. Real Darwin 24/25 `sandbox_check(pid, NULL, 0)` wire layout (`[out_ptr, pid, op_ptr]`)
    //    must report `*out_ptr == 1` even after permissive `AppSandbox` bytecode apply!
    let bc_va = sc + 0x600;
    let out_va = sc + 0x680;
    let d24_chk_va = sc + 0x700;
    vm_write(&proc, bc_va, &[0x00, 0x01, 0x02, 0x03]);
    let mut bc_arg = [0u8; 32];
    bc_arg[0..8].copy_from_slice(&bc_va.to_le_bytes());
    bc_arg[8..16].copy_from_slice(&4u64.to_le_bytes());
    vm_write(&proc, sc + 0x640, &bc_arg);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_APPLY as u64, sc + 0x640, 0, 0, 0), &mut st),
        0
    );
    vm_write(&proc, out_va, &0u64.to_le_bytes());
    let mut d24_chk = [0u8; 40];
    d24_chk[0..8].copy_from_slice(&out_va.to_le_bytes());
    d24_chk[8..16].copy_from_slice(&5202i64.to_le_bytes());
    vm_write(&proc, d24_chk_va, &d24_chk);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, d24_chk_va, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(vm_read(&proc, out_va, 8).try_into().unwrap()), 1);
    d24_chk[16..24].copy_from_slice(&op_va.to_le_bytes());
    vm_write(&proc, d24_chk_va, &d24_chk);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_MAC_SYSCALL, pol_va, SANDBOX_SYSCALL_CHECK as u64, d24_chk_va, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(u64::from_le_bytes(vm_read(&proc, out_va, 8).try_into().unwrap()), 0);
}

#[test]
fn test_phase52_open_dprotected_mode_and_map_shared_regular_file_coherency() {
    let vfs = RamFs::new(true);
    let (router, writer, sc) = new_router_and_proc(Arc::clone(&vfs), 5210);
    let reader = BsdProcess::spawn_new_with_ppid(5211, 1, 501, Arc::clone(&vfs), false);
    let rsc = reader
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0, VmProt::RW)
        .unwrap();
    let mut st = SyscallStats::default();

    // 1. `#216 open_dprotected_np(path, O_RDWR|O_CREAT|O_TRUNC, class=4, dpflags=0, mode=0600)`
    //    must honor arg4_r8 (0600), NOT arg2_rdx (class=4 -> 0004).
    let tmp_path = "/tmp/store.index.tmp";
    let final_path = "/tmp/store.index";
    write_cstr(&writer, sc, tmp_path);
    write_cstr(&writer, sc + 0x100, final_path);
    let fd = call_ok(
        &router,
        &writer,
        bsd(SYS_OPEN_DPROTECTED_NP, sc, (O_RDWR | O_CREAT | O_TRUNC) as u64, 4, 0, 0o600, 0),
        &mut st,
    );
    assert!(fd >= 0);
    let stat_tmp = vfs.stat_path_ex(tmp_path, true).unwrap();
    assert_eq!(stat_tmp.mode & 0o777, 0o600, "open_dprotected_np must use arg4 mode, not class=4");

    // 1b. `#277 open_extended`, `#218 openat_dprotected_np`, `#484 guarded_open_dprotected_np` modes.
    let ext_path = "/tmp/ext_mode.bin";
    write_cstr(&writer, sc + 0x200, ext_path);
    let fd_ext = call_ok(
        &router,
        &writer,
        bsd(SYS_OPEN_EXTENDED, sc + 0x200, (O_RDWR | O_CREAT | O_TRUNC) as u64, u32::MAX as u64, u32::MAX as u64, 0o640, 0),
        &mut st,
    );
    assert_eq!(vfs.stat_path_ex(ext_path, true).unwrap().mode & 0o777, 0o640);
    assert_eq!(call_ok(&router, &writer, bsd(SYS_CLOSE, fd_ext as u64, 0, 0, 0, 0, 0), &mut st), 0);

    let at_path = "/tmp/at_dprot.bin";
    write_cstr(&writer, sc + 0x240, at_path);
    let fd_at = call_ok(
        &router,
        &writer,
        bsd(SYS_OPENAT_DPROTECTED_NP, (-2i32) as u64, sc + 0x240, (O_RDWR | O_CREAT | O_TRUNC) as u64, 4, 0, 0o640),
        &mut st,
    );
    assert_eq!(vfs.stat_path_ex(at_path, true).unwrap().mode & 0o777, 0o640);
    assert_eq!(call_ok(&router, &writer, bsd(SYS_CLOSE, fd_at as u64, 0, 0, 0, 0, 0), &mut st), 0);

    let gd_path = "/tmp/guarded_dprot.bin";
    write_cstr(&writer, sc + 0x280, gd_path);
    vm_write(&writer, sc + 0x2C0, &0x1122_3344_5566_7788u64.to_le_bytes());
    let stack_va = writer
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x2000, 0, VmProt::RW)
        .unwrap();
    vm_write(&writer, stack_va + 8, &(0o644u64).to_le_bytes());
    let mut gd_frame = bsd(
        SYS_GUARDED_OPEN_DPROTECTED_NP,
        sc + 0x280,
        sc + 0x2C0,
        0x1,
        (O_RDWR | O_CREAT | O_TRUNC) as u64,
        4,
        0,
    );
    gd_frame.user_rsp = stack_va;
    let fd_gd = call_ok(&router, &writer, gd_frame, &mut st);
    assert!(fd_gd >= 0);
    assert_eq!(vfs.stat_path_ex(gd_path, true).unwrap().mode & 0o777, 0o644);

    // 2. Exact IconServices `_ISMutableStoreIndex_makeBackedByFileAtURL:` sequence:
    //    - extend file to 8192 zero bytes
    //    - `old_bytes = mmap(ANON, 8192)` with header `(11, 1, 0, 4000)`
    //    - `mapped_addr = mmap(NULL, 8192, RW, MAP_SHARED, fd, 0)`
    //    - copy `old_bytes -> mapped_addr` (simulating `vm_copy`)
    //    - `mmap(old_bytes, 8192, RW, MAP_SHARED|MAP_FIXED, fd, 0)`
    //    - `munmap(mapped_addr, 8192)`
    //    - `rename(tmp_path, final_path)`
    assert_eq!(call_ok(&router, &writer, bsd(SYS_FTRUNCATE, fd as u64, 8192, 0, 0, 0, 0), &mut st), 0);
    let old_bytes = call_ok(
        &router,
        &writer,
        bsd(SYS_MMAP, 0, 8192, 3, (MAP_PRIVATE | MAP_ANON) as u64, (-1i32) as u64, 0),
        &mut st,
    ) as u64;
    let mut hdr = [0u8; 16];
    hdr[0..4].copy_from_slice(&11u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&1u32.to_le_bytes());
    hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&4000u32.to_le_bytes());
    vm_write(&writer, old_bytes, &hdr);

    let mapped_addr = call_ok(
        &router,
        &writer,
        bsd(SYS_MMAP, 0, 8192, 3, MAP_SHARED as u64, fd as u64, 0),
        &mut st,
    ) as u64;
    let snap = vm_read(&writer, old_bytes, 8192);
    vm_write(&writer, mapped_addr, &snap);

    let fixed_ret = call_ok(
        &router,
        &writer,
        bsd(SYS_MMAP, old_bytes, 8192, 3, (MAP_SHARED | MAP_FIXED) as u64, fd as u64, 0),
        &mut st,
    ) as u64;
    assert_eq!(fixed_ret, old_bytes);
    assert_eq!(call_ok(&router, &writer, bsd(SYS_MUNMAP, mapped_addr, 8192, 0, 0, 0, 0), &mut st), 0);

    // `old_bytes` MUST still contain `(11, 1, 0, 4000)` (NOT overwritten by zeros!).
    let got_hdr = vm_read(&writer, old_bytes, 16);
    assert_eq!(got_hdr, hdr, "MAP_SHARED|MAP_FIXED must see live writes from prior MAP_SHARED");

    // Rename temp file -> final store.index, then open & MAP_SHARED read-only in a second process.
    assert_eq!(call_ok(&router, &writer, bsd(SYS_RENAME, sc, sc + 0x100, 0, 0, 0, 0), &mut st), 0);
    write_cstr(&reader, rsc, final_path);
    let rfd = call_ok(
        &router,
        &reader,
        bsd(rxnu_bsd::syscall::consts::SYS_OPEN, rsc, O_RDONLY as u64, 0, 0, 0, 0),
        &mut st,
    );
    let rmap = call_ok(
        &router,
        &reader,
        bsd(SYS_MMAP, 0, 8192, 1, MAP_SHARED as u64, rfd as u64, 0),
        &mut st,
    ) as u64;
    assert_eq!(vm_read(&reader, rmap, 16), hdr);

    // Live write in writer (`count = 42`) MUST appear immediately in reader's MAP_SHARED and pread!
    vm_write(&writer, old_bytes + 8, &42u32.to_le_bytes());
    assert_eq!(u32::from_le_bytes(vm_read(&reader, rmap + 8, 4).try_into().unwrap()), 42);
    assert_eq!(call_ok(&router, &reader, bsd(SYS_PREAD, rfd as u64, rsc + 0x200, 16, 0, 0, 0), &mut st), 16);
    assert_eq!(u32::from_le_bytes(vm_read(&reader, rsc + 0x208, 4).try_into().unwrap()), 42);

    // `pwrite` through fd must also propagate immediately into the live MAP_SHARED mapping.
    vm_write(&writer, sc + 0x300, &99u32.to_le_bytes());
    assert_eq!(call_ok(&router, &writer, bsd(SYS_PWRITE, fd as u64, sc + 0x300, 4, 8, 0, 0), &mut st), 4);
    assert_eq!(u32::from_le_bytes(vm_read(&reader, rmap + 8, 4).try_into().unwrap()), 99);
}
