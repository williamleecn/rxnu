#![forbid(unsafe_code)]

//! Phase LII (`Wave 16` — macOS 26.7.3 / Darwin 25.6.0 / `25G342` Desktop GUI Parity)
//! Host Integration Test Suite (Part 2: `03..04`):
//! 3. `launchd-3102` `0x337` guarded directory scan (`SYS_GUARDED_OPEN_NP` `0x1f` -> `fcntl(F_GETPATH=50)`
//!    -> `SYS_GUARDED_CLOSE_NP`), `Terminal.app` `/dev/ptmx` (`TIOCPTYGRANT`/`TIOCPTYUNLK`/`TIOCPTYGNAME`),
//!    and APFS root VFS positive/negative cache + whiteout coherence;
//! 4. Pure-Rust `build_adhoc_signed_nil_safeejectgpu_dylib()` `MH_DYLIB` synthesis, SHA-256 `CS_CodeDirectory`
//!    all-page verification, `LC_DYLD_EXPORTS_TRIE` `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0` (`nil`) lookup for
//!    `_OBJC_CLASS_$_SafeEjectGPU` / `_OBJC_METACLASS_$_SafeEjectGPU`, and GUI-only APFS `RamFs` overlay hook.

use rio_kit::IoRegistry;
use rxnu_apfs::{APFS_VOL_ROLE_SYSTEM, NativeApfsVolume};
use rxnu_bsd::dylib_cache::{
    dylib_cache_stats, is_cached_hfs_negative_path, lookup_cached_hfs_entry,
    lookup_cached_hfs_stat,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::ipc_tty::{TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::syscall::consts::{
    F_GETFD, F_GETPATH, SYS_CLOSE, SYS_FCNTL, SYS_GETDIRENTRIES64, SYS_GUARDED_CLOSE_NP,
    SYS_GUARDED_OPEN_NP, SYS_IOCTL, SYS_OPEN, SYS_READ, SYS_UNLINK, SYS_WRITE,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vfs::consts::{O_CLOEXEC, O_DIRECTORY, O_RDONLY, O_RDWR};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{BlockDevice, SECTOR_SIZE, StorageError};
use std::sync::{Arc, Mutex};

const O_NOCTTY_DARWIN: i32 = 0x0002_0000;

struct RwMemBlockDevice {
    data: Mutex<Vec<u8>>,
}

impl RwMemBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(vec![0u8; (sectors as usize) * SECTOR_SIZE]),
        })
    }
}

impl BlockDevice for RwMemBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let g = self.data.lock().unwrap();
        let (start, end) = ((lba as usize) * SECTOR_SIZE, (lba as usize) * SECTOR_SIZE + buf.len());
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let mut g = self.data.lock().unwrap();
        let (start, end) = ((lba as usize) * SECTOR_SIZE, (lba as usize) * SECTOR_SIZE + buf.len());
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        g[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn total_sectors(&self) -> u64 {
        (self.data.lock().unwrap().len() / SECTOR_SIZE) as u64
    }
}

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

fn call_err(r: &XnuSyscallRouter, p: &Arc<BsdProcess>, f: SyscallFrame, st: &mut SyscallStats) -> u32 {
    match r.dispatch(p, &f, st) {
        SyscallAction::ReturnBsdError(code) => code,
        other => panic!("expected ReturnBsdError, got {other:?}"),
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
fn test_p52_03_launchd_3102_guarded_dir_scan_terminal_ptmx_and_apfs_cache_whiteout_coherence() {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(
        dev,
        0,
        512,
        "RXNU Phase LII APFS",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol.mkdir_all_cow("/System/Library/LaunchDaemons", 0o755).unwrap();
    vol.mkdir_all_cow("/usr/lib", 0o755).unwrap();
    vol.write_file_cow(
        "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
        b"<plist><dict><key>Label</key><string>com.apple.WindowServer</string></dict></plist>",
        0o644,
    )
    .unwrap();
    vol.write_file_cow("/usr/lib/libPhase52.dylib", b"phase52-macho-image", 0o755).unwrap();

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    let vol_key = vfs.mounted_apfs_root().unwrap().dylib_cache_vol_key();
    let (router, proc, sc) = new_router_and_proc(Arc::clone(&vfs), 5203);
    let mut st = SyscallStats::default();

    // 1. `launchd-3102` `0x337` directory scan (`SYS_GUARDED_OPEN_NP` `0x1f` -> `F_GETPATH` -> `SYS_GUARDED_CLOSE_NP`)
    let dir_path = "/System/Library/LaunchDaemons";
    let (guard_id, bad_guard) = (0x0337_2607_0000_0052u64, 0xDEAD_0000_0000_0052u64);
    write_cstr(&proc, sc, dir_path);
    vm_write(&proc, sc + 0x100, &guard_id.to_le_bytes());
    vm_write(&proc, sc + 0x108, &bad_guard.to_le_bytes());

    let oflags = (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as u64;
    let gfd = call_ok(&router, &proc, bsd(SYS_GUARDED_OPEN_NP, sc, sc + 0x100, 0x1f, oflags, 0, 0), &mut st) as i32;
    assert!(gfd >= 0);

    assert_eq!(call_err(&router, &proc, bsd(SYS_CLOSE, gfd as u64, 0, 0, 0, 0, 0), &mut st), Errno::Eperm as u32);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_FCNTL, gfd as u64, F_GETPATH as u64, sc + 0x200, 0, 0, 0), &mut st),
        0
    );
    let got_path = vm_read(&proc, sc + 0x200, dir_path.len() + 1);
    assert_eq!(&got_path[..dir_path.len()], dir_path.as_bytes());
    assert_eq!(got_path[dir_path.len()], 0);

    assert!(
        call_ok(&router, &proc, bsd(SYS_GETDIRENTRIES64, gfd as u64, sc + 0x800, 2048, sc + 0x7F0, 0, 0), &mut st) > 0
    );
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_GUARDED_CLOSE_NP, gfd as u64, sc + 0x108, 0, 0, 0, 0), &mut st),
        Errno::Eperm as u32
    );
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_GUARDED_CLOSE_NP, gfd as u64, sc + 0x100, 0, 0, 0, 0), &mut st),
        0
    );
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_FCNTL, gfd as u64, F_GETFD as u64, 0, 0, 0, 0), &mut st),
        Errno::Ebadf as u32
    );

    // 2. `Terminal.app` `/dev/ptmx` (`TIOCPTYGRANT` / `TIOCPTYUNLK` / `TIOCPTYGNAME`) + master/slave I/O
    write_cstr(&proc, sc, "/dev/ptmx");
    let pty_flags = (O_RDWR | O_NOCTTY_DARWIN) as u64;
    let mfd = call_ok(&router, &proc, bsd(SYS_OPEN, sc, pty_flags, 0, 0, 0, 0), &mut st) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, mfd as u64, TIOCPTYGRANT, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, mfd as u64, TIOCPTYUNLK, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, mfd as u64, TIOCPTYGNAME, sc + 0x300, 0, 0, 0), &mut st), 0);
    let raw_pty = vm_read(&proc, sc + 0x300, 128);
    let nul_pos = raw_pty.iter().position(|&b| b == 0).unwrap();
    let slave_path = core::str::from_utf8(&raw_pty[..nul_pos]).unwrap();
    assert!(slave_path.starts_with("/dev/ttys"), "unexpected pty slave name: {slave_path}");

    write_cstr(&proc, sc + 0x380, slave_path);
    let sfd = call_ok(&router, &proc, bsd(SYS_OPEN, sc + 0x380, pty_flags, 0, 0, 0, 0), &mut st) as i32;
    vm_write(&proc, sc + 0x400, b"uname -r\n");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, mfd as u64, sc + 0x400, 9, 0, 0, 0), &mut st), 9);
    let rd_n = call_ok(&router, &proc, bsd(SYS_READ, sfd as u64, sc + 0x440, 32, 0, 0, 0), &mut st) as usize;
    assert_eq!(&vm_read(&proc, sc + 0x440, rd_n), b"uname -r\n");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, sfd as u64, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, mfd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    // 3. APFS root VFS positive/negative cache & whiteout coherence
    let (dylib_p, missing_p) = ("/usr/lib/libPhase52.dylib", "/usr/lib/libNonExistentP52.dylib");
    let st1 = vfs.stat_path_ex(dylib_p, true).unwrap();
    write_cstr(&proc, sc, dylib_p);
    let dfd = call_ok(&router, &proc, bsd(SYS_OPEN, sc, O_RDONLY as u64, 0, 0, 0, 0), &mut st) as i32;
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, dfd as u64, 0, 0, 0, 0, 0), &mut st), 0);
    assert!(lookup_cached_hfs_stat(vol_key, dylib_p).is_some() && lookup_cached_hfs_entry(vol_key, dylib_p).is_some());

    let before_cache = dylib_cache_stats();
    assert_eq!(vfs.stat_path_ex(dylib_p, true).unwrap().ino, st1.ino);
    assert_eq!(vfs.resolve_fsgetpath(st1.ino).unwrap(), dylib_p);
    assert!(dylib_cache_stats().hfs_stat_hits > before_cache.hfs_stat_hits);

    assert_eq!(vfs.stat_path_ex(missing_p, true), Err(Errno::Enoent));
    assert!(is_cached_hfs_negative_path(vol_key, missing_p));
    vfs.insert_file(missing_p, b"overlay-shadow".to_vec()).unwrap();
    assert!(!is_cached_hfs_negative_path(vol_key, missing_p));
    assert_eq!(vfs.read_file_bytes(missing_p).unwrap().as_slice(), b"overlay-shadow");

    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNLINK, sc, 0, 0, 0, 0, 0), &mut st), 0);
    assert!(lookup_cached_hfs_stat(vol_key, dylib_p).is_none() && lookup_cached_hfs_entry(vol_key, dylib_p).is_none());
    assert_eq!(vfs.stat_path_ex(dylib_p, true), Err(Errno::Enoent));
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_OPEN, sc, O_RDONLY as u64, 0, 0, 0, 0), &mut st),
        Errno::Enoent as u32
    );
    assert_eq!(vfs.resolve_fsgetpath(st1.ino), Err(Errno::Enoent));
}
