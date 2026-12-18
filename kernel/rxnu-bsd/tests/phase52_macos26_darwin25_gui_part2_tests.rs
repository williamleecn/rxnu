#![forbid(unsafe_code)]

//! Phase LII (`Wave 16` — macOS 26.7.3 / Darwin 25.6.0 / `25G342` Desktop GUI Parity)
//! Host Integration Test Suite (Part 2: `03..04`):
//! 3. `launchd-3102` `0x337` guarded directory scan (`SYS_GUARDED_OPEN_NP` `0x1f` -> `fcntl(F_GETPATH=50)`
//!    -> `SYS_GUARDED_CLOSE_NP`), `Terminal.app` `/dev/ptmx` (`TIOCPTYGRANT`/`TIOCPTYUNLK`/`TIOCPTYGNAME`),
//!    and APFS root VFS positive/negative cache + whiteout coherence;
//! 4. Pure-Rust `build_adhoc_signed_nil_safeejectgpu_dylib()` `MH_DYLIB` synthesis, SHA-256 `CS_CodeDirectory`
//!    all-page verification, `LC_DYLD_EXPORTS_TRIE` `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0` (`nil`) lookup for
//!    `_OBJC_CLASS_$_SafeEjectGPU` / `_OBJC_METACLASS_$_SafeEjectGPU`, and GUI-only APFS `RamFs` overlay hook.

use std::sync::{Arc, Mutex};

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::amfi::{build_adhoc_signed_nil_safeejectgpu_dylib, verify_and_cache_macho_path};
use rxnu_bsd::codesign_consts::CS_ADHOC;
use rxnu_bsd::dylib_cache::{
    dylib_cache_stats, is_cached_hfs_negative_path, lookup_cached_hfs_entry, lookup_cached_hfs_stat,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::ipc_tty::{TIOCPTYGNAME, TIOCPTYGRANT, TIOCPTYUNLK};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rootfs_overlay::{
    fnv1a64, mount_gpt_rootfs_overlay, RXNU_OVERLAY_MAGIC, RXNU_OVERLAY_VERSION_V1,
};
use rxnu_bsd::syscall::consts::{
    F_GETFD, F_GETPATH, SYS_CLOSE, SYS_FCNTL, SYS_GETDIRENTRIES64, SYS_GUARDED_CLOSE_NP,
    SYS_GUARDED_OPEN_NP, SYS_IOCTL, SYS_OPEN, SYS_READ, SYS_UNLINK, SYS_WRITE,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::consts::{O_CLOEXEC, O_DIRECTORY, O_RDONLY, O_RDWR};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{
    build_multi_partition_gpt_disk, parse_gpt_from_device, BlockDevice, GptPartitionBuildSpec,
    PartitionSlice, RamBlockDevice, StorageError, APPLE_APFS_PART_TYPE_GUID,
    RXNU_OVERLAY_PART_TYPE_GUID, SECTOR_SIZE,
};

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

fn lookup_exports_trie(trie: &[u8], sym: &str) -> Option<(u64, u64)> {
    fn read_uleb(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
        let (mut val, mut shift) = (0u64, 0u32);
        loop {
            let b = *buf.get(pos)?;
            pos += 1;
            val |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Some((val, pos));
            }
            shift += 7;
        }
    }
    let mut node_off = 0usize;
    let mut rem = sym.as_bytes();
    loop {
        let (term_sz, after_term_len) = read_uleb(trie, node_off)?;
        if rem.is_empty() {
            if term_sz == 0 {
                return None;
            }
            let (flags, p2) = read_uleb(trie, after_term_len)?;
            let (addr, _) = read_uleb(trie, p2)?;
            return Some((flags, addr));
        }
        let mut p = after_term_len.checked_add(term_sz as usize)?;
        let child_cnt = *trie.get(p)? as usize;
        p += 1;
        let mut matched_next: Option<usize> = None;
        for _ in 0..child_cnt {
            let nul_rel = trie.get(p..)?.iter().position(|&c| c == 0)?;
            let edge = &trie[p..p + nul_rel];
            let (child_off, next_p) = read_uleb(trie, p + nul_rel + 1)?;
            p = next_p;
            if rem.starts_with(edge) {
                rem = &rem[edge.len()..];
                matched_next = Some(child_off as usize);
                break;
            }
        }
        node_off = matched_next?;
    }
}

#[test]
fn test_p52_04_adhoc_signed_nil_safeejectgpu_dylib_cs_verify_exports_trie_and_gui_apfs_overlay() {
    let dylib = build_adhoc_signed_nil_safeejectgpu_dylib().expect("synthesize SafeEjectGPU MH_DYLIB");
    let rd32 = |o: usize| u32::from_le_bytes(dylib[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(dylib[o..o + 8].try_into().unwrap());

    assert_eq!(rd32(0), 0xFEED_FACF);
    assert_eq!(rd32(4), 0x0100_0007);
    assert_eq!(rd32(8), 3);
    assert_eq!(rd32(12), 6, "expected MH_DYLIB (6)");
    assert_eq!(rd32(24), 0x0010_0085);
    assert_eq!(&dylib[0x400..0x404], &[0x31, 0xC0, 0xC3, 0x90]);

    let ncmds = rd32(16) as usize;
    let mut off = 32usize;
    let (mut has_pagezero, mut has_text, mut has_le) = (false, false, false);
    let (mut cf_range, mut trie_range, mut sym_range, mut str_range, mut cs_range) =
        ((0, 0), (0, 0), (0, 0), (0, 0), (0, 0));
    for _ in 0..ncmds {
        let (cmd, cmdsz) = (rd32(off), rd32(off + 4) as usize);
        match cmd {
            0x19 => {
                let seg = &dylib[off + 8..off + 24];
                if seg.starts_with(b"__PAGEZERO\0") {
                    has_pagezero = true;
                } else if seg.starts_with(b"__TEXT\0") {
                    has_text = true;
                    assert_eq!((rd64(off + 24), rd64(off + 32), rd64(off + 40), rd64(off + 48)), (0, 0x1000, 0, 0x1000));
                } else if seg.starts_with(b"__LINKEDIT\0") {
                    has_le = true;
                    assert_eq!((rd64(off + 24), rd64(off + 40)), (0x1000, 0x1000));
                    assert_eq!(0x1000 + (rd64(off + 48) as usize), dylib.len());
                }
            }
            0x8000_0034 => cf_range = (rd32(off + 8) as usize, rd32(off + 12) as usize),
            0x8000_0033 => trie_range = (rd32(off + 8) as usize, rd32(off + 12) as usize),
            0x02 => {
                sym_range = (rd32(off + 8) as usize, (rd32(off + 12) as usize) * 16);
                str_range = (rd32(off + 16) as usize, rd32(off + 20) as usize);
            }
            0x1D => cs_range = (rd32(off + 8) as usize, rd32(off + 12) as usize),
            _ => {}
        }
        off += cmdsz;
    }
    assert!(!has_pagezero && has_text && has_le);
    assert!(cf_range.0 == 0x1000 && cf_range.1 > 0);
    assert!(cf_range.0 + cf_range.1 <= trie_range.0 && trie_range.1 > 0);
    assert!(trie_range.0 + trie_range.1 <= sym_range.0 && sym_range.1 == 32);
    assert!(sym_range.0 + sym_range.1 <= str_range.0 && str_range.1 > 0);
    assert!(str_range.0 + str_range.1 <= cs_range.0 && cs_range.0 + cs_range.1 == dylib.len());

    // Verify `LC_DYLD_EXPORTS_TRIE` exports both ObjC symbols as `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE` (`0x02`) = `0x0` (`nil`)!
    let trie = &dylib[trie_range.0..trie_range.0 + trie_range.1];
    assert_eq!(lookup_exports_trie(trie, "_OBJC_CLASS_$_SafeEjectGPU"), Some((0x02, 0x00)));
    assert_eq!(lookup_exports_trie(trie, "_OBJC_METACLASS_$_SafeEjectGPU"), Some((0x02, 0x00)));
    assert_eq!(lookup_exports_trie(trie, "_NonExistentSymbol"), None);

    // Verify SHA-256 `CS_CodeDirectory` all-page verification AND GUI-only APFS `mount_gpt_rootfs_overlay` shadowing
    // across `SafeEjectGPU.framework/SafeEjectGPU -> Versions/Current/SafeEjectGPU -> A/SafeEjectGPU` symlinks!
    let seg_leaf = "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A/SafeEjectGPU";
    let seg_top = "/System/Library/PrivateFrameworks/SafeEjectGPU.framework/SafeEjectGPU";
    let panel_xpc_bin = "/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc/Contents/MacOS/com.apple.appkit.xpc.openAndSavePanelService";
    let panel_xpc_sym = "/System/Library/Frameworks/AppKit.framework/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc/Contents/MacOS/com.apple.appkit.xpc.openAndSavePanelService";
    let mut sb = vec![0u8; 4096];
    sb[0..8].copy_from_slice(RXNU_OVERLAY_MAGIC);
    sb[8..12].copy_from_slice(&RXNU_OVERLAY_VERSION_V1.to_le_bytes());
    sb[12..16].copy_from_slice(&0u32.to_le_bytes());
    sb[16..20].copy_from_slice(&1u32.to_le_bytes());
    sb[20..24].copy_from_slice(&0u32.to_le_bytes());
    sb[24..32].copy_from_slice(&fnv1a64(&[]).to_le_bytes());
    sb[32..40].copy_from_slice(&8u64.to_le_bytes());

    let gpt_bytes = build_multi_partition_gpt_disk(&[
        GptPartitionBuildSpec {
            name: "Apple_APFS",
            type_guid: APPLE_APFS_PART_TYPE_GUID,
            payload: &[],
            extra_blocks_4k: 512,
        },
        GptPartitionBuildSpec {
            name: "RXNU_OVERLAY",
            type_guid: RXNU_OVERLAY_PART_TYPE_GUID,
            payload: &sb,
            extra_blocks_4k: 8,
        },
    ]);
    let disk: Arc<dyn BlockDevice> = RamBlockDevice::from_bytes(gpt_bytes);
    let gpt = parse_gpt_from_device(disk.as_ref()).unwrap();
    let p0 = &gpt.partitions[0];
    let apfs_slice: Arc<dyn BlockDevice> =
        PartitionSlice::new(Arc::clone(&disk), p0.first_lba, p0.last_lba).unwrap();
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&apfs_slice),
        0,
        512,
        "macOS Base System",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .unwrap();
    vol.mkdir_all_cow("/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/A", 0o755)
        .unwrap();
    vol.write_file_cow(seg_leaf, b"old-broken-apfs-safeejectgpu-stub", 0o755).unwrap();
    vol.symlink_cow("/System/Library/PrivateFrameworks/SafeEjectGPU.framework/Versions/Current", "A")
        .unwrap();
    vol.symlink_cow(seg_top, "Versions/Current/SafeEjectGPU").unwrap();
    vol.mkdir_all_cow(
        "/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/com.apple.appkit.xpc.openAndSavePanelService.xpc/Contents/MacOS",
        0o755,
    )
    .unwrap();
    vol.write_file_cow(panel_xpc_bin, b"finderkit-remote-panel", 0o755).unwrap();
    vol.symlink_cow("/System/Library/Frameworks/AppKit.framework/Versions/Current", "C").unwrap();
    vol.symlink_cow("/System/Library/Frameworks/AppKit.framework/XPCServices", "Versions/Current/XPCServices")
        .unwrap();

    // CLI mode (`gui_mode = false`) leaves APFS stub & XPC bundle untouched:
    let vfs_cli = RamFs::new(false);
    vfs_cli.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol))).unwrap();
    mount_gpt_rootfs_overlay(&vfs_cli, &disk, false).unwrap();
    assert_eq!(vfs_cli.read_file_bytes(seg_top).unwrap().as_slice(), b"old-broken-apfs-safeejectgpu-stub");
    assert_eq!(vfs_cli.read_file_bytes(panel_xpc_sym).unwrap().as_slice(), b"finderkit-remote-panel");

    // GUI mode (`gui_mode = true`) on APFS root shadows `SafeEjectGPU` and whiteouts `openAndSavePanelService.xpc`:
    let vol_gui = NativeApfsVolume::open(apfs_slice, 0, 0).unwrap();
    let vfs_gui = RamFs::new(false);
    vfs_gui.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_gui))).unwrap();
    // Warm APFS symlink resolution cache before mounting overlay to ensure `RamFs` still shadows cleanly:
    assert_eq!(vfs_gui.stat_path_ex(seg_top, true).unwrap().size, 33);
    mount_gpt_rootfs_overlay(&vfs_gui, &disk, true).unwrap();

    let shadowed = vfs_gui.read_file_bytes(seg_top).unwrap();
    assert_eq!(shadowed.as_slice(), dylib.as_slice());
    assert_eq!(vfs_gui.stat_path_ex(panel_xpc_bin, true), Err(Errno::Enoent));
    assert_eq!(vfs_gui.stat_path_ex(panel_xpc_sym, true), Err(Errno::Enoent));
    let (sig, pages) =
        verify_and_cache_macho_path(&vfs_gui, seg_leaf).expect("verify SafeEjectGPU CS_CodeDirectory");
    assert_eq!(sig.identity, "com.apple.SafeEjectGPU");
    assert_ne!(sig.status_flags & CS_ADHOC, 0);
    assert!(pages >= 2);
}
