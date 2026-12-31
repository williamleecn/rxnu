#![forbid(unsafe_code)]

//! Phase LII (`Wave 16` — macOS 26.7.3 / Darwin 25.6.0 / `25G342` Desktop GUI Parity)
//! Host Integration Test Suite (Part 2: `03..04`):
//! 3. `launchd-3102` `0x337` guarded directory scan (`SYS_GUARDED_OPEN_NP` `0x1f` -> `fcntl(F_GETPATH=50)`
//!    -> `SYS_GUARDED_CLOSE_NP`), `Terminal.app` `/dev/ptmx` (`TIOCPTYGRANT`/`TIOCPTYUNLK`/`TIOCPTYGNAME`),
//!    and APFS root VFS positive/negative cache + whiteout coherence;
//! 4. Pure-Rust `build_adhoc_signed_nil_safeejectgpu_dylib()` `MH_DYLIB` synthesis, SHA-256 `CS_CodeDirectory`
//!    all-page verification, `LC_DYLD_EXPORTS_TRIE` `EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE = 0` (`nil`) lookup for
//!    `_OBJC_CLASS_$_SafeEjectGPU` / `_OBJC_METACLASS_$_SafeEjectGPU`, and GUI-only APFS `RamFs` overlay hook.

use rxnu_apfs::{APFS_VOL_ROLE_SYSTEM, NativeApfsVolume};
use rxnu_bsd::amfi::{build_adhoc_signed_nil_safeejectgpu_dylib, verify_and_cache_macho_path};
use rxnu_bsd::codesign_consts::CS_ADHOC;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::rootfs_overlay::{
    RXNU_OVERLAY_MAGIC, RXNU_OVERLAY_VERSION_V1, fnv1a64, mount_gpt_rootfs_overlay,
};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_storage::{
    APPLE_APFS_PART_TYPE_GUID, BlockDevice, GptPartitionBuildSpec, PartitionSlice,
    RXNU_OVERLAY_PART_TYPE_GUID, RamBlockDevice, build_multi_partition_gpt_disk,
    parse_gpt_from_device,
};
use std::sync::Arc;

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

    // Full Desktop APFS image (`FinderKit.framework` present): GUI mode MUST preserve
    // `openAndSavePanelService.xpc` so NSOpenPanel / NSSavePanel work in Aqua apps!
    let mut vol_desktop = NativeApfsVolume::open(
        PartitionSlice::new(Arc::clone(&disk), p0.first_lba, p0.last_lba).unwrap(),
        0,
        0,
    )
    .unwrap();
    vol_desktop
        .mkdir_all_cow("/System/Library/PrivateFrameworks/FinderKit.framework", 0o755)
        .unwrap();
    let vfs_desktop = RamFs::new(false);
    vfs_desktop.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol_desktop))).unwrap();
    mount_gpt_rootfs_overlay(&vfs_desktop, &disk, true).unwrap();
    assert_eq!(vfs_desktop.read_file_bytes(panel_xpc_bin).unwrap().as_slice(), b"finderkit-remote-panel");
    assert_eq!(vfs_desktop.read_file_bytes(panel_xpc_sym).unwrap().as_slice(), b"finderkit-remote-panel");
}

#[test]
fn dev_stdout_and_dev_fd_duplicate_live_pipe_descriptors() {
    use rxnu_bsd::vfs::consts::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
    use rxnu_bsd::vfs::FdTable;

    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    let (rfd, wfd) = fds.alloc_pipe_pair().expect("pipe");
    // Redirect fd 1 (stdout) to pipe write end, matching `sample -file /dev/stdout` under a pipe.
    fds.dup2(wfd, 1).expect("dup2 pipe->stdout");

    // `fopen("/dev/stdout", "w")` passes O_WRONLY | O_CREAT | O_TRUNC; must duplicate fd 1,
    // NOT create a regular file at `/dev/stdout` in RamFs!
    let dup_out = fds.open("/dev/stdout", O_WRONLY | O_CREAT | O_TRUNC).expect("open /dev/stdout");
    assert_eq!(fds.write(dup_out, b"SAMPLE_OK").expect("write /dev/stdout"), 9);
    let mut buf = [0u8; 16];
    let n = fds.read(rfd, &mut buf).expect("read pipe");
    assert_eq!(&buf[..n], b"SAMPLE_OK");
    assert_eq!(vfs.readlink("/dev/stdout").unwrap(), "fd/1");

    // `/dev/fd/<N>` directly duplicates arbitrary live descriptors and rejects closed fds.
    let dup_r = fds.open(&format!("/dev/fd/{}", rfd), O_RDONLY).expect("open /dev/fd/rfd");
    assert_eq!(fds.write(wfd, b"FD_OK").expect("write pipe"), 5);
    let n2 = fds.read(dup_r, &mut buf).expect("read dup_r");
    assert_eq!(&buf[..n2], b"FD_OK");
    assert_eq!(fds.open("/dev/fd/999", O_RDONLY), Err(Errno::Ebadf));
}
