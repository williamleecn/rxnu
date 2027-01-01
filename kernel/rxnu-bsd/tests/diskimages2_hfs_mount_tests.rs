//! Unit tests for DiskImages2 / `.dmg` mounting support in `rxnu-bsd`:
//! 1. Quarantine `#381 __mac_syscall("Quarantine", ...)` GETINFO -> `ENOATTR`, SETINFO -> `Ok(0)`.
//! 2. Dynamic HFS+ submount (`mount_dynamic_hfs_from_fspec_with_owner` / `unmount_dynamic_hfs_volume`):
//!    clearing pre-mount `0o111` stub `dir_mode_overrides` back to `0o755`, directory listing,
//!    streaming file read, symlink readlink, `statfs_for_path`, duplicate `EBUSY`, and clean unmount.
//! 3. Dynamic APFS container `AppleApfsContainerService::new_dynamic_volume` user-client space &
//!    volume queries consumed by `storagekitd` and `diskutil`.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::{IoRegistry, MethodArgs, ServiceInstance, TaskCredentials};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mount_privexec::MNT_RDONLY;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_dev_apfs::apfs_user_client::{
    APFS_UC_SEL_CONTAINER_GET_SPACE_INFO, APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER,
    APFS_UC_SEL_VOLUME_GET_SPACE_INFO,
};
use rxnu_bsd::vfs::disk_dev_apfs::AppleApfsContainerService;
use rxnu_bsd::vfs::{provision_dynamic_ramdisk_in_vfs, RamFs, VfsEntry, O_RDONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hfsplus::consts::*;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const SYS_MAC_SYSCALL: u32 = 381;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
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

fn push_be_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_be_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn encode_cat_key(parent: u32, name: &str) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let key_len = (6 + u16s.len() * 2) as u16;
    let mut out = Vec::with_capacity(2 + key_len as usize);
    push_be_u16(&mut out, key_len);
    push_be_u32(&mut out, parent);
    push_be_u16(&mut out, u16s.len() as u16);
    for u in u16s {
        push_be_u16(&mut out, u);
    }
    if (out.len() & 1) != 0 {
        out.push(0);
    }
    out
}

fn encode_folder_val(cnid: u32, valence: u32, mode: u16) -> Vec<u8> {
    let mut v = vec![0u8; 88];
    v[0..2].copy_from_slice(&RECORD_FOLDER.to_be_bytes());
    v[4..8].copy_from_slice(&valence.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v
}

fn encode_file_val(
    cnid: u32,
    mode: u16,
    logical_size: u64,
    total_blocks: u32,
    extents: &[(u32, u32)],
) -> Vec<u8> {
    let mut v = vec![0u8; 248];
    v[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v[88..96].copy_from_slice(&logical_size.to_be_bytes());
    v[100..104].copy_from_slice(&total_blocks.to_be_bytes());
    for (i, &(sb, bc)) in extents.iter().take(8).enumerate() {
        let off = 104 + i * 8;
        v[off..off + 4].copy_from_slice(&sb.to_be_bytes());
        v[off + 4..off + 8].copy_from_slice(&bc.to_be_bytes());
    }
    v
}

fn pack_btree_node(
    kind: i8,
    height: u8,
    flink: u32,
    blink: u32,
    records: &[Vec<u8>],
    node_sz: usize,
) -> Vec<u8> {
    let mut node = vec![0u8; node_sz];
    node[0..4].copy_from_slice(&flink.to_be_bytes());
    node[4..8].copy_from_slice(&blink.to_be_bytes());
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let mut cursor = 14usize;
    for (i, r) in records.iter().enumerate() {
        let off_slot = node_sz - 2 * (i + 1);
        node[off_slot..off_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        node[cursor..cursor + r.len()].copy_from_slice(r);
        cursor += r.len();
    }
    let free_slot = node_sz - 2 * (records.len() + 1);
    node[free_slot..free_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    node
}

fn make_bt_header_node(
    root_node: u32,
    depth: u16,
    first_leaf: u32,
    last_leaf: u32,
    leaf_recs: u32,
    total_nodes: u32,
    node_sz: usize,
) -> Vec<u8> {
    let mut hdr_rec = vec![0u8; 106];
    hdr_rec[0..2].copy_from_slice(&depth.to_be_bytes());
    hdr_rec[2..6].copy_from_slice(&root_node.to_be_bytes());
    hdr_rec[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    hdr_rec[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    hdr_rec[14..18].copy_from_slice(&last_leaf.to_be_bytes());
    hdr_rec[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr_rec[20..22].copy_from_slice(&516u16.to_be_bytes());
    hdr_rec[22..26].copy_from_slice(&total_nodes.to_be_bytes());
    hdr_rec[37] = KEY_COMPARE_CASE_FOLDING;
    hdr_rec[38..42].copy_from_slice(&(BT_BIG_KEYS_MASK | BT_VARIABLE_INDEX_KEYS_MASK).to_be_bytes());
    pack_btree_node(BT_HEADER_NODE, 0, 0, 0, &[hdr_rec], node_sz)
}

fn build_synthetic_hfs_dmg_volume() -> Vec<u8> {
    let blk_sz = 4096usize;
    let total_blocks = 32u32;
    let mut disk = vec![0u8; (total_blocks as usize) * blk_sz];

    let readme = b"Hello from HFS+ DMG!\n";
    let symlink_target = b"/Applications";
    disk[6 * blk_sz..6 * blk_sz + readme.len()].copy_from_slice(readme);
    disk[7 * blk_sz..7 * blk_sz + symlink_target.len()].copy_from_slice(symlink_target);

    let ext_n0 = make_bt_header_node(0, 0, 0, 0, 0, 1, blk_sz);
    disk[4 * blk_sz..5 * blk_sz].copy_from_slice(&ext_n0);

    // Catalog leaf records MUST be sorted by `(parentID, case_folded_name)`.
    let mut leaf_recs = Vec::new();
    let mut r = encode_cat_key(1, "TestHfsDmg");
    r.extend_from_slice(&encode_folder_val(2, 2, S_IFDIR | 0o755));
    leaf_recs.push(r);

    // Root Folder Thread record `(2, "")` carrying the HFS+ volume name `"TestHfsDmg"`.
    let mut r = encode_cat_key(2, "");
    let vol_u16: Vec<u16> = "TestHfsDmg".encode_utf16().collect();
    push_be_u16(&mut r, RECORD_FOLDER_THREAD as u16);
    push_be_u16(&mut r, 0);
    push_be_u32(&mut r, 1); // parentID = CNID_ROOT_PARENT
    push_be_u16(&mut r, vol_u16.len() as u16);
    for u in vol_u16 {
        push_be_u16(&mut r, u);
    }
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "Applications");
    r.extend_from_slice(&encode_file_val(
        20,
        S_IFLNK | 0o777,
        symlink_target.len() as u64,
        1,
        &[(7, 1)],
    ));
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "README.txt");
    r.extend_from_slice(&encode_file_val(
        21,
        S_IFREG | 0o644,
        readme.len() as u64,
        1,
        &[(6, 1)],
    ));
    leaf_recs.push(r);

    let cat_n0 = make_bt_header_node(1, 2, 2, 2, leaf_recs.len() as u32, 3, blk_sz);
    let mut idx_rec = encode_cat_key(1, "TestHfsDmg");
    push_be_u32(&mut idx_rec, 2);
    let cat_n1 = pack_btree_node(BT_INDEX_NODE, 2, 0, 0, &[idx_rec], blk_sz);
    let cat_n2 = pack_btree_node(BT_LEAF_NODE, 1, 0, 0, &leaf_recs, blk_sz);

    disk[blk_sz..2 * blk_sz].copy_from_slice(&cat_n0);
    disk[2 * blk_sz..3 * blk_sz].copy_from_slice(&cat_n1);
    disk[3 * blk_sz..4 * blk_sz].copy_from_slice(&cat_n2);

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&2u32.to_be_bytes()); // fileCount
    vh[36..40].copy_from_slice(&1u32.to_be_bytes()); // folderCount
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&16u32.to_be_bytes()); // freeBlocks
    // extentsFile fork: logicalSize = 1*4096, extent0 = (4, 1)
    vh[192..200].copy_from_slice(&(blk_sz as u64).to_be_bytes());
    vh[204..208].copy_from_slice(&1u32.to_be_bytes());
    vh[208..212].copy_from_slice(&4u32.to_be_bytes());
    vh[212..216].copy_from_slice(&1u32.to_be_bytes());
    // catalogFile fork: logicalSize = 3*4096, extent0 = (1, 3)
    vh[272..280].copy_from_slice(&((3 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&3u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&3u32.to_be_bytes());
    disk
}

#[test]
fn test_quarantine_mac_syscall_getinfo_enoattr_and_setinfo_ok() {
    let vfs = RamFs::new(false);
    vfs.insert_file("/tmp/sample.dmg", b"dummy".to_vec()).unwrap();
    let proc = BsdProcess::spawn_new(42001, 501, Arc::clone(&vfs), false);
    let fd = proc.fds.lock().open("/tmp/sample.dmg", O_RDONLY).unwrap();
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4F10_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let policy_va = va;
    let path_va = va + 0x40;
    let path_arg_va = va + 0x100;
    let fd_arg_va = va + 0x140;
    let out_buf_va = va + 0x200;

    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(policy_va, b"Quarantine\0").unwrap();
        vm.write_user_bytes(path_va, b"/tmp/sample.dmg\0").unwrap();

        let mut path_arg = [0u8; 24];
        path_arg[0..8].copy_from_slice(&path_va.to_le_bytes());
        path_arg[8..16].copy_from_slice(&out_buf_va.to_le_bytes());
        path_arg[16..24].copy_from_slice(&256u64.to_le_bytes());
        vm.write_user_bytes(path_arg_va, &path_arg).unwrap();

        let mut fd_arg = [0u8; 24];
        fd_arg[0..8].copy_from_slice(&(fd as i64).to_le_bytes());
        fd_arg[8..16].copy_from_slice(&out_buf_va.to_le_bytes());
        fd_arg[16..24].copy_from_slice(&256u64.to_le_bytes());
        vm.write_user_bytes(fd_arg_va, &fd_arg).unwrap();
    }

    // QTN_SYSCALL_GETINFO_PATH (0x50), QTN_SYSCALL_GETINFO_MNT (0x58), QTN_SYSCALL_GETINFO_FD (0x52) -> ENOATTR
    for (call, arg_va) in [(0x50u64, path_arg_va), (0x58u64, path_arg_va), (0x52u64, fd_arg_va)] {
        let f = bsd_frame(SYS_MAC_SYSCALL, policy_va, call, arg_va, 0);
        let res = router.dispatch(&proc, &f, &mut stats);
        assert!(
            matches!(res, SyscallAction::ReturnBsdError(code) if code == Errno::Enoattr.code()),
            "expected ENOATTR for call 0x{call:x}, got {res:?}"
        );
    }

    // QTN_SYSCALL_SETINFO_PATH (0x51), QTN_SYSCALL_SETINFO_FD (0x53) -> ReturnToUser(0)
    for (call, arg_va) in [(0x51u64, path_arg_va), (0x53u64, fd_arg_va)] {
        let f = bsd_frame(SYS_MAC_SYSCALL, policy_va, call, arg_va, 0);
        let res = router.dispatch(&proc, &f, &mut stats);
        assert!(
            matches!(res, SyscallAction::ReturnToUser(0)),
            "expected ReturnToUser(0) for setinfo call 0x{call:x}, got {res:?}"
        );
    }
}

#[test]
fn test_dynamic_hfs_mount_clears_0111_stub_mode_and_serves_files_symlinks_statfs_unmount() {
    let vfs = RamFs::new(false);
    let hfs_img = build_synthetic_hfs_dmg_volume();
    let sectors = (hfs_img.len() / 512) as u64;
    let (unit, bsd_name, dev) = provision_dynamic_ramdisk_in_vfs(&vfs, sectors, 512).unwrap();
    let dev_path = format!("/dev/{bsd_name}");
    assert_eq!(dev.write_bytes_at(0, &hfs_img).unwrap(), hfs_img.len());

    // Simulate `diskarbitrationd` pre-creating the mountpoint stub with `mkdir(..., 0o111)`.
    vfs.mkdir("/Volumes").unwrap();
    vfs.mkdir("/Volumes/TestHfsDmg").unwrap();
    vfs.set_dir_mode_override("/Volumes/TestHfsDmg", 0o111, false)
        .unwrap();
    assert_eq!(
        vfs.get_dir_mode_override("/Volumes/TestHfsDmg", true),
        Some(0o111)
    );

    assert!(!vfs.is_bsd_disk_unit_mounted(unit));
    vfs.mount_dynamic_hfs_from_fspec_with_owner(
        &dev_path,
        "/Volumes/TestHfsDmg",
        MNT_RDONLY,
        0x4400_0001,
        501,
    )
    .unwrap();
    assert!(vfs.is_bsd_disk_unit_mounted(unit));

    // Pre-mount `0o111` override MUST be cleared so Finder & users see authentic `0o755`!
    assert_eq!(vfs.get_dir_mode_override("/Volumes/TestHfsDmg", true), None);
    let root_st = vfs.stat_path_ex("/Volumes/TestHfsDmg", true).unwrap();
    assert_eq!(root_st.mode & 0o777, 0o755);

    // Duplicate mount on same target or same device returns `EBUSY`.
    assert_eq!(
        vfs.mount_dynamic_hfs_from_fspec_with_owner(
            &dev_path,
            "/Volumes/TestHfsDmg",
            MNT_RDONLY,
            0x4400_0002,
            501,
        ),
        Err(Errno::Ebusy)
    );

    // Directory listing, streaming file read, and symlink target resolution.
    let entries = vfs.list_dir_entries_typed("/Volumes/TestHfsDmg").unwrap();
    let names: Vec<&str> = entries.iter().map(|(n, _, _)| n.as_str()).collect();
    assert!(names.contains(&"README.txt"));
    assert!(names.contains(&"Applications"));

    match vfs.lookup_ex("/Volumes/TestHfsDmg/README.txt", false).unwrap() {
        VfsEntry::StreamingApfsFile { source, .. } => {
            let mut buf = vec![0u8; 64];
            let n = source.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"Hello from HFS+ DMG!\n");
        }
        _ => panic!("expected StreamingApfsFile for README.txt"),
    }
    assert_eq!(
        vfs.readlink("/Volumes/TestHfsDmg/Applications").unwrap(),
        "/Applications"
    );

    // `statfs_for_path` reports live HFS+ mount entry & volume name.
    let sfs = vfs.statfs_for_path("/Volumes/TestHfsDmg");
    assert_eq!(sfs.fstype_name, b"hfs");
    assert_eq!(sfs.mnton, "/Volumes/TestHfsDmg");
    assert_eq!(sfs.mntfrom, dev_path);
    assert_eq!(sfs.vol_name.as_deref(), Some("TestHfsDmg"));
    assert_eq!(sfs.owner, 501);

    // Clean unmount detaches the HFS+ volume and releases the disk unit.
    assert!(vfs.unmount_dynamic_hfs_volume("/Volumes/TestHfsDmg").unwrap());
    assert!(!vfs.is_bsd_disk_unit_mounted(unit));
}

#[test]
fn test_dynamic_apfs_container_user_client_reports_real_space_and_volumes() {
    let total_bytes = 16 * 1024 * 1024u64;
    let used_bytes = 4 * 1024 * 1024u64;
    let svc = AppleApfsContainerService::new_dynamic_volume(
        total_bytes,
        used_bytes,
        String::from("disk9"),
        String::from("disk9s1"),
        String::from("11111111-2222-3333-4444-555555555555"),
        0,
    );
    let uc = svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("open AppleAPFSUserClient");

    // 0x06: Container space info (`block_size`, `free_blocks`, `total_blocks`)
    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in: &[],
        struct_in: &[],
        scalars_out: &mut sc_out,
        struct_out: &mut st_out,
    };
    uc.call_sync(APFS_UC_SEL_CONTAINER_GET_SPACE_INFO, &mut args)
        .unwrap();
    let block_size = u64::from_le_bytes(st_out[0x08..0x10].try_into().unwrap());
    let free_blocks = u64::from_le_bytes(st_out[0x20..0x28].try_into().unwrap());
    let total_blocks = u64::from_le_bytes(st_out[0x28..0x30].try_into().unwrap());
    assert_eq!(block_size, 4096);
    assert_eq!(total_blocks * block_size, total_bytes);
    assert_eq!(free_blocks * block_size, total_bytes - used_bytes);

    // 0x07: Volume 0 space info (`used_bytes`, `free_bytes`)
    sc_out.clear();
    st_out.clear();
    let vol_idx = 0u32.to_le_bytes();
    let mut args = MethodArgs {
        scalars_in: &[],
        struct_in: &vol_idx,
        scalars_out: &mut sc_out,
        struct_out: &mut st_out,
    };
    uc.call_sync(APFS_UC_SEL_VOLUME_GET_SPACE_INFO, &mut args)
        .unwrap();
    assert_eq!(
        u64::from_le_bytes(st_out[0..8].try_into().unwrap()),
        used_bytes
    );
    assert_eq!(
        u64::from_le_bytes(st_out[8..16].try_into().unwrap()),
        total_bytes - used_bytes
    );

    // 0x08: Extended space XML contains both container `disk9` and volume `disk9s1` dicts.
    sc_out.clear();
    st_out.clear();
    let mut args = MethodArgs {
        scalars_in: &[],
        struct_in: &[],
        scalars_out: &mut sc_out,
        struct_out: &mut st_out,
    };
    uc.call_sync(APFS_UC_SEL_EXTENDED_SPACE_INFO_CONTAINER, &mut args)
        .unwrap();
    let xml = String::from_utf8(st_out.into_iter().take_while(|&b| b != 0).collect()).unwrap();
    assert!(xml.contains("<key>disk9</key>"));
    assert!(xml.contains("<key>disk9s1</key>"));
    assert!(xml.contains("11111111-2222-3333-4444-555555555555"));
}

#[test]
fn test_mmap_anon_accepts_high_bit_darwin_vm_make_tag_and_rejects_extra_bits() {
    use rxnu_bsd::syscall::{MAP_ANON, MAP_PRIVATE, SYS_MMAP};

    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(42009, 501, Arc::clone(&vfs), false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();

    // `VM_MAKE_TAG(240)` (`0xF000_0000`, negative as signed `i32` — used by `MDPlistBytes` in Finder),
    // `fd = 0`, and `fd = -1` MUST all succeed per XNU `bsd/kern/kern_mman.c`.
    for tag_fd in [(-1i32) as u64, 0u64, (0xF000_0000u32 as i32) as u64, (0x8000_0002u32 as i32) as u64] {
        let mut f = bsd_frame(SYS_MMAP, 0, 4096, 3, (MAP_PRIVATE | MAP_ANON) as u64);
        f.arg4_r8 = tag_fd;
        f.arg5_r9 = 0;
        let res = router.dispatch(&proc, &f, &mut stats);
        assert!(
            matches!(res, SyscallAction::ReturnToUser(addr) if addr >= 0x1000),
            "expected valid mmap addr for MAP_ANON fd=0x{:x}, got {res:?}",
            tag_fd as u32
        );
    }

    // Extra disallowed flag bits (e.g., `fd = 1` or `fd = -2`) MUST still return `EINVAL`.
    for bad_fd in [1u64, (-2i32) as u64, 0x0000_0100u64] {
        let mut f = bsd_frame(SYS_MMAP, 0, 4096, 3, (MAP_PRIVATE | MAP_ANON) as u64);
        f.arg4_r8 = bad_fd;
        f.arg5_r9 = 0;
        let res = router.dispatch(&proc, &f, &mut stats);
        assert!(
            matches!(res, SyscallAction::ReturnBsdError(code) if code == Errno::Einval.code()),
            "expected EINVAL for disallowed MAP_ANON fd=0x{:x}, got {res:?}",
            bad_fd as u32
        );
    }
}

#[test]
fn test_devfs_mountstatus_uf_hidden_and_fsgetpath() {
    use rxnu_bsd::vfs::attrlist::AttrListReq;
    use rxnu_bsd::vfs::attrlist_consts::{
        ATTR_CMN_FLAGS, ATTR_CMN_NAME, ATTR_CMN_RETURNED_ATTRS, ATTR_DIR_MOUNTSTATUS,
    };
    use rxnu_bsd::vfs::consts::UF_HIDDEN_DARWIN;

    let vfs = RamFs::new(false);
    assert!(vfs.is_active_mountpoint("/"));
    assert!(vfs.is_active_mountpoint("/dev"));
    assert!(!vfs.is_active_mountpoint("/tmp"));
    assert_eq!(vfs.get_path_bsd_flags("/dev", false), UF_HIDDEN_DARWIN);

    // `getattrlistbulk("/")` MUST report `DIR_MNTSTATUS_MNTPOINT = 1` and `UF_HIDDEN` for `dev`,
    // matching XNU `vfs_attrlist.c` (`vnode_mountedhere`) and `devfs_vnops.c` (`devfs_getattr`).
    let proc = BsdProcess::spawn_new(42010, 501, Arc::clone(&vfs), false);
    let root_fd = proc.fds.lock().open("/", O_RDONLY).unwrap();
    let alp = AttrListReq {
        bitmapcount: 5,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_FLAGS,
        volattr: 0,
        dirattr: ATTR_DIR_MOUNTSTATUS,
        fileattr: 0,
        forkattr: 0,
    };
    let mut found_dev = false;
    loop {
        let (buf, cnt) = proc
            .fds
            .lock()
            .read_getattrlistbulk(root_fd, &alp, 8192, 0)
            .unwrap();
        if cnt == 0 {
            break;
        }
        let mut off = 0usize;
        for _ in 0..cnt {
            let rec_len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let ret_dir = u32::from_le_bytes(buf[off + 12..off + 16].try_into().unwrap());
            let name_rel = i32::from_le_bytes(buf[off + 24..off + 28].try_into().unwrap());
            let name_len = u32::from_le_bytes(buf[off + 28..off + 32].try_into().unwrap()) as usize;
            let name_start = ((off + 24) as isize + name_rel as isize) as usize;
            let name_bytes = &buf[name_start..name_start + name_len];
            let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_len);
            let name = core::str::from_utf8(&name_bytes[..name_end]).unwrap();
            let flags = u32::from_le_bytes(buf[off + 32..off + 36].try_into().unwrap());
            if name == "dev" {
                assert_ne!(ret_dir & ATTR_DIR_MOUNTSTATUS, 0);
                let mstat = u32::from_le_bytes(buf[off + 36..off + 40].try_into().unwrap());
                assert_eq!(mstat, 1, "dev must report DIR_MNTSTATUS_MNTPOINT = 1");
                assert_ne!(flags & UF_HIDDEN_DARWIN, 0, "dev must report UF_HIDDEN");
                found_dev = true;
            }
            off += rec_len;
        }
    }
    assert!(found_dev, "expected 'dev' entry in getattrlistbulk(\"/\")");

    // `fsgetpath(fsid=devfs, objid=2)` MUST resolve to `"/dev"`.
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4F20_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let fsid_va = va;
    let out_va = va + 0x40;
    {
        let mut fsid_bytes = [0u8; 8];
        fsid_bytes[0..4].copy_from_slice(&0x0200_0001i32.to_le_bytes());
        fsid_bytes[4..8].copy_from_slice(&0x13u32.to_le_bytes());
        proc.task.vm.lock().write_user_bytes(fsid_va, &fsid_bytes).unwrap();
    }
    let n = vfs
        .handle_sys_fsgetpath(&proc, out_va, 256, fsid_va, 2, 0)
        .unwrap() as usize;
    let raw = proc.task.vm.lock().read_user_bytes(out_va, n).unwrap();
    assert_eq!(&raw, b"/dev\0");
}
