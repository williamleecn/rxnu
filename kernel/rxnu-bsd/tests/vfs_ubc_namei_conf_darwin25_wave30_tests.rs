#![forbid(unsafe_code)]

use rxnu_bsd::vfs_ubc_namei_conf_darwin25::*;

#[test]
fn namei_ops_and_flags_match_xnu_darwin25() {
    assert_eq!(LOOKUP, 0);
    assert_eq!(CREATE, 1);
    assert_eq!(DELETE, 2);
    assert_eq!(RENAME, 3);
    assert_eq!(OPMASK, 3);
    assert_eq!(PATHBUFLEN, 256);
    assert_eq!(NC_VALID, 0x01);

    assert_eq!(NOFOLLOW, 0x0000_0000);
    assert_eq!(LOCKLEAF, 0x0000_0004);
    assert_eq!(LOCKPARENT, 0x0000_0008);
    assert_eq!(WANTPARENT, 0x0000_0010);
    assert_eq!(NOCACHE, 0x0000_0020);
    assert_eq!(FOLLOW, 0x0000_0040);
    assert_eq!(SHAREDLEAF, 0x0000_0080);
    assert_eq!(ISDOTDOT, 0x0000_2000);
    assert_eq!(MAKEENTRY, 0x0000_4000);
    assert_eq!(ISLASTCN, 0x0000_8000);
    assert_eq!(ISSYMLINK, 0x0001_0000);
    assert_eq!(ISWHITEOUT, 0x0002_0000);
    assert_eq!(DOWHITEOUT, 0x0004_0000);
    assert_eq!(WILLBEDIR, 0x0008_0000);
    assert_eq!(AUDITVNPATH1, 0x0010_0000);
    assert_eq!(AUDITVNPATH2, 0x0020_0000);
    assert_eq!(USEDVP, 0x0040_0000);
    assert_eq!(CN_ALLOWRSRCFORK, 0x0800_0000);
    assert_eq!(CN_SECLUDE_RENAME, 0x1000_0000);
    assert_eq!(CN_NBMOUNTLOOK, 0x2000_0000);
    assert_eq!(CN_SKIPNAMECACHE, 0x4000_0000);
    assert_eq!(CN_RAW_ENCRYPTED, 0x8000_0000);
    assert_eq!(
        MODMASK,
        LOCKLEAF | LOCKPARENT | WANTPARENT | NOCACHE | FOLLOW | SHAREDLEAF | CN_SECLUDE_RENAME
    );
}

#[test]
fn namei_compound_and_resolve_flags_are_disjoint() {
    let compound = [
        NAMEI_COMPOUNDOPEN,
        NAMEI_COMPOUNDREMOVE,
        NAMEI_COMPOUNDMKDIR,
        NAMEI_COMPOUNDRMDIR,
        NAMEI_COMPOUNDRENAME,
    ];
    let mut seen = 0u32;
    for flag in compound {
        assert_eq!(seen & flag, 0);
        seen |= flag;
    }
    assert_eq!(seen, NAMEI_COMPOUND_OP_MASK);
    assert_eq!(NAMEI_NOFOLLOW_ANY, 0x1000);
    assert_eq!(NAMEI_RESOLVE_BENEATH, 0x4000);
    assert_eq!(NAMEI_NODOTDOT, 0x8000);
    assert_eq!(NAMEI_FIRMLINK_FOLLOWED, 0x80_0000);
}

#[test]
fn ubc_and_upl_flags_match_darwin25() {
    assert_eq!(UBC_PUSHDIRTY, 0x01);
    assert_eq!(UBC_PUSHALL, 0x02);
    assert_eq!(UBC_INVALIDATE, 0x04);
    assert_eq!(UBC_SYNC, 0x08);
    assert_eq!(UBC_SETSIZE_NO_FS_REENTRY, 1);
    assert_eq!(UBC_FLAGS_NONE, 0x0000);
    assert_eq!(UBC_HOLDOBJECT, 0x0001);
    assert_eq!(UBC_FOR_PAGEOUT, 0x0002);
    assert_eq!(SPARSE_PUSH_LIMIT, 4);

    assert_eq!(UI_HASPAGER, 0x0000_0001);
    assert_eq!(UI_ISMAPPED, 0x0000_0010);
    assert_eq!(UI_MAPPEDWRITE, 0x0000_0080);
    assert_eq!(UI_CSBLOBINVALID, 0x0000_0100);
    assert_eq!(UI_WASMAPPEDWRITE, 0x0000_0200);
    assert_eq!(CS_BLOB_ADD_ALLOW_MAIN_BINARY, 0x01);

    assert_eq!(MEMORY_OBJECT_DATA_FLUSH, 0x01);
    assert_eq!(MEMORY_OBJECT_DATA_NO_CHANGE, 0x02);
    assert_eq!(MEMORY_OBJECT_DATA_PURGE, 0x04);
    assert_eq!(MEMORY_OBJECT_DATA_SYNC, 0x10);
    assert_eq!(MEMORY_OBJECT_DATA_FLUSH_ALL, 0x40);
    assert_eq!(UPL_COPYOUT_FROM, 0x01);
    assert_eq!(UPL_SET_INTERNAL, 0x40);
    assert_eq!(UPL_SET_LITE, 0x400);
    assert_eq!(UPL_ABORT_RESTART | UPL_ABORT_ERROR | UPL_ABORT_REFERENCE, 0x85);
    assert_eq!(
        UPL_COMMIT_KERNEL_ONLY_FLAGS,
        UPL_COMMIT_CS_VALIDATED | UPL_COMMIT_FREE_ABSENT
    );
}

#[test]
fn mount_internal_mntk_flags_match_xnu_darwin25() {
    let bits = [
        MNTK_FSKIT,
        MNTK_SYSTEM,
        MNTK_NOSWAP,
        MNTK_SWAP_MOUNT,
        MNTK_DENY_READDIREXT,
        MNTK_PERMIT_UNMOUNT,
        MNTK_TYPENAME_OVERRIDE,
        MNTK_KERNEL_MOUNT,
        MNTK_HAS_MOVED,
        MNTK_BACKS_ROOT,
        MNTK_AUTH_CACHE_TTL,
        MNTK_PATH_FROM_ID,
        MNTK_UNMOUNT_PREFLIGHT,
        MNTK_NAMED_STREAMS,
        MNTK_EXTENDED_ATTRS,
        MNTK_LOCK_LOCAL,
        MNTK_VIRTUALDEV,
        MNTK_ROOTDEV,
        MNTK_SSD,
        MNTK_UNMOUNT,
        MNTK_MWAIT,
        MNTK_WANTRDWR,
        MNTK_SYSTEMDATA,
        MNTK_DIR_HARDLINKS,
        MNTK_AUTH_OPAQUE,
        MNTK_AUTH_OPAQUE_ACCESS,
        MNTK_EXTENDED_SECURITY,
    ];
    let mut mask = 0u32;
    for b in bits {
        assert_eq!(b.count_ones(), 1, "expected single bit, got {b:#x}");
        assert_eq!(mask & b, 0, "duplicate bit {b:#x}");
        mask |= b;
    }
    assert_eq!(mask, 0xFFFF_FFE0);
    assert_eq!(MNTK_UNMOUNT, 0x0100_0000);
    assert_eq!(MNTK_EXTENDED_SECURITY, 0x8000_0000);
    assert_eq!(MNTK_SUPL_BASESYSTEM, 0x01);
    assert_eq!(MNTK_SUPL_USE_FULLSYNC, 0x02);
    assert_eq!(MNT_DEFAULT_IOQUEUE_DEPTH, 32);
    assert_eq!(CACHED_LOOKUP_RIGHT_TTL, 2);
}

#[test]
fn mount_lifecycle_vfc_and_kernel_mount_flags() {
    assert_eq!(MNT_LNOTRESP, 0x0001);
    assert_eq!(MNT_LUNMOUNT, 0x0002);
    assert_eq!(MNT_LFORCE, 0x0004);
    assert_eq!(MNT_LNOSUB, 0x0200);
    assert_eq!(VFC_VFSLOCALARGS, 0x002);
    assert_eq!(VFC_VFS64BITREADY, 0x100);
    assert_eq!(VFC_VFSVNOP_SECLUDE_RENAME, 0x1_0000);
    assert_eq!(VFSSR_VIRTUALDEV_PROHIBITED, 0x01);
    assert_eq!(KERNEL_MOUNT_NOAUTH, 0x01);
    assert_eq!(KERNEL_MOUNT_KMOUNT, 0x400);
    assert_eq!(
        KERNEL_MOUNT_VOLBYROLE_MASK,
        KERNEL_MOUNT_DATAVOL
            | KERNEL_MOUNT_VMVOL
            | KERNEL_MOUNT_PREBOOTVOL
            | KERNEL_MOUNT_RECOVERYVOL
    );
    assert_eq!(KERNEL_MOUNT_SANITIZE_MASK & KERNEL_MOUNT_FMOUNT, 0);
    assert_eq!(mnt_ioscale(0), 0);
    assert_eq!(mnt_ioscale(1), 1);
    assert_eq!(mnt_ioscale(32), 1);
    assert_eq!(mnt_ioscale(33), 2);
}

#[test]
fn conf_devsw_constants_and_dev_t_roundtrip() {
    assert_eq!(D_TAPE, 1);
    assert_eq!(D_DISK, 2);
    assert_eq!(D_TTY, 3);
    assert_eq!(CDEVSW_SELECT_KQUEUE, 0x01);
    assert_eq!(CDEVSW_USE_OFFSET, 0x02);
    assert_eq!(CDEVSW_IS_PTC, 0x04);
    assert_eq!(CDEVSW_IS_PTS, 0x08);
    assert_eq!(LDISC_LOAD, -1);
    assert_eq!(SW_FREED, 0x01);
    assert_eq!(SW_SEQUENTIAL, 0x02);

    let dev = darwin_makedev(1, 0x00AB_CDEF);
    assert_eq!(darwin_major(dev), 1);
    assert_eq!(darwin_minor(dev), 0x00AB_CDEF);

    // High major bit (sign bit of i32 dev_t) and masked minor overflow
    let hi = darwin_makedev(0xFE, 0x0123_4567);
    assert_eq!(darwin_major(hi), 0xFE);
    assert_eq!(darwin_minor(hi), 0x0023_4567);
    assert_eq!(darwin_makedev(0, 0), 0);
}

#[test]
fn classify_namei_op_and_last_component_semantics() {
    assert_eq!(classify_namei_op(LOOKUP | FOLLOW | LOCKLEAF), Some("LOOKUP"));
    assert_eq!(classify_namei_op(CREATE | MAKEENTRY), Some("CREATE"));
    assert_eq!(classify_namei_op(DELETE | LOCKPARENT), Some("DELETE"));
    assert_eq!(classify_namei_op(RENAME | CN_SECLUDE_RENAME), Some("RENAME"));

    assert_eq!(parse_namei_last_component("/usr/bin/clang"), ("clang", false));
    assert_eq!(parse_namei_last_component("/tmp/dir///"), ("dir", true));
    assert_eq!(parse_namei_last_component("file.txt"), ("file.txt", false));
    assert_eq!(parse_namei_last_component("/"), ("", true));
    assert_eq!(parse_namei_last_component(""), ("", false));

    let dotdot = parse_namei_last_component_ext("/a/b/../");
    assert_eq!(dotdot.component, "..");
    assert!(dotdot.has_trailing_slash);
    assert!(dotdot.is_dotdot);
    assert_eq!(dotdot.flags, ISLASTCN | ISDOTDOT | WILLBEDIR);

    let leaf = parse_namei_last_component_ext("a/b/c");
    assert_eq!(leaf.component, "c");
    assert!(!leaf.has_trailing_slash);
    assert!(!leaf.is_dotdot);
    assert_eq!(leaf.flags, ISLASTCN);
}
