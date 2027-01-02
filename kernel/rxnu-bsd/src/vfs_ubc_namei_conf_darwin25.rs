//! Authoritative Apple XNU Darwin 25 (`xnu-12377.121.6`) parity definitions for:
//! - `bsd/sys/namei.h` (+ public `LOOKUP`/`CREATE`/`DELETE`/`RENAME` from `bsd/sys/vnode.h`)
//! - `bsd/sys/ubc.h` & `bsd/sys/ubc_internal.h` (+ `MEMORY_OBJECT_DATA_*` / `UPL_*` flags)
//! - `bsd/sys/mount_internal.h` (`MNTK_*`, `MNTK_SUPL_*`, `MNT_L*`, `VFC_VFS*`, `KERNEL_MOUNT_*`)
//! - `bsd/sys/conf.h` (`D_*`, `CDEVSW_*`, `SW_*`) & `bsd/sys/types.h` (`makedev`/`major`/`minor`)
//!
//! Verified absence in `xnu-12377.121.6`:
//! - `namei.h` / `vnode.h`: `ISUNICODE` and `OPEN` are not defined.
//! - `mount_internal.h`: `MNTK_FRCUNMOUNT` is not defined.
//! - `conf.h`: `D_MEM`, `D_TRACKCLOSE`, and `D_SEEKABLE` are not defined (only `D_TAPE`/`D_DISK`/`D_TTY`).

#![forbid(unsafe_code)]

// ============================================================================
// 1. bsd/sys/namei.h & bsd/sys/vnode.h — Namei ops, cn_flags, NAMEI_* flags
// ============================================================================

/// Component name operations for `VNOP_LOOKUP` (`bsd/sys/vnode.h:223-227`).
pub const LOOKUP: u32 = 0;
pub const CREATE: u32 = 1;
pub const DELETE: u32 = 2;
pub const RENAME: u32 = 3;
pub const OPMASK: u32 = 3;

/// Buffer length embedded in `struct nameidata.ni_pathbuf` (`bsd/sys/namei.h:94`).
pub const PATHBUFLEN: usize = 256;

/// Valid/in-use bit in `struct namecache.nc_counter` (`bsd/sys/namei.h:259`).
pub const NC_VALID: u32 = 0x01;

/// `ni_cnd.cn_flags` operational modifiers and descriptors (`bsd/sys/namei.h` & `vnode.h`).
pub const NOFOLLOW: u32 = 0x0000_0000;
pub const SAVENAME: u32 = 0;
pub const LOCKLEAF: u32 = 0x0000_0004;
pub const LOCKPARENT: u32 = 0x0000_0008;
pub const WANTPARENT: u32 = 0x0000_0010;
pub const NOCACHE: u32 = 0x0000_0020;
pub const FOLLOW: u32 = 0x0000_0040;
pub const SHAREDLEAF: u32 = 0x0000_0080;
pub const NOCROSSMOUNT: u32 = 0x0000_0100;
pub const RDONLY: u32 = 0x0000_0200;
pub const HASBUF: u32 = 0x0000_0400;
pub const DONOTAUTH: u32 = 0x0000_0800;
pub const SAVESTART: u32 = 0x0000_1000;
pub const ISDOTDOT: u32 = 0x0000_2000;
pub const MAKEENTRY: u32 = 0x0000_4000;
pub const ISLASTCN: u32 = 0x0000_8000;
pub const ISSYMLINK: u32 = 0x0001_0000;
/// Historical whiteout flags noted as public in `bsd/sys/namei.h:194-195`.
pub const ISWHITEOUT: u32 = 0x0002_0000;
pub const DOWHITEOUT: u32 = 0x0004_0000;
pub const WILLBEDIR: u32 = 0x0008_0000;
pub const AUDITVNPATH1: u32 = 0x0010_0000;
pub const AUDITVNPATH2: u32 = 0x0020_0000;
pub const USEDVP: u32 = 0x0040_0000;
pub const CN_VOLFSPATH: u32 = 0x0080_0000;
pub const CN_FIRMLINK_NOFOLLOW: u32 = 0x0100_0000;
pub const MARKISSHADOW: u32 = 0x0200_0000;
pub const CN_WANTSRSRCFORK: u32 = 0x0400_0000;
pub const CN_ALLOWRSRCFORK: u32 = 0x0800_0000;
pub const CN_SECLUDE_RENAME: u32 = 0x1000_0000;
pub const CN_NBMOUNTLOOK: u32 = 0x2000_0000;
pub const CN_SKIPNAMECACHE: u32 = 0x4000_0000;
pub const CN_RAW_ENCRYPTED: u32 = 0x8000_0000;
pub const MODMASK: u32 = 0x1000_00fc;

/// `nameidata.ni_flag` lookup state and compound-op flags (`bsd/sys/namei.h:133-163`).
pub const NAMEI_CONTLOOKUP: u32 = 0x002;
pub const NAMEI_TRAILINGSLASH: u32 = 0x004;
pub const NAMEI_UNFINISHED: u32 = 0x008;
pub const NAMEI_COMPOUNDOPEN: u32 = 0x010;
pub const NAMEI_COMPOUNDREMOVE: u32 = 0x020;
pub const NAMEI_COMPOUNDMKDIR: u32 = 0x040;
pub const NAMEI_COMPOUNDRMDIR: u32 = 0x080;
pub const NAMEI_COMPOUNDRENAME: u32 = 0x100;
pub const NAMEI_COMPOUND_OP_MASK: u32 = NAMEI_COMPOUNDOPEN
    | NAMEI_COMPOUNDREMOVE
    | NAMEI_COMPOUNDMKDIR
    | NAMEI_COMPOUNDRMDIR
    | NAMEI_COMPOUNDRENAME;
pub const NAMEI_NOFOLLOW_ANY: u32 = 0x1000;
pub const NAMEI_ROOTDIR: u32 = 0x2000;
pub const NAMEI_RESOLVE_BENEATH: u32 = 0x4000;
pub const NAMEI_NODOTDOT: u32 = 0x8000;
pub const NAMEI_LOCAL: u32 = 0x1_0000;
pub const NAMEI_NODEVFS: u32 = 0x2_0000;
pub const NAMEI_IMMOVABLE: u32 = 0x4_0000;
pub const NAMEI_NOXATTRS: u32 = 0x8_0000;
pub const NAMEI_UNIQUE: u32 = 0x10_0000;
pub const NAMEI_NOUNION: u32 = 0x20_0000;
pub const NAMEI_ATFD: u32 = 0x40_0000;
pub const NAMEI_FIRMLINK_FOLLOWED: u32 = 0x80_0000;

// ============================================================================
// 2. bsd/sys/ubc.h, bsd/sys/ubc_internal.h & mach/memory_object_types.h
// ============================================================================

/// Flags for `ubc_msync()` (`bsd/sys/ubc.h:50-53`).
pub const UBC_PUSHDIRTY: u32 = 0x01;
pub const UBC_PUSHALL: u32 = 0x02;
pub const UBC_INVALIDATE: u32 = 0x04;
pub const UBC_SYNC: u32 = 0x08;

/// Options for `ubc_setsize_ex()` (`bsd/sys/ubc.h:65`).
pub const UBC_SETSIZE_NO_FS_REENTRY: u32 = 1;

/// Flags for `ubc_getobject()` (`bsd/sys/ubc_internal.h:228-230`).
pub const UBC_FLAGS_NONE: u32 = 0x0000;
pub const UBC_HOLDOBJECT: u32 = 0x0001;
pub const UBC_FOR_PAGEOUT: u32 = 0x0002;

/// Limit on concurrent sparse cluster pushes outside `cl_lockw` (`ubc_internal.h:70`).
pub const SPARSE_PUSH_LIMIT: u32 = 4;

/// `struct ubc_info.ui_flags` (`bsd/sys/ubc_internal.h:199-209`).
pub const UI_NONE: u32 = 0x0000_0000;
pub const UI_HASPAGER: u32 = 0x0000_0001;
pub const UI_INITED: u32 = 0x0000_0002;
pub const UI_HASOBJREF: u32 = 0x0000_0004;
pub const UI_WASMAPPED: u32 = 0x0000_0008;
pub const UI_ISMAPPED: u32 = 0x0000_0010;
pub const UI_MAPBUSY: u32 = 0x0000_0020;
pub const UI_MAPWAITING: u32 = 0x0000_0040;
pub const UI_MAPPEDWRITE: u32 = 0x0000_0080;
pub const UI_CSBLOBINVALID: u32 = 0x0000_0100;
pub const UI_WASMAPPEDWRITE: u32 = 0x0000_0200;

/// `cs_blob_add_flags_t` (`bsd/sys/ubc_internal.h:245`).
pub const CS_BLOB_ADD_ALLOW_MAIN_BINARY: u8 = 1 << 0;

/// `MEMORY_OBJECT_DATA_*` flags included by `bsd/sys/ubc.h` via `mach/memory_object_types.h`.
pub const MEMORY_OBJECT_DATA_FLUSH: u32 = 0x01;
pub const MEMORY_OBJECT_DATA_NO_CHANGE: u32 = 0x02;
pub const MEMORY_OBJECT_DATA_PURGE: u32 = 0x04;
pub const MEMORY_OBJECT_DATA_SYNC: u32 = 0x10;
pub const MEMORY_OBJECT_DATA_FLUSH_ALL: u32 = 0x40;

/// `UPL_*` request, abort, and commit flags (`osfmk/mach/memory_object_types.h`).
pub const UPL_COPYOUT_FROM: u64 = 0x0000_0001;
pub const UPL_SET_INTERNAL: u64 = 0x0000_0040;
pub const UPL_SET_LITE: u64 = 0x0000_0400;

pub const UPL_ABORT_RESTART: u32 = 0x01;
pub const UPL_ABORT_UNAVAILABLE: u32 = 0x02;
pub const UPL_ABORT_ERROR: u32 = 0x04;
pub const UPL_ABORT_FREE_ON_EMPTY: u32 = 0x08;
pub const UPL_ABORT_DUMP_PAGES: u32 = 0x10;
pub const UPL_ABORT_NOTIFY_EMPTY: u32 = 0x20;
pub const UPL_ABORT_REFERENCE: u32 = 0x80;

pub const UPL_COMMIT_FREE_ON_EMPTY: u32 = 0x01;
pub const UPL_COMMIT_CLEAR_DIRTY: u32 = 0x02;
pub const UPL_COMMIT_SET_DIRTY: u32 = 0x04;
pub const UPL_COMMIT_INACTIVATE: u32 = 0x08;
pub const UPL_COMMIT_NOTIFY_EMPTY: u32 = 0x10;
pub const UPL_COMMIT_CS_VALIDATED: u32 = 0x40;
pub const UPL_COMMIT_CLEAR_PRECIOUS: u32 = 0x80;
pub const UPL_COMMIT_SPECULATE: u32 = 0x100;
pub const UPL_COMMIT_FREE_ABSENT: u32 = 0x200;
pub const UPL_COMMIT_WRITTEN_BY_KERNEL: u32 = 0x400;
pub const UPL_COMMIT_KERNEL_ONLY_FLAGS: u32 = UPL_COMMIT_CS_VALIDATED | UPL_COMMIT_FREE_ABSENT;

// ============================================================================
// 3. bsd/sys/mount_internal.h — MNTK_*, MNT_L*, MNT_IOFLAGS_*, VFC_VFS*
// ============================================================================

/// Default cached lookup right TTL in seconds (`mount_internal.h:211`).
pub const CACHED_LOOKUP_RIGHT_TTL: u32 = 2;

/// Default I/O queue depth (`mount_internal.h:227`).
pub const MNT_DEFAULT_IOQUEUE_DEPTH: u32 = 32;

/// `mount.mnt_ioflags` (`bsd/sys/mount_internal.h:216-222`).
pub const MNT_IOFLAGS_FUA_SUPPORTED: u32 = 0x0000_0001;
pub const MNT_IOFLAGS_UNMAP_SUPPORTED: u32 = 0x0000_0002;
pub const MNT_IOFLAGS_IOSCHED_SUPPORTED: u32 = 0x0000_0004;
pub const MNT_IOFLAGS_CSUNMAP_SUPPORTED: u32 = 0x0000_0008;
pub const MNT_IOFLAGS_SWAPPIN_SUPPORTED: u32 = 0x0000_0010;
pub const MNT_IOFLAGS_FUSION_DRIVE: u32 = 0x0000_0020;
pub const MNT_IOFLAGS_PERIPHERAL_DRIVE: u32 = 0x0000_0040;

/// Internal kernel mount flags stored in `mount.mnt_kern_flag` (`mount_internal.h:248-276`).
pub const MNTK_FSKIT: u32 = 0x0000_0020;
pub const MNTK_SYSTEM: u32 = 0x0000_0040;
pub const MNTK_NOSWAP: u32 = 0x0000_0080;
pub const MNTK_SWAP_MOUNT: u32 = 0x0000_0100;
pub const MNTK_DENY_READDIREXT: u32 = 0x0000_0200;
pub const MNTK_PERMIT_UNMOUNT: u32 = 0x0000_0400;
pub const MNTK_TYPENAME_OVERRIDE: u32 = 0x0000_0800;
pub const MNTK_KERNEL_MOUNT: u32 = 0x0000_1000;
pub const MNTK_HAS_MOVED: u32 = 0x0000_2000;
pub const MNTK_BACKS_ROOT: u32 = 0x0000_4000;
pub const MNTK_AUTH_CACHE_TTL: u32 = 0x0000_8000;
pub const MNTK_PATH_FROM_ID: u32 = 0x0001_0000;
pub const MNTK_UNMOUNT_PREFLIGHT: u32 = 0x0002_0000;
pub const MNTK_NAMED_STREAMS: u32 = 0x0004_0000;
pub const MNTK_EXTENDED_ATTRS: u32 = 0x0008_0000;
pub const MNTK_LOCK_LOCAL: u32 = 0x0010_0000;
pub const MNTK_VIRTUALDEV: u32 = 0x0020_0000;
pub const MNTK_ROOTDEV: u32 = 0x0040_0000;
pub const MNTK_SSD: u32 = 0x0080_0000;
pub const MNTK_UNMOUNT: u32 = 0x0100_0000;
pub const MNTK_MWAIT: u32 = 0x0200_0000;
pub const MNTK_WANTRDWR: u32 = 0x0400_0000;
pub const MNTK_SYSTEMDATA: u32 = 0x0800_0000;
pub const MNTK_DIR_HARDLINKS: u32 = 0x1000_0000;
pub const MNTK_AUTH_OPAQUE: u32 = 0x2000_0000;
pub const MNTK_AUTH_OPAQUE_ACCESS: u32 = 0x4000_0000;
pub const MNTK_EXTENDED_SECURITY: u32 = 0x8000_0000;

/// Supplemental kernel-only mount flags (`mount.mnt_supl_kern_flag`, lines 285-286).
pub const MNTK_SUPL_BASESYSTEM: u32 = 0x0000_0001;
pub const MNTK_SUPL_USE_FULLSYNC: u32 = 0x0000_0002;

/// Mount lifecycle flags (`mount.mnt_lflag`, lines 291-300).
pub const MNT_LNOTRESP: u32 = 0x0000_0001;
pub const MNT_LUNMOUNT: u32 = 0x0000_0002;
pub const MNT_LFORCE: u32 = 0x0000_0004;
pub const MNT_LDRAIN: u32 = 0x0000_0008;
pub const MNT_LITER: u32 = 0x0000_0010;
pub const MNT_LNEWVN: u32 = 0x0000_0020;
pub const MNT_LWAIT: u32 = 0x0000_0040;
pub const MNT_LMOUNT: u32 = 0x0000_0080;
pub const MNT_LDEAD: u32 = 0x0000_0100;
pub const MNT_LNOSUB: u32 = 0x0000_0200;

/// `vfstable.vfc_vfsflags` (`mount_internal.h:324-335`).
pub const VFC_VFSLOCALARGS: u32 = 0x0000_0002;
pub const VFC_VFSGENERICARGS: u32 = 0x0000_0004;
pub const VFC_VFSNATIVEXATTR: u32 = 0x0000_0010;
pub const VFC_VFSCANMOUNTROOT: u32 = 0x0000_0020;
pub const VFC_VFSPREFLIGHT: u32 = 0x0000_0040;
pub const VFC_VFSREADDIR_EXTENDED: u32 = 0x0000_0080;
pub const VFC_VFS64BITREADY: u32 = 0x0000_0100;
pub const VFC_VFSNOMACLABEL: u32 = 0x0000_1000;
pub const VFC_VFSVNOP_PAGEINV2: u32 = 0x0000_2000;
pub const VFC_VFSVNOP_PAGEOUTV2: u32 = 0x0000_4000;
pub const VFC_VFSVNOP_NOUPDATEID_RENAME: u32 = 0x0000_8000;
pub const VFC_VFSVNOP_SECLUDE_RENAME: u32 = 0x0001_0000;

/// `vfs_switch_root()` flags (`mount_internal.h:447`).
pub const VFSSR_VIRTUALDEV_PROHIBITED: u32 = 0x01;

/// `mount_common()` / `kernel_mount()` internal flags (`mount_internal.h:479-496`).
pub const KERNEL_MOUNT_NOAUTH: u32 = 0x01;
pub const KERNEL_MOUNT_PERMIT_UNMOUNT: u32 = 0x02;
pub const KERNEL_MOUNT_SNAPSHOT: u32 = 0x04;
pub const KERNEL_MOUNT_DATAVOL: u32 = 0x08;
pub const KERNEL_MOUNT_VMVOL: u32 = 0x10;
pub const KERNEL_MOUNT_PREBOOTVOL: u32 = 0x20;
pub const KERNEL_MOUNT_RECOVERYVOL: u32 = 0x40;
pub const KERNEL_MOUNT_BASESYSTEMROOT: u32 = 0x80;
pub const KERNEL_MOUNT_DEVFS: u32 = 0x100;
pub const KERNEL_MOUNT_FMOUNT: u32 = 0x200;
pub const KERNEL_MOUNT_KMOUNT: u32 = 0x400;
pub const KERNEL_MOUNT_VOLBYROLE_MASK: u32 = KERNEL_MOUNT_DATAVOL
    | KERNEL_MOUNT_VMVOL
    | KERNEL_MOUNT_PREBOOTVOL
    | KERNEL_MOUNT_RECOVERYVOL;
pub const KERNEL_MOUNT_SANITIZE_MASK: u32 = !KERNEL_MOUNT_FMOUNT;

// ============================================================================
// 4. bsd/sys/conf.h — Device switch types & flags
// ============================================================================

/// Device switch `d_type` values returned by `FIODTYPE` (`bsd/sys/conf.h:91-93`).
pub const D_TAPE: i32 = 1;
pub const D_DISK: i32 = 2;
pub const D_TTY: i32 = 3;

/// `cdevsw_flags[]` entries (`bsd/sys/conf.h:208-211`).
pub const CDEVSW_SELECT_KQUEUE: u64 = 0x01;
pub const CDEVSW_USE_OFFSET: u64 = 0x02;
pub const CDEVSW_IS_PTC: u64 = 0x04;
pub const CDEVSW_IS_PTS: u64 = 0x08;

/// Loadable line discipline marker (`bsd/sys/conf.h:263`).
pub const LDISC_LOAD: i32 = -1;

/// `struct swdevt.sw_flags` (`bsd/sys/conf.h:277-278`).
pub const SW_FREED: i32 = 0x01;
pub const SW_SEQUENTIAL: i32 = 0x02;

/// Maximum minor number representable in Darwin's 24-bit minor field.
pub const DARWIN_DEV_MINOR_MASK: u32 = 0x00FF_FFFF;

// ============================================================================
// 5. Pure helpers
// ============================================================================

/// Pack 8-bit major and 24-bit minor into Darwin 32-bit `dev_t` (`bsd/sys/types.h:163`).
#[inline]
pub const fn darwin_makedev(major: u32, minor: u32) -> i32 {
    ((major << 24) | (minor & DARWIN_DEV_MINOR_MASK)) as i32
}

/// Extract 8-bit major device number from Darwin `dev_t` (`bsd/sys/types.h:161`).
#[inline]
pub const fn darwin_major(dev: i32) -> u32 {
    ((dev as u32) >> 24) & 0xFF
}

/// Extract 24-bit minor device number from Darwin `dev_t` (`bsd/sys/types.h:162`).
#[inline]
pub const fn darwin_minor(dev: i32) -> u32 {
    (dev as u32) & DARWIN_DEV_MINOR_MASK
}

/// Compute `MNT_IOSCALE(ioqueue_depth)` (`bsd/sys/mount_internal.h:232`).
#[inline]
pub const fn mnt_ioscale(ioqueue_depth: u32) -> u32 {
    let bump = MNT_DEFAULT_IOQUEUE_DEPTH - 1;
    ioqueue_depth.saturating_add(bump) / MNT_DEFAULT_IOQUEUE_DEPTH
}

/// Classify the `OPMASK` operation encoded in `cn_nameiop` / `op_and_flags`.
#[inline]
pub const fn classify_namei_op(op_and_flags: u32) -> Option<&'static str> {
    match op_and_flags & OPMASK {
        LOOKUP => Some("LOOKUP"),
        CREATE => Some("CREATE"),
        DELETE => Some("DELETE"),
        RENAME => Some("RENAME"),
        _ => None,
    }
}

/// Parsed trailing component details matching XNU `lookup()` semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameiLastComponent<'a> {
    pub component: &'a str,
    pub has_trailing_slash: bool,
    pub is_dotdot: bool,
    pub flags: u32,
}

/// Extract the trailing pathname component and whether it had a trailing slash
/// (`NAMEI_TRAILINGSLASH` / `WILLBEDIR` semantics in XNU `lookup()`).
///
/// For `"/"` or `""`, returns `("", has_trailing_slash)`.
pub fn parse_namei_last_component(path: &str) -> (&str, bool) {
    let has_trailing_slash = path.ends_with('/');
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return ("", has_trailing_slash);
    }
    match trimmed.rsplit_once('/') {
        Some((_, last)) => (last, has_trailing_slash),
        None => (trimmed, has_trailing_slash),
    }
}

/// Extended trailing-component parser populating `ISLASTCN`, `ISDOTDOT`, and `WILLBEDIR`.
pub fn parse_namei_last_component_ext(path: &str) -> NameiLastComponent<'_> {
    let (component, has_trailing_slash) = parse_namei_last_component(path);
    let is_dotdot = component == "..";
    let mut flags = ISLASTCN;
    if is_dotdot {
        flags |= ISDOTDOT;
    }
    if has_trailing_slash {
        flags |= WILLBEDIR;
    }
    NameiLastComponent {
        component,
        has_trailing_slash,
        is_dotdot,
        flags,
    }
}
