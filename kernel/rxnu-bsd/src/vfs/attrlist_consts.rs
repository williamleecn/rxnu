//! Stage M41 (`v7.1.0`) — Darwin VFS `getattrlist` / `fgetattrlist` / `getattrlistat` /
//! `getattrlistbulk` ABI Constants (`xnu/bsd/sys/attr.h` & `xnu/bsd/sys/vnode.h`).

pub const ATTR_BIT_MAP_COUNT: u16 = 5;
pub const ATTR_MAX_BUFFER: usize = 65_536;

// `getattrlist` / `getattrlistbulk` option flags (`FSOPT_*`)
pub const FSOPT_NOFOLLOW: u64 = 0x0000_0001;
pub const FSOPT_NOINMEMUPDATE: u64 = 0x0000_0002;
pub const FSOPT_REPORT_FULLSIZE: u64 = 0x0000_0004;
pub const FSOPT_PACK_INVAL_ATTRS: u64 = 0x0000_0008;
pub const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
pub const FSOPT_NOFIRMLINKPATH: u64 = 0x0000_0080;
pub const FSOPT_FOLLOW_FIRMLINK: u64 = 0x0000_0100;
pub const FSOPT_RETURN_REALDEV: u64 = 0x0000_0200;
pub const FSOPT_NOFOLLOW_ANY: u64 = 0x0000_0800;

// Common attributes (`ATTR_CMN_*`)
pub const ATTR_CMN_NAME: u32 = 0x0000_0001;
pub const ATTR_CMN_DEVID: u32 = 0x0000_0002;
pub const ATTR_CMN_FSID: u32 = 0x0000_0004;
pub const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
pub const ATTR_CMN_OBJTAG: u32 = 0x0000_0010;
pub const ATTR_CMN_OBJID: u32 = 0x0000_0020;
pub const ATTR_CMN_OBJPERMANENTID: u32 = 0x0000_0040;
pub const ATTR_CMN_PAROBJID: u32 = 0x0000_0080;
pub const ATTR_CMN_SCRIPT: u32 = 0x0000_0100;
pub const ATTR_CMN_CRTIME: u32 = 0x0000_0200;
pub const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
pub const ATTR_CMN_CHGTIME: u32 = 0x0000_0800;
pub const ATTR_CMN_ACCTIME: u32 = 0x0000_1000;
pub const ATTR_CMN_BKUPTIME: u32 = 0x0000_2000;
pub const ATTR_CMN_FNDRINFO: u32 = 0x0000_4000;
pub const ATTR_CMN_OWNERID: u32 = 0x0000_8000;
pub const ATTR_CMN_GRPID: u32 = 0x0001_0000;
pub const ATTR_CMN_ACCESSMASK: u32 = 0x0002_0000;
pub const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
pub const ATTR_CMN_GEN_COUNT: u32 = 0x0008_0000;
pub const ATTR_CMN_DOCUMENT_ID: u32 = 0x0010_0000;
/// Obsolete bit alias for `ATTR_CMN_GEN_COUNT` when `FSOPT_ATTR_CMN_EXTENDED` is unset.
pub const ATTR_CMN_NAMEDATTRCOUNT: u32 = 0x0008_0000;
/// Obsolete bit alias for `ATTR_CMN_DOCUMENT_ID` when `FSOPT_ATTR_CMN_EXTENDED` is unset.
pub const ATTR_CMN_NAMEDATTRLIST: u32 = 0x0010_0000;
pub const ATTR_CMN_USERACCESS: u32 = 0x0020_0000;
pub const ATTR_CMN_EXTENDED_SECURITY: u32 = 0x0040_0000;
pub const ATTR_CMN_UUID: u32 = 0x0080_0000;
pub const ATTR_CMN_GRPUUID: u32 = 0x0100_0000;
pub const ATTR_CMN_FILEID: u32 = 0x0200_0000;
pub const ATTR_CMN_PARENTID: u32 = 0x0400_0000;
pub const ATTR_CMN_FULLPATH: u32 = 0x0800_0000;
pub const ATTR_CMN_ADDEDTIME: u32 = 0x1000_0000;
pub const ATTR_CMN_ERROR: u32 = 0x2000_0000;
pub const ATTR_CMN_DATA_PROTECT_FLAGS: u32 = 0x4000_0000;
pub const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

// Volume attributes (`ATTR_VOL_*`)
pub const ATTR_VOL_FSTYPE: u32 = 0x0000_0001;
pub const ATTR_VOL_SIGNATURE: u32 = 0x0000_0002;
pub const ATTR_VOL_SIZE: u32 = 0x0000_0004;
pub const ATTR_VOL_SPACEFREE: u32 = 0x0000_0008;
pub const ATTR_VOL_SPACEAVAIL: u32 = 0x0000_0010;
pub const ATTR_VOL_MINALLOCATION: u32 = 0x0000_0020;
pub const ATTR_VOL_ALLOCATIONCLUMP: u32 = 0x0000_0040;
pub const ATTR_VOL_IOBLOCKSIZE: u32 = 0x0000_0080;
pub const ATTR_VOL_OBJCOUNT: u32 = 0x0000_0100;
pub const ATTR_VOL_FILECOUNT: u32 = 0x0000_0200;
pub const ATTR_VOL_DIRCOUNT: u32 = 0x0000_0400;
pub const ATTR_VOL_MAXOBJCOUNT: u32 = 0x0000_0800;
pub const ATTR_VOL_MOUNTPOINT: u32 = 0x0000_1000;
pub const ATTR_VOL_NAME: u32 = 0x0000_2000;
pub const ATTR_VOL_MOUNTFLAGS: u32 = 0x0000_4000;
pub const ATTR_VOL_MOUNTEDDEVICE: u32 = 0x0000_8000;
pub const ATTR_VOL_ENCODINGSUSED: u32 = 0x0001_0000;
pub const ATTR_VOL_CAPABILITIES: u32 = 0x0002_0000;
pub const ATTR_VOL_UUID: u32 = 0x0004_0000;
pub const ATTR_VOL_MOUNTEXTFLAGS: u32 = 0x0008_0000;
pub const ATTR_VOL_FSTYPENAME: u32 = 0x0010_0000;
pub const ATTR_VOL_FSSUBTYPE: u32 = 0x0020_0000;
pub const ATTR_VOL_OWNER: u32 = 0x0040_0000;
pub const ATTR_VOL_SPACEUSED: u32 = 0x0080_0000;
pub const ATTR_VOL_QUOTA_SIZE: u32 = 0x1000_0000;
pub const ATTR_VOL_RESERVED_SIZE: u32 = 0x2000_0000;
pub const ATTR_VOL_ATTRIBUTES: u32 = 0x4000_0000;
pub const ATTR_VOL_INFO: u32 = 0x8000_0000;

// Directory attributes (`ATTR_DIR_*`)
pub const ATTR_DIR_LINKCOUNT: u32 = 0x0000_0001;
pub const ATTR_DIR_ENTRYCOUNT: u32 = 0x0000_0002;
pub const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
pub const ATTR_DIR_ALLOCSIZE: u32 = 0x0000_0008;
pub const ATTR_DIR_IOBLOCKSIZE: u32 = 0x0000_0010;
pub const ATTR_DIR_DATALENGTH: u32 = 0x0000_0020;

// File attributes (`ATTR_FILE_*`)
pub const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
pub const ATTR_FILE_TOTALSIZE: u32 = 0x0000_0002;
pub const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
pub const ATTR_FILE_IOBLOCKSIZE: u32 = 0x0000_0008;
pub const ATTR_FILE_CLUMPSIZE: u32 = 0x0000_0010;
pub const ATTR_FILE_DEVTYPE: u32 = 0x0000_0020;
pub const ATTR_FILE_FORKCOUNT: u32 = 0x0000_0080;
pub const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;
pub const ATTR_FILE_DATAALLOCSIZE: u32 = 0x0000_0400;
pub const ATTR_FILE_DATAEXTENTS: u32 = 0x0000_0800;
pub const ATTR_FILE_RSRCLENGTH: u32 = 0x0000_1000;
pub const ATTR_FILE_RSRCALLOCSIZE: u32 = 0x0000_2000;
pub const ATTR_FILE_RSRCEXTENTS: u32 = 0x0000_4000;

/// Size in bytes of `struct diskextent { u_int32_t startblock; u_int32_t blockcount; }`.
pub const DISKEXTENT_SIZE: usize = 8;
/// Size in bytes of `typedef struct diskextent extentrecord[8]`.
pub const EXTENTRECORD_SIZE: usize = 8 * DISKEXTENT_SIZE;

// Fork attributes (`ATTR_FORK_*`)
pub const ATTR_FORK_TOTALSIZE: u32 = 0x0000_0002;
pub const ATTR_FORK_ALLOCSIZE: u32 = 0x0000_0004;

// Extended common attributes (`forkattr` under `FSOPT_ATTR_CMN_EXTENDED`)
pub const ATTR_CMNEXT_RELPATH: u32 = 0x0000_0004;
pub const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
pub const ATTR_CMNEXT_LINKID: u32 = 0x0000_0010;
pub const ATTR_CMNEXT_NOFIRMLINKPATH: u32 = 0x0000_0020;
pub const ATTR_CMNEXT_REALDEVID: u32 = 0x0000_0040;
pub const ATTR_CMNEXT_REALFSID: u32 = 0x0000_0080;
pub const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
pub const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;

// Volume capabilities (`VOL_CAP_FMT_*` & `VOL_CAP_INT_*`)
pub const VOL_CAP_FMT_PERSISTENTOBJECTIDS: u32 = 0x0000_0001;
pub const VOL_CAP_FMT_SYMBOLICLINKS: u32 = 0x0000_0002;
pub const VOL_CAP_FMT_HARDLINKS: u32 = 0x0000_0004;
pub const VOL_CAP_FMT_JOURNAL: u32 = 0x0000_0008;
pub const VOL_CAP_FMT_JOURNAL_ACTIVE: u32 = 0x0000_0010;
pub const VOL_CAP_FMT_NO_ROOT_TIMES: u32 = 0x0000_0020;
pub const VOL_CAP_FMT_SPARSE_FILES: u32 = 0x0000_0040;
pub const VOL_CAP_FMT_ZERO_RUNS: u32 = 0x0000_0080;
pub const VOL_CAP_FMT_CASE_PRESERVING: u32 = 0x0000_0200;
pub const VOL_CAP_FMT_FAST_STATFS: u32 = 0x0000_0400;
pub const VOL_CAP_FMT_2TB_FILESIZE: u32 = 0x0000_0800;
pub const VOL_CAP_FMT_HIDDEN_FILES: u32 = 0x0000_2000;
pub const VOL_CAP_FMT_PATH_FROM_ID: u32 = 0x0000_4000;
pub const VOL_CAP_FMT_DECMPFS_COMPRESSION: u32 = 0x0001_0000;
pub const VOL_CAP_FMT_64BIT_OBJECT_IDS: u32 = 0x0002_0000;
pub const VOL_CAP_FMT_CLONE: u32 = 0x0004_0000;

pub const VOL_CAP_INT_ATTRLIST: u32 = 0x0000_0002;
pub const VOL_CAP_INT_READDIRATTR: u32 = 0x0000_0008;
pub const VOL_CAP_INT_FLOCK: u32 = 0x0000_0200;
pub const VOL_CAP_INT_USERACCESS: u32 = 0x0000_0800;
pub const VOL_CAP_INT_EXTENDED_ATTR: u32 = 0x0000_4000;
pub const VOL_CAP_INT_RENAME_SWAP: u32 = 0x0004_0000;
pub const VOL_CAP_INT_RENAME_EXCL: u32 = 0x0008_0000;

// Darwin `enum vtype` (`xnu-12377.121.6/bsd/sys/vnode.h`, `0..=10`)
pub const VNON_DARWIN: u32 = 0;
pub const VREG_DARWIN: u32 = 1;
pub const VDIR_DARWIN: u32 = 2;
pub const VBLK_DARWIN: u32 = 3;
pub const VCHR_DARWIN: u32 = 4;
pub const VLNK_DARWIN: u32 = 5;
pub const VSOCK_DARWIN: u32 = 6;
pub const VFIFO_DARWIN: u32 = 7;
pub const VBAD_DARWIN: u32 = 8;
pub const VSTR_DARWIN: u32 = 9;
pub const VCPLX_DARWIN: u32 = 10;

// Legacy `attrlist_consts` `VT_*_DARWIN` constants preserved for `vfs/attrlist/mod.rs` compatibility.
// Note: Darwin 25 `xnu-12377.121.6/bsd/sys/vnode.h` assigns `VT_MSDOSFS=4`, `VT_DEVFS=18`, `VT_APFS=25`
// (exposed below as `VT_*_XNU25` alongside the complete `0..=27` `enum vtagtype` table).
pub const VT_MSDOSFS_DARWIN: u32 = 9;
pub const VT_HFS_DARWIN: u32 = 16;
pub const VT_DEVFS_DARWIN: u32 = 19;
pub const VT_APFS_DARWIN: u32 = 23;

// Complete Darwin 25 `enum vtagtype` (`xnu-12377.121.6/bsd/sys/vnode.h`, `0..=27`)
pub const VT_NON_DARWIN: u32 = 0;
pub const VT_UFS_DARWIN: u32 = 1;
pub const VT_NFS_DARWIN: u32 = 2;
pub const VT_MFS_DARWIN: u32 = 3;
pub const VT_MSDOSFS_XNU25: u32 = 4;
pub const VT_LFS_DARWIN: u32 = 5;
pub const VT_LOFS_DARWIN: u32 = 6;
pub const VT_FDESC_DARWIN: u32 = 7;
pub const VT_PORTAL_DARWIN: u32 = 8;
pub const VT_NULL_DARWIN: u32 = 9;
pub const VT_UMAP_DARWIN: u32 = 10;
pub const VT_KERNFS_DARWIN: u32 = 11;
pub const VT_PROCFS_DARWIN: u32 = 12;
pub const VT_AFS_DARWIN: u32 = 13;
pub const VT_ISOFS_DARWIN: u32 = 14;
pub const VT_MOCKFS_DARWIN: u32 = 15;
pub const VT_ZFS_DARWIN: u32 = 17;
pub const VT_DEVFS_XNU25: u32 = 18;
pub const VT_WEBDAV_DARWIN: u32 = 19;
pub const VT_UDF_DARWIN: u32 = 20;
pub const VT_AFP_DARWIN: u32 = 21;
pub const VT_CDDA_DARWIN: u32 = 22;
pub const VT_CIFS_DARWIN: u32 = 23;
pub const VT_OTHER_DARWIN: u32 = 24;
pub const VT_APFS_XNU25: u32 = 25;
pub const VT_LOCKERFS_DARWIN: u32 = 26;
pub const VT_BINDFS_DARWIN: u32 = 27;

// Darwin `vflush` flags (`xnu-12377.121.6/bsd/sys/vnode.h`)
pub const SKIPSYSTEM_DARWIN: u32 = 0x0001;
pub const FORCECLOSE_DARWIN: u32 = 0x0002;
pub const WRITECLOSE_DARWIN: u32 = 0x0004;
pub const SKIPSWAP_DARWIN: u32 = 0x0008;
pub const SKIPROOT_DARWIN: u32 = 0x0010;

/// Maps a Darwin 25 `enum vtagtype` value (`xnu-12377.121.6/bsd/sys/vnode.h`) to its name.
#[inline]
pub const fn darwin_vtag_name(vtag: u32) -> &'static str {
    match vtag {
        VT_NON_DARWIN => "VT_NON",
        VT_UFS_DARWIN => "VT_UFS",
        VT_NFS_DARWIN => "VT_NFS",
        VT_MFS_DARWIN => "VT_MFS",
        VT_MSDOSFS_XNU25 => "VT_MSDOSFS",
        VT_LFS_DARWIN => "VT_LFS",
        VT_LOFS_DARWIN => "VT_LOFS",
        VT_FDESC_DARWIN => "VT_FDESC",
        VT_PORTAL_DARWIN => "VT_PORTAL",
        VT_NULL_DARWIN => "VT_NULL",
        VT_UMAP_DARWIN => "VT_UMAP",
        VT_KERNFS_DARWIN => "VT_KERNFS",
        VT_PROCFS_DARWIN => "VT_PROCFS",
        VT_AFS_DARWIN => "VT_AFS",
        VT_ISOFS_DARWIN => "VT_ISOFS",
        VT_MOCKFS_DARWIN => "VT_MOCKFS",
        VT_HFS_DARWIN => "VT_HFS",
        VT_ZFS_DARWIN => "VT_ZFS",
        VT_DEVFS_XNU25 => "VT_DEVFS",
        VT_WEBDAV_DARWIN => "VT_WEBDAV",
        VT_UDF_DARWIN => "VT_UDF",
        VT_AFP_DARWIN => "VT_AFP",
        VT_CDDA_DARWIN => "VT_CDDA",
        VT_CIFS_DARWIN => "VT_CIFS",
        VT_OTHER_DARWIN => "VT_OTHER",
        VT_APFS_XNU25 => "VT_APFS",
        VT_LOCKERFS_DARWIN => "VT_LOCKERFS",
        VT_BINDFS_DARWIN => "VT_BINDFS",
        _ => "VT_UNKNOWN",
    }
}

/// Converts POSIX `st_mode` file-type bits (`S_IFMT = 0o170000`) to Darwin `enum vtype`.
#[inline]
pub const fn mode_to_darwin_vtype(mode: u16) -> u32 {
    match mode & 0o170000 {
        0o010000 => VFIFO_DARWIN,
        0o020000 => VCHR_DARWIN,
        0o040000 => VDIR_DARWIN,
        0o060000 => VBLK_DARWIN,
        0o100000 => VREG_DARWIN,
        0o120000 => VLNK_DARWIN,
        0o140000 => VSOCK_DARWIN,
        _ => VNON_DARWIN,
    }
}

// ---------------------------------------------------------------------------
// Wave 23 Track 6 (Phase 138): Darwin 25 `bsd/sys/dirent.h` & `bsd/sys/attr.h`
// (`xnu-12377.121.6`) complete constants parity
// ---------------------------------------------------------------------------

// `bsd/sys/dirent.h` limits & `DT_*` directory entry file types (`0..=14`)
pub const MAXNAMLEN_DARWIN: usize = 255;
pub const __DARWIN_MAXPATHLEN: usize = 1024;

pub const DT_UNKNOWN: u8 = 0;
pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;
pub const DT_WHT: u8 = 14;

/// Converts POSIX `st_mode` file-type bits to Darwin `dirent.d_type` (`IFTODT(mode)`).
#[inline]
pub const fn iftodt_darwin(mode: u16) -> u8 {
    ((mode & 0o170000) >> 12) as u8
}

/// Converts Darwin `dirent.d_type` to POSIX `st_mode` file-type bits (`DTTOIF(dirtype)`).
#[inline]
pub const fn dttoif_darwin(dirtype: u8) -> u16 {
    (dirtype as u16) << 12
}

// Additional `bsd/sys/attr.h` `FSOPT_*` flags & limits
pub const FSOPT_RESOLVE_BENEATH: u64 = 0x0000_1000;
pub const FSOPT_UNIQUE: u64 = 0x0000_2000;
pub const SEARCHFS_MAX_SEARCHPARMS: usize = 4096;
/// XNU `bsd/sys/attr.h:139` `ATTR_MAX_BUFFER` (`8192`); RXNU preserves `ATTR_MAX_BUFFER = 65_536`.
pub const ATTR_MAX_BUFFER_XNU: usize = 8192;

// `bsd/sys/attr.h` `vol_capabilities_set_t[4]` indices (`VOL_CAPABILITIES_*`)
pub const VOL_CAPABILITIES_FORMAT: usize = 0;
pub const VOL_CAPABILITIES_INTERFACES: usize = 1;
pub const VOL_CAPABILITIES_RESERVED1: usize = 2;
pub const VOL_CAPABILITIES_RESERVED2: usize = 3;

// Missing `bsd/sys/attr.h` `VOL_CAP_FMT_*` capability bits
pub const VOL_CAP_FMT_CASE_SENSITIVE: u32 = 0x0000_0100;
pub const VOL_CAP_FMT_OPENDENYMODES: u32 = 0x0000_1000;
pub const VOL_CAP_FMT_NO_VOLUME_SIZES: u32 = 0x0000_8000;
/// Exact XNU 25 `attr.h:292` bit (`0x0004_0000`); `VOL_CAP_FMT_CLONE` is preserved above.
pub const VOL_CAP_FMT_DIR_HARDLINKS: u32 = 0x0004_0000;
pub const VOL_CAP_FMT_DOCUMENT_ID: u32 = 0x0008_0000;
pub const VOL_CAP_FMT_WRITE_GENERATION_COUNT: u32 = 0x0010_0000;
pub const VOL_CAP_FMT_NO_IMMUTABLE_FILES: u32 = 0x0020_0000;
pub const VOL_CAP_FMT_NO_PERMISSIONS: u32 = 0x0040_0000;
pub const VOL_CAP_FMT_SHARED_SPACE: u32 = 0x0080_0000;
pub const VOL_CAP_FMT_VOL_GROUPS: u32 = 0x0100_0000;
pub const VOL_CAP_FMT_SEALED: u32 = 0x0200_0000;
pub const VOL_CAP_FMT_CLONE_MAPPING: u32 = 0x0400_0000;

// Missing `bsd/sys/attr.h` `VOL_CAP_INT_*` capability bits
pub const VOL_CAP_INT_SEARCHFS: u32 = 0x0000_0001;
pub const VOL_CAP_INT_NFSEXPORT: u32 = 0x0000_0004;
pub const VOL_CAP_INT_EXCHANGEDATA: u32 = 0x0000_0010;
pub const VOL_CAP_INT_COPYFILE: u32 = 0x0000_0020;
pub const VOL_CAP_INT_ALLOCATE: u32 = 0x0000_0040;
pub const VOL_CAP_INT_VOL_RENAME: u32 = 0x0000_0080;
pub const VOL_CAP_INT_ADVLOCK: u32 = 0x0000_0100;
pub const VOL_CAP_INT_EXTENDED_SECURITY: u32 = 0x0000_0400;
pub const VOL_CAP_INT_MANLOCK: u32 = 0x0000_1000;
pub const VOL_CAP_INT_NAMEDSTREAMS: u32 = 0x0000_2000;
pub const VOL_CAP_INT_CLONE: u32 = 0x0001_0000;
pub const VOL_CAP_INT_SNAPSHOT: u32 = 0x0002_0000;
pub const VOL_CAP_INT_RENAME_OPENFAIL: u32 = 0x0010_0000;
pub const VOL_CAP_INT_RENAME_SECLUDE: u32 = 0x0020_0000;
pub const VOL_CAP_INT_ATTRIBUTION_TAG: u32 = 0x0040_0000;
pub const VOL_CAP_INT_PUNCHHOLE: u32 = 0x0080_0000;
pub const VOL_CAP_INT_BARRIERFSYNC: u32 = 0x0100_0000;

// `bsd/sys/attr.h` valid/set masks & missing `ATTR_FILE_*` / `ATTR_CMNEXT_*` / `ATTR_FORK_*` bits
pub const ATTR_CMN_VALIDMASK: u32 = 0xFFFF_FFFF;
pub const ATTR_CMN_SETMASK: u32 = 0x51C7_FF00;
pub const ATTR_CMN_VOLSETMASK: u32 = 0x0000_6700;
pub const ATTR_BULK_REQUIRED: u32 = ATTR_CMN_NAME | ATTR_CMN_RETURNED_ATTRS;

pub const ATTR_VOL_VALIDMASK: u32 = 0xF0FF_FFFF;
pub const ATTR_VOL_SETMASK: u32 = 0x8000_2000;

pub const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;
pub const DIR_MNTSTATUS_TRIGGER: u32 = 0x0000_0002;
pub const ATTR_DIR_VALIDMASK: u32 = 0x0000_003F;
pub const ATTR_DIR_SETMASK: u32 = 0x0000_0000;

pub const ATTR_FILE_FILETYPE: u32 = 0x0000_0040;
pub const ATTR_FILE_FORKLIST: u32 = 0x0000_0100;
pub const ATTR_FILE_VALIDMASK: u32 = 0x0000_37FF;
pub const ATTR_FILE_SETMASK: u32 = 0x0000_0020;

pub const ATTR_CMNEXT_RECURSIVE_GENCOUNT: u32 = 0x0000_0400;
pub const ATTR_CMNEXT_ATTRIBUTION_TAG: u32 = 0x0000_0800;
pub const ATTR_CMNEXT_CLONE_REFCNT: u32 = 0x0000_1000;
pub const ATTR_CMNEXT_VALIDMASK: u32 = 0x0000_1FFC;
pub const ATTR_CMNEXT_SETMASK: u32 = 0x0000_0000;

/// Exact XNU 25 `attr.h:584-589` deprecated `ATTR_FORK_*` values.
pub const ATTR_FORK_TOTALSIZE_XNU25: u32 = 0x0000_0001;
pub const ATTR_FORK_ALLOCSIZE_XNU25: u32 = 0x0000_0002;
pub const ATTR_FORK_RESERVED: u32 = 0xFFFF_FFFF;
pub const ATTR_FORK_VALIDMASK: u32 = 0x0000_0003;
pub const ATTR_FORK_SETMASK: u32 = 0x0000_0000;

// `bsd/sys/attr.h` `searchfs(2)` option flags (`SRCHFS_*`) & EOF sentinel
pub const SRCHFS_START: u32 = 0x0000_0001;
pub const SRCHFS_MATCHPARTIALNAMES: u32 = 0x0000_0002;
pub const SRCHFS_MATCHDIRS: u32 = 0x0000_0004;
pub const SRCHFS_MATCHFILES: u32 = 0x0000_0008;
pub const SRCHFS_SKIPLINKS: u32 = 0x0000_0010;
pub const SRCHFS_SKIPINVISIBLE: u32 = 0x0000_0020;
pub const SRCHFS_SKIPPACKAGES: u32 = 0x0000_0040;
pub const SRCHFS_SKIPINAPPROPRIATE: u32 = 0x0000_0080;
pub const SRCHFS_NOFOLLOW: u32 = 0x0000_0100;
pub const SRCHFS_NOFOLLOW_ANY: u32 = 0x0000_0200;
pub const SRCHFS_NEGATEPARAMS: u32 = 0x8000_0000;
pub const SRCHFS_VALIDOPTIONSMASK: u32 = 0x8000_03FF;
pub const FST_EOF: i64 = -1;

