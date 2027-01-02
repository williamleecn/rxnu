#![forbid(unsafe_code)]

//! Stage M102 (`v19.2.0`) — Darwin XNU Extended ACL / `xsecurity` File Security Constants & Wire
//! Descriptors (`xnu/bsd/sys/kauth.h`, `xnu/bsd/sys/unistd.h`, `#277..#284`, `#291`, `#292`, &
//! `sysctl kern.kauth_acl_ext_summary` `[1, 183]`).

/// Darwin `kauth_filesec` 32-bit wire header magic (`KAUTH_FILESEC_MAGIC = 0x012cc16d`).
pub const KAUTH_FILESEC_MAGIC: u32 = 0x012c_c16d;

/// `xsecurity` user-pointer sentinel indicating no extended security payload (`KAUTH_FILESEC_NONE = 0`).
pub const KAUTH_FILESEC_NONE: u64 = 0;

/// `xsecurity` user-pointer sentinel requesting removal of an existing ACL (`KAUTH_FILESEC_REMOVEACL = 1`).
pub const KAUTH_FILESEC_REMOVEACL: u64 = 1;

/// `acl_entrycount` sentinel indicating a `kauth_filesec` header carries no ACL (`(uint32_t)-1`).
pub const KAUTH_FILESEC_NOACL: u32 = 0xffff_ffff;

/// Byte length of a 128-bit Darwin `guid_t` (`16` bytes).
pub const KAUTH_GUID_SIZE: usize = 16;

/// Canonical wire header byte size of `struct kauth_filesec` before trailing ACE entries (`44` bytes):
/// - `[0..4]`   `fsec_magic: u32`
/// - `[4..20]`  `fsec_owner: [u8; 16]`
/// - `[20..36]` `fsec_group: [u8; 16]`
/// - `[36..40]` `acl_entrycount: u32`
/// - `[40..44]` `acl_flags: u32`
pub const KAUTH_FILESEC_HDR_SIZE: usize = 44;

/// Canonical wire byte size of a single `struct kauth_ace` (`24` bytes):
/// - `[0..16]`  `ace_applicable: [u8; 16]`
/// - `[16..20]` `ace_flags: u32`
/// - `[20..24]` `ace_rights: u32`
pub const KAUTH_ACE_SIZE: usize = 24;

/// Maximum ACE entries permitted per `kauth_acl` (`KAUTH_ACL_MAX_ENTRIES = 128`).
pub const KAUTH_ACL_MAX_ENTRIES: usize = 128;

/// Maximum serialized `kauth_filesec` wire payload size (`44 + 128 * 24 = 3116` bytes).
pub const KAUTH_FILESEC_MAX_WIRE_SIZE: usize =
    KAUTH_FILESEC_HDR_SIZE + (KAUTH_ACL_MAX_ENTRIES * KAUTH_ACE_SIZE);

/// Mask extracting the low 4-bit ACE kind from `ace_flags` (`0x0f`).
pub const KAUTH_ACE_KINDMASK: u32 = 0xf;

/// ACE kind granting the specified `ace_rights` (`KAUTH_ACE_PERMIT = 1`).
pub const KAUTH_ACE_PERMIT: u32 = 1;

/// ACE kind explicitly denying the specified `ace_rights` (`KAUTH_ACE_DENY = 2`).
pub const KAUTH_ACE_DENY: u32 = 2;

/// ACE kind logging an audit trail record (`KAUTH_ACE_AUDIT = 3`).
pub const KAUTH_ACE_AUDIT: u32 = 3;

/// ACE kind raising a security alarm (`KAUTH_ACE_ALARM = 4`).
pub const KAUTH_ACE_ALARM: u32 = 4;

/// ACE inheritance flag: entry was inherited from parent directory (`1 << 4`).
pub const KAUTH_ACE_INHERITED: u32 = 1 << 4;

/// ACE inheritance flag: propagate entry to newly created regular files (`1 << 5`).
pub const KAUTH_ACE_FILE_INHERIT: u32 = 1 << 5;

/// ACE inheritance flag: propagate entry to newly created subdirectories (`1 << 6`).
pub const KAUTH_ACE_DIRECTORY_INHERIT: u32 = 1 << 6;

/// ACE inheritance flag: do not propagate inheritance past immediate child (`1 << 7`).
pub const KAUTH_ACE_LIMIT_INHERIT: u32 = 1 << 7;

/// ACE inheritance flag: entry applies only to inherited children, not this container (`1 << 8`).
pub const KAUTH_ACE_ONLY_INHERIT: u32 = 1 << 8;

/// ACE audit flag: record matching successful access (`1 << 9`).
pub const KAUTH_ACE_SUCCESS: u32 = 1 << 9;

/// ACE audit flag: record matching failed access (`1 << 10`).
pub const KAUTH_ACE_FAILURE: u32 = 1 << 10;

/// ACL flag: defer ACE inheritance (`KAUTH_ACL_DEFER_INHERIT = 1 << 16`).
pub const KAUTH_ACL_DEFER_INHERIT: u32 = 1 << 16;

/// Well-known Darwin `owner` GUID (`ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000A`).
pub const KAUTH_WKG_OWNER_GUID: [u8; KAUTH_GUID_SIZE] = [
    0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x0A,
];

/// Well-known Darwin `group` GUID (`ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000010`).
pub const KAUTH_WKG_GROUP_GUID: [u8; KAUTH_GUID_SIZE] = [
    0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x10,
];

/// Well-known Darwin `nobody` GUID (`ABCDEFAB-CDEF-ABCD-EFAB-CDEFFFFFFFFE`).
pub const KAUTH_WKG_NOBODY_GUID: [u8; KAUTH_GUID_SIZE] = [
    0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xFF, 0xFF, 0xFF, 0xFE,
];

/// Well-known Darwin `everyone` group GUID (`ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C`).
pub const KAUTH_WKG_EVERYBODY_GUID: [u8; KAUTH_GUID_SIZE] = [
    0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x0C,
];

/// Kauth vnode right: read file data / list directory contents (`1 << 1`).
pub const KAUTH_VNODE_READ_DATA: u32 = 1 << 1;

/// Kauth vnode alias for directory listing (`KAUTH_VNODE_READ_DATA`).
pub const KAUTH_VNODE_LIST_DIRECTORY: u32 = KAUTH_VNODE_READ_DATA;

/// Kauth vnode right: write file data / add file to directory (`1 << 2`).
pub const KAUTH_VNODE_WRITE_DATA: u32 = 1 << 2;

/// Kauth vnode alias for adding a file inside a directory (`KAUTH_VNODE_WRITE_DATA`).
pub const KAUTH_VNODE_ADD_FILE: u32 = KAUTH_VNODE_WRITE_DATA;

/// Kauth vnode right: execute binary / search directory (`1 << 3`).
pub const KAUTH_VNODE_EXECUTE: u32 = 1 << 3;

/// Kauth vnode alias for directory traversal search (`KAUTH_VNODE_EXECUTE`).
pub const KAUTH_VNODE_SEARCH: u32 = KAUTH_VNODE_EXECUTE;

/// Kauth vnode right: delete vnode (`1 << 4`).
pub const KAUTH_VNODE_DELETE: u32 = 1 << 4;

/// Kauth vnode right: append file data / add subdirectory (`1 << 5`).
pub const KAUTH_VNODE_APPEND_DATA: u32 = 1 << 5;

/// Kauth vnode alias for creating a subdirectory (`KAUTH_VNODE_APPEND_DATA`).
pub const KAUTH_VNODE_ADD_SUBDIRECTORY: u32 = KAUTH_VNODE_APPEND_DATA;

/// Kauth vnode right: delete child entry from directory (`1 << 6`).
pub const KAUTH_VNODE_DELETE_CHILD: u32 = 1 << 6;

/// Kauth vnode right: read standard metadata attributes (`1 << 7`).
pub const KAUTH_VNODE_READ_ATTRIBUTES: u32 = 1 << 7;

/// Kauth vnode right: write standard metadata attributes (`1 << 8`).
pub const KAUTH_VNODE_WRITE_ATTRIBUTES: u32 = 1 << 8;

/// Kauth vnode right: read extended attributes (`1 << 9`).
pub const KAUTH_VNODE_READ_EXTATTRIBUTES: u32 = 1 << 9;

/// Kauth vnode right: write extended attributes (`1 << 10`).
pub const KAUTH_VNODE_WRITE_EXTATTRIBUTES: u32 = 1 << 10;

/// Kauth vnode right: read ACL / security descriptor (`1 << 11`).
pub const KAUTH_VNODE_READ_SECURITY: u32 = 1 << 11;

/// Kauth vnode right: modify ACL / security descriptor (`1 << 12`).
pub const KAUTH_VNODE_WRITE_SECURITY: u32 = 1 << 12;

/// Kauth vnode right: take ownership (`chown`, `1 << 13`).
pub const KAUTH_VNODE_TAKE_OWNERSHIP: u32 = 1 << 13;

/// Kauth vnode right: synchronize file handle (`1 << 20`).
pub const KAUTH_VNODE_SYNCHRONIZE: u32 = 1 << 20;

/// Composite Darwin generic read rights (`KAUTH_VNODE_GENERIC_READ_BITS`).
pub const KAUTH_VNODE_GENERIC_READ_BITS: u32 = KAUTH_VNODE_READ_DATA
    | KAUTH_VNODE_READ_ATTRIBUTES
    | KAUTH_VNODE_READ_EXTATTRIBUTES
    | KAUTH_VNODE_READ_SECURITY;

/// Composite Darwin generic write rights (`KAUTH_VNODE_GENERIC_WRITE_BITS`).
pub const KAUTH_VNODE_GENERIC_WRITE_BITS: u32 = KAUTH_VNODE_WRITE_DATA
    | KAUTH_VNODE_APPEND_DATA
    | KAUTH_VNODE_DELETE
    | KAUTH_VNODE_DELETE_CHILD
    | KAUTH_VNODE_WRITE_ATTRIBUTES
    | KAUTH_VNODE_WRITE_EXTATTRIBUTES
    | KAUTH_VNODE_WRITE_SECURITY;

/// Composite Darwin generic execute rights (`KAUTH_VNODE_GENERIC_EXECUTE_BITS`).
pub const KAUTH_VNODE_GENERIC_EXECUTE_BITS: u32 = KAUTH_VNODE_EXECUTE;

// ── Darwin 25 (`xnu-12377.121.6`) Extended `bsd/sys/kauth.h` Parity ─────────

/// All flag bits controlling ACE inheritance (`KAUTH_ACE_INHERIT_CONTROL_FLAGS`).
pub const KAUTH_ACE_INHERIT_CONTROL_FLAGS: u32 = KAUTH_ACE_FILE_INHERIT
    | KAUTH_ACE_DIRECTORY_INHERIT
    | KAUTH_ACE_LIMIT_INHERIT
    | KAUTH_ACE_ONLY_INHERIT;

/// Generic ACE rights bits (never tested directly, may appear in an ACL).
pub const KAUTH_ACE_GENERIC_ALL: u32 = 1 << 21;
pub const KAUTH_ACE_GENERIC_EXECUTE: u32 = 1 << 22;
pub const KAUTH_ACE_GENERIC_WRITE: u32 = 1 << 23;
pub const KAUTH_ACE_GENERIC_READ: u32 = 1 << 24;

/// Low 16 bits of `acl_flags` reserved for filesystem internal use (`0xffff`).
pub const KAUTH_ACL_FLAGS_PRIVATE: u32 = 0xffff;
/// ACL flag: this ACL must not be overwritten as part of inheritance (`1 << 17`).
pub const KAUTH_ACL_NO_INHERIT: u32 = 1 << 17;

/// Backwards-compatibility `KAUTH_FILESEC_*` aliases for `KAUTH_ACL_*` flags.
pub const KAUTH_FILESEC_FLAGS_PRIVATE: u32 = KAUTH_ACL_FLAGS_PRIVATE;
pub const KAUTH_FILESEC_DEFER_INHERIT: u32 = KAUTH_ACL_DEFER_INHERIT;
pub const KAUTH_FILESEC_NO_INHERIT: u32 = KAUTH_ACL_NO_INHERIT;

/// Allowable first arguments to `kauth_filesec_acl_setendian()`.
pub const KAUTH_ENDIAN_HOST: u32 = 0x0000_0001;
pub const KAUTH_ENDIAN_DISK: u32 = 0x0000_0002;

/// Backwards compatibility alias for `KAUTH_VNODE_TAKE_OWNERSHIP`.
pub const KAUTH_VNODE_CHANGE_OWNER: u32 = KAUTH_VNODE_TAKE_OWNERSHIP;
/// Authorizes the vnode as the target of a hard link (`1 << 25`).
pub const KAUTH_VNODE_LINKTARGET: u32 = 1 << 25;
/// Deny authorization for immutable objects even if other checks passed (`1 << 26`).
pub const KAUTH_VNODE_CHECKIMMUTABLE: u32 = 1 << 26;
/// Fast-lookup right indicating search allowed by anyone with no deny (`1 << 29`).
pub const KAUTH_VNODE_SEARCHBYANYONE: u32 = 1 << 29;
/// Action modifier ignoring immutable flags for `WRITE_SECURITY` (`1 << 30`).
pub const KAUTH_VNODE_NOIMMUTABLE: u32 = 1 << 30;
/// Advisory authorization modifier; never present in an ACE (`1 << 31`).
pub const KAUTH_VNODE_ACCESS: u32 = 1 << 31;
/// Invalidate all cached authorizations for a vnode (`(kauth_action_t)~0`).
pub const KAUTH_INVALIDATE_CACHED_RIGHTS: i32 = !0;

/// Composite Darwin generic all rights (`KAUTH_VNODE_GENERIC_ALL_BITS`).
pub const KAUTH_VNODE_GENERIC_ALL_BITS: u32 = KAUTH_VNODE_GENERIC_READ_BITS
    | KAUTH_VNODE_GENERIC_WRITE_BITS
    | KAUTH_VNODE_GENERIC_EXECUTE_BITS;

/// Composite Darwin write rights (`KAUTH_VNODE_WRITE_RIGHTS`).
pub const KAUTH_VNODE_WRITE_RIGHTS: u32 = KAUTH_VNODE_ADD_FILE
    | KAUTH_VNODE_ADD_SUBDIRECTORY
    | KAUTH_VNODE_DELETE_CHILD
    | KAUTH_VNODE_WRITE_DATA
    | KAUTH_VNODE_APPEND_DATA
    | KAUTH_VNODE_DELETE
    | KAUTH_VNODE_WRITE_ATTRIBUTES
    | KAUTH_VNODE_WRITE_EXTATTRIBUTES
    | KAUTH_VNODE_WRITE_SECURITY
    | KAUTH_VNODE_TAKE_OWNERSHIP
    | KAUTH_VNODE_LINKTARGET
    | KAUTH_VNODE_CHECKIMMUTABLE;

/// File system operation scope (`com.apple.kauth.fileop`) actions.
pub const KAUTH_FILEOP_OPEN: i32 = 1;
pub const KAUTH_FILEOP_CLOSE: i32 = 2;
pub const KAUTH_FILEOP_RENAME: i32 = 3;
pub const KAUTH_FILEOP_EXCHANGE: i32 = 4;
pub const KAUTH_FILEOP_LINK: i32 = 5;
pub const KAUTH_FILEOP_EXEC: i32 = 6;
pub const KAUTH_FILEOP_DELETE: i32 = 7;
pub const KAUTH_FILEOP_WILL_RENAME: i32 = 8;
/// Close listener flag indicating file was modified (`1 << 1`).
pub const KAUTH_FILEOP_CLOSE_MODIFIED: u32 = 1 << 1;

/// `kauth_identity_extlookup.el_result` result codes.
pub const KAUTH_EXTLOOKUP_SUCCESS: u32 = 0;
pub const KAUTH_EXTLOOKUP_BADRQ: u32 = 1;
pub const KAUTH_EXTLOOKUP_FAILURE: u32 = 2;
pub const KAUTH_EXTLOOKUP_FATAL: u32 = 3;
pub const KAUTH_EXTLOOKUP_INPROG: u32 = 100;

/// `kauth_identity_extlookup.el_flags` valid/want/membership bits.
pub const KAUTH_EXTLOOKUP_VALID_UID: u32 = 1 << 0;
pub const KAUTH_EXTLOOKUP_VALID_UGUID: u32 = 1 << 1;
pub const KAUTH_EXTLOOKUP_VALID_USID: u32 = 1 << 2;
pub const KAUTH_EXTLOOKUP_VALID_GID: u32 = 1 << 3;
pub const KAUTH_EXTLOOKUP_VALID_GGUID: u32 = 1 << 4;
pub const KAUTH_EXTLOOKUP_VALID_GSID: u32 = 1 << 5;
pub const KAUTH_EXTLOOKUP_WANT_UID: u32 = 1 << 6;
pub const KAUTH_EXTLOOKUP_WANT_UGUID: u32 = 1 << 7;
pub const KAUTH_EXTLOOKUP_WANT_USID: u32 = 1 << 8;
pub const KAUTH_EXTLOOKUP_WANT_GID: u32 = 1 << 9;
pub const KAUTH_EXTLOOKUP_WANT_GGUID: u32 = 1 << 10;
pub const KAUTH_EXTLOOKUP_WANT_GSID: u32 = 1 << 11;
pub const KAUTH_EXTLOOKUP_WANT_MEMBERSHIP: u32 = 1 << 12;
pub const KAUTH_EXTLOOKUP_VALID_MEMBERSHIP: u32 = 1 << 13;
pub const KAUTH_EXTLOOKUP_ISMEMBER: u32 = 1 << 14;
pub const KAUTH_EXTLOOKUP_VALID_PWNAM: u32 = 1 << 15;
pub const KAUTH_EXTLOOKUP_WANT_PWNAM: u32 = 1 << 16;
pub const KAUTH_EXTLOOKUP_VALID_GRNAM: u32 = 1 << 17;
pub const KAUTH_EXTLOOKUP_WANT_GRNAM: u32 = 1 << 18;
pub const KAUTH_EXTLOOKUP_VALID_SUPGRPS: u32 = 1 << 19;
pub const KAUTH_EXTLOOKUP_WANT_SUPGRPS: u32 = 1 << 20;

/// External lookup resolver control commands (`bsd/sys/kauth.h`).
pub const KAUTH_EXTLOOKUP_REGISTER: u32 = 0;
pub const KAUTH_EXTLOOKUP_RESULT: u32 = 1 << 0;
pub const KAUTH_EXTLOOKUP_WORKER: u32 = 1 << 1;
pub const KAUTH_EXTLOOKUP_DEREGISTER: u32 = 1 << 2;
pub const KAUTH_GET_CACHE_SIZES: u32 = 1 << 3;
pub const KAUTH_SET_CACHE_SIZES: u32 = 1 << 4;
pub const KAUTH_CLEAR_CACHES: u32 = 1 << 5;

/// Wire size of a single `struct accessx_descriptor` (`16` bytes: `ad_name_offset`, `ad_flags`, `ad_pad[2]`).
pub const ACCESSX_DESCRIPTOR_SIZE: usize = 16;

/// Maximum batch entries accepted by `#284 access_extended` (`ACCESSX_MAX_DESCRIPTORS = 100`).
pub const ACCESSX_MAX_DESCRIPTORS: usize = 100;

/// Maximum combined descriptor + string table size for `#284 access_extended` (`16384` bytes).
pub const ACCESSX_MAX_TABLESIZE: usize = 16 * 1024;

/// `accessx_descriptor.ad_flags`: check path existence only (`F_OK = 0`).
pub const AD_F_OK: i32 = 0;

/// `accessx_descriptor.ad_flags`: check execute / directory search permission (`X_OK = 1`).
pub const AD_X_OK: i32 = 1;

/// `accessx_descriptor.ad_flags`: check write permission (`W_OK = 2`).
pub const AD_W_OK: i32 = 2;

/// `accessx_descriptor.ad_flags`: check read permission (`R_OK = 4`).
pub const AD_R_OK: i32 = 4;

/// XNU `<sys/unistd.h>` extended accessx permission bits (`1 << 9 ..= 1 << 21`).
pub const AD_READ_OK: i32 = 1 << 9;
pub const AD_WRITE_OK: i32 = 1 << 10;
pub const AD_EXECUTE_OK: i32 = 1 << 11;
pub const AD_DELETE_OK: i32 = 1 << 12;
pub const AD_APPEND_OK: i32 = 1 << 13;
pub const AD_RMFILE_OK: i32 = 1 << 14;
pub const AD_RATTR_OK: i32 = 1 << 15;
pub const AD_WATTR_OK: i32 = 1 << 16;
pub const AD_REXT_OK: i32 = 1 << 17;
pub const AD_WEXT_OK: i32 = 1 << 18;
pub const AD_RPERM_OK: i32 = 1 << 19;
pub const AD_WPERM_OK: i32 = 1 << 20;
pub const AD_CHOWN_OK: i32 = 1 << 21;

/// Bitmask of the 13 XNU extended accessx permission bits (`0x003F_FE00`).
pub const ACCESS_EXTENDED_MASK: i32 = 0x003F_FE00;

/// Bitmask of valid `AD_*` permission flags in `accessx_descriptor.ad_flags`.
pub const AD_ALL_OK_MASK: i32 = AD_X_OK | AD_W_OK | AD_R_OK | ACCESS_EXTENDED_MASK;

/// XNU `<sys/unistd.h>` extended `accessx_np` rights (`_READ_OK` .. `_CHOWN_OK`), as used by
/// CoreServices `_URLReplaceObject` / Finder before atomic replace, delete and attribute writes.
pub const ACCESSX_READ_OK: i32 = 1 << 9;
pub const ACCESSX_WRITE_OK: i32 = 1 << 10;
pub const ACCESSX_EXECUTE_OK: i32 = 1 << 11;
pub const ACCESSX_DELETE_OK: i32 = 1 << 12;
pub const ACCESSX_APPEND_OK: i32 = 1 << 13;
pub const ACCESSX_RMFILE_OK: i32 = 1 << 14;
pub const ACCESSX_RATTR_OK: i32 = 1 << 15;
pub const ACCESSX_WATTR_OK: i32 = 1 << 16;
pub const ACCESSX_REXT_OK: i32 = 1 << 17;
pub const ACCESSX_WEXT_OK: i32 = 1 << 18;
pub const ACCESSX_RPERM_OK: i32 = 1 << 19;
pub const ACCESSX_WPERM_OK: i32 = 1 << 20;
pub const ACCESSX_CHOWN_OK: i32 = 1 << 21;

/// `(accessx flag, KAUTH_VNODE_* right)` mapping evaluated against the object itself.
pub const ACCESSX_OBJECT_RIGHTS: [(i32, u32); 14] = [
    (AD_R_OK, KAUTH_VNODE_READ_DATA),
    (AD_W_OK, KAUTH_VNODE_WRITE_DATA),
    (AD_X_OK, KAUTH_VNODE_EXECUTE),
    (ACCESSX_READ_OK, KAUTH_VNODE_READ_DATA),
    (ACCESSX_WRITE_OK, KAUTH_VNODE_WRITE_DATA),
    (ACCESSX_EXECUTE_OK, KAUTH_VNODE_EXECUTE),
    (ACCESSX_APPEND_OK, KAUTH_VNODE_APPEND_DATA),
    (ACCESSX_RMFILE_OK, KAUTH_VNODE_DELETE_CHILD),
    (ACCESSX_RATTR_OK, KAUTH_VNODE_READ_ATTRIBUTES),
    (ACCESSX_WATTR_OK, KAUTH_VNODE_WRITE_ATTRIBUTES),
    (ACCESSX_REXT_OK, KAUTH_VNODE_READ_EXTATTRIBUTES),
    (ACCESSX_WEXT_OK, KAUTH_VNODE_WRITE_EXTATTRIBUTES),
    (ACCESSX_RPERM_OK, KAUTH_VNODE_READ_SECURITY),
    (ACCESSX_WPERM_OK, KAUTH_VNODE_WRITE_SECURITY),
];

/// Every flag accepted in `accessx_descriptor.ad_flags` (POSIX + XNU extended set).
pub const ACCESSX_VALID_MASK: i32 = AD_ALL_OK_MASK
    | ACCESSX_READ_OK | ACCESSX_WRITE_OK | ACCESSX_EXECUTE_OK | ACCESSX_DELETE_OK
    | ACCESSX_APPEND_OK | ACCESSX_RMFILE_OK | ACCESSX_RATTR_OK | ACCESSX_WATTR_OK
    | ACCESSX_REXT_OK | ACCESSX_WEXT_OK | ACCESSX_RPERM_OK | ACCESSX_WPERM_OK | ACCESSX_CHOWN_OK;

/// Darwin BSD syscall `#277 open_extended`.
pub const SYS_OPEN_EXTENDED: u32 = 277;

/// Darwin BSD syscall `#278 umask_extended`.
pub const SYS_UMASK_EXTENDED: u32 = 278;

/// Darwin BSD syscall `#279 stat_extended`.
pub const SYS_STAT_EXTENDED: u32 = 279;

/// Darwin BSD syscall `#280 lstat_extended`.
pub const SYS_LSTAT_EXTENDED: u32 = 280;

/// Darwin BSD syscall `#281 fstat_extended`.
pub const SYS_FSTAT_EXTENDED: u32 = 281;

/// Darwin BSD syscall `#282 chmod_extended`.
pub const SYS_CHMOD_EXTENDED: u32 = 282;

/// Darwin BSD syscall `#283 fchmod_extended`.
pub const SYS_FCHMOD_EXTENDED: u32 = 283;

/// Darwin BSD syscall `#284 access_extended`.
pub const SYS_ACCESS_EXTENDED: u32 = 284;

/// Darwin BSD syscall `#291 mkfifo_extended`.
pub const SYS_MKFIFO_EXTENDED: u32 = 291;

/// Darwin BSD syscall `#292 mkdir_extended`.
pub const SYS_MKDIR_EXTENDED: u32 = 292;

/// `CTL_KERN` leaf OID for `sysctl kern.kauth_acl_ext_summary` (`[1, 183]`).
pub const KERN_KAUTH_ACL_EXT_SUMMARY_OID: i32 = 183;
pub const CTL_KERN_KAUTH_ACL_EXT_SUMMARY: i32 = KERN_KAUTH_ACL_EXT_SUMMARY_OID;

/// Canonical 12-byte Apple XNU local UID/GID fingerprint prefix `FFFFEEEE-DDDD-CCCC-BBBB-AAAA`.
pub const DARWIN_KAUTH_GUID_PREFIX: [u8; 12] = [
    0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB, 0xAA, 0xAA,
];

/// Maximum user pathname C-string byte length read by extended security syscalls (`1024`).
pub const KAUTH_PATH_MAX_LEN: usize = 1024;

/// Default POSIX file-creation mask (`0o022`).
pub const KAUTH_DEFAULT_UMASK: u16 = 0o022;

/// Mask covering POSIX permission & setuid/setgid/sticky bits (`0o7777`).
pub const KAUTH_POSIX_PERMS_MASK: u16 = 0o7777;

/// Mask covering POSIX owner/group/other `umask` permission bits (`0o0777`).
pub const KAUTH_POSIX_UMASK_BITS: u16 = 0o0777;

/// Mask testing whether any POSIX owner/group/other execute bit is set (`0o0111`).
pub const KAUTH_POSIX_EXEC_ANY: u16 = 0o0111;

/// POSIX `S_IFMT` file-type mask (`0o170000`).
pub const KAUTH_S_IFMT: u16 = 0o170000;

/// POSIX `S_IFDIR` directory file-type value (`0o040000`).
pub const KAUTH_S_IFDIR: u16 = 0o040000;

/// System root-owned `RamFs` regular file mode sentinel (`0o100600`).
pub const KAUTH_SYS_ROOT_FILE_MODE: u16 = 0o100600;

/// Default POSIX permission mode when none is specified (`0o0644`).
pub const KAUTH_DEFAULT_FILE_MODE: u16 = 0o0644;

/// Default Darwin `staff` GID (`20`) used for non-root UID mapping.
pub const KAUTH_DEFAULT_NONROOT_GID: u32 = 20;

/// Sentinel `uid_t` / `gid_t` value (`(uid_t)-1`) leaving ownership unchanged.
pub const KAUTH_ID_UNCHANGED: u32 = u32::MAX;

/// Sentinel `mode` value (`-1`) leaving POSIX mode unchanged in `chmod_extended`/`fchmod_extended`.
pub const KAUTH_MODE_UNCHANGED: i32 = -1;

/// Wire byte length of 64-bit `size_t` (`xsecurity_size` in/out pointer on `x86_64`, `8` bytes).
pub const KAUTH_SIZE_T_WIRE_LEN: usize = 8;

/// Converts a 32-bit POSIX `uid_t` or `gid_t` into Apple's canonical 16-byte Darwin `guid_t`
/// (`FFFFEEEE-DDDD-CCCC-BBBB-AAAA<be32_id>`).
#[inline]
pub const fn uid_to_darwin_guid(uid: u32) -> [u8; KAUTH_GUID_SIZE] {
    let be = uid.to_be_bytes();
    [
        DARWIN_KAUTH_GUID_PREFIX[0],
        DARWIN_KAUTH_GUID_PREFIX[1],
        DARWIN_KAUTH_GUID_PREFIX[2],
        DARWIN_KAUTH_GUID_PREFIX[3],
        DARWIN_KAUTH_GUID_PREFIX[4],
        DARWIN_KAUTH_GUID_PREFIX[5],
        DARWIN_KAUTH_GUID_PREFIX[6],
        DARWIN_KAUTH_GUID_PREFIX[7],
        DARWIN_KAUTH_GUID_PREFIX[8],
        DARWIN_KAUTH_GUID_PREFIX[9],
        DARWIN_KAUTH_GUID_PREFIX[10],
        DARWIN_KAUTH_GUID_PREFIX[11],
        be[0],
        be[1],
        be[2],
        be[3],
    ]
}

/// Extracts the 32-bit `uid_t` / `gid_t` from a canonical `FFFFEEEE-DDDD-CCCC-BBBB-AAAA<be32_id>` GUID.
#[inline]
pub fn darwin_guid_to_uid(guid: &[u8; KAUTH_GUID_SIZE]) -> Option<u32> {
    if guid[0..12] != DARWIN_KAUTH_GUID_PREFIX {
        return None;
    }
    Some(u32::from_be_bytes([guid[12], guid[13], guid[14], guid[15]]))
}

/// 16-byte Darwin `struct accessx_descriptor` (`xnu/bsd/sys/unistd.h`) entry in `#284 access_extended`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccessxDescriptor {
    pub ad_name_offset: u32,
    pub ad_flags: i32,
    pub ad_pad: [i32; 2],
}

const _: () = assert!(core::mem::size_of::<AccessxDescriptor>() == ACCESSX_DESCRIPTOR_SIZE);

impl AccessxDescriptor {
    #[inline]
    pub const fn new(ad_name_offset: u32, ad_flags: i32) -> Self {
        Self {
            ad_name_offset,
            ad_flags,
            ad_pad: [0, 0],
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; ACCESSX_DESCRIPTOR_SIZE] {
        let mut out = [0u8; ACCESSX_DESCRIPTOR_SIZE];
        out[0..4].copy_from_slice(&self.ad_name_offset.to_le_bytes());
        out[4..8].copy_from_slice(&self.ad_flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.ad_pad[0].to_le_bytes());
        out[12..16].copy_from_slice(&self.ad_pad[1].to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < ACCESSX_DESCRIPTOR_SIZE {
            return None;
        }
        Some(Self {
            ad_name_offset: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            ad_flags: i32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            ad_pad: [
                i32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
                i32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ],
        })
    }
}
