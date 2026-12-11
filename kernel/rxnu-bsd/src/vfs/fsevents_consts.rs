//! Stage M52 (`v9.2.0`) — Darwin `EVFILT_VNODE` (`xnu/bsd/sys/event.h`) & `/dev/fsevents`
//! (`xnu/bsd/sys/fsevents.h`) Protocol, `ioctl`, TLV Argument, and `flock(2)` Constants.

/// `EVFILT_VNODE` (`-4`) `fflags` (`xnu/bsd/sys/event.h`)
pub const NOTE_DELETE: u32 = 0x0000_0001;
pub const NOTE_WRITE: u32 = 0x0000_0002;
pub const NOTE_EXTEND: u32 = 0x0000_0004;
pub const NOTE_ATTRIB: u32 = 0x0000_0008;
pub const NOTE_LINK: u32 = 0x0000_0010;
pub const NOTE_RENAME: u32 = 0x0000_0020;
pub const NOTE_REVOKE: u32 = 0x0000_0040;
pub const NOTE_NONE: u32 = 0x0000_0080;
pub const NOTE_FUNLOCK: u32 = 0x0000_0100;
pub const NOTE_LEASE_DOWNGRADE: u32 = 0x0000_0200;
pub const NOTE_LEASE_RELEASE: u32 = 0x0000_0400;

pub const NOTE_VNODE_ALL_MASK: u32 = NOTE_DELETE
    | NOTE_WRITE
    | NOTE_EXTEND
    | NOTE_ATTRIB
    | NOTE_LINK
    | NOTE_RENAME
    | NOTE_REVOKE
    | NOTE_NONE
    | NOTE_FUNLOCK
    | NOTE_LEASE_DOWNGRADE
    | NOTE_LEASE_RELEASE;

/// Advisory file lock flags (`flock(2)` / `xnu/bsd/sys/fcntl.h`)
pub const LOCK_SH_DARWIN: i32 = 0x01;
pub const LOCK_EX_DARWIN: i32 = 0x02;
pub const LOCK_NB_DARWIN: i32 = 0x04;
pub const LOCK_UN_DARWIN: i32 = 0x08;

/// `/dev/fsevents` subscription disposition per event index (`xnu/bsd/sys/fsevents.h`)
pub const FSE_IGNORE: i8 = 0;
pub const FSE_REPORT: i8 = 1;

/// `/dev/fsevents` event type identifiers (`xnu/bsd/sys/fsevents.h`)
pub const FSE_INVALID: i32 = -1;
pub const FSE_CREATE_FILE: i32 = 0;
pub const FSE_DELETE: i32 = 1;
pub const FSE_STAT_CHANGED: i32 = 2;
pub const FSE_RENAME: i32 = 3;
pub const FSE_CONTENT_MODIFIED: i32 = 4;
pub const FSE_EXCHANGE: i32 = 5;
pub const FSE_FINDER_INFO_CHANGED: i32 = 6;
pub const FSE_CREATE_DIR: i32 = 7;
pub const FSE_CHOWN: i32 = 8;
pub const FSE_XATTR_MODIFIED: i32 = 9;
pub const FSE_XATTR_REMOVED: i32 = 10;
pub const FSE_DOCID_CREATED: i32 = 11;
pub const FSE_DOCID_CHANGED: i32 = 12;
pub const FSE_UNMOUNT_PENDING: i32 = 13;
pub const FSE_CLONE: i32 = 14;
pub const FSE_ACTIVITY: i32 = 15;
pub const FSE_MAX_EVENTS: usize = 16;
pub const FSE_ALL_EVENTS: i32 = 998;
pub const FSE_EVENTS_DROPPED: i32 = 999;

/// Event header bitmasks (`type` upper nibble flags)
pub const FSE_TYPE_MASK: i32 = 0x0FFF;
pub const FSE_FLAGS_SHIFT: u32 = 12;
pub const FSE_COMBINED_EVENTS: i32 = 0x0001;
pub const FSE_CONTAINS_DROPPED_EVENTS: i32 = 0x0002;

/// `kfs_event_arg` TLV type tags (`xnu/bsd/sys/fsevents.h`)
pub const FSE_ARG_VNODE: u16 = 0x0001;
pub const FSE_ARG_STRING: u16 = 0x0002;
pub const FSE_ARG_PATH: u16 = 0x0003;
pub const FSE_ARG_INT32: u16 = 0x0004;
pub const FSE_ARG_INT64: u16 = 0x0005;
pub const FSE_ARG_RAW: u16 = 0x0006;
pub const FSE_ARG_INO: u16 = 0x0007;
pub const FSE_ARG_UID: u16 = 0x0008;
pub const FSE_ARG_DEV: u16 = 0x0009;
pub const FSE_ARG_MODE: u16 = 0x000A;
pub const FSE_ARG_GID: u16 = 0x000B;
pub const FSE_ARG_FINFO: u16 = 0x000C;
pub const FSE_ARG_AUDIT_TOKEN: u16 = 0x000D;
pub const FSE_ARG_DONE: u16 = 0xB33F;

/// Mode flag annotations (`FSE_ARG_MODE`)
pub const FSE_MODE_HLINK: u32 = 1 << 31;
pub const FSE_MODE_LAST_HLINK: u32 = 1 << 30;
pub const FSE_REMOTE_DIR_EVENT: u32 = 1 << 29;
pub const FSE_TRUNCATED_PATH: u32 = 1 << 28;
pub const FSE_MODE_CLONE: u32 = 1 << 27;

/// `/dev/fsevents` control & cloned-stream `ioctl` commands (`_IOW('s', ...)`, `_IO('s', ...)`, `_IOR('s', ...)`)
/// `sizeof(fsevent_clone_args)` on LP64 = 24 (`0x18`) -> `_IOW('s', 1, 24) = 0x8018_7301`.
pub const FSEVENTS_CLONE: u64 = 0x8018_7301;
/// `sizeof(fsevent_dev_filter_args)` packed(4) = 12 (`0x0C`), natural LP64 = 16 (`0x10`).
pub const FSEVENTS_DEVICE_FILTER_PACKED: u64 = 0x800C_7364;
pub const FSEVENTS_DEVICE_FILTER_LP64: u64 = 0x8010_7364;
pub const FSEVENTS_WANT_COMPACT_EVENTS: u64 = 0x2000_7365;
pub const FSEVENTS_WANT_EXTENDED_INFO: u64 = 0x2000_7366;
pub const FSEVENTS_GET_CURRENT_ID: u64 = 0x4008_7367;
pub const FSEVENTS_UNMOUNT_PENDING_ACK: u64 = 0x8004_7368;

/// Queue bounds matching XNU `MAX_KFS_EVENTS`
pub const MIN_FSEVENT_QUEUE_DEPTH: usize = 16;
pub const DEFAULT_FSEVENT_QUEUE_DEPTH: usize = 256;
pub const MAX_FSEVENT_QUEUE_DEPTH: usize = 4096;
pub const FSEVENT_CLONE_ARGS_WIRE_SIZE: usize = 24;
