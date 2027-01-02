#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity module covering:
//! - `bsd/sys/eventhandler.h` (priority-ordered lists & deferred dead-entry pruning)
//! - `bsd/sys/fileport.h` (`FILEPORT_NULL`, FD-type eligibility & guarded-FD rejection)
//! - `bsd/sys/{fsgetpath_private,attr_private,imageboot,imgsrc}.h`
//! - `bsd/sys/{kdebug_signpost,kdebug}.h` (`KDBG_EVENTID`, paired signpost intervals)
//!
//! Verified header notes in `xnu-12377.121.6`:
//! - `imageboot.h` defines `IMAGEBOOT_NONE=0`, `IMAGEBOOT_DMG=1`, `IMAGEBOOT_LOCKER=2`
//!   (no `IMAGEBOOT_HTTP`).
//! - `imgsrc.h` defines `MNT_IMGSRC_BY_INDEX = 0x2000_0000` (no `IMGSRC_INIT_EXTHEIGHT_MAX`).
//! - `attr_private.h` defines `FSOPT_NOFIRMLINKPATH = 0x0000_0080` and `FSOPT_ISREALFSID`.

use alloc::string::String;
use alloc::vec::Vec;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EBADF: i32 = 9;
pub const EINVAL: i32 = 22;
pub const ENOTSUP: i32 = 45;

// --- bsd/sys/eventhandler.h ---
pub const EVENTHANDLER_PRI_FIRST: i32 = 0;
pub const EVENTHANDLER_PRI_ANY: i32 = 10_000;
pub const EVENTHANDLER_PRI_LAST: i32 = 20_000;
pub const EHE_DEAD_PRIORITY: i32 = -1;
pub const EVENTHANDLER_MAX_NAME: usize = 32;
pub const EHL_INITTED: u32 = 1 << 0;

/// Unique handle returned by [`EventHandlerList::register`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventHandlerTag(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
struct EventHandlerEntry {
    tag: EventHandlerTag,
    priority: i32,
    callback_id: u32,
}

/// Priority-ordered eventhandler list supporting deferred pruning of entries
/// marked `EHE_DEAD_PRIORITY` during active/reentrant invocation.
#[derive(Debug, Clone)]
pub struct EventHandlerList {
    pub name: String,
    pub flags: u32,
    runcount: u32,
    next_tag: u64,
    entries: Vec<EventHandlerEntry>,
}

impl EventHandlerList {
    pub fn new(name: &str) -> Self {
        Self {
            name: String::from(name),
            flags: EHL_INITTED,
            runcount: 0,
            next_tag: 1,
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn live_len(&self) -> usize {
        self.entries.iter().filter(|e| e.priority != EHE_DEAD_PRIORITY).count()
    }

    /// Inserts a subscriber sorted by ascending priority (ties preserve FIFO order).
    pub fn register(&mut self, priority: i32, callback_id: u32) -> Result<EventHandlerTag, i32> {
        if priority < 0 {
            return Err(EINVAL);
        }
        let tag = EventHandlerTag(self.next_tag);
        self.next_tag += 1;
        let entry = EventHandlerEntry { tag, priority, callback_id };
        let pos = self
            .entries
            .iter()
            .position(|e| e.priority != EHE_DEAD_PRIORITY && e.priority > priority)
            .unwrap_or(self.entries.len());
        self.entries.insert(pos, entry);
        Ok(tag)
    }

    /// Marks an entry dead (`EHE_DEAD_PRIORITY = -1`). Prunes immediately when
    /// idle (`runcount == 0`), otherwise defers until the outermost invoke exits.
    pub fn deregister(&mut self, tag: EventHandlerTag) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|e| e.tag == tag) else {
            return false;
        };
        entry.priority = EHE_DEAD_PRIORITY;
        if self.runcount == 0 {
            self.prune();
        }
        true
    }

    /// Removes all entries marked `EHE_DEAD_PRIORITY`.
    pub fn prune(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.priority != EHE_DEAD_PRIORITY);
        before - self.entries.len()
    }

    /// Invokes live subscribers in priority order. The visitor receives
    /// `(tag, callback_id)` and may safely deregister entries reentrantly via
    /// the returned dead-tag list.
    pub fn invoke<F>(&mut self, mut visit: F) -> Vec<u32>
    where
        F: FnMut(EventHandlerTag, u32) -> Option<EventHandlerTag>,
    {
        self.runcount += 1;
        let mut executed = Vec::new();
        let mut idx = 0;
        while idx < self.entries.len() {
            let (tag, priority, cb_id) = {
                let e = &self.entries[idx];
                (e.tag, e.priority, e.callback_id)
            };
            if priority != EHE_DEAD_PRIORITY {
                executed.push(cb_id);
                if let Some(dead_tag) = visit(tag, cb_id) {
                    self.deregister(dead_tag);
                }
            }
            idx += 1;
        }
        self.runcount -= 1;
        if self.runcount == 0 {
            self.prune();
        }
        executed
    }
}

// --- bsd/sys/fileport.h ---
pub const FILEPORT_NULL: u32 = 0;

/// Descriptor kind checked by `fileport_makeport` eligibility policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileportFdKind {
    RegularFile,
    Socket,
    Pipe,
    SharedMemory,
    Directory,
    Kqueue,
    Device,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileportDescriptor {
    pub fd: i32,
    pub kind: FileportFdKind,
    pub guarded_dup_denied: bool,
    pub fileglob_id: u64,
}

/// Checks whether `desc` is eligible to be wrapped into a Mach fileport.
pub const fn fileport_is_eligible(desc: &FileportDescriptor) -> Result<(), i32> {
    if desc.fd < 0 {
        return Err(EBADF);
    }
    if desc.guarded_dup_denied {
        return Err(EPERM);
    }
    match desc.kind {
        FileportFdKind::RegularFile
        | FileportFdKind::Socket
        | FileportFdKind::Pipe
        | FileportFdKind::SharedMemory => Ok(()),
        FileportFdKind::Directory | FileportFdKind::Kqueue | FileportFdKind::Device => Err(ENOTSUP),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileportSlot {
    port: u32,
    fileglob_id: u64,
    kind: FileportFdKind,
}

/// In-memory Mach fileport bridge modeling `fileport_makeport` / `fileport_makefd`.
#[derive(Debug, Default, Clone)]
pub struct FileportTable {
    next_port: u32,
    slots: Vec<FileportSlot>,
}

impl FileportTable {
    pub const fn new() -> Self {
        Self { next_port: 1, slots: Vec::new() }
    }

    pub fn makeport(&mut self, desc: &FileportDescriptor) -> Result<u32, i32> {
        fileport_is_eligible(desc)?;
        let port = self.next_port;
        self.next_port = self.next_port.checked_add(1).ok_or(EINVAL)?;
        self.slots.push(FileportSlot { port, fileglob_id: desc.fileglob_id, kind: desc.kind });
        Ok(port)
    }

    pub fn makefd(&self, port: u32, next_fd: i32) -> Result<FileportDescriptor, i32> {
        if port == FILEPORT_NULL {
            return Err(EINVAL);
        }
        let slot = self.slots.iter().find(|s| s.port == port).ok_or(ENOENT)?;
        Ok(FileportDescriptor {
            fd: next_fd,
            kind: slot.kind,
            guarded_dup_denied: false,
            fileglob_id: slot.fileglob_id,
        })
    }

    pub fn release(&mut self, port: u32) -> bool {
        if let Some(pos) = self.slots.iter().position(|s| s.port == port) {
            self.slots.remove(pos);
            true
        } else {
            false
        }
    }
}

// --- bsd/sys/{fsgetpath_private,attr_private,imageboot,imgsrc}.h ---
pub const FSOPT_NOFIRMLINKPATH: u32 = 0x0000_0080;
pub const FSOPT_RETURN_REALDEV: u32 = 0x0000_0200;
pub const FSOPT_ISREALFSID: u32 = FSOPT_RETURN_REALDEV;

pub const IMAGEBOOT_NONE: u32 = 0;
pub const IMAGEBOOT_DMG: u32 = 1;
pub const IMAGEBOOT_LOCKER: u32 = 2;
pub const IMAGEBOOT_CONTAINER_ARG: &str = "container-dmg";
pub const IMAGEBOOT_ROOT_ARG: &str = "root-dmg";
pub const IMAGEBOOT_AUTHROOT_ARG: &str = "auth-root-dmg";
pub const IMAGEBOOT_MAX_FILESIZE: u64 = 2_684_354_560;
pub const IMAGEBOOT_MAX_KALLOCSIZE: u64 = 2_147_483_648;
pub const MNT_IMGSRC_BY_INDEX: u32 = 0x2000_0000;
pub const MAX_IMAGEBOOT_NESTING: u32 = 2;

/// Mirrors `struct imgsrc_info` in `bsd/sys/imgsrc.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImgSrcInfo {
    pub ii_height: u32,
    pub ii_flags: u32,
    pub ii_dev: i32,
}

/// Validates and tracks nested root `.dmg` imageboot pivots (max nesting depth = 2).
#[derive(Debug, Default, Clone)]
pub struct ImagebootState {
    stack: Vec<ImgSrcInfo>,
}

impl ImagebootState {
    pub const fn new() -> Self {
        Self { stack: Vec::new() }
    }

    pub fn depth(&self) -> u32 {
        self.stack.len() as u32
    }

    pub fn pivot_image(
        &mut self,
        image_type: u32,
        filesize: u64,
        dev: i32,
        height: u32,
    ) -> Result<ImgSrcInfo, i32> {
        if image_type != IMAGEBOOT_DMG && image_type != IMAGEBOOT_LOCKER {
            return Err(EINVAL);
        }
        if filesize == 0 || filesize > IMAGEBOOT_MAX_FILESIZE {
            return Err(EINVAL);
        }
        if self.depth() >= MAX_IMAGEBOOT_NESTING || height != self.depth() {
            return Err(EPERM);
        }
        let info = ImgSrcInfo { ii_height: height, ii_flags: 0, ii_dev: dev };
        self.stack.push(info);
        Ok(info)
    }

    pub fn current(&self) -> Option<&ImgSrcInfo> {
        self.stack.last()
    }
}

// --- bsd/sys/{kdebug_signpost,kdebug}.h ---
pub const DBG_APPS: u32 = 33; // 0x21
pub const APPSDBG_CLASS: u32 = DBG_APPS;
pub const DBG_APPS_SIGNPOST: u32 = 0x0a;
pub const DBG_FUNC_NONE: u32 = 0;
pub const DBG_FUNC_START: u32 = 1;
pub const DBG_FUNC_END: u32 = 2;
pub const KDBG_EVENTID_MASK: u32 = 0xffff_fffc;
pub const KDBG_CODE_MAX: u32 = 0x3fff;

/// Encodes a 32-bit Darwin `KDBG_EVENTID(class, subclass, code) | func`.
pub const fn kdbg_eventid(class: u32, subclass: u32, code: u32, func: u32) -> u32 {
    ((class & 0xff) << 24) | ((subclass & 0xff) << 16) | ((code & KDBG_CODE_MAX) << 2) | (func & 0x3)
}

pub const fn appsdbg_signpost_eventid(code: u32, func: u32) -> u32 {
    kdbg_eventid(APPSDBG_CLASS, DBG_APPS_SIGNPOST, code, func)
}

pub const fn kdbg_decode_eventid(eventid: u32) -> (u32, u32, u32, u32) {
    (
        (eventid >> 24) & 0xff,
        (eventid >> 16) & 0xff,
        (eventid >> 2) & KDBG_CODE_MAX,
        eventid & 0x3,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SignpostBegin {
    code: u32,
    id: u64,
    start_ns: u64,
}

/// Tracks paired `DBG_FUNC_START` / `DBG_FUNC_END` kdebug signpost intervals.
#[derive(Debug, Default, Clone)]
pub struct SignpostIntervalTracker {
    active: Vec<SignpostBegin>,
}

impl SignpostIntervalTracker {
    pub const fn new() -> Self {
        Self { active: Vec::new() }
    }

    pub fn begin(&mut self, code: u32, id: u64, start_ns: u64) {
        self.active.push(SignpostBegin { code, id, start_ns });
    }

    /// Ends a matching interval and returns elapsed nanoseconds.
    pub fn end(&mut self, code: u32, id: u64, end_ns: u64) -> Result<u64, i32> {
        let pos = self
            .active
            .iter()
            .position(|e| e.code == code && e.id == id)
            .ok_or(ENOENT)?;
        let start = self.active.remove(pos).start_ns;
        Ok(end_ns.saturating_sub(start))
    }

    pub fn active_count(&self) -> usize {
        self.active.len()
    }
}
