#![forbid(unsafe_code)]

//! Wave 33 Track 3 (Phase 211): Darwin 25 (`xnu-12377.121.6`)
//! `libkern/libkern/{OSReturn,OSMalloc,OSDebug,OSKextLib,OSKextLibPrivate,
//! kext_request_keys,kext_panic_report}.h` parity in `rio-kit`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

// ============================================================================
// OSReturn.h & OSKextLib.h: System/Subsystem/Code Encoding & Exact Error Values
// ============================================================================

#[inline]
pub const fn err_system(x: u32) -> i32 {
    ((x & 0x3f) << 26) as i32
}

#[inline]
pub const fn err_sub(x: u32) -> i32 {
    ((x & 0xfff) << 14) as i32
}

#[inline]
pub const fn os_return_system(err: i32) -> u32 {
    ((err as u32) >> 26) & 0x3f
}

#[inline]
pub const fn os_return_sub(err: i32) -> u32 {
    ((err as u32) >> 14) & 0xfff
}

#[inline]
pub const fn os_return_code(err: i32) -> u32 {
    (err as u32) & 0x3fff
}

/// `sys_libkern = err_system(0x37)` (`OSReturn.h:89`).
pub const SYS_LIBKERN: i32 = err_system(0x37);
/// `sub_libkern_common = err_sub(0)` (`OSReturn.h:92`).
pub const SUB_LIBKERN_COMMON: i32 = err_sub(0);
/// `sub_libkern_metaclass = err_sub(1)` (`OSReturn.h:93`).
pub const SUB_LIBKERN_METACLASS: i32 = err_sub(1);
/// `sub_libkern_kext = err_sub(2)` (`OSKextLib.h:75`).
pub const SUB_LIBKERN_KEXT: i32 = err_sub(2);
/// `sub_libkern_reserved = err_sub(-1)` (`OSReturn.h:94`).
pub const SUB_LIBKERN_RESERVED: i32 = err_sub(0xfff);

#[inline]
pub const fn libkern_common_err(code: u32) -> i32 {
    SYS_LIBKERN | SUB_LIBKERN_COMMON | ((code & 0x3fff) as i32)
}

#[inline]
pub const fn libkern_metaclass_err(code: u32) -> i32 {
    SYS_LIBKERN | SUB_LIBKERN_METACLASS | ((code & 0x3fff) as i32)
}

#[inline]
pub const fn libkern_kext_err(code: u32) -> i32 {
    SYS_LIBKERN | SUB_LIBKERN_KEXT | ((code & 0x3fff) as i32)
}

// Common & OSMetaClass OSReturn values (`OSReturn.h:110-200`).
pub const K_OS_RETURN_SUCCESS: i32 = 0;
pub const K_OS_RETURN_ERROR: i32 = libkern_common_err(1);
pub const K_OS_META_CLASS_INTERNAL: i32 = libkern_metaclass_err(1);
pub const K_OS_META_CLASS_HAS_INSTANCES: i32 = libkern_metaclass_err(2);
pub const K_OS_META_CLASS_NO_INIT: i32 = libkern_metaclass_err(3);
pub const K_OS_META_CLASS_NO_TEMP_DATA: i32 = libkern_metaclass_err(4);
pub const K_OS_META_CLASS_NO_DICTS: i32 = libkern_metaclass_err(5);
pub const K_OS_META_CLASS_NO_KMOD_SET: i32 = libkern_metaclass_err(6);
pub const K_OS_META_CLASS_NO_INS_KMOD_SET: i32 = libkern_metaclass_err(7);
pub const K_OS_META_CLASS_NO_SUPER: i32 = libkern_metaclass_err(8);
pub const K_OS_META_CLASS_INST_NO_SUPER: i32 = libkern_metaclass_err(9);
pub const K_OS_META_CLASS_DUPLICATE_CLASS: i32 = libkern_metaclass_err(10);
pub const K_OS_META_CLASS_NO_KEXT: i32 = libkern_metaclass_err(11);

// OSKextLib.h:85-274 return codes.
pub const K_OS_KEXT_RETURN_INTERNAL_ERROR: i32 = libkern_kext_err(0x01);
pub const K_OS_KEXT_RETURN_NO_MEMORY: i32 = libkern_kext_err(0x02);
pub const K_OS_KEXT_RETURN_NO_RESOURCES: i32 = libkern_kext_err(0x03);
pub const K_OS_KEXT_RETURN_NOT_PRIVILEGED: i32 = libkern_kext_err(0x04);
pub const K_OS_KEXT_RETURN_INVALID_ARGUMENT: i32 = libkern_kext_err(0x05);
pub const K_OS_KEXT_RETURN_NOT_FOUND: i32 = libkern_kext_err(0x06);
pub const K_OS_KEXT_RETURN_BAD_DATA: i32 = libkern_kext_err(0x07);
pub const K_OS_KEXT_RETURN_SERIALIZATION: i32 = libkern_kext_err(0x08);
pub const K_OS_KEXT_RETURN_UNSUPPORTED: i32 = libkern_kext_err(0x09);
pub const K_OS_KEXT_RETURN_DISABLED: i32 = libkern_kext_err(0x0a);
pub const K_OS_KEXT_RETURN_NOT_A_KEXT: i32 = libkern_kext_err(0x0b);
pub const K_OS_KEXT_RETURN_VALIDATION: i32 = libkern_kext_err(0x0c);
pub const K_OS_KEXT_RETURN_AUTHENTICATION: i32 = libkern_kext_err(0x0d);
pub const K_OS_KEXT_RETURN_DEPENDENCIES: i32 = libkern_kext_err(0x0e);
pub const K_OS_KEXT_RETURN_ARCH_NOT_FOUND: i32 = libkern_kext_err(0x0f);
pub const K_OS_KEXT_RETURN_CACHE: i32 = libkern_kext_err(0x10);
pub const K_OS_KEXT_RETURN_DEFERRED: i32 = libkern_kext_err(0x11);
pub const K_OS_KEXT_RETURN_BOOT_LEVEL: i32 = libkern_kext_err(0x12);
pub const K_OS_KEXT_RETURN_NOT_LOADABLE: i32 = libkern_kext_err(0x13);
pub const K_OS_KEXT_RETURN_LOADED_VERSION_DIFFERS: i32 = libkern_kext_err(0x14);
pub const K_OS_KEXT_RETURN_DEPENDENCY_LOAD_ERROR: i32 = libkern_kext_err(0x15);
pub const K_OS_KEXT_RETURN_LINK_ERROR: i32 = libkern_kext_err(0x16);
pub const K_OS_KEXT_RETURN_START_STOP_ERROR: i32 = libkern_kext_err(0x17);
pub const K_OS_KEXT_RETURN_IN_USE: i32 = libkern_kext_err(0x18);
pub const K_OS_KEXT_RETURN_TIMEOUT: i32 = libkern_kext_err(0x19);
pub const K_OS_KEXT_RETURN_STOPPING: i32 = libkern_kext_err(0x1a);
pub const K_OS_KEXT_RETURN_SYSTEM_POLICY: i32 = libkern_kext_err(0x1b);
pub const K_OS_KEXT_RETURN_KC_LOAD_FAILURE: i32 = libkern_kext_err(0x1c);
pub const K_OS_KEXT_RETURN_KC_LOAD_FAILURE_SYSTEM_KC: i32 = libkern_kext_err(0x1d);
pub const K_OS_KEXT_RETURN_KC_LOAD_FAILURE_AUX_KC: i32 = libkern_kext_err(0x1e);
pub const K_OS_KEXT_RETURN_KC_LOAD_FAILURE_BOTH: i32 = libkern_kext_err(0x1f);

/// Returns the canonical Darwin symbol name for an `OSReturn` / `OSKextReturn` code.
pub const fn os_kext_return_name(code: i32) -> Option<&'static str> {
    match code {
        K_OS_RETURN_SUCCESS => Some("kOSReturnSuccess"),
        K_OS_RETURN_ERROR => Some("kOSReturnError"),
        K_OS_META_CLASS_INTERNAL => Some("kOSMetaClassInternal"),
        K_OS_META_CLASS_HAS_INSTANCES => Some("kOSMetaClassHasInstances"),
        K_OS_META_CLASS_NO_INIT => Some("kOSMetaClassNoInit"),
        K_OS_META_CLASS_NO_TEMP_DATA => Some("kOSMetaClassNoTempData"),
        K_OS_META_CLASS_NO_DICTS => Some("kOSMetaClassNoDicts"),
        K_OS_META_CLASS_NO_KMOD_SET => Some("kOSMetaClassNoKModSet"),
        K_OS_META_CLASS_NO_INS_KMOD_SET => Some("kOSMetaClassNoInsKModSet"),
        K_OS_META_CLASS_NO_SUPER => Some("kOSMetaClassNoSuper"),
        K_OS_META_CLASS_INST_NO_SUPER => Some("kOSMetaClassInstNoSuper"),
        K_OS_META_CLASS_DUPLICATE_CLASS => Some("kOSMetaClassDuplicateClass"),
        K_OS_META_CLASS_NO_KEXT => Some("kOSMetaClassNoKext"),
        K_OS_KEXT_RETURN_INTERNAL_ERROR => Some("kOSKextReturnInternalError"),
        K_OS_KEXT_RETURN_NO_MEMORY => Some("kOSKextReturnNoMemory"),
        K_OS_KEXT_RETURN_NO_RESOURCES => Some("kOSKextReturnNoResources"),
        K_OS_KEXT_RETURN_NOT_PRIVILEGED => Some("kOSKextReturnNotPrivileged"),
        K_OS_KEXT_RETURN_INVALID_ARGUMENT => Some("kOSKextReturnInvalidArgument"),
        K_OS_KEXT_RETURN_NOT_FOUND => Some("kOSKextReturnNotFound"),
        K_OS_KEXT_RETURN_BAD_DATA => Some("kOSKextReturnBadData"),
        K_OS_KEXT_RETURN_SERIALIZATION => Some("kOSKextReturnSerialization"),
        K_OS_KEXT_RETURN_UNSUPPORTED => Some("kOSKextReturnUnsupported"),
        K_OS_KEXT_RETURN_DISABLED => Some("kOSKextReturnDisabled"),
        K_OS_KEXT_RETURN_NOT_A_KEXT => Some("kOSKextReturnNotAKext"),
        K_OS_KEXT_RETURN_VALIDATION => Some("kOSKextReturnValidation"),
        K_OS_KEXT_RETURN_AUTHENTICATION => Some("kOSKextReturnAuthentication"),
        K_OS_KEXT_RETURN_DEPENDENCIES => Some("kOSKextReturnDependencies"),
        K_OS_KEXT_RETURN_ARCH_NOT_FOUND => Some("kOSKextReturnArchNotFound"),
        K_OS_KEXT_RETURN_CACHE => Some("kOSKextReturnCache"),
        K_OS_KEXT_RETURN_DEFERRED => Some("kOSKextReturnDeferred"),
        K_OS_KEXT_RETURN_BOOT_LEVEL => Some("kOSKextReturnBootLevel"),
        K_OS_KEXT_RETURN_NOT_LOADABLE => Some("kOSKextReturnNotLoadable"),
        K_OS_KEXT_RETURN_LOADED_VERSION_DIFFERS => Some("kOSKextReturnLoadedVersionDiffers"),
        K_OS_KEXT_RETURN_DEPENDENCY_LOAD_ERROR => Some("kOSKextReturnDependencyLoadError"),
        K_OS_KEXT_RETURN_LINK_ERROR => Some("kOSKextReturnLinkError"),
        K_OS_KEXT_RETURN_START_STOP_ERROR => Some("kOSKextReturnStartStopError"),
        K_OS_KEXT_RETURN_IN_USE => Some("kOSKextReturnInUse"),
        K_OS_KEXT_RETURN_TIMEOUT => Some("kOSKextReturnTimeout"),
        K_OS_KEXT_RETURN_STOPPING => Some("kOSKextReturnStopping"),
        K_OS_KEXT_RETURN_SYSTEM_POLICY => Some("kOSKextReturnSystemPolicy"),
        K_OS_KEXT_RETURN_KC_LOAD_FAILURE => Some("kOSKextReturnKCLoadFailure"),
        K_OS_KEXT_RETURN_KC_LOAD_FAILURE_SYSTEM_KC => Some("kOSKextReturnKCLoadFailureSystemKC"),
        K_OS_KEXT_RETURN_KC_LOAD_FAILURE_AUX_KC => Some("kOSKextReturnKCLoadFailureAuxKC"),
        K_OS_KEXT_RETURN_KC_LOAD_FAILURE_BOTH => Some("kOSKextReturnKCLoadFailureSystemAndAuxKC"),
        _ => None,
    }
}

// ============================================================================
// OSMalloc.h: Tag & Allocation Accounting Registry
// ============================================================================

pub const OSMT_DEFAULT: u32 = 0x00;
pub const OSMT_PAGEABLE: u32 = 0x01;
pub const OSMT_MAX_NAME: usize = 64;
pub const OSMT_VALID_MASK: u32 = 0xFFFF_0000;
pub const OSMT_VALID: u32 = 0xDEAB_0000;
pub const OSMT_RELEASED: u32 = 0x0000_0001;

/// Accounting error returned by [`OsMallocTagTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsMallocError {
    InvalidTagName,
    UnknownTag,
    TagReleased,
    TagInUse,
    DoubleFree,
    SizeOverflow,
}

/// Per-tag allocation statistics modeled on `struct _OSMallocTag_`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsMallocTagRecord {
    pub id: u64,
    pub name: String,
    pub flags: u32,
    pub state: u32,
    pub alloc_count: u64,
    pub free_count: u64,
    pub alloc_bytes: u64,
    pub free_bytes: u64,
}

impl OsMallocTagRecord {
    #[inline]
    pub fn active_bytes(&self) -> u64 {
        self.alloc_bytes.saturating_sub(self.free_bytes)
    }

    #[inline]
    pub fn active_allocs(&self) -> u64 {
        self.alloc_count.saturating_sub(self.free_count)
    }
}

/// Pure-Rust `OSMalloc` tag accounting table with leak and double-free detection.
#[derive(Default)]
pub struct OsMallocTagTable {
    next_id: u64,
    tags: BTreeMap<u64, OsMallocTagRecord>,
}

impl OsMallocTagTable {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            tags: BTreeMap::new(),
        }
    }

    pub fn tag_alloc(&mut self, name: &str, flags: u32) -> Result<u64, OsMallocError> {
        if name.is_empty() || name.len() >= OSMT_MAX_NAME {
            return Err(OsMallocError::InvalidTagName);
        }
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(OsMallocError::SizeOverflow)?;
        self.tags.insert(
            id,
            OsMallocTagRecord {
                id,
                name: String::from(name),
                flags,
                state: OSMT_VALID,
                alloc_count: 0,
                free_count: 0,
                alloc_bytes: 0,
                free_bytes: 0,
            },
        );
        Ok(id)
    }

    pub fn record_alloc(&mut self, tag_id: u64, size: u32) -> Result<(), OsMallocError> {
        let rec = self.tags.get_mut(&tag_id).ok_or(OsMallocError::UnknownTag)?;
        if (rec.state & OSMT_RELEASED) != 0 {
            return Err(OsMallocError::TagReleased);
        }
        rec.alloc_bytes = rec
            .alloc_bytes
            .checked_add(size as u64)
            .ok_or(OsMallocError::SizeOverflow)?;
        rec.alloc_count = rec
            .alloc_count
            .checked_add(1)
            .ok_or(OsMallocError::SizeOverflow)?;
        Ok(())
    }

    pub fn record_free(&mut self, tag_id: u64, size: u32) -> Result<(), OsMallocError> {
        let rec = self.tags.get_mut(&tag_id).ok_or(OsMallocError::UnknownTag)?;
        if rec.free_count >= rec.alloc_count || rec.active_bytes() < size as u64 {
            return Err(OsMallocError::DoubleFree);
        }
        rec.free_bytes = rec
            .free_bytes
            .checked_add(size as u64)
            .ok_or(OsMallocError::SizeOverflow)?;
        rec.free_count += 1;
        Ok(())
    }

    pub fn tag_free(&mut self, tag_id: u64) -> Result<(), OsMallocError> {
        let rec = self.tags.get_mut(&tag_id).ok_or(OsMallocError::UnknownTag)?;
        if (rec.state & OSMT_RELEASED) != 0 {
            return Err(OsMallocError::TagReleased);
        }
        if rec.active_allocs() != 0 || rec.active_bytes() != 0 {
            return Err(OsMallocError::TagInUse);
        }
        rec.state |= OSMT_RELEASED;
        Ok(())
    }

    pub fn get(&self, tag_id: u64) -> Option<&OsMallocTagRecord> {
        self.tags.get(&tag_id)
    }

    /// Returns all tags that currently hold leaked (unfreed) allocations.
    pub fn leaked_tags(&self) -> Vec<&OsMallocTagRecord> {
        self.tags
            .values()
            .filter(|r| r.active_allocs() > 0 || r.active_bytes() > 0)
            .collect()
    }
}

// ============================================================================
// kext_request_keys.h & OSKextLib.h: Request Predicates & Argument Keys
// ============================================================================

pub const KEXT_REQUEST_PREDICATE_KEY: &str = "Kext Request Predicate";
pub const KEXT_REQUEST_ARGUMENTS_KEY: &str = "Kext Request Arguments";

pub const KEXT_REQUEST_PREDICATE_GET_LOADED: &str = "Get Loaded Kext Info";
pub const KEXT_REQUEST_PREDICATE_GET_LOADED_BY_UUID: &str = "Get Loaded Kext Info By UUID";
pub const KEXT_REQUEST_PREDICATE_GET_UUID_BY_ADDRESS: &str = "Get Kext UUID by Address";
pub const KEXT_REQUEST_PREDICATE_GET_ALL_LOAD_REQUESTS: &str = "Get All Load Requests";
pub const KEXT_REQUEST_PREDICATE_GET_KEXTS_IN_COLLECTION: &str = "Get Kexts in Collection";
pub const KEXT_REQUEST_PREDICATE_GET_DEXTS: &str = "Get Dexts";
pub const KEXT_REQUEST_PREDICATE_GET_KERNEL_REQUESTS: &str = "Get Kernel Requests";
pub const KEXT_REQUEST_PREDICATE_LOAD: &str = "Load";
pub const KEXT_REQUEST_PREDICATE_LOAD_FROM_KC: &str = "LoadFromKC";
pub const KEXT_REQUEST_PREDICATE_LOAD_CODELESS: &str = "LoadCodelessKext";
pub const KEXT_REQUEST_PREDICATE_START: &str = "Start";
pub const KEXT_REQUEST_PREDICATE_STOP: &str = "Stop";
pub const KEXT_REQUEST_PREDICATE_UNLOAD: &str = "Unload";
pub const KEXT_REQUEST_PREDICATE_LOAD_FILESET_KC: &str = "loadfilesetkc";
pub const KEXT_REQUEST_PREDICATE_DAEMON_READY: &str = "DaemonReady";

pub const KEXT_REQUEST_KEY_LOAD_REQUESTS: &str = "Kext Load Requests";
pub const KEXT_REQUEST_KEY_BUNDLE_IDENTIFIER: &str = "CFBundleIdentifier";
pub const KEXT_REQUEST_KEY_INFO_KEYS: &str = "Kext Request Info Keys";
pub const KEXT_REQUEST_KEY_RESULT_CODE: &str = "Kext Request Result Code";
pub const KEXT_REQUEST_KEY_LOOKUP_ADDRESS: &str = "Kext Request Lookup Address";
pub const KEXT_REQUEST_KEY_VALUE: &str = "Value";
pub const KEXT_REQUEST_KEY_NAME: &str = "Name";
pub const KEXT_REQUEST_KEY_FILE_CONTENTS: &str = "File Contents";
pub const KEXT_REQUEST_KEY_DELAY_AUTOUNLOAD: &str = "Delay Autounload";
pub const KEXT_REQUEST_KEY_TERMINATE_IO_SERVICES: &str = "Terminate IOServices";

pub const OS_KEXT_KERNEL_IDENTIFIER: &str = "__kernel__";
pub const OS_KEXT_INVALID_LOAD_TAG: u32 = u32::MAX;

/// Summary record for a loaded kext exposed via `Get Loaded Kext Info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsKextLoadInfoWire {
    pub load_tag: u32,
    pub bundle_id: String,
    pub version: String,
    pub load_address: u64,
    pub load_size: u64,
    pub wired_size: u64,
    pub started: bool,
}

/// Returns `true` if `predicate` is a privileged `kext_request` operation.
pub fn is_privileged_kext_request_predicate(predicate: &str) -> bool {
    matches!(
        predicate,
        KEXT_REQUEST_PREDICATE_GET_KERNEL_REQUESTS
            | KEXT_REQUEST_PREDICATE_LOAD
            | KEXT_REQUEST_PREDICATE_LOAD_FROM_KC
            | KEXT_REQUEST_PREDICATE_LOAD_CODELESS
            | KEXT_REQUEST_PREDICATE_START
            | KEXT_REQUEST_PREDICATE_STOP
            | KEXT_REQUEST_PREDICATE_UNLOAD
            | KEXT_REQUEST_PREDICATE_LOAD_FILESET_KC
            | KEXT_REQUEST_PREDICATE_DAEMON_READY
    )
}

// ============================================================================
// kext_panic_report.h: Exact Prefix & Substring Compaction Codec
// ============================================================================

/// Exact `kext_identifier_prefix_subs` table from `kext_panic_report.h:50-57`.
pub const KEXT_PANIC_PREFIX_SUBS: &[(&str, char)] = &[
    ("com.apple.driver.", '>'),
    ("com.apple.iokit.", '|'),
    ("com.apple.security.", '$'),
    ("com.apple.", '@'),
];

/// Exact `kext_identifier_substring_subs` table from `kext_panic_report.h:65-75`.
pub const KEXT_PANIC_SUBSTRING_SUBS: &[(&str, char)] = &[
    ("AppleUSB", 'U'),
    ("Apple", 'A'),
    ("Family", 'F'),
    ("Storage", 'S'),
    ("Controller", 'C'),
    ("Bluetooth", 'B'),
    ("Intel", 'I'),
];

/// Compacts a kext bundle identifier using XNU's `kext_panic_report.h` prefix
/// and `!`-escaped substring substitution tables.
pub fn encode_kext_panic_summary(bundle_id: &str) -> String {
    let mut rest = bundle_id;
    let mut out = String::with_capacity(bundle_id.len());
    for &(prefix, sub) in KEXT_PANIC_PREFIX_SUBS {
        if let Some(stripped) = rest.strip_prefix(prefix) {
            out.push(sub);
            rest = stripped;
            break;
        }
    }
    let mut i = 0;
    while i < rest.len() {
        let slice = &rest[i..];
        let mut matched = false;
        for &(substr, sub_ch) in KEXT_PANIC_SUBSTRING_SUBS {
            if slice.starts_with(substr) {
                out.push('!');
                out.push(sub_ch);
                i += substr.len();
                matched = true;
                break;
            }
        }
        if !matched {
            let ch = slice.chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Expands a compacted kext panic-report identifier back to the full bundle ID.
pub fn decode_kext_panic_summary(compact: &str) -> String {
    let mut out = String::with_capacity(compact.len() + 20);
    let mut chars = compact.chars().peekable();
    if let Some(&first) = chars.peek() {
        for &(prefix, sub) in KEXT_PANIC_PREFIX_SUBS {
            if first == sub {
                out.push_str(prefix);
                chars.next();
                break;
            }
        }
    }
    while let Some(ch) = chars.next() {
        if ch == '!' {
            if let Some(&code) = chars.peek() {
                if let Some(&(substr, _)) = KEXT_PANIC_SUBSTRING_SUBS.iter().find(|&&(_, s)| s == code)
                {
                    out.push_str(substr);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}
