#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) `libkern/libkern/{kxld,kxld_types,prelink,mkext}.h`
//! parity: prelinked kernel collection metadata keys & descriptor validator,
//! `KXLD` linker flags / state / OSMetaClass vtable slot resolution model, and
//! big-endian `MKXT` v1/v2 archive headers + RFC 1950 Adler-32 codec.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

// ============================================================================
// prelink.h: Segment / Section Names & _Prelink* Metadata Dictionary Keys
// ============================================================================

pub const K_PRELINK_TEXT_SEGMENT: &str = "__PRELINK_TEXT";
pub const K_PRELINK_TEXT_SECTION: &str = "__text";
pub const K_PRELINK_DATA_SEGMENT: &str = "__PRELINK_DATA";
pub const K_PRELINK_DATA_SECTION: &str = "__data";
pub const K_PRELINK_INFO_SEGMENT: &str = "__PRELINK_INFO";
pub const K_PRELINK_INFO_SECTION: &str = "__info";
pub const K_BUILTIN_INFO_SECTION: &str = "__kmod_info";
pub const K_BUILTIN_START_SECTION: &str = "__kmod_start";
pub const K_RECEIPT_INFO_SEGMENT: &str = "__RECEIPT_INFO";
pub const K_AUX_KC_RECEIPT_SECTION: &str = "__aux_kc_receipt";
pub const K_BUILTIN_INIT_SECTION: &str = "__kmod_init";
pub const K_BUILTIN_TERM_SECTION: &str = "__kmod_term";

pub const K_PRELINK_BUNDLE_PATH_KEY: &str = "_PrelinkBundlePath";
pub const K_PRELINK_EXECUTABLE_RELATIVE_PATH_KEY: &str = "_PrelinkExecutableRelativePath";
pub const K_PRELINK_EXECUTABLE_LOAD_KEY: &str = "_PrelinkExecutableLoadAddr";
pub const K_PRELINK_EXECUTABLE_SOURCE_KEY: &str = "_PrelinkExecutableSourceAddr";
pub const K_PRELINK_EXECUTABLE_SIZE_KEY: &str = "_PrelinkExecutableSize";
pub const K_PRELINK_INFO_DICTIONARY_KEY: &str = "_PrelinkInfoDictionary";
pub const K_PRELINK_INTERFACE_UUID_KEY: &str = "_PrelinkInterfaceUUID";
pub const K_PRELINK_KMOD_INFO_KEY: &str = "_PrelinkKmodInfo";
pub const K_PRELINK_LINK_STATE_KEY: &str = "_PrelinkLinkState";
pub const K_PRELINK_LINK_STATE_SIZE_KEY: &str = "_PrelinkLinkStateSize";
pub const K_PRELINK_LINK_KASLR_OFFSETS_KEY: &str = "_PrelinkLinkKASLROffsets";
pub const K_PRELINK_INFO_KCID_KEY: &str = "_PrelinkKCID";
pub const K_PRELINK_INFO_BOOT_KCID_KEY: &str = "_BootKCID";
pub const K_PRELINK_INFO_PAGEABLE_KCID_KEY: &str = "_PageableKCID";
pub const K_KC_BRANCH_STUBS: &str = "__BRANCH_STUBS";
pub const K_KC_BRANCH_GOTS: &str = "__BRANCH_GOTS";

/// Metadata descriptor for one kext inside a prelinked kernel collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrelinkKextDescriptor {
    pub bundle_path: String,
    pub executable_relative_path: String,
    pub load_addr: u64,
    pub source_addr: u64,
    pub executable_size: u64,
    pub kmod_info_addr: u64,
    pub interface_uuid: Option<[u8; 16]>,
}

impl PrelinkKextDescriptor {
    pub fn load_end(&self) -> Option<u64> { self.load_addr.checked_add(self.executable_size) }
    pub fn source_end(&self) -> Option<u64> { self.source_addr.checked_add(self.executable_size) }
}

/// Validation failure returned by [`validate_prelink_descriptors`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrelinkValidationError {
    ZeroAlignment,
    NonPowerOfTwoAlignment(u64),
    EmptyBundlePath,
    ZeroExecutableSize { index: usize },
    UnalignedLoadAddr { index: usize, addr: u64, align: u64 },
    UnalignedSourceAddr { index: usize, addr: u64, align: u64 },
    AddressOverflow { index: usize },
    KmodInfoOutOfRange { index: usize, kmod_info_addr: u64 },
    OverlappingLoadRange { first: usize, second: usize },
    OverlappingSourceRange { first: usize, second: usize },
}

/// Validates alignment, bounds, overflow safety, and pairwise non-overlap of
/// prelinked kext descriptors for both load and source address spaces.
pub fn validate_prelink_descriptors(
    descriptors: &[PrelinkKextDescriptor],
    page_align: u64,
) -> Result<(), PrelinkValidationError> {
    if page_align == 0 {
        return Err(PrelinkValidationError::ZeroAlignment);
    }
    if !page_align.is_power_of_two() {
        return Err(PrelinkValidationError::NonPowerOfTwoAlignment(page_align));
    }
    let mask = page_align - 1;
    let mut load_ranges: Vec<(u64, u64, usize)> = Vec::with_capacity(descriptors.len());
    let mut source_ranges: Vec<(u64, u64, usize)> = Vec::with_capacity(descriptors.len());

    for (index, d) in descriptors.iter().enumerate() {
        if d.bundle_path.is_empty() {
            return Err(PrelinkValidationError::EmptyBundlePath);
        }
        if d.executable_size == 0 {
            return Err(PrelinkValidationError::ZeroExecutableSize { index });
        }
        if (d.load_addr & mask) != 0 {
            return Err(PrelinkValidationError::UnalignedLoadAddr {
                index,
                addr: d.load_addr,
                align: page_align,
            });
        }
        if (d.source_addr & mask) != 0 {
            return Err(PrelinkValidationError::UnalignedSourceAddr {
                index,
                addr: d.source_addr,
                align: page_align,
            });
        }
        let l_end = d.load_end().ok_or(PrelinkValidationError::AddressOverflow { index })?;
        let s_end = d.source_end().ok_or(PrelinkValidationError::AddressOverflow { index })?;
        if d.kmod_info_addr != 0 && (d.kmod_info_addr < d.load_addr || d.kmod_info_addr >= l_end) {
            return Err(PrelinkValidationError::KmodInfoOutOfRange {
                index,
                kmod_info_addr: d.kmod_info_addr,
            });
        }
        load_ranges.push((d.load_addr, l_end, index));
        source_ranges.push((d.source_addr, s_end, index));
    }

    load_ranges.sort_unstable_by_key(|&(start, end, _)| (start, end));
    for pair in load_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PrelinkValidationError::OverlappingLoadRange {
                first: pair[0].2,
                second: pair[1].2,
            });
        }
    }
    source_ranges.sort_unstable_by_key(|&(start, end, _)| (start, end));
    for pair in source_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PrelinkValidationError::OverlappingSourceRange {
                first: pair[0].2,
                second: pair[1].2,
            });
        }
    }
    Ok(())
}

// ============================================================================
// kxld_types.h & kxld.h: Flags, Log Subsystems/Levels & Vtable Slot Model
// ============================================================================

pub const KXLD_USER_OR_STRICT_PATCHING: u32 = 1;
pub const KXLD_USER_OR_BUNDLE: u32 = 1;
pub const KXLD_USER_OR_GOT: u32 = 0;

/// `enum kxld_flags` (`KXLDFlags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KxldFlags {
    Default = 0x0,
    IncludeRelocs = 0x01,
}

/// `enum kxld_allocate_flags` (`KXLDAllocateFlags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KxldAllocateFlags {
    Default = 0x0,
    Writable = 0x1,
}

/// `enum kxld_log_subsystem` (`KXLDLogSubsystem`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KxldLogSubsystem {
    Linking = 0x0,
    Patching = 0x01,
}

/// `enum kxld_log_level` (`KXLDLogLevel`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum KxldLogLevel {
    Explicit = 0x0,
    Err = 0x1,
    Warn = 0x2,
    Basic = 0x3,
    Detail = 0x4,
    Debug = 0x5,
}

/// Link lifecycle state for a `KXLD` kext link operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KxldLinkState {
    Unlinked,
    DependenciesResolved,
    VtablesPatched,
    RelocationsApplied,
    Linked,
    Failed(KxldReturnCode),
}

/// Subset of `kern_return_t` / linker outcome codes surfaced by `kxld`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KxldReturnCode {
    Success,
    InvalidArgument,
    MissingDependency,
    MissingVtable,
    StrictPatchViolation,
    UnresolvedSymbol,
    NoMemory,
    DuplicateClass,
    UnknownSuperclass,
    CircularInheritance,
}

/// Split-kext segment virtual addresses matching `struct splitKextLinkInfo`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplitKextLinkInfoMeta {
    pub vmaddr_text: u64,
    pub vmaddr_text_exec: u64,
    pub vmaddr_data: u64,
    pub vmaddr_data_const: u64,
    pub vmaddr_linkedit: u64,
    pub vmaddr_llvm_cov: u64,
    pub kaslr_offsets_count: u32,
}

/// Resolution state of one C++ `OSMetaClass` vtable slot during `kxld` patching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KxldVtableSlot {
    pub name: String,
    pub target_addr: u64,
    pub is_patched: bool,
}

/// Pure-Rust `OSMetaClass` vtable inheritance & override resolver modeling
/// `kxld` C++ ABI vtable patching (including strict-patching checks).
#[derive(Clone, Debug, Default)]
pub struct KxldVtableTable {
    classes: BTreeMap<String, (Option<String>, Vec<KxldVtableSlot>)>,
}

impl KxldVtableTable {
    pub fn new() -> Self { Self::default() }

    pub fn register_base_class(
        &mut self,
        class_name: &str,
        slots: Vec<(&str, u64)>,
    ) -> Result<(), KxldReturnCode> {
        if self.classes.contains_key(class_name) {
            return Err(KxldReturnCode::DuplicateClass);
        }
        let converted = slots
            .into_iter()
            .map(|(n, addr)| KxldVtableSlot { name: n.to_string(), target_addr: addr, is_patched: false })
            .collect();
        self.classes.insert(class_name.to_string(), (None, converted));
        Ok(())
    }

    pub fn patch_derived_class(
        &mut self,
        class_name: &str,
        super_name: &str,
        overrides: &[(&str, u64)],
        strict_patching: bool,
    ) -> Result<usize, KxldReturnCode> {
        if class_name == super_name {
            return Err(KxldReturnCode::CircularInheritance);
        }
        if self.classes.contains_key(class_name) {
            return Err(KxldReturnCode::DuplicateClass);
        }
        let mut cursor = Some(super_name);
        let mut depth = 0usize;
        while let Some(cur) = cursor {
            if cur == class_name || depth > self.classes.len() + 1 {
                return Err(KxldReturnCode::CircularInheritance);
            }
            depth += 1;
            cursor = self.classes.get(cur).and_then(|(sup, _)| sup.as_deref());
        }
        let Some((_, super_slots)) = self.classes.get(super_name) else {
            return Err(KxldReturnCode::UnknownSuperclass);
        };
        let mut patched: Vec<KxldVtableSlot> = super_slots
            .iter()
            .map(|s| KxldVtableSlot { name: s.name.clone(), target_addr: s.target_addr, is_patched: false })
            .collect();

        let mut patch_count = 0usize;
        for &(sym, addr) in overrides {
            if addr == 0 && strict_patching {
                return Err(KxldReturnCode::StrictPatchViolation);
            }
            if let Some(slot) = patched.iter_mut().find(|s| s.name == sym) {
                slot.target_addr = addr;
                slot.is_patched = true;
                patch_count += 1;
            } else if strict_patching {
                return Err(KxldReturnCode::StrictPatchViolation);
            } else {
                patched.push(KxldVtableSlot { name: sym.to_string(), target_addr: addr, is_patched: true });
                patch_count += 1;
            }
        }
        self.classes.insert(class_name.to_string(), (Some(super_name.to_string()), patched));
        Ok(patch_count)
    }

    pub fn vtable(&self, class_name: &str) -> Option<&[KxldVtableSlot]> {
        self.classes.get(class_name).map(|(_, slots)| slots.as_slice())
    }
}

/// Validates a minimal `kxld` copyright string (non-empty ASCII containing `"Copyright"`).
pub fn kxld_validate_copyright_string(s: &str) -> bool {
    !s.is_empty() && s.is_ascii() && s.contains("Copyright")
}

// ============================================================================
// mkext.h: MKXT v1/v2 Constants, Big-Endian Wire Headers & Adler-32 Codec
// ============================================================================

pub const MKEXT_MAGIC: u32 = 0x4D4B_5854; // 'MKXT'
pub const MKEXT_SIGN: u32 = 0x4D4F_5358; // 'MOSX'
pub const MKEXT_EXTN: &str = ".mkext";
pub const MKEXT_VERS_1: u32 = 0x0100_8000;
/// `mkext.h` development/bringup v2 version (`2.0d1`).
pub const MKEXT_VERS_2: u32 = 0x0200_2001;

pub const MKEXT_BASIC_HEADER_SIZE: usize = 32;
pub const MKEXT_ADLER32_OFFSET: usize = 16; // byte offset of `version` field
pub const MKEXT2_HEADER_SIZE: usize = 44;
pub const MKEXT2_FILE_ENTRY_HEADER_SIZE: usize = 8;
pub const MKEXT1_FILE_SIZE: usize = 16;
pub const MKEXT1_KEXT_SIZE: usize = 32;

pub const K_MKEXT_INFO_DICTIONARIES_KEY: &str = "_MKEXTInfoDictionaries";
pub const K_MKEXT_BUNDLE_PATH_KEY: &str = "_MKEXTBundlePath";
pub const K_MKEXT_EXECUTABLE_RELATIVE_PATH_KEY: &str = "_MKEXTExecutableRelativePath";
pub const K_MKEXT_EXECUTABLE_KEY: &str = "_MKEXTExecutable";
pub const K_MKEXT_LOAD_REQUEST_KEY: &str = "_MKEXTLoadRequest";
pub const K_MKEXT_LOAD_REQUEST_LOAD_KEY: &str = "Load Kext";
pub const K_MKEXT_LOAD_REQUEST_START_KEY: &str = "Start Kext";
pub const K_MKEXT_LOAD_REQUEST_ADD_PERSONALITIES_KEY: &str = "Add Personalities";
pub const K_MKEXT_LOAD_REQUEST_DISABLE_AUTOUNLOAD_KEY: &str = "Disable Autounload";

/// Computes RFC 1950 / XNU `mkext_adler32(src, length)` checksum.
pub fn mkext_adler32(buf: &[u8]) -> u32 {
    const BASE: u32 = 65_521;
    const NMAX: usize = 5552;
    let (mut s1, mut s2) = (1u32, 0u32);
    for chunk in buf.chunks(NMAX) {
        for &b in chunk {
            s1 += b as u32;
            s2 += s1;
        }
        s1 %= BASE;
        s2 %= BASE;
    }
    (s2 << 16) | s1
}

/// Errors produced when decoding or validating `mkext` headers/archives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MkextError {
    BufferTooShort,
    InvalidMagic(u32),
    InvalidSignature(u32),
    UnsupportedVersion(u32),
    LengthMismatch { header: u32, actual: usize },
    ChecksumMismatch { expected: u32, computed: u32 },
    PlistOutOfBounds,
}

#[inline]
fn read_u32_be(bytes: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// Big-endian `struct mkext2_header` (44 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mkext2HeaderWire {
    pub magic: u32,
    pub signature: u32,
    pub length: u32,
    pub adler32: u32,
    pub version: u32,
    pub numkexts: u32,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub plist_offset: u32,
    pub plist_compressed_size: u32,
    pub plist_full_size: u32,
}

impl Mkext2HeaderWire {
    pub fn encode(&self) -> [u8; MKEXT2_HEADER_SIZE] {
        let mut out = [0u8; MKEXT2_HEADER_SIZE];
        let words = [
            self.magic,
            self.signature,
            self.length,
            self.adler32,
            self.version,
            self.numkexts,
            self.cputype as u32,
            self.cpusubtype as u32,
            self.plist_offset,
            self.plist_compressed_size,
            self.plist_full_size,
        ];
        for (i, w) in words.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MkextError> {
        if bytes.len() < MKEXT2_HEADER_SIZE {
            return Err(MkextError::BufferTooShort);
        }
        Ok(Self {
            magic: read_u32_be(bytes, 0),
            signature: read_u32_be(bytes, 4),
            length: read_u32_be(bytes, 8),
            adler32: read_u32_be(bytes, 12),
            version: read_u32_be(bytes, 16),
            numkexts: read_u32_be(bytes, 20),
            cputype: read_u32_be(bytes, 24) as i32,
            cpusubtype: read_u32_be(bytes, 28) as i32,
            plist_offset: read_u32_be(bytes, 32),
            plist_compressed_size: read_u32_be(bytes, 36),
            plist_full_size: read_u32_be(bytes, 40),
        })
    }

    pub fn pack_archive(
        cputype: i32,
        cpusubtype: i32,
        numkexts: u32,
        entries_payload: &[u8],
        plist_payload: &[u8],
        plist_full_size: u32,
        plist_is_compressed: bool,
    ) -> Vec<u8> {
        let plist_offset = (MKEXT2_HEADER_SIZE + entries_payload.len()) as u32;
        let plist_compressed_size = if plist_is_compressed { plist_payload.len() as u32 } else { 0 };
        let total_len = MKEXT2_HEADER_SIZE + entries_payload.len() + plist_payload.len();
        let mut hdr = Self {
            magic: MKEXT_MAGIC,
            signature: MKEXT_SIGN,
            length: total_len as u32,
            adler32: 0,
            version: MKEXT_VERS_2,
            numkexts,
            cputype,
            cpusubtype,
            plist_offset,
            plist_compressed_size,
            plist_full_size,
        };
        let mut buf = Vec::with_capacity(total_len);
        buf.extend_from_slice(&hdr.encode());
        buf.extend_from_slice(entries_payload);
        buf.extend_from_slice(plist_payload);
        hdr.adler32 = mkext_adler32(&buf[MKEXT_ADLER32_OFFSET..]);
        buf[12..16].copy_from_slice(&hdr.adler32.to_be_bytes());
        buf
    }

    pub fn verify_archive(archive: &[u8]) -> Result<Self, MkextError> {
        let hdr = Self::decode(archive)?;
        if hdr.magic != MKEXT_MAGIC {
            return Err(MkextError::InvalidMagic(hdr.magic));
        }
        if hdr.signature != MKEXT_SIGN {
            return Err(MkextError::InvalidSignature(hdr.signature));
        }
        if hdr.version != MKEXT_VERS_2 {
            return Err(MkextError::UnsupportedVersion(hdr.version));
        }
        if (hdr.length as usize) != archive.len() {
            return Err(MkextError::LengthMismatch { header: hdr.length, actual: archive.len() });
        }
        let computed = mkext_adler32(&archive[MKEXT_ADLER32_OFFSET..]);
        if computed != hdr.adler32 {
            return Err(MkextError::ChecksumMismatch { expected: hdr.adler32, computed });
        }
        let stored_plist_len = if hdr.plist_compressed_size != 0 {
            hdr.plist_compressed_size as usize
        } else {
            hdr.plist_full_size as usize
        };
        let plist_start = hdr.plist_offset as usize;
        let plist_end = plist_start.checked_add(stored_plist_len).ok_or(MkextError::PlistOutOfBounds)?;
        if plist_start < MKEXT2_HEADER_SIZE || plist_end > archive.len() {
            return Err(MkextError::PlistOutOfBounds);
        }
        Ok(hdr)
    }
}

/// Big-endian `struct mkext_file` (16 bytes, mkext v1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mkext1FileEntry {
    pub offset: u32,
    pub compsize: u32,
    pub realsize: u32,
    pub modifiedsecs: u32,
}

impl Mkext1FileEntry {
    pub fn exists(&self) -> bool {
        self.offset != 0 || self.compsize != 0 || self.realsize != 0 || self.modifiedsecs != 0
    }

    pub fn encode(&self) -> [u8; MKEXT1_FILE_SIZE] {
        let mut out = [0u8; MKEXT1_FILE_SIZE];
        out[0..4].copy_from_slice(&self.offset.to_be_bytes());
        out[4..8].copy_from_slice(&self.compsize.to_be_bytes());
        out[8..12].copy_from_slice(&self.realsize.to_be_bytes());
        out[12..16].copy_from_slice(&self.modifiedsecs.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MkextError> {
        if bytes.len() < MKEXT1_FILE_SIZE {
            return Err(MkextError::BufferTooShort);
        }
        Ok(Self {
            offset: read_u32_be(bytes, 0),
            compsize: read_u32_be(bytes, 4),
            realsize: read_u32_be(bytes, 8),
            modifiedsecs: read_u32_be(bytes, 12),
        })
    }
}
