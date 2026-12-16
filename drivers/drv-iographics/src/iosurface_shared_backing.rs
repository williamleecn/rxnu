#![forbid(unsafe_code)]

//! Darwin 24 (`macOS 15.2 x86_64`, `IOSurface-372`) `IOSurfaceRoot` / `IOSurfaceRootUserClient`
//! Cross-Task Zero-Copy Shared Pixel Backing Registry for `WindowServer` (`CARenderServer`) and
//! `Recovery Springboard.app` (`AppKit` / `CoreGraphics` / `CABackingStore`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use rio_kit::{
    CountSpec, IoRegistry, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::{decode_auto, encode_binary, OsValue, PropMap};
use crate::consts::fourcc;
use crate::wire::SharedPageBuffer;

static GLOBAL_IOSURFACE_SHARED_REGISTRY: IrqSpinLock<Option<Arc<IoSurfaceSharedRegistry>>> =
    IrqSpinLock::new(None);

pub fn set_global_shared_iosurface_registry(reg: Arc<IoSurfaceSharedRegistry>) {
    *GLOBAL_IOSURFACE_SHARED_REGISTRY.lock() = Some(reg);
}

pub fn global_shared_iosurface_registry() -> Option<Arc<IoSurfaceSharedRegistry>> {
    GLOBAL_IOSURFACE_SHARED_REGISTRY.lock().clone()
}

pub const K_IOSURFACE_SEL_CREATE: u32 = 0;
pub const K_IOSURFACE_SEL_RELEASE: u32 = 1;
pub const K_IOSURFACE_SEL_LOCK: u32 = 2;
pub const K_IOSURFACE_SEL_UNLOCK: u32 = 3;
pub const K_IOSURFACE_SEL_LOOKUP: u32 = 4;
pub const K_IOSURFACE_SEL_SET_YCBCR_MATRIX: u32 = 5;
pub const K_IOSURFACE_SEL_CREATE_FAST_PATH: u32 = 6;
pub const K_IOSURFACE_SEL_WRAP_CLIENT_MEM: u32 = 7;
pub const K_IOSURFACE_SEL_SET_VALUE: u32 = 9;
pub const K_IOSURFACE_SEL_COPY_VALUE: u32 = 10;
pub const K_IOSURFACE_SEL_REMOVE_VALUE: u32 = 11;
pub const K_IOSURFACE_SEL_BIND_ACCEL: u32 = 12;
pub const K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT: u32 = 13;
pub const K_IOSURFACE_SEL_INCREMENT_USE_COUNT: u32 = 14;
pub const K_IOSURFACE_SEL_DECREMENT_USE_COUNT: u32 = 15;
pub const K_IOSURFACE_SEL_IS_IN_USE: u32 = 16;
pub const K_IOSURFACE_SEL_SET_SURFACE_NOTIFY: u32 = 17;
pub const K_IOSURFACE_SEL_REMOVE_SURFACE_NOTIFY: u32 = 18;
pub const K_IOSURFACE_SEL_SET_PURGEABLE: u32 = 20;
pub const K_IOSURFACE_SEL_SET_TIMESTAMP: u32 = 24;
pub const K_IOSURFACE_SEL_SET_BULK_ATTACHMENTS: u32 = 27;
pub const K_IOSURFACE_SEL_SET_INDEXED_TIMESTAMP: u32 = 33;
pub const K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT: u32 = 34;
pub const K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT: u32 = 35;
pub const K_IOSURFACE_SEL_CREATE_OR_ACCEL_EXT: u32 = 45;

pub const K_IOSURFACE_LOCK_READ_ONLY: u32 = 0x0000_0001;
pub const K_IOSURFACE_LOCK_AVOID_SYNC: u32 = 0x0000_0002;
pub const K_IOSURFACE_PURGEABLE_NONVOLATILE: u32 = 0;
pub const K_IOSURFACE_PURGEABLE_VOLATILE: u32 = 1;
pub const K_IOSURFACE_PURGEABLE_EMPTY: u32 = 2;
pub const K_IOSURFACE_PURGEABLE_KEEP_CURRENT: u32 = 3;
pub const K_IOSURFACE_PIXEL_FORMAT_BGRA: u32 = fourcc(b"BGRA");
pub const K_IOSURFACE_PIXEL_FORMAT_RGBA: u32 = fourcc(b"RGBA");
pub const K_IOSURFACE_PIXEL_FORMAT_ARGB: u32 = fourcc(b"ARGB");
pub const K_IOSURFACE_VERSION_DARWIN24: u32 = 372;
pub const K_IOSURFACE_ROW_ALIGN_BYTES: u32 = 64;
pub const K_IOSURFACE_OFFSET_ALIGN_MASK: u32 = 63;
pub const K_IOSURFACE_MAX_DIM: u32 = 16_384;
pub const K_IOSURFACE_MAX_BYTES_PER_ROW: u64 = 0x7FFF_FFFF;
pub const K_IOSURFACE_MAX_PLANES: usize = 20;
pub const K_IOSURFACE_MAX_SURFACES: usize = 2048;
pub const K_IOSURFACE_MAX_PAGES_PER_SURFACE: usize = 16_384;
pub const K_IOSURFACE_LIMITS_WIRE_SIZE: usize = 0x28;
pub const K_IOSURFACE_CLIENT_HEADER_SIZE: usize = 0x88;
pub const K_IOSURFACE_PLANE_CLIENT_SIZE: usize = 0x98;
pub const K_IOSURFACE_MIN_LOCK_RESULT_SIZE: usize = 0xE8;
pub const K_IOSURFACE_STD_LOCK_RESULT_SIZE: usize = 0xC68;
pub const K_IOSURFACE_FAST_CREATE_WIRE_SIZE: usize = 32;
pub const K_IOSURFACE_BULK_PAYLOAD_SIZE: usize = 0x74;
pub const K_IOSURFACE_BULK_WIRE_SIZE: usize = 0x90;
pub const K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT: u32 = 0x8000_0000;
pub const K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT: u32 = 0x4000_0000;
pub const K_IOSURFACE_MEMTYPE_ID_MASK: u32 = 0x3FFF_FFFF;
pub const K_IOSURFACE_USE_ZERO_NOTIFY_MSG_ID: i32 = 0x1000_0055;
const MACH_PORT_TOKEN_MAGIC: u64 = 0x494F_5350_0000_0000;

const fn ms(selector: u32, allow_async: bool) -> MethodSpec {
    MethodSpec { selector, scalar_in: CountSpec::Any, struct_in: SizeSpec::Any, scalar_out: CountSpec::Any, struct_out: SizeSpec::Any, allow_async }
}

static IOSURFACE_EXT_METHODS: [MethodSpec; 56] = [
    ms(0, false), ms(1, false), ms(2, false), ms(3, false), ms(4, false), ms(5, false), ms(6, false), ms(7, false),
    ms(8, false), ms(9, false), ms(10, false), ms(11, false), ms(12, false), ms(13, false), ms(14, false), ms(15, false),
    ms(16, false), ms(17, true), ms(18, false), ms(19, false), ms(20, false), ms(21, false), ms(22, false), ms(23, false),
    ms(24, false), ms(25, false), ms(26, false), ms(27, false), ms(28, false), ms(29, false), ms(30, false), ms(31, false),
    ms(32, false), ms(33, false), ms(34, false), ms(35, false), ms(36, false), ms(37, false), ms(38, false), ms(39, false),
    ms(40, false), ms(41, false), ms(42, false), ms(43, false), ms(44, false), ms(45, false), ms(46, false), ms(47, false),
    ms(48, false), ms(49, false), ms(50, false), ms(51, false), ms(52, false), ms(53, false), ms(54, false), ms(55, false),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoSurfacePlaneSpec {
    pub width: u32, pub height: u32, pub bytes_per_element: u16,
    pub element_width: u8, pub element_height: u8, pub component_count: u8,
    pub bytes_per_row: u32, pub offset: u32, pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSurfaceCreateSpec {
    pub width: u32, pub height: u32, pub bytes_per_element: u16,
    pub element_width: u8, pub element_height: u8, pub bytes_per_row: u32,
    pub alloc_size: usize, pub buffer_offset: u32, pub pixel_format: u32,
    pub cache_mode: u32, pub parent_id: u32, pub is_global: bool,
    pub planes: Vec<IoSurfacePlaneSpec>,
}

fn align_up_u32(val: u32, align: u32) -> Option<u32> { val.checked_add(align - 1).map(|v| v & !(align - 1)) }
fn align_up_usize(val: usize, align: usize) -> Option<usize> { val.checked_add(align - 1).map(|v| v & !(align - 1)) }
fn read_le_u32(b: &[u8], o: usize) -> Option<u32> { b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])) }
fn read_le_u64(b: &[u8], o: usize) -> Option<u64> { b.get(o..o + 8).map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])) }
fn put_u32(dst: &mut [u8], off: usize, v: u32) { dst[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u64(dst: &mut [u8], off: usize, v: u64) { dst[off..off + 8].copy_from_slice(&v.to_le_bytes()); }
fn dict_u32(dict: &OsValue, key: &str) -> Option<u32> { dict.dict_get(key)?.as_u64().and_then(|v| u32::try_from(v).ok()) }

fn approx_osvalue_wire_bytes(v: &OsValue) -> usize {
    match v {
        OsValue::Bool(_) => 4,
        OsValue::Number { .. } => 12,
        OsValue::Symbol(s) | OsValue::Str(s) => 4 + ((s.len() + 4) & !3),
        OsValue::Data(b) => 4 + ((b.len() + 3) & !3),
        OsValue::Array(items) | OsValue::Set(items) => 4 + items.iter().map(approx_osvalue_wire_bytes).sum::<usize>(),
        OsValue::Dict(entries) => 4 + entries.iter().map(|(k, val)| 4 + ((k.len() + 4) & !3) + approx_osvalue_wire_bytes(val)).sum::<usize>(),
    }
}

impl IoSurfaceCreateSpec {
    pub fn from_raw_geometry(
        width: u32, height: u32, bytes_per_element: u32, bytes_per_row_hint: u32,
        alloc_size_hint: usize, pixel_format: u32, cache_mode: u32,
    ) -> Result<Self, KernReturn> {
        if width == 0 || height == 0 || width > K_IOSURFACE_MAX_DIM || height > K_IOSURFACE_MAX_DIM { return Err(KernReturn::IoBadArgument); }
        let bpe = if bytes_per_element == 0 { 4 } else { bytes_per_element };
        if !(1..=16).contains(&bpe) { return Err(KernReturn::IoBadArgument); }
        let min_row = width.checked_mul(bpe).ok_or(KernReturn::IoBadArgument)?;
        let stride = align_up_u32(bytes_per_row_hint.max(min_row), K_IOSURFACE_ROW_ALIGN_BYTES).ok_or(KernReturn::IoBadArgument)?;
        let plane_bytes = (stride as usize).checked_mul(height as usize).ok_or(KernReturn::IoBadArgument)?;
        let alloc_size = align_up_usize(alloc_size_hint.max(plane_bytes).max(PAGE_SIZE), PAGE_SIZE).ok_or(KernReturn::IoBadArgument)?;
        if alloc_size / PAGE_SIZE > K_IOSURFACE_MAX_PAGES_PER_SURFACE { return Err(KernReturn::ResourceShortage); }
        let fmt = if pixel_format == 0 { K_IOSURFACE_PIXEL_FORMAT_BGRA } else { pixel_format };
        let comp = if bpe >= 4 { 4 } else { bpe as u8 };
        let size = u32::try_from(plane_bytes).map_err(|_| KernReturn::IoBadArgument)?;
        let p0 = IoSurfacePlaneSpec { width, height, bytes_per_element: bpe as u16, element_width: 1, element_height: 1, component_count: comp, bytes_per_row: stride, offset: 0, size };
        Ok(Self {
            width, height, bytes_per_element: bpe as u16, element_width: 1, element_height: 1,
            bytes_per_row: stride, alloc_size, buffer_offset: 0, pixel_format: fmt, cache_mode,
            parent_id: 0, is_global: true, planes: vec![p0],
        })
    }

    pub fn decode_from_method_args(args: &MethodArgs<'_>) -> Result<Self, KernReturn> {
        let parent_id = args.scalars_in.first().copied().unwrap_or(0) as u32;
        if !args.struct_in.is_empty() {
            if let Ok(os_val) = decode_auto(args.struct_in) { return Self::from_os_dict(&os_val, parent_id); }
            if args.struct_in.len() >= K_IOSURFACE_FAST_CREATE_WIRE_SIZE {
                let mut spec = Self::from_raw_geometry(
                    read_le_u32(args.struct_in, 8).unwrap_or(0), read_le_u32(args.struct_in, 12).unwrap_or(0),
                    read_le_u32(args.struct_in, 20).unwrap_or(4), read_le_u32(args.struct_in, 24).unwrap_or(0),
                    read_le_u32(args.struct_in, 28).unwrap_or(0) as usize, read_le_u32(args.struct_in, 16).unwrap_or(0), 0,
                )?;
                spec.parent_id = parent_id;
                return Ok(spec);
            }
        }
        if args.scalars_in.len() >= 2 {
            let bpe = args.scalars_in.get(2).copied().unwrap_or(4) as u32;
            let fmt = args.scalars_in.get(3).copied().unwrap_or(K_IOSURFACE_PIXEL_FORMAT_BGRA as u64) as u32;
            return Self::from_raw_geometry(args.scalars_in[0] as u32, args.scalars_in[1] as u32, bpe, 0, 0, fmt, 0);
        }
        Err(KernReturn::IoBadArgument)
    }

    pub fn from_os_dict(dict: &OsValue, parent_id: u32) -> Result<Self, KernReturn> {
        let (width, height) = (dict_u32(dict, "IOSurfaceWidth").ok_or(KernReturn::IoBadArgument)?, dict_u32(dict, "IOSurfaceHeight").ok_or(KernReturn::IoBadArgument)?);
        let (bpe, bpr) = (dict_u32(dict, "IOSurfaceBytesPerElement").unwrap_or(4), dict_u32(dict, "IOSurfaceBytesPerRow").unwrap_or(0));
        let alloc_sz = dict.dict_get("IOSurfaceAllocSize").and_then(OsValue::as_u64).unwrap_or(0) as usize;
        let pix_fmt = dict_u32(dict, "IOSurfacePixelFormat").unwrap_or(K_IOSURFACE_PIXEL_FORMAT_BGRA);
        let mut spec = Self::from_raw_geometry(width, height, bpe, bpr, alloc_sz, pix_fmt, dict_u32(dict, "IOSurfaceCacheMode").unwrap_or(0))?;
        spec.buffer_offset = dict_u32(dict, "IOSurfaceOffset").unwrap_or(0);
        spec.parent_id = parent_id;
        if let Some(OsValue::Bool(b)) = dict.dict_get("IOSurfaceIsGlobal") { spec.is_global = *b; }
        if let Some(OsValue::Array(arr)) = dict.dict_get("IOSurfacePlaneInfo") {
            if !arr.is_empty() && arr.len() <= K_IOSURFACE_MAX_PLANES {
                let (mut planes, mut total_needed) = (Vec::with_capacity(arr.len()), 0usize);
                for item in arr {
                    let (pw, ph) = (dict_u32(item, "IOSurfacePlaneWidth").unwrap_or(width), dict_u32(item, "IOSurfacePlaneHeight").unwrap_or(height));
                    let pbpe = dict_u32(item, "IOSurfacePlaneBytesPerElement").unwrap_or(bpe);
                    if pw == 0 || ph == 0 || !(1..=16).contains(&pbpe) { return Err(KernReturn::IoBadArgument); }
                    let min_pr = pw.checked_mul(pbpe).ok_or(KernReturn::IoBadArgument)?;
                    let pbpr = align_up_u32(dict_u32(item, "IOSurfacePlaneBytesPerRow").unwrap_or(min_pr).max(min_pr), K_IOSURFACE_ROW_ALIGN_BYTES).ok_or(KernReturn::IoBadArgument)?;
                    let poff = dict_u32(item, "IOSurfacePlaneOffset").unwrap_or(total_needed as u32);
                    let def_psz = (pbpr as usize).checked_mul(ph as usize).ok_or(KernReturn::IoBadArgument)?;
                    let psz = dict_u32(item, "IOSurfacePlaneSize").map(|v| v as usize).unwrap_or(def_psz).max(def_psz);
                    total_needed = total_needed.max((poff as usize).saturating_add(psz));
                    planes.push(IoSurfacePlaneSpec {
                        width: pw, height: ph, bytes_per_element: pbpe as u16,
                        element_width: dict_u32(item, "IOSurfacePlaneElementWidth").unwrap_or(1) as u8,
                        element_height: dict_u32(item, "IOSurfacePlaneElementHeight").unwrap_or(1) as u8,
                        component_count: if pbpe >= 4 { 4 } else { pbpe as u8 },
                        bytes_per_row: pbpr, offset: poff, size: u32::try_from(psz).map_err(|_| KernReturn::IoBadArgument)?,
                    });
                }
                let final_alloc = align_up_usize(spec.alloc_size.max(total_needed), PAGE_SIZE).ok_or(KernReturn::IoBadArgument)?;
                if final_alloc / PAGE_SIZE > K_IOSURFACE_MAX_PAGES_PER_SURFACE { return Err(KernReturn::ResourceShortage); }
                spec.alloc_size = final_alloc;
                spec.planes = planes;
            }
        }
        Ok(spec)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSurfaceSnapshot {
    pub surface_id: u32, pub creator_pid: u32, pub width: u32, pub height: u32,
    pub bytes_per_row: u32, pub alloc_size: usize, pub pixel_format: u32,
    pub plane_count: usize, pub seed: u32, pub use_count: u32,
    pub purgeable_state: u32, pub client_ref_total: u32, pub mach_port_tokens: u32,
}

struct SurfaceMutableMeta {
    per_task_refs: BTreeMap<u32, u32>, per_task_use: BTreeMap<u32, u32>, mach_port_refs: u32, purgeable_state: u32,
    ycbcr_matrix: u32, bound_accel_id: u16, value_gen: u32, approx_ser_len: usize, values: PropMap,
    bulk_attachments: [u8; K_IOSURFACE_BULK_PAYLOAD_SIZE],
    timestamps: [u64; 4], zero_use_notify: Option<(Arc<IpcPort>, u64)>,
}

impl SurfaceMutableMeta {
    fn upsert_value(&mut self, key: &str, val: OsValue) {
        let new_cost = approx_osvalue_wire_bytes(&val);
        if let Some(old) = self.values.get(key) {
            self.approx_ser_len = self.approx_ser_len.saturating_sub(approx_osvalue_wire_bytes(old)).saturating_add(new_cost);
        } else {
            self.approx_ser_len = self.approx_ser_len.saturating_add(4 + ((key.len() + 4) & !3) + new_cost);
        }
        self.values.insert(key, val);
    }
}

pub struct SharedIoSurfaceBacking {
    pub surface_id: u32, pub creator_pid: u32, pub spec: IoSurfaceCreateSpec, pub trace_id: u64,
    alive: AtomicBool, atomic_seed: AtomicU32, atomic_readers: AtomicU32,
    atomic_write_locked: AtomicBool, atomic_use_count: AtomicU32,
    pixel_backing: IrqSpinLock<SharedPageBuffer>, state_page: IrqSpinLock<SharedPageBuffer>,
    timestamp_page: IrqSpinLock<SharedPageBuffer>, meta: IrqSpinLock<SurfaceMutableMeta>,
}

impl SharedIoSurfaceBacking {
    fn new(surface_id: u32, creator_pid: u32, spec: IoSurfaceCreateSpec, trace_id: u64) -> Self {
        let pixel_buf = SharedPageBuffer::new((spec.alloc_size / PAGE_SIZE).max(1));
        let mut st = SharedPageBuffer::new(1);
        st.write_u64(0x00, trace_id);
        st.write_u32(0x0C, 1);
        st.write_u32(0x20, 1);
        st.write_u32(0x28, 1);
        st.write_u8(0x2D, 1);
        let mut per_task_refs = BTreeMap::new();
        per_task_refs.insert(creator_pid, 1);
        Self {
            surface_id, creator_pid, spec, trace_id,
            alive: AtomicBool::new(true), atomic_seed: AtomicU32::new(1),
            atomic_readers: AtomicU32::new(0), atomic_write_locked: AtomicBool::new(false),
            atomic_use_count: AtomicU32::new(0),
            pixel_backing: IrqSpinLock::new(pixel_buf), state_page: IrqSpinLock::new(st),
            timestamp_page: IrqSpinLock::new(SharedPageBuffer::new(1)),
            meta: IrqSpinLock::new(SurfaceMutableMeta {
                per_task_refs, per_task_use: BTreeMap::new(), mach_port_refs: 0,
                purgeable_state: K_IOSURFACE_PURGEABLE_NONVOLATILE, ycbcr_matrix: 0, bound_accel_id: 0,
                value_gen: 1, approx_ser_len: 8, values: PropMap::new(),
                bulk_attachments: [0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE],
                timestamps: [0u64; 4], zero_use_notify: None,
            }),
        }
    }

    #[inline] pub fn is_alive(&self) -> bool { self.alive.load(Ordering::Acquire) }
    #[inline] pub fn use_count(&self) -> u32 { self.atomic_use_count.load(Ordering::Acquire) }
    #[inline] pub fn is_write_locked(&self) -> bool { self.atomic_write_locked.load(Ordering::Acquire) }
    #[inline] pub fn reader_lock_count(&self) -> u32 { self.atomic_readers.load(Ordering::Acquire) }

    #[inline]
    pub fn lock_fast(&self, options: u32) -> u32 {
        if (options & K_IOSURFACE_LOCK_READ_ONLY) != 0 {
            let _ = self.atomic_readers.try_update(Ordering::AcqRel, Ordering::Acquire, |r| Some(r.saturating_add(1)));
        } else {
            self.atomic_write_locked.store(true, Ordering::Release);
        }
        self.seed()
    }

    #[inline]
    pub fn unlock_fast(&self, options: u32) -> u32 {
        if (options & K_IOSURFACE_LOCK_READ_ONLY) != 0 {
            let _ = self.atomic_readers.try_update(Ordering::AcqRel, Ordering::Acquire, |r| Some(r.saturating_sub(1)));
            self.seed()
        } else {
            self.atomic_write_locked.store(false, Ordering::Release);
            let next = self.atomic_seed.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            self.state_page.lock().write_u32(0x0C, next);
            next
        }
    }

    #[inline]
    pub fn increment_use_fast(&self) -> u32 { self.increment_use_for_task(self.creator_pid) }

    pub fn increment_use_for_task(&self, pid: u32) -> u32 {
        let mut m = self.meta.lock();
        let slot = m.per_task_use.entry(pid).or_insert(0);
        *slot = slot.saturating_add(1);
        let next = self.atomic_use_count.try_update(Ordering::AcqRel, Ordering::Acquire, |u| Some(u.saturating_add(1))).unwrap_or(0).saturating_add(1);
        self.state_page.lock().write_u64(0x18, next as u64);
        next
    }

    pub fn phys_frames(&self) -> Vec<u64> { self.pixel_backing.lock().phys_frames() }
    pub fn state_page_phys_frames(&self) -> Vec<u64> { self.state_page.lock().phys_frames() }
    pub fn timestamp_page_phys_frames(&self) -> Vec<u64> { self.timestamp_page.lock().phys_frames() }
    pub fn seed(&self) -> u32 { self.atomic_seed.load(Ordering::Acquire) }
    pub fn write_pixels(&self, offset: usize, data: &[u8]) { self.pixel_backing.lock().write_bytes(offset, data); }
    pub fn read_pixels(&self, offset: usize, len: usize) -> Option<Vec<u8>> { self.pixel_backing.lock().read_bytes_vec(offset, len) }

    pub fn snapshot(&self) -> IoSurfaceSnapshot {
        let m = self.meta.lock();
        IoSurfaceSnapshot {
            surface_id: self.surface_id, creator_pid: self.creator_pid, width: self.spec.width,
            height: self.spec.height, bytes_per_row: self.spec.bytes_per_row,
            alloc_size: self.spec.alloc_size, pixel_format: self.spec.pixel_format,
            plane_count: self.spec.planes.len(), seed: self.seed(), use_count: self.use_count(),
            purgeable_state: m.purgeable_state, client_ref_total: m.per_task_refs.values().copied().sum(),
            mach_port_tokens: m.mach_port_refs,
        }
    }

    pub fn encode_client_data(&self, user_addr: u64, shared_state_va: u64, timestamp_va: u64, min_out_size: usize) -> Vec<u8> {
        let planes_len = self.spec.planes.len().max(1);
        let base_len = K_IOSURFACE_CLIENT_HEADER_SIZE + planes_len * K_IOSURFACE_PLANE_CLIENT_SIZE;
        let mut out = vec![0u8; base_len.max(min_out_size).max(0x120)];
        put_u64(&mut out, 0x00, user_addr);
        put_u64(&mut out, 0x08, shared_state_va);
        put_u64(&mut out, 0x10, timestamp_va);
        put_u32(&mut out, 0x18, self.surface_id);
        put_u64(&mut out, 0x20, self.spec.alloc_size as u64);
        put_u64(&mut out, 0x28, self.spec.width as u64);
        put_u64(&mut out, 0x30, self.spec.height as u64);
        put_u64(&mut out, 0x38, self.spec.bytes_per_row as u64);
        put_u64(&mut out, 0x40, self.spec.buffer_offset as u64);
        put_u32(&mut out, 0x48, self.spec.pixel_format);
        put_u32(&mut out, 0x4C, self.spec.cache_mode);
        put_u32(&mut out, 0x50, self.spec.parent_id);
        put_u32(&mut out, 0x58, planes_len as u32);
        out[0x60..0x62].copy_from_slice(&self.spec.bytes_per_element.to_le_bytes());
        out[0x62] = self.spec.element_width;
        out[0x63] = self.spec.element_height;
        put_u32(&mut out, 0x68, self.seed());
        put_u64(&mut out, 0x70, self.trace_id);
        for (idx, p) in self.spec.planes.iter().enumerate() {
            let b = K_IOSURFACE_CLIENT_HEADER_SIZE + idx * K_IOSURFACE_PLANE_CLIENT_SIZE;
            put_u64(&mut out, b, p.width as u64);
            put_u64(&mut out, b + 0x08, p.height as u64);
            put_u64(&mut out, b + 0x10, p.size as u64);
            put_u64(&mut out, b + 0x18, p.offset as u64);
            put_u64(&mut out, b + 0x20, p.bytes_per_row as u64);
            out[b + 0x30..b + 0x32].copy_from_slice(&p.bytes_per_element.to_le_bytes());
            out[b + 0x32] = p.element_width;
            out[b + 0x33] = p.element_height;
            out[b + 0x34] = p.component_count;
        }
        out
    }
}

pub fn encode_iosurface_limits_wire() -> [u8; K_IOSURFACE_LIMITS_WIRE_SIZE] {
    let mut out = [0u8; K_IOSURFACE_LIMITS_WIRE_SIZE];
    put_u32(&mut out, 0x00, K_IOSURFACE_OFFSET_ALIGN_MASK);
    put_u32(&mut out, 0x04, K_IOSURFACE_ROW_ALIGN_BYTES - 1);
    put_u64(&mut out, 0x08, K_IOSURFACE_MAX_BYTES_PER_ROW);
    put_u64(&mut out, 0x10, K_IOSURFACE_MAX_DIM as u64);
    put_u64(&mut out, 0x18, K_IOSURFACE_MAX_DIM as u64);
    out[0x22..0x24].copy_from_slice(&1u16.to_le_bytes());
    out
}

struct RegistryInner {
    surfaces: BTreeMap<u32, Arc<SharedIoSurfaceBacking>>,
    port_tokens: BTreeMap<u64, u32>,
}

pub struct IoSurfaceSharedRegistry {
    next_surface_id: AtomicU32,
    next_token_seq: AtomicU64,
    inner: IrqSpinLock<RegistryInner>,
}

impl Default for IoSurfaceSharedRegistry {
    fn default() -> Self { Self::new() }
}

impl IoSurfaceSharedRegistry {
    pub fn new() -> Self {
        Self {
            next_surface_id: AtomicU32::new(1), next_token_seq: AtomicU64::new(1),
            inner: IrqSpinLock::new(RegistryInner { surfaces: BTreeMap::new(), port_tokens: BTreeMap::new() }),
        }
    }

    pub fn active_surface_count(&self) -> usize { self.inner.lock().surfaces.len() }
    pub fn port_token_count(&self) -> usize { self.inner.lock().port_tokens.len() }
    pub fn get_surface(&self, surface_id: u32) -> Option<Arc<SharedIoSurfaceBacking>> { self.inner.lock().surfaces.get(&surface_id).cloned() }
    pub fn surface_phys_frames(&self, surface_id: u32) -> Option<Vec<u64>> { self.get_surface(surface_id).map(|s| s.phys_frames()) }

    pub fn create_surface(&self, creator_pid: u32, spec: IoSurfaceCreateSpec) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let mut g = self.inner.lock();
        if g.surfaces.len() >= K_IOSURFACE_MAX_SURFACES { return Err(KernReturn::ResourceShortage); }
        let sid = self.next_surface_id.fetch_add(1, Ordering::Relaxed).max(1);
        let surf = Arc::new(SharedIoSurfaceBacking::new(sid, creator_pid, spec, 0x5258_494F_0000_0000u64 | (sid as u64)));
        g.surfaces.insert(sid, Arc::clone(&surf));
        Ok(surf)
    }

    pub fn lookup_surface_for_task(&self, caller_pid: u32, surface_id: u32) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        { let mut m = surf.meta.lock(); let slot = m.per_task_refs.entry(caller_pid).or_insert(0); *slot = slot.saturating_add(1); }
        Ok(surf)
    }

    pub fn create_mach_port_token(&self, surface_id: u32) -> Result<u64, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g.surfaces.get(&surface_id).cloned().ok_or(KernReturn::IoNotFound)?;
        let token = MACH_PORT_TOKEN_MAGIC | self.next_token_seq.fetch_add(1, Ordering::Relaxed);
        g.port_tokens.insert(token, surface_id);
        drop(g);
        { let mut m = surf.meta.lock(); m.mach_port_refs = m.mach_port_refs.saturating_add(1); }
        Ok(token)
    }

    pub fn lookup_from_mach_port_token(&self, caller_pid: u32, token: u64, consume_token: bool) -> Result<Arc<SharedIoSurfaceBacking>, KernReturn> {
        let surf = {
            let mut g = self.inner.lock();
            let sid = if consume_token { g.port_tokens.remove(&token) } else { g.port_tokens.get(&token).copied() }.ok_or(KernReturn::IoNotFound)?;
            g.surfaces.get(&sid).cloned().ok_or(KernReturn::IoNotFound)?
        };
        {
            let mut m = surf.meta.lock();
            if consume_token && m.mach_port_refs > 0 { m.mach_port_refs -= 1; }
            let slot = m.per_task_refs.entry(caller_pid).or_insert(0);
            *slot = slot.saturating_add(1);
        }
        Ok(surf)
    }

    pub fn release_port_token(&self, token: u64) {
        let mut g = self.inner.lock();
        let Some(sid) = g.port_tokens.remove(&token) else { return };
        let Some(surf) = g.surfaces.get(&sid).cloned() else { return };
        let dead = {
            let mut m = surf.meta.lock();
            m.mach_port_refs = m.mach_port_refs.saturating_sub(1);
            m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0
        };
        if dead { surf.alive.store(false, Ordering::Release); g.surfaces.remove(&sid); }
    }

    pub fn release_surface_for_task(&self, caller_pid: u32, surface_id: u32) -> Result<bool, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g.surfaces.get(&surface_id).cloned().ok_or(KernReturn::IoNotFound)?;
        let dead = {
            let mut m = surf.meta.lock();
            if let Some(cnt) = m.per_task_refs.get_mut(&caller_pid) { if *cnt > 1 { *cnt -= 1; } else { m.per_task_refs.remove(&caller_pid); } }
            m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0
        };
        if dead { surf.alive.store(false, Ordering::Release); g.surfaces.remove(&surface_id); }
        Ok(dead)
    }

    fn send_zero_use_notify(port: &Arc<IpcPort>, refcon: u64, surface_id: u32) {
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&refcon.to_le_bytes());
        payload.extend_from_slice(&(surface_id as u64).to_le_bytes());
        let _ = port.enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0), msgh_id: K_IOSURFACE_USE_ZERO_NOTIFY_MSG_ID,
            remote_port: PortName::NULL, local_port: PortName::NULL, payload,
        });
    }

    pub fn detach_process(&self, pid: u32) -> usize {
        let (count, notifies) = {
            let mut g = self.inner.lock();
            let (mut reaped, mut notifies) = (Vec::new(), Vec::new());
            for (&sid, surf) in g.surfaces.iter() {
                let mut m = surf.meta.lock();
                m.per_task_refs.remove(&pid);
                if let Some(leaked) = m.per_task_use.remove(&pid).filter(|&n| n > 0) {
                    let prev = surf.atomic_use_count.try_update(Ordering::AcqRel, Ordering::Acquire, |u| Some(u.saturating_sub(leaked))).unwrap_or(0);
                    let rem = prev.saturating_sub(leaked);
                    surf.state_page.lock().write_u64(0x18, rem as u64);
                    if rem == 0 { if let Some((p, rc)) = m.zero_use_notify.clone() { notifies.push((p, rc, sid)); } }
                }
                if m.zero_use_notify.as_ref().is_some_and(|(p, _)| !p.is_active()) { m.zero_use_notify = None; }
                if m.per_task_refs.is_empty() && m.mach_port_refs == 0 && surf.use_count() == 0 {
                    surf.alive.store(false, Ordering::Release);
                    reaped.push(sid);
                }
            }
            let count = reaped.len();
            for sid in reaped { g.surfaces.remove(&sid); }
            (count, notifies)
        };
        for (port, refcon, sid) in notifies { Self::send_zero_use_notify(&port, refcon, sid); }
        count
    }

    pub fn lock_surface(&self, surface_id: u32, options: u32) -> Result<u32, KernReturn> {
        Ok(self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?.lock_fast(options))
    }

    pub fn unlock_surface(&self, surface_id: u32, options: u32) -> Result<u32, KernReturn> {
        Ok(self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?.unlock_fast(options))
    }

    pub fn increment_use_count(&self, surface_id: u32) -> Result<u32, KernReturn> {
        Ok(self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?.increment_use_fast())
    }

    pub fn increment_use_count_for_task(&self, caller_pid: u32, surface_id: u32) -> Result<u32, KernReturn> {
        Ok(self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?.increment_use_for_task(caller_pid))
    }

    pub fn decrement_use_count(&self, surface_id: u32) -> Result<u32, KernReturn> {
        self.decrement_use_count_for_task(0, surface_id)
    }

    pub fn decrement_use_count_for_task(&self, caller_pid: u32, surface_id: u32) -> Result<u32, KernReturn> {
        let mut g = self.inner.lock();
        let surf = g.surfaces.get(&surface_id).cloned().ok_or(KernReturn::IoNotFound)?;
        let (rem_use, notify_opt, destroy_now) = {
            let mut m = surf.meta.lock();
            let key = [caller_pid, surf.creator_pid].into_iter().find(|k| m.per_task_use.contains_key(k)).or_else(|| m.per_task_use.keys().next().copied());
            if let Some(k) = key { if let Some(c) = m.per_task_use.get_mut(&k) { if *c > 1 { *c -= 1; } else { m.per_task_use.remove(&k); } } }
            let rem = surf.atomic_use_count.try_update(Ordering::AcqRel, Ordering::Acquire, |u| Some(u.saturating_sub(1))).unwrap_or(0).saturating_sub(1);
            surf.state_page.lock().write_u64(0x18, rem as u64);
            let notify = if rem == 0 { m.zero_use_notify.clone() } else { None };
            (rem, notify, rem == 0 && m.per_task_refs.is_empty() && m.mach_port_refs == 0)
        };
        if destroy_now { surf.alive.store(false, Ordering::Release); g.surfaces.remove(&surface_id); }
        drop(g);
        if let Some((port, refcon)) = notify_opt { Self::send_zero_use_notify(&port, refcon, surface_id); }
        Ok(rem_use)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn composite_surface_rect_to_target(
        &self, surface_id: u32, src_x: u32, src_y: u32, width: u32, height: u32,
        dst_buf: &mut SharedPageBuffer, dst_stride_bytes: usize, dst_x: u32, dst_y: u32,
    ) -> Result<usize, KernReturn> {
        let surf = self.get_surface(surface_id).ok_or(KernReturn::IoNotFound)?;
        if src_x >= surf.spec.width || src_y >= surf.spec.height || width == 0 || height == 0 { return Err(KernReturn::IoBadArgument); }
        let (copy_w, copy_h) = (width.min(surf.spec.width - src_x) as usize, height.min(surf.spec.height - src_y) as usize);
        let (row_bytes, src_stride) = (copy_w.saturating_mul(4), surf.spec.bytes_per_row as usize);
        let src_guard = surf.pixel_backing.lock();
        let mut row_buf = vec![0u8; row_bytes];
        let mut copied = 0usize;
        for row in 0..copy_h {
            let s_off = ((src_y as usize) + row).saturating_mul(src_stride).saturating_add((src_x as usize) * 4);
            let d_off = ((dst_y as usize) + row).saturating_mul(dst_stride_bytes).saturating_add((dst_x as usize) * 4);
            if src_guard.read_bytes_into(s_off, &mut row_buf) { dst_buf.write_bytes(d_off, &row_buf); copied += row_bytes; }
        }
        Ok(copied)
    }
}

#[derive(Clone)]
pub struct IoSurfaceSharedRootService {
    class_name: &'static str,
    registry: Arc<IoSurfaceSharedRegistry>,
}

impl IoSurfaceSharedRootService {
    pub fn new(registry: Arc<IoSurfaceSharedRegistry>) -> Self { Self { class_name: "IOSurfaceRoot", registry } }
    pub fn new_core_alias(registry: Arc<IoSurfaceSharedRegistry>) -> Self { Self { class_name: "IOCoreSurfaceRoot", registry } }
    pub fn registry(&self) -> &Arc<IoSurfaceSharedRegistry> { &self.registry }
}

impl ServiceInstance for IoSurfaceSharedRootService {
    fn class_name(&self) -> &'static str { self.class_name }
    fn superclasses(&self) -> &'static [&'static str] { &["IOSurfaceRoot", "IOService"] }
    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOUserClientClass", OsValue::string("IOSurfaceRootUserClient"));
        out.insert("IOSurfaceVersion", OsValue::u32(K_IOSURFACE_VERSION_DARWIN24));
        out.insert("AllocatedSurfaces", OsValue::u64(self.registry.active_surface_count() as u64));
    }
    fn set_properties(&self, _creds: &TaskCredentials, _props: &OsValue) -> Result<(), KernReturn> { Ok(()) }
    fn new_user_client(&self, creds: &TaskCredentials, _connect_type: u32, _init_props: Option<&OsValue>) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(IoSurfaceSharedUserClient {
            registry: Arc::clone(&self.registry), owner_pid: creds.pid,
            last_surface_id: AtomicU32::new(0), notify_port: IrqSpinLock::new(None),
            hot_cache: IrqSpinLock::new(([(0, None), (0, None), (0, None), (0, None)], 0)),
        }))
    }
}

type ClientSurfaceCacheSlot = (u32, Option<Arc<SharedIoSurfaceBacking>>);

pub struct IoSurfaceSharedUserClient {
    registry: Arc<IoSurfaceSharedRegistry>,
    owner_pid: u32,
    last_surface_id: AtomicU32,
    notify_port: IrqSpinLock<Option<(Arc<IpcPort>, u64)>>,
    hot_cache: IrqSpinLock<([ClientSurfaceCacheSlot; 4], usize)>,
}

impl IoSurfaceSharedUserClient {
    fn read_sid(args: &MethodArgs<'_>) -> Result<u32, KernReturn> {
        args.scalars_in.first().copied().map(|v| v as u32).or_else(|| read_le_u32(args.struct_in, 0)).filter(|&id| id != 0).ok_or(KernReturn::IoBadArgument)
    }
    fn resolve_mem_sid(&self, memory_type: u32) -> u32 {
        let raw = memory_type & K_IOSURFACE_MEMTYPE_ID_MASK;
        if raw == 0 { self.last_surface_id.load(Ordering::Acquire) } else { raw }
    }
    fn cache_put(&self, surf: &Arc<SharedIoSurfaceBacking>) {
        let sid = surf.surface_id;
        let mut g = self.hot_cache.lock();
        for slot in &mut g.0 {
            if slot.0 == sid { slot.1 = Some(Arc::clone(surf)); return; }
        }
        let idx = g.1 & 3;
        g.0[idx] = (sid, Some(Arc::clone(surf)));
        g.1 = (idx + 1) & 3;
    }
    pub fn release_port_token(&self, token: u64) {
        self.registry.release_port_token(token);
        for slot in &mut self.hot_cache.lock().0 {
            if slot.1.as_ref().is_some_and(|s| !s.is_alive()) { *slot = (0, None); }
        }
    }
    fn cache_invalidate(&self, sid: u32) {
        let mut g = self.hot_cache.lock();
        for slot in &mut g.0 { if slot.0 == sid { *slot = (0, None); } }
    }
    fn get_surface_cached(&self, sid: u32) -> Option<Arc<SharedIoSurfaceBacking>> {
        if sid == 0 { return None; }
        {
            let mut g = self.hot_cache.lock();
            for idx in 0..4 {
                if g.0[idx].0 == sid {
                    if let Some(ref arc) = g.0[idx].1 {
                        if arc.is_alive() { let hit = Arc::clone(arc); g.1 = (idx + 1) & 3; return Some(hit); }
                    }
                    g.0[idx] = (0, None);
                    break;
                }
            }
        }
        let surf = self.registry.get_surface(sid)?;
        self.cache_put(&surf);
        Some(surf)
    }
    fn emit_reply(&self, surf: &Arc<SharedIoSurfaceBacking>, args: &mut MethodArgs<'_>) {
        self.last_surface_id.store(surf.surface_id, Ordering::Release);
        self.cache_put(surf);
        args.scalars_out.extend_from_slice(&[surf.surface_id as u64, surf.spec.alloc_size as u64, surf.spec.bytes_per_row as u64, (surf.spec.alloc_size / PAGE_SIZE).max(1) as u64]);
        args.struct_out.extend_from_slice(&surf.encode_client_data(0, 0, 0, K_IOSURFACE_MIN_LOCK_RESULT_SIZE));
    }
    fn handle_set_value(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.struct_in.len() < 8 { return Err(KernReturn::IoBadArgument); }
        let sid = read_le_u32(args.struct_in, 0).ok_or(KernReturn::IoBadArgument)?;
        let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
        let parsed = if args.struct_in.len() > 12 {
            decode_auto(&args.struct_in[12..]).or_else(|_| decode_auto(&args.struct_in[8..]))
        } else {
            decode_auto(&args.struct_in[8..])
        }.map_err(|_| KernReturn::IoBadArgument)?;
        let (gen, ser_len) = {
            let mut m = surf.meta.lock();
            match parsed {
                OsValue::Array(items) if items.len() >= 2 => {
                    if let Some(key) = items[1].as_str() { m.upsert_value(key, items[0].clone()); }
                }
                OsValue::Dict(entries) => {
                    for (k, v) in entries { m.upsert_value(&k, v); }
                }
                _ => return Err(KernReturn::IoBadArgument),
            }
            m.value_gen = (m.value_gen.wrapping_add(2)) | 1;
            (m.value_gen, (m.approx_ser_len.saturating_add(32) as u32).max(1))
        };
        { let mut st = surf.state_page.lock(); st.write_u32(0x20, gen); st.write_u32(0x28, ser_len); }
        args.struct_out.extend_from_slice(&gen.to_le_bytes());
        Ok(())
    }
    fn handle_copy_value(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
        let (gen, bin) = { let m = surf.meta.lock(); (m.value_gen, encode_binary(&m.values.to_os_value()).map_err(|_| KernReturn::Failure)?) };
        args.struct_out.extend_from_slice(&0u32.to_le_bytes());
        args.struct_out.extend_from_slice(&gen.to_le_bytes());
        args.struct_out.extend_from_slice(&0u32.to_le_bytes());
        args.struct_out.extend_from_slice(&bin);
        Ok(())
    }
    fn handle_remove_value(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        if args.struct_in.is_empty() && args.scalars_in.len() >= 2 { return self.handle_set_purgeable(args); }
        if args.struct_in.len() < 8 { return Err(KernReturn::IoBadArgument); }
        let sid = read_le_u32(args.struct_in, 0).ok_or(KernReturn::IoBadArgument)?;
        let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
        let raw_key = if args.struct_in.len() > 12 && args.struct_in[4..12] == [0; 8] { &args.struct_in[12..] } else { &args.struct_in[8..] };
        let nul_pos = raw_key.iter().position(|&b| b == 0).unwrap_or(raw_key.len());
        let key_str = core::str::from_utf8(&raw_key[..nul_pos]).unwrap_or("");
        let (gen, ser_len) = {
            let mut m = surf.meta.lock();
            if key_str.is_empty() {
                m.values = PropMap::new();
                m.approx_ser_len = 8;
            } else if let Some(removed) = m.values.remove(key_str) {
                let cost = 4 + ((key_str.len() + 4) & !3) + approx_osvalue_wire_bytes(&removed);
                m.approx_ser_len = m.approx_ser_len.saturating_sub(cost).max(8);
            }
            m.value_gen = (m.value_gen.wrapping_add(2)) | 1;
            (m.value_gen, (m.approx_ser_len.saturating_add(32) as u32).max(1))
        };
        { let mut st = surf.state_page.lock(); st.write_u32(0x20, gen); st.write_u32(0x28, ser_len); }
        args.struct_out.extend_from_slice(&gen.to_le_bytes());
        Ok(())
    }
    fn handle_set_purgeable(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let sid = Self::read_sid(args)?;
        let new_state = args.scalars_in.get(1).copied().unwrap_or(0) as u32;
        if new_state > K_IOSURFACE_PURGEABLE_KEEP_CURRENT { return Err(KernReturn::IoBadArgument); }
        let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
        let mut m = surf.meta.lock();
        let old = m.purgeable_state;
        if new_state != K_IOSURFACE_PURGEABLE_KEEP_CURRENT { m.purgeable_state = new_state; }
        args.scalars_out.push(old as u64);
        Ok(())
    }
}

impl UserClient for IoSurfaceSharedUserClient {
    fn client_class_name(&self) -> &'static str { "IOSurfaceRootUserClient" }
    fn method_table(&self) -> &'static [MethodSpec] { &IOSURFACE_EXT_METHODS }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOSURFACE_SEL_CREATE | K_IOSURFACE_SEL_CREATE_FAST_PATH
            | K_IOSURFACE_SEL_WRAP_CLIENT_MEM | K_IOSURFACE_SEL_CREATE_OR_ACCEL_EXT => {
                let surf = self.registry.create_surface(self.owner_pid, IoSurfaceCreateSpec::decode_from_method_args(args)?)?;
                self.emit_reply(&surf, args);
                Ok(())
            }
            K_IOSURFACE_SEL_RELEASE => {
                let sid = Self::read_sid(args)?;
                self.cache_invalidate(sid);
                args.scalars_out.push(u64::from(self.registry.release_surface_for_task(self.owner_pid, sid)?));
                Ok(())
            }
            K_IOSURFACE_SEL_LOCK | K_IOSURFACE_SEL_UNLOCK => {
                let sid = Self::read_sid(args)?;
                let opts = args.scalars_in.get(1).copied().map(|v| v as u32).or_else(|| read_le_u32(args.struct_in, 4)).unwrap_or(0);
                let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
                let seed = if selector == K_IOSURFACE_SEL_LOCK { surf.lock_fast(opts) } else { surf.unlock_fast(opts) };
                args.scalars_out.push(seed as u64);
                args.struct_out.extend_from_slice(&seed.to_le_bytes());
                Ok(())
            }
            K_IOSURFACE_SEL_LOOKUP => { let surf = self.registry.lookup_surface_for_task(self.owner_pid, Self::read_sid(args)?)?; self.emit_reply(&surf, args); Ok(()) }
            K_IOSURFACE_SEL_SET_YCBCR_MATRIX => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                let matrix = args.scalars_in.get(1).copied().unwrap_or(0) as u32;
                surf.meta.lock().ycbcr_matrix = matrix;
                surf.state_page.lock().write_u32(0x24, matrix);
                Ok(())
            }
            K_IOSURFACE_SEL_SET_VALUE => self.handle_set_value(args),
            K_IOSURFACE_SEL_COPY_VALUE => self.handle_copy_value(args),
            K_IOSURFACE_SEL_REMOVE_VALUE => self.handle_remove_value(args),
            K_IOSURFACE_SEL_BIND_ACCEL => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                let accel_id = args.scalars_in.get(1).copied().unwrap_or(0) as u16;
                surf.meta.lock().bound_accel_id = accel_id;
                surf.state_page.lock().write_u16(0x08, accel_id);
                Ok(())
            }
            K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT => {
                if args.scalars_in.is_empty() && args.struct_in.is_empty() { args.struct_out.extend_from_slice(&encode_iosurface_limits_wire()); }
                else { args.scalars_out.push(self.registry.create_mach_port_token(Self::read_sid(args)?)?); }
                Ok(())
            }
            K_IOSURFACE_SEL_INCREMENT_USE_COUNT => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(surf.increment_use_for_task(self.owner_pid) as u64);
                Ok(())
            }
            K_IOSURFACE_SEL_DECREMENT_USE_COUNT => {
                let sid = Self::read_sid(args)?;
                let rem = self.registry.decrement_use_count_for_task(self.owner_pid, sid)?;
                if rem == 0 { self.cache_invalidate(sid); }
                args.scalars_out.push(rem as u64);
                Ok(())
            }
            K_IOSURFACE_SEL_IS_IN_USE => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(u64::from(surf.use_count() > 0));
                Ok(())
            }
            K_IOSURFACE_SEL_SET_SURFACE_NOTIFY | K_IOSURFACE_SEL_REMOVE_SURFACE_NOTIFY => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                surf.meta.lock().zero_use_notify = if selector == K_IOSURFACE_SEL_SET_SURFACE_NOTIFY { self.notify_port.lock().clone() } else { None };
                Ok(())
            }
            K_IOSURFACE_SEL_SET_PURGEABLE => self.handle_set_purgeable(args),
            K_IOSURFACE_SEL_SET_TIMESTAMP | K_IOSURFACE_SEL_SET_INDEXED_TIMESTAMP => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                let (idx, ts) = if selector == K_IOSURFACE_SEL_SET_INDEXED_TIMESTAMP {
                    ((args.scalars_in.get(1).copied().unwrap_or(0) as usize) & 3, args.scalars_in.get(2).copied().unwrap_or(0))
                } else { (0, args.scalars_in.get(1).copied().unwrap_or(0)) };
                surf.meta.lock().timestamps[idx] = ts;
                surf.timestamp_page.lock().write_u64(idx * 8, ts);
                Ok(())
            }
            K_IOSURFACE_SEL_SET_BULK_ATTACHMENTS => {
                if args.struct_in.len() < 0x88 { return Err(KernReturn::IoBadArgument); }
                let (sid, valid_sz) = if args.struct_in.len() >= K_IOSURFACE_BULK_WIRE_SIZE {
                    (read_le_u32(args.struct_in, 0x88).ok_or(KernReturn::IoBadArgument)?, (read_le_u64(args.struct_in, 0x78).unwrap_or(0) as usize).min(K_IOSURFACE_BULK_PAYLOAD_SIZE))
                } else {
                    (read_le_u32(args.struct_in, 0x80).ok_or(KernReturn::IoBadArgument)?, (read_le_u64(args.struct_in, 0x70).unwrap_or(0) as usize).min(0x70))
                };
                let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
                surf.meta.lock().bulk_attachments[..valid_sz].copy_from_slice(&args.struct_in[..valid_sz]);
                surf.state_page.lock().write_bytes(0x30, &args.struct_in[..valid_sz]);
                Ok(())
            }
            K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT => { args.scalars_out.push(self.registry.create_mach_port_token(Self::read_sid(args)?)?); Ok(()) }
            K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT => {
                let tok = args.scalars_in.first().copied().or_else(|| read_le_u64(args.struct_in, 0)).ok_or(KernReturn::IoBadArgument)?;
                let surf = self.registry.lookup_from_mach_port_token(self.owner_pid, tok, false)?;
                self.emit_reply(&surf, args);
                Ok(())
            }
            19 => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                args.scalars_out.push(surf.use_count() as u64);
                Ok(())
            }
            8 | 21..=23 | 25 | 26 | 28..=32 | 36..=44 | 46..=55 => Ok(()),
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn call_trap(&self, index: u32, p1: u64, p2: u64, _p3: u64, _p4: u64, _p5: u64, _p6: u64) -> Result<u64, KernReturn> {
        let sid = p1 as u32;
        match index {
            0 => { let _ = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?.increment_use_for_task(self.owner_pid); Ok(0) }
            1 => {
                if self.registry.decrement_use_count_for_task(self.owner_pid, sid)? == 0 {
                    self.cache_invalidate(sid);
                }
                Ok(0)
            }
            2 => Ok(self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?.lock_fast(p2 as u32) as u64),
            3 => Ok(self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?.unlock_fast(p2 as u32) as u64),
            4 => { let _ = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?; Ok(0) }
            5 => { self.cache_invalidate(sid); let _ = self.registry.release_surface_for_task(self.owner_pid, sid)?; Ok(0) }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(&self, memory_type: u32, _flags: u32) -> Result<SharedMemGrant, KernReturn> {
        let sid = self.resolve_mem_sid(memory_type);
        if sid == 0 { return Err(KernReturn::IoNotFound); }
        let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
        let frames = if (memory_type & K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT) != 0 { surf.state_page_phys_frames() }
            else if (memory_type & K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT) != 0 { surf.timestamp_page_phys_frames() }
            else { surf.phys_frames() };
        Ok(SharedMemGrant::new(frames, true))
    }

    fn client_memory_attrs(&self, memory_type: u32) -> (MemCacheMode, usize, usize) {
        let mode = self.get_surface_cached(self.resolve_mem_sid(memory_type)).map(|s| match s.spec.cache_mode {
            1 => MemCacheMode::Uncacheable, 4 => MemCacheMode::WriteCombining, _ => MemCacheMode::WriteBack,
        }).unwrap_or(MemCacheMode::WriteBack);
        (mode, 0, 0)
    }

    fn register_notification_port_arc(&self, _notify_type: u32, port: Arc<IpcPort>, refcon: u64) -> Result<(), KernReturn> {
        *self.notify_port.lock() = Some((port, refcon));
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, _props: &OsValue) -> Result<(), KernReturn> { Ok(()) }

    fn client_close(&self) {
        *self.notify_port.lock() = None;
        *self.hot_cache.lock() = ([(0, None), (0, None), (0, None), (0, None)], 0);
        let _ = self.registry.detach_process(self.owner_pid);
    }

    fn release_mach_port_token(&self, token: u64) {
        self.release_port_token(token);
    }
}

pub fn register_shared_iosurface_roots(
    io_registry: &Arc<IoRegistry>,
) -> (Arc<IoSurfaceSharedRegistry>, Arc<RegistryEntry>, Arc<RegistryEntry>) {
    let shared_reg = Arc::new(IoSurfaceSharedRegistry::new());
    set_global_shared_iosurface_registry(Arc::clone(&shared_reg));
    let root_node = RegistryEntry::with_service("IOSurfaceRoot", "com.apple.iokit.IOSurface", Arc::new(IoSurfaceSharedRootService::new(Arc::clone(&shared_reg))));
    let core_node = RegistryEntry::with_service("IOCoreSurfaceRoot", "com.apple.iokit.IOSurface", Arc::new(IoSurfaceSharedRootService::new_core_alias(Arc::clone(&shared_reg))));
    RegistryEntry::attach_child(io_registry.root(), Arc::clone(&root_node));
    RegistryEntry::attach_child(io_registry.root(), Arc::clone(&core_node));
    (shared_reg, root_node, core_node)
}
