#![forbid(unsafe_code)]

//! `IOSurfaceRoot` Darwin 24 (`IOSurface-372`) selector constants, plane/surface creation specs,
//! snapshot structs, and limits wire encoder.

use alloc::vec;
use alloc::vec::Vec;
use rio_kit::MethodArgs;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{decode_auto, OsValue};

use super::{put_u32, put_u64, read_le_u32};
use crate::consts::fourcc;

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
pub const K_IOSURFACE_SEL_SET_COREVIDEO_BRIDGED_KEYS: u32 = 57;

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
pub const K_IOSURFACE_BULK_PAYLOAD_SIZE_D25: usize = 0x84;
pub const K_IOSURFACE_BULK_WIRE_SIZE_D25: usize = 0xA0;
pub const K_IOSURFACE_STATE_BULK_OFF_D24: usize = 0x30;
pub const K_IOSURFACE_STATE_BULK_OFF_D25: usize = 0x34;
pub const K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT: u32 = 0x8000_0000;
pub const K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT: u32 = 0x4000_0000;
pub const K_IOSURFACE_MEMTYPE_ID_MASK: u32 = 0x3FFF_FFFF;
pub const K_IOSURFACE_USE_ZERO_NOTIFY_MSG_ID: i32 = 0x1000_0055;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoSurfacePlaneSpec {
    pub width: u32,
    pub height: u32,
    pub bytes_per_element: u16,
    pub element_width: u8,
    pub element_height: u8,
    pub component_count: u8,
    pub component_bit_depths: [u8; 8],
    pub component_names: [u8; 8],
    pub component_ranges: [u8; 8],
    pub bytes_per_row: u32,
    pub base: u32,
    pub offset: u32,
    pub size: u32,
    pub ext_right: u32,
    pub ext_bottom: u32,
    pub ext_left: u32,
    pub ext_top: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSurfaceCreateSpec {
    pub width: u32,
    pub height: u32,
    pub bytes_per_element: u16,
    pub element_width: u8,
    pub element_height: u8,
    pub bytes_per_row: u32,
    pub alloc_size: usize,
    pub buffer_offset: u32,
    pub pixel_format: u32,
    pub cache_mode: u32,
    pub subsampling: u32,
    pub parent_id: u32,
    pub is_global: bool,
    pub is_planar: bool,
    pub planes: Vec<IoSurfacePlaneSpec>,
    pub creation_properties: Option<OsValue>,
}

fn align_up_u32(val: u32, align: u32) -> Option<u32> {
    val.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn align_up_usize(val: usize, align: usize) -> Option<usize> {
    val.checked_add(align - 1).map(|v| v & !(align - 1))
}

fn dict_u32(dict: &OsValue, key: &str) -> Option<u32> {
    dict.dict_get(key)?
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
}

fn dict_u8_array8(dict: &OsValue, key: &str) -> ([u8; 8], usize) {
    let mut out = [0u8; 8];
    let Some(OsValue::Array(arr)) = dict.dict_get(key) else {
        return (out, 0);
    };
    let n = arr.len().min(8);
    for (i, item) in arr.iter().take(n).enumerate() {
        out[i] = item.as_u64().unwrap_or(0) as u8;
    }
    (out, n)
}

impl IoSurfaceCreateSpec {
    pub fn from_raw_geometry(
        width: u32,
        height: u32,
        bytes_per_element: u32,
        bytes_per_row_hint: u32,
        alloc_size_hint: usize,
        pixel_format: u32,
        cache_mode: u32,
    ) -> Result<Self, KernReturn> {
        if width == 0 || height == 0 || width > K_IOSURFACE_MAX_DIM || height > K_IOSURFACE_MAX_DIM {
            return Err(KernReturn::IoBadArgument);
        }
        let bpe = if bytes_per_element == 0 { 4 } else { bytes_per_element };
        if !(1..=16).contains(&bpe) {
            return Err(KernReturn::IoBadArgument);
        }
        let min_row = width.checked_mul(bpe).ok_or(KernReturn::IoBadArgument)?;
        // Match real macOS `IOSurface`: honor an explicit caller-provided `IOSurfaceBytesPerRow`
        // (`>= width * bpe`) verbatim — e.g. SkyLight `captureWindowList` (`WSPaddedRowbytes`)
        // aborts pixel copy if `IOSurfaceGetBytesPerRow` exceeds its `vm_allocate` target stride!
        // Only round up to `K_IOSURFACE_ROW_ALIGN_BYTES` (64B) when the caller omits `bytesPerRow`.
        let stride = if bytes_per_row_hint >= min_row {
            bytes_per_row_hint
        } else {
            align_up_u32(min_row, K_IOSURFACE_ROW_ALIGN_BYTES).ok_or(KernReturn::IoBadArgument)?
        };
        let plane_bytes = (stride as usize)
            .checked_mul(height as usize)
            .ok_or(KernReturn::IoBadArgument)?;
        let alloc_size = align_up_usize(alloc_size_hint.max(plane_bytes).max(PAGE_SIZE), PAGE_SIZE)
            .ok_or(KernReturn::IoBadArgument)?;
        if alloc_size / PAGE_SIZE > K_IOSURFACE_MAX_PAGES_PER_SURFACE {
            return Err(KernReturn::ResourceShortage);
        }
        let fmt = if pixel_format == 0 { K_IOSURFACE_PIXEL_FORMAT_BGRA } else { pixel_format };
        let comp = if bpe >= 4 { 4 } else { bpe as u8 };
        let size = u32::try_from(plane_bytes).map_err(|_| KernReturn::IoBadArgument)?;
        let p0 = IoSurfacePlaneSpec {
            width,
            height,
            bytes_per_element: bpe as u16,
            element_width: 1,
            element_height: 1,
            component_count: comp,
            component_bit_depths: [0; 8],
            component_names: [0; 8],
            component_ranges: [0; 8],
            bytes_per_row: stride,
            base: 0,
            offset: 0,
            size,
            ext_right: 0,
            ext_bottom: 0,
            ext_left: 0,
            ext_top: 0,
        };
        Ok(Self {
            width,
            height,
            bytes_per_element: bpe as u16,
            element_width: 1,
            element_height: 1,
            bytes_per_row: stride,
            alloc_size,
            buffer_offset: 0,
            pixel_format: fmt,
            cache_mode,
            subsampling: 0,
            parent_id: 0,
            is_global: true,
            is_planar: false,
            planes: vec![p0],
            creation_properties: None,
        })
    }

    pub fn decode_from_method_args(args: &MethodArgs<'_>) -> Result<Self, KernReturn> {
        let parent_id = args.scalars_in.first().copied().unwrap_or(0) as u32;
        if !args.struct_in.is_empty() {
            if let Ok(os_val) = decode_auto(args.struct_in) {
                return Self::from_os_dict(&os_val, parent_id);
            }
            if args.struct_in.len() >= K_IOSURFACE_FAST_CREATE_WIRE_SIZE {
                let mut spec = Self::from_raw_geometry(
                    read_le_u32(args.struct_in, 8).unwrap_or(0),
                    read_le_u32(args.struct_in, 12).unwrap_or(0),
                    read_le_u32(args.struct_in, 20).unwrap_or(4),
                    read_le_u32(args.struct_in, 24).unwrap_or(0),
                    read_le_u32(args.struct_in, 28).unwrap_or(0) as usize,
                    read_le_u32(args.struct_in, 16).unwrap_or(0),
                    0,
                )?;
                spec.parent_id = parent_id;
                return Ok(spec);
            }
        }
        if args.scalars_in.len() >= 2 {
            let bpe = args.scalars_in.get(2).copied().unwrap_or(4) as u32;
            let fmt = args
                .scalars_in
                .get(3)
                .copied()
                .unwrap_or(K_IOSURFACE_PIXEL_FORMAT_BGRA as u64) as u32;
            return Self::from_raw_geometry(
                args.scalars_in[0] as u32,
                args.scalars_in[1] as u32,
                bpe,
                0,
                0,
                fmt,
                0,
            );
        }
        Err(KernReturn::IoBadArgument)
    }

    pub fn from_os_dict(dict: &OsValue, parent_id: u32) -> Result<Self, KernReturn> {
        let (width, height) = (
            dict_u32(dict, "IOSurfaceWidth").ok_or(KernReturn::IoBadArgument)?,
            dict_u32(dict, "IOSurfaceHeight").ok_or(KernReturn::IoBadArgument)?,
        );
        let (bpe, bpr) = (
            dict_u32(dict, "IOSurfaceBytesPerElement").unwrap_or(4),
            dict_u32(dict, "IOSurfaceBytesPerRow").unwrap_or(0),
        );
        let alloc_sz = dict
            .dict_get("IOSurfaceAllocSize")
            .and_then(OsValue::as_u64)
            .unwrap_or(0) as usize;
        let pix_fmt =
            dict_u32(dict, "IOSurfacePixelFormat").unwrap_or(K_IOSURFACE_PIXEL_FORMAT_BGRA);
        let mut spec = Self::from_raw_geometry(
            width,
            height,
            bpe,
            bpr,
            alloc_sz,
            pix_fmt,
            dict_u32(dict, "IOSurfaceCacheMode").unwrap_or(0),
        )?;
        spec.buffer_offset = dict_u32(dict, "IOSurfaceOffset").unwrap_or(0);
        spec.subsampling = dict_u32(dict, "IOSurfaceSubsampling").unwrap_or(0);
        spec.parent_id = parent_id;
        spec.creation_properties = Some(dict.clone());
        if let Some(OsValue::Bool(b)) = dict.dict_get("IOSurfaceIsGlobal") {
            spec.is_global = *b;
        }
        if let Some(OsValue::Array(arr)) = dict.dict_get("IOSurfacePlaneInfo") {
            if !arr.is_empty() && arr.len() <= K_IOSURFACE_MAX_PLANES {
                let (mut planes, mut total_needed) = (Vec::with_capacity(arr.len()), 0usize);
                for item in arr {
                    let (pw, ph) = (
                        dict_u32(item, "IOSurfacePlaneWidth").unwrap_or(width),
                        dict_u32(item, "IOSurfacePlaneHeight").unwrap_or(height),
                    );
                    let pbpe = dict_u32(item, "IOSurfacePlaneBytesPerElement").unwrap_or(bpe);
                    if pw == 0 || ph == 0 || !(1..=16).contains(&pbpe) {
                        return Err(KernReturn::IoBadArgument);
                    }
                    let min_pr = pw.checked_mul(pbpe).ok_or(KernReturn::IoBadArgument)?;
                    let explicit_pbpr = dict_u32(item, "IOSurfacePlaneBytesPerRow").unwrap_or(0);
                    // Honor explicit caller `IOSurfacePlaneBytesPerRow` (`>= pw * pbpe`) so
                    // planar `420v` video frames match caller plane offsets without skew/overlap.
                    let pbpr = if explicit_pbpr >= min_pr {
                        explicit_pbpr
                    } else {
                        align_up_u32(min_pr, K_IOSURFACE_ROW_ALIGN_BYTES)
                            .ok_or(KernReturn::IoBadArgument)?
                    };
                    let poff =
                        dict_u32(item, "IOSurfacePlaneOffset").unwrap_or(total_needed as u32);
                    let pbase = dict_u32(item, "IOSurfacePlaneBase").unwrap_or(poff);
                    let ext_right =
                        dict_u32(item, "IOSurfacePlaneExtendedPixelsOnRight").unwrap_or(0);
                    let ext_bottom =
                        dict_u32(item, "IOSurfacePlaneExtendedPixelsOnBottom").unwrap_or(0);
                    let ext_left =
                        dict_u32(item, "IOSurfacePlaneExtendedPixelsOnLeft").unwrap_or(0);
                    let ext_top =
                        dict_u32(item, "IOSurfacePlaneExtendedPixelsOnTop").unwrap_or(0);
                    let ext_h = (ph as usize)
                        .saturating_add(ext_top as usize)
                        .saturating_add(ext_bottom as usize);
                    let def_psz = (pbpr as usize)
                        .checked_mul(ext_h)
                        .ok_or(KernReturn::IoBadArgument)?;
                    let psz = dict_u32(item, "IOSurfacePlaneSize")
                        .map(|v| v as usize)
                        .unwrap_or(def_psz)
                        .max(def_psz);
                    total_needed = total_needed
                        .max((pbase as usize).saturating_add(psz))
                        .max((poff as usize).saturating_add(psz));
                    let (bit_depths, bd_cnt) =
                        dict_u8_array8(item, "IOSurfacePlaneComponentBitDepths");
                    let (comp_names, cn_cnt) =
                        dict_u8_array8(item, "IOSurfacePlaneComponentNames");
                    let (comp_ranges, cr_cnt) =
                        dict_u8_array8(item, "IOSurfacePlaneComponentRanges");
                    let explicit_comp = bd_cnt.max(cn_cnt).max(cr_cnt);
                    let comp_cnt = if explicit_comp > 0 {
                        explicit_comp as u8
                    } else if pbpe >= 4 {
                        4
                    } else {
                        pbpe as u8
                    };
                    planes.push(IoSurfacePlaneSpec {
                        width: pw,
                        height: ph,
                        bytes_per_element: pbpe as u16,
                        element_width: dict_u32(item, "IOSurfacePlaneElementWidth").unwrap_or(1)
                            as u8,
                        element_height: dict_u32(item, "IOSurfacePlaneElementHeight").unwrap_or(1)
                            as u8,
                        component_count: comp_cnt,
                        component_bit_depths: bit_depths,
                        component_names: comp_names,
                        component_ranges: comp_ranges,
                        bytes_per_row: pbpr,
                        base: pbase,
                        offset: poff,
                        size: u32::try_from(psz).map_err(|_| KernReturn::IoBadArgument)?,
                        ext_right,
                        ext_bottom,
                        ext_left,
                        ext_top,
                    });
                }
                let final_alloc = align_up_usize(spec.alloc_size.max(total_needed), PAGE_SIZE)
                    .ok_or(KernReturn::IoBadArgument)?;
                if final_alloc / PAGE_SIZE > K_IOSURFACE_MAX_PAGES_PER_SURFACE {
                    return Err(KernReturn::ResourceShortage);
                }
                spec.alloc_size = final_alloc;
                spec.is_planar = true;
                spec.planes = planes;
            }
        }
        Ok(spec)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSurfaceSnapshot {
    pub surface_id: u32,
    pub creator_pid: u32,
    pub width: u32,
    pub height: u32,
    pub bytes_per_row: u32,
    pub alloc_size: usize,
    pub pixel_format: u32,
    pub plane_count: usize,
    pub seed: u32,
    pub use_count: u32,
    pub purgeable_state: u32,
    pub client_ref_total: u32,
    pub mach_port_tokens: u32,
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
