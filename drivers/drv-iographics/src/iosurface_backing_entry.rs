#![forbid(unsafe_code)]

//! `SharedIoSurfaceBacking` per-surface atomic lock/seed/use-count state, pixel/state/timestamp
//! `SharedPageBuffer` backing frames, mutable metadata dictionary, and client wire encoder.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::IpcPort;
use rxnu_osserialize::{OsValue, PropMap};

use super::{
    IoSurfaceCreateSpec, IoSurfaceSnapshot, K_IOSURFACE_BULK_PAYLOAD_SIZE_D25,
    K_IOSURFACE_CLIENT_HEADER_SIZE, K_IOSURFACE_LOCK_READ_ONLY, K_IOSURFACE_PLANE_CLIENT_SIZE,
    K_IOSURFACE_PURGEABLE_NONVOLATILE,
};
use crate::wire::SharedPageBuffer;

pub(crate) fn read_le_u32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_le_u64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub(crate) fn put_u32(dst: &mut [u8], off: usize, v: u32) {
    dst[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn put_u64(dst: &mut [u8], off: usize, v: u64) {
    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn approx_osvalue_wire_bytes(v: &OsValue) -> usize {
    match v {
        OsValue::Bool(_) => 4,
        OsValue::Number { .. } => 12,
        OsValue::Symbol(s) | OsValue::Str(s) => 4 + ((s.len() + 4) & !3),
        OsValue::Data(b) => 4 + ((b.len() + 3) & !3),
        OsValue::Array(items) | OsValue::Set(items) => {
            4 + items.iter().map(approx_osvalue_wire_bytes).sum::<usize>()
        }
        OsValue::Dict(entries) => {
            4 + entries
                .iter()
                .map(|(k, val)| 4 + ((k.len() + 4) & !3) + approx_osvalue_wire_bytes(val))
                .sum::<usize>()
        }
    }
}

pub(crate) struct SurfaceMutableMeta {
    pub(crate) per_task_refs: BTreeMap<u32, u32>,
    pub(crate) per_task_use: BTreeMap<u32, u32>,
    pub(crate) mach_port_refs: u32,
    pub(crate) purgeable_state: u32,
    pub(crate) ycbcr_matrix: u32,
    pub(crate) bound_accel_id: u16,
    pub(crate) value_gen: u32,
    pub(crate) approx_ser_len: usize,
    pub(crate) values: PropMap,
    pub(crate) bulk_attachments: [u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25],
    pub(crate) timestamps: [u64; 4],
    pub(crate) zero_use_notify: Option<(Arc<IpcPort>, u64)>,
}

impl SurfaceMutableMeta {
    pub(crate) fn upsert_value(&mut self, key: &str, val: OsValue) {
        let new_cost = approx_osvalue_wire_bytes(&val);
        if let Some(old) = self.values.get(key) {
            self.approx_ser_len = self
                .approx_ser_len
                .saturating_sub(approx_osvalue_wire_bytes(old))
                .saturating_add(new_cost);
        } else {
            self.approx_ser_len = self
                .approx_ser_len
                .saturating_add(4 + ((key.len() + 4) & !3) + new_cost);
        }
        self.values.insert(key, val);
    }
}

pub struct SharedIoSurfaceBacking {
    pub surface_id: u32,
    pub creator_pid: u32,
    pub spec: IoSurfaceCreateSpec,
    pub trace_id: u64,
    pub(crate) alive: AtomicBool,
    atomic_seed: AtomicU32,
    atomic_readers: AtomicU32,
    atomic_write_locked: AtomicBool,
    pub(crate) atomic_use_count: AtomicU32,
    pub(crate) pixel_backing: IrqSpinLock<SharedPageBuffer>,
    pub(crate) state_page: IrqSpinLock<SharedPageBuffer>,
    pub(crate) timestamp_page: IrqSpinLock<SharedPageBuffer>,
    pub(crate) meta: IrqSpinLock<SurfaceMutableMeta>,
}

impl SharedIoSurfaceBacking {
    pub(crate) fn new(
        surface_id: u32,
        creator_pid: u32,
        spec: IoSurfaceCreateSpec,
        trace_id: u64,
    ) -> Self {
        let pixel_buf = SharedPageBuffer::new((spec.alloc_size / PAGE_SIZE).max(1));
        let mut st = SharedPageBuffer::new(1);
        st.write_u64(0x00, trace_id);
        st.write_u32(0x0C, 1);
        st.write_u32(0x20, 1);
        st.write_u32(0x28, 1);
        st.write_u8(0x2D, 1);
        let mut per_task_refs = BTreeMap::new();
        per_task_refs.insert(creator_pid, 1);
        let mut meta = SurfaceMutableMeta {
            per_task_refs,
            per_task_use: BTreeMap::new(),
            mach_port_refs: 0,
            purgeable_state: K_IOSURFACE_PURGEABLE_NONVOLATILE,
            ycbcr_matrix: 0,
            bound_accel_id: 0,
            value_gen: 1,
            approx_ser_len: 8,
            values: PropMap::new(),
            bulk_attachments: [0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25],
            timestamps: [0u64; 4],
            zero_use_notify: None,
        };
        if let Some(ref cp) = spec.creation_properties {
            meta.upsert_value("CreationProperties", cp.clone());
            st.write_u32(0x28, (meta.approx_ser_len.saturating_add(32) as u32).max(1));
        }
        Self {
            surface_id,
            creator_pid,
            spec,
            trace_id,
            alive: AtomicBool::new(true),
            atomic_seed: AtomicU32::new(1),
            atomic_readers: AtomicU32::new(0),
            atomic_write_locked: AtomicBool::new(false),
            atomic_use_count: AtomicU32::new(0),
            pixel_backing: IrqSpinLock::new(pixel_buf),
            state_page: IrqSpinLock::new(st),
            timestamp_page: IrqSpinLock::new(SharedPageBuffer::new(1)),
            meta: IrqSpinLock::new(meta),
        }
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
    #[inline]
    pub fn use_count(&self) -> u32 {
        self.atomic_use_count.load(Ordering::Acquire)
    }
    #[inline]
    pub fn is_write_locked(&self) -> bool {
        self.atomic_write_locked.load(Ordering::Acquire)
    }
    #[inline]
    pub fn reader_lock_count(&self) -> u32 {
        self.atomic_readers.load(Ordering::Acquire)
    }

    #[inline]
    pub fn lock_fast(&self, options: u32) -> u32 {
        if (options & K_IOSURFACE_LOCK_READ_ONLY) != 0 {
            let _ = self
                .atomic_readers
                .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                    Some(r.saturating_add(1))
                });
        } else {
            self.atomic_write_locked.store(true, Ordering::Release);
        }
        self.seed()
    }

    #[inline]
    pub fn unlock_fast(&self, options: u32) -> u32 {
        if (options & K_IOSURFACE_LOCK_READ_ONLY) != 0 {
            let _ = self
                .atomic_readers
                .try_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                    Some(r.saturating_sub(1))
                });
            self.seed()
        } else {
            self.atomic_write_locked.store(false, Ordering::Release);
            let next = self.atomic_seed.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            self.state_page.lock().write_u32(0x0C, next);
            next
        }
    }

    #[inline]
    pub fn increment_use_fast(&self) -> u32 {
        self.increment_use_for_task(self.creator_pid)
    }

    pub fn increment_use_for_task(&self, pid: u32) -> u32 {
        let mut m = self.meta.lock();
        let slot = m.per_task_use.entry(pid).or_insert(0);
        *slot = slot.saturating_add(1);
        let next = self
            .atomic_use_count
            .try_update(Ordering::AcqRel, Ordering::Acquire, |u| {
                Some(u.saturating_add(1))
            })
            .unwrap_or(0)
            .saturating_add(1);
        self.state_page.lock().write_u64(0x18, next as u64);
        next
    }

    pub fn phys_frames(&self) -> Vec<u64> {
        self.pixel_backing.lock().phys_frames()
    }
    pub fn state_page_phys_frames(&self) -> Vec<u64> {
        self.state_page.lock().phys_frames()
    }
    pub fn timestamp_page_phys_frames(&self) -> Vec<u64> {
        self.timestamp_page.lock().phys_frames()
    }
    pub fn seed(&self) -> u32 {
        self.atomic_seed.load(Ordering::Acquire)
    }
    pub fn write_pixels(&self, offset: usize, data: &[u8]) {
        self.pixel_backing.lock().write_bytes(offset, data);
    }
    pub fn read_pixels(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        self.pixel_backing.lock().read_bytes_vec(offset, len)
    }

    pub fn snapshot(&self) -> IoSurfaceSnapshot {
        let m = self.meta.lock();
        IoSurfaceSnapshot {
            surface_id: self.surface_id,
            creator_pid: self.creator_pid,
            width: self.spec.width,
            height: self.spec.height,
            bytes_per_row: self.spec.bytes_per_row,
            alloc_size: self.spec.alloc_size,
            pixel_format: self.spec.pixel_format,
            plane_count: self.spec.planes.len(),
            seed: self.seed(),
            use_count: self.use_count(),
            purgeable_state: m.purgeable_state,
            client_ref_total: m.per_task_refs.values().copied().sum(),
            mach_port_tokens: m.mach_port_refs,
        }
    }

    pub fn encode_client_data(
        &self,
        user_addr: u64,
        shared_state_va: u64,
        timestamp_va: u64,
        min_out_size: usize,
    ) -> Vec<u8> {
        let planes_len = self.spec.planes.len().max(1);
        let wire_plane_count = if self.spec.is_planar {
            self.spec.planes.len() as u32
        } else {
            0u32
        };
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
        put_u32(&mut out, 0x58, wire_plane_count);
        out[0x60..0x62].copy_from_slice(&self.spec.bytes_per_element.to_le_bytes());
        out[0x62] = self.spec.element_width;
        out[0x63] = self.spec.element_height;
        put_u32(&mut out, 0x68, self.seed());
        put_u32(&mut out, 0x6C, self.spec.subsampling);
        put_u64(&mut out, 0x70, self.trace_id);
        for (idx, p) in self.spec.planes.iter().enumerate() {
            let b = K_IOSURFACE_CLIENT_HEADER_SIZE + idx * K_IOSURFACE_PLANE_CLIENT_SIZE;
            put_u64(&mut out, b, p.width as u64);
            put_u64(&mut out, b + 0x08, p.height as u64);
            put_u64(&mut out, b + 0x10, p.base as u64);
            put_u64(&mut out, b + 0x18, p.offset as u64);
            put_u64(&mut out, b + 0x20, p.bytes_per_row as u64);
            put_u64(&mut out, b + 0x28, p.size as u64);
            out[b + 0x30..b + 0x32].copy_from_slice(&p.bytes_per_element.to_le_bytes());
            out[b + 0x32] = p.element_width;
            out[b + 0x33] = p.element_height;
            out[b + 0x34] = p.component_count;
            out[b + 0x38..b + 0x40].copy_from_slice(&p.component_bit_depths);
            out[b + 0x40..b + 0x48].copy_from_slice(&p.component_names);
            out[b + 0x48..b + 0x50].copy_from_slice(&p.component_ranges);
            put_u32(&mut out, b + 0x88, p.ext_right);
            put_u32(&mut out, b + 0x8C, p.ext_bottom);
            put_u32(&mut out, b + 0x90, p.ext_left);
            put_u32(&mut out, b + 0x94, p.ext_top);
        }
        out
    }
}
