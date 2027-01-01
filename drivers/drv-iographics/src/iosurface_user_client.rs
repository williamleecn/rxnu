//! `IOSurfaceRoot` / `IOCoreSurfaceRoot` IORegistry services, `IOSurfaceRootUserClient`
//! external method & fast-trap dispatch, and `register_shared_iosurface_roots`.

use rio_kit::{
    CountSpec, IoRegistry, MemCacheMode, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance,
    SharedMemGrant, SizeSpec, TaskCredentials, UserClient,
};
use rxnu_osserialize::{decode_auto, encode_binary, OsValue, PropMap};

use super::*;

/// Exact 22-bit field layout of macOS 26 (Darwin 25) `IOSurfaceBulkAttachments` (`132` bytes at
/// `state_page + 0x34`), matching `IOSurfaceClientSetBulkAttachments::getDirtyMask`.
const BULK_ATTACHMENT_FIELDS: [(usize, usize); 22] = [
    (0, 32), (32, 16), (48, 8), (56, 1), (57, 1), (58, 1), (59, 1), (60, 1),
    (61, 1), (62, 1), (63, 1), (64, 24), (88, 4), (92, 8), (100, 1), (104, 8),
    (112, 4), (101, 1), (102, 1), (116, 12), (128, 2), (130, 2),
];

const fn ms(selector: u32, allow_async: bool) -> MethodSpec {
    MethodSpec { selector, scalar_in: CountSpec::Any, struct_in: SizeSpec::Any, scalar_out: CountSpec::Any, struct_out: SizeSpec::Any, allow_async }
}

static IOSURFACE_EXT_METHODS: [MethodSpec; 64] = [
    ms(0, false), ms(1, false), ms(2, false), ms(3, false), ms(4, false), ms(5, false), ms(6, false), ms(7, false),
    ms(8, false), ms(9, false), ms(10, false), ms(11, false), ms(12, false), ms(13, false), ms(14, false), ms(15, false),
    ms(16, false), ms(17, true), ms(18, false), ms(19, false), ms(20, false), ms(21, false), ms(22, false), ms(23, false),
    ms(24, false), ms(25, false), ms(26, false), ms(27, false), ms(28, false), ms(29, false), ms(30, false), ms(31, false),
    ms(32, false), ms(33, false), ms(34, false), ms(35, false), ms(36, false), ms(37, false), ms(38, false), ms(39, false),
    ms(40, false), ms(41, false), ms(42, false), ms(43, false), ms(44, false), ms(45, false), ms(46, false), ms(47, false),
    ms(48, false), ms(49, false), ms(50, false), ms(51, false), ms(52, false), ms(53, false), ms(54, false), ms(55, false),
    ms(56, false), ms(57, false), ms(58, false), ms(59, false), ms(60, false), ms(61, false), ms(62, false), ms(63, false),
];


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
            last_surface_id: AtomicU32::new(0),
            has_notify_port: AtomicBool::new(false),
            notify_port: IrqRwLock::new(None),
            hot_cache: IrqRwLock::new(([(0, None), (0, None), (0, None), (0, None)], 0)),
        }))
    }
}

type ClientSurfaceCacheSlot = (u32, Option<Arc<SharedIoSurfaceBacking>>);

pub struct IoSurfaceSharedUserClient {
    registry: Arc<IoSurfaceSharedRegistry>,
    owner_pid: u32,
    last_surface_id: AtomicU32,
    has_notify_port: AtomicBool,
    notify_port: IrqRwLock<Option<(Arc<IpcPort>, u64)>>,
    hot_cache: IrqRwLock<([ClientSurfaceCacheSlot; 4], usize)>,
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
        let mut g = self.hot_cache.write();
        for slot in &mut g.0 {
            if slot.0 == sid { slot.1 = Some(Arc::clone(surf)); return; }
        }
        let idx = g.1 & 3;
        g.0[idx] = (sid, Some(Arc::clone(surf)));
        g.1 = (idx + 1) & 3;
    }
    pub fn release_port_token(&self, token: u64) {
        self.registry.release_port_token(token);
        for slot in &mut self.hot_cache.write().0 {
            if slot.1.as_ref().is_some_and(|s| !s.is_alive()) { *slot = (0, None); }
        }
    }
    fn cache_invalidate(&self, sid: u32) {
        let mut g = self.hot_cache.write();
        for slot in &mut g.0 { if slot.0 == sid { *slot = (0, None); } }
    }
    fn get_surface_cached(&self, sid: u32) -> Option<Arc<SharedIoSurfaceBacking>> {
        if sid == 0 { return None; }
        let mut has_stale = false;
        {
            let g = self.hot_cache.read();
            for idx in 0..4 {
                if g.0[idx].0 == sid {
                    if let Some(ref arc) = g.0[idx].1 {
                        if arc.is_alive() {
                            return Some(Arc::clone(arc));
                        }
                    }
                    has_stale = true;
                    break;
                }
            }
        }
        if has_stale {
            let mut g = self.hot_cache.write();
            for idx in 0..4 {
                if g.0[idx].0 == sid {
                    if g.0[idx].1.as_ref().is_none_or(|a| !a.is_alive()) {
                        g.0[idx] = (0, None);
                    }
                    break;
                }
            }
        }
        let surf = self.registry.get_surface(sid)?;
        self.cache_put(&surf);
        Some(surf)
    }
    #[inline]
    pub fn has_notify_port(&self) -> bool {
        self.has_notify_port.load(Ordering::Acquire)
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
            let mut m = surf.meta.write();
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
        { let mut st = surf.state_page.write(); st.write_u32(0x20, gen); st.write_u32(0x28, ser_len); }
        args.struct_out.extend_from_slice(&gen.to_le_bytes());
        Ok(())
    }
    fn handle_copy_value(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
        let (gen, bin) = { let m = surf.meta.read(); (m.value_gen, encode_binary(&m.values.to_os_value()).map_err(|_| KernReturn::Failure)?) };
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
            let mut m = surf.meta.write();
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
        { let mut st = surf.state_page.write(); st.write_u32(0x20, gen); st.write_u32(0x28, ser_len); }
        args.struct_out.extend_from_slice(&gen.to_le_bytes());
        Ok(())
    }
    fn handle_set_purgeable(&self, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        let sid = Self::read_sid(args)?;
        let new_state = args.scalars_in.get(1).copied().unwrap_or(0) as u32;
        if new_state > K_IOSURFACE_PURGEABLE_KEEP_CURRENT { return Err(KernReturn::IoBadArgument); }
        let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
        let mut m = surf.meta.write();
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
                surf.meta.write().ycbcr_matrix = matrix;
                surf.state_page.write().write_u32(0x24, matrix);
                Ok(())
            }
            K_IOSURFACE_SEL_SET_VALUE => self.handle_set_value(args),
            K_IOSURFACE_SEL_COPY_VALUE => self.handle_copy_value(args),
            K_IOSURFACE_SEL_REMOVE_VALUE => self.handle_remove_value(args),
            K_IOSURFACE_SEL_BIND_ACCEL => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                let accel_id = args.scalars_in.get(1).copied().unwrap_or(0) as u16;
                surf.meta.write().bound_accel_id = accel_id;
                surf.state_page.write().write_u16(0x08, accel_id);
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
                let notify = if selector == K_IOSURFACE_SEL_SET_SURFACE_NOTIFY
                    && self.has_notify_port.load(Ordering::Acquire)
                {
                    self.notify_port.read().clone()
                } else {
                    None
                };
                surf.meta.write().zero_use_notify = notify;
                Ok(())
            }
            K_IOSURFACE_SEL_SET_PURGEABLE => self.handle_set_purgeable(args),
            K_IOSURFACE_SEL_SET_TIMESTAMP | K_IOSURFACE_SEL_SET_INDEXED_TIMESTAMP => {
                let surf = self.get_surface_cached(Self::read_sid(args)?).ok_or(KernReturn::IoNotFound)?;
                let (idx, ts) = if selector == K_IOSURFACE_SEL_SET_INDEXED_TIMESTAMP {
                    ((args.scalars_in.get(1).copied().unwrap_or(0) as usize) & 3, args.scalars_in.get(2).copied().unwrap_or(0))
                } else { (0, args.scalars_in.get(1).copied().unwrap_or(0)) };
                surf.meta.write().timestamps[idx] = ts;
                surf.timestamp_page.write().write_u64(idx * 8, ts);
                Ok(())
            }
            K_IOSURFACE_SEL_SET_BULK_ATTACHMENTS => {
                if args.struct_in.len() < 0x88 { return Err(KernReturn::IoBadArgument); }
                let (sid, valid_sz, dirty_mask, state_off) = if args.struct_in.len() >= K_IOSURFACE_BULK_WIRE_SIZE_D25 {
                    // macOS 26 (Darwin 25) `IOSurfaceClientSetBulkAttachments`: 160B wire struct
                    // (`[0..0x84]` 132B payload, `0x88` size, `0x90` dirty_mask, `0x98` surface_id)
                    // mirrored into `state_page + 0x34` (`52`), read by `GetBulkAttachments`/`CopyValue`!
                    (
                        read_le_u32(args.struct_in, 0x98).ok_or(KernReturn::IoBadArgument)?,
                        (read_le_u64(args.struct_in, 0x88).unwrap_or(0) as usize)
                            .min(K_IOSURFACE_BULK_PAYLOAD_SIZE_D25),
                        read_le_u64(args.struct_in, 0x90).unwrap_or(0),
                        K_IOSURFACE_STATE_BULK_OFF_D25,
                    )
                } else if args.struct_in.len() >= K_IOSURFACE_BULK_WIRE_SIZE {
                    (
                        read_le_u32(args.struct_in, 0x88).ok_or(KernReturn::IoBadArgument)?,
                        (read_le_u64(args.struct_in, 0x78).unwrap_or(0) as usize)
                            .min(K_IOSURFACE_BULK_PAYLOAD_SIZE),
                        read_le_u64(args.struct_in, 0x80).unwrap_or(0),
                        K_IOSURFACE_STATE_BULK_OFF_D24,
                    )
                } else {
                    (
                        read_le_u32(args.struct_in, 0x80).ok_or(KernReturn::IoBadArgument)?,
                        (read_le_u64(args.struct_in, 0x70).unwrap_or(0) as usize).min(0x70),
                        0u64,
                        K_IOSURFACE_STATE_BULK_OFF_D24,
                    )
                };
                let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
                let mut merged = [0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25];
                {
                    let mut m = surf.meta.write();
                    if dirty_mask == 0 || (dirty_mask & 0x3F_FFFF) == 0x3F_FFFF {
                        m.bulk_attachments[..valid_sz].copy_from_slice(&args.struct_in[..valid_sz]);
                    } else {
                        for (bit, &(off, len)) in BULK_ATTACHMENT_FIELDS.iter().enumerate() {
                            if (dirty_mask & (1u64 << bit)) != 0 && off + len <= valid_sz {
                                m.bulk_attachments[off..off + len]
                                    .copy_from_slice(&args.struct_in[off..off + len]);
                            }
                        }
                    }
                    merged.copy_from_slice(&m.bulk_attachments);
                }
                surf.state_page.write().write_bytes(state_off, &merged[..valid_sz]);
                Ok(())
            }
            K_IOSURFACE_SEL_SET_COREVIDEO_BRIDGED_KEYS => {
                // macOS 26 (Darwin 25) `IOSurfaceClientSetCoreVideoBridgedKeys`:
                // `struct_in = [12-byte header] + IOCFSerialize(CFArray<CFString>)`
                let parsed = if args.struct_in.len() > 12 {
                    decode_auto(&args.struct_in[12..])
                        .or_else(|_| decode_auto(args.struct_in))
                        .ok()
                } else if !args.struct_in.is_empty() {
                    decode_auto(args.struct_in).ok()
                } else {
                    None
                };
                if let Some(OsValue::Array(items)) = parsed {
                    let keys: Vec<alloc::string::String> = items
                        .into_iter()
                        .filter_map(|v| v.as_str().map(alloc::string::String::from))
                        .collect();
                    self.registry.set_cv_bridged_keys(keys);
                }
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
            8 | 21..=23 | 25 | 26 | 28..=32 | 36..=44 | 46..=56 | 58..=63 => {
                if let Some(sid) = args
                    .scalars_in
                    .first()
                    .copied()
                    .map(|v| v as u32)
                    .or_else(|| read_le_u32(args.struct_in, 0))
                    .filter(|&id| id != 0)
                {
                    if let Some(surf) = self.get_surface_cached(sid) {
                        let m = surf.meta.read();
                        args.scalars_out.push(m.purgeable_state as u64);
                        args.struct_out.extend_from_slice(&m.value_gen.to_le_bytes());
                        return Ok(());
                    }
                }
                args.scalars_out.push(0);
                Ok(())
            }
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
            8 => {
                // `IOSurfaceClientRemoveCoreVideoBridgedValues(sid, &out_gen)`
                let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
                let keys = self.registry.cv_bridged_keys();
                let (gen, ser_len) = {
                    let mut m = surf.meta.write();
                    for k in &keys {
                        if let Some(removed) = m.values.remove(k.as_str()) {
                            let cost = 4 + ((k.len() + 4) & !3) + approx_osvalue_wire_bytes(&removed);
                            m.approx_ser_len = m.approx_ser_len.saturating_sub(cost).max(8);
                        }
                    }
                    m.bulk_attachments = [0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25];
                    m.value_gen = (m.value_gen.wrapping_add(2)) | 1;
                    (m.value_gen, (m.approx_ser_len.saturating_add(32) as u32).max(1))
                };
                {
                    let mut st = surf.state_page.write();
                    st.write_u32(0x20, gen);
                    st.write_u32(0x28, ser_len);
                    st.write_bytes(
                        K_IOSURFACE_STATE_BULK_OFF_D25,
                        &[0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25],
                    );
                }
                Ok(0)
            }
            9 => {
                // `IOSurfaceClientRemoveBulkAttachments(sid, mask)`
                let surf = self.get_surface_cached(sid).ok_or(KernReturn::IoNotFound)?;
                if p2 != 0 {
                    let mut merged = [0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25];
                    {
                        let mut m = surf.meta.write();
                        if (p2 & 0x3F_FFFF) == 0x3F_FFFF {
                            m.bulk_attachments = [0u8; K_IOSURFACE_BULK_PAYLOAD_SIZE_D25];
                        } else {
                            for (bit, &(off, len)) in BULK_ATTACHMENT_FIELDS.iter().enumerate() {
                                if (p2 & (1u64 << bit)) != 0 {
                                    m.bulk_attachments[off..off + len].fill(0);
                                }
                            }
                        }
                        merged.copy_from_slice(&m.bulk_attachments);
                    }
                    surf.state_page
                        .write()
                        .write_bytes(K_IOSURFACE_STATE_BULK_OFF_D25, &merged);
                }
                Ok(0)
            }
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
        *self.notify_port.write() = Some((port, refcon));
        self.has_notify_port.store(true, Ordering::Release);
        Ok(())
    }

    fn set_properties(&self, _creds: &TaskCredentials, _props: &OsValue) -> Result<(), KernReturn> { Ok(()) }

    fn client_close(&self) {
        self.has_notify_port.store(false, Ordering::Release);
        *self.notify_port.write() = None;
        *self.hot_cache.write() = ([(0, None), (0, None), (0, None), (0, None)], 0);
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
