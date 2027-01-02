#![forbid(unsafe_code)]
//! Wave 45 Track 10 (Phase 338): Darwin 25 (`xnu-12377.121.6`) parity for
//! `bsd/nfs/{krpc,nfs_gss,nfsrvcache,xdr_subs}.h`,
//! `bsd/miscfs/{routefs/routefs.h,union/union.h}`, and
//! `bsd/security/audit/audit_ioctl.h`. Pure safe `#![no_std]` + `alloc`.

extern crate alloc;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub type Errno = i32;
pub const ENOENT: Errno = 2; pub const ENOMEM: Errno = 12; pub const EEXIST: Errno = 17;
pub const EINVAL: Errno = 22; pub const EROFS: Errno = 30; pub const EMSGSIZE: Errno = 40;
pub const ESTALE: Errno = 70;

// ---- 1. bsd/nfs/krpc.h ----
pub const PMAPPORT: u16 = 111; pub const PMAPPROG: u32 = 100_000; pub const PMAPVERS: u32 = 2;
pub const PMAPPROC_NULL: u32 = 0; pub const PMAPPROC_SET: u32 = 1; pub const PMAPPROC_UNSET: u32 = 2;
pub const PMAPPROC_GETPORT: u32 = 3; pub const PMAPPROC_DUMP: u32 = 4; pub const PMAPPROC_CALLIT: u32 = 5;
pub const RPCBPROG: u32 = PMAPPROG; pub const RPCBVERS3: u32 = 3; pub const RPCBVERS4: u32 = 4;
pub const RPCBPROC_NULL: u32 = 0; pub const RPCBPROC_SET: u32 = 1; pub const RPCBPROC_UNSET: u32 = 2;
pub const RPCBPROC_GETADDR: u32 = 3; pub const RPCBPROC_DUMP: u32 = 4; pub const RPCBPROC_CALLIT: u32 = 5;
pub const RPCBPROC_BCAST: u32 = RPCBPROC_CALLIT; pub const RPCBPROC_GETTIME: u32 = 6;
pub const RPCBPROC_UADDR2TADDR: u32 = 7; pub const RPCBPROC_TADDR2UADDR: u32 = 8;
pub const RPCBPROC_GETVERSADDR: u32 = 9; pub const RPCBPROC_INDIRECT: u32 = 10;
pub const RPCBPROC_GETADDRLIST: u32 = 11; pub const RPCBPROC_GETSTAT: u32 = 12;
pub const BOOTPARAM_PROG: u32 = 100_026; pub const BOOTPARAM_VERS: u32 = 1;
pub const BOOTPARAM_WHOAMI: u32 = 1; pub const BOOTPARAM_GETFILE: u32 = 2;

// ---- 2. bsd/nfs/nfs_gss.h (RFC 2203 RPCSEC_GSS) ----
pub const RPCSEC_GSS: u32 = 6; pub const RPCSEC_GSS_VERS_1: u32 = 1;
pub const GSS_MAX_TOKEN_LEN: usize = 64 * 1024; pub const GSS_MAX_MIC_LEN: usize = 2048;
pub const GSS_MAXSEQ: u32 = 0x8000_0000; pub const GSS_SVC_MAXCONTEXTS: u32 = 500_000;
pub const GSS_SVC_SEQWINDOW: u32 = 256; pub const GSS_SEQ_WINDOW: u32 = GSS_SVC_SEQWINDOW;
pub const MAX_SKEYLEN: usize = 32; pub const SVC_CTX_HASHSZ: usize = 64;
pub const GSS_CTX_PEND: u64 = 5; pub const GSS_CTX_EXPIRE: u64 = 8 * 3600;
pub const GSS_CTX_TTL_MIN: u64 = 1; pub const GSS_TIMER_PERIOD: u64 = 300;
pub const MSECS_PER_SEC: u64 = 1000;

#[inline] #[must_use] pub const fn svc_ctx_hash(handle: u32) -> usize { (handle as usize) % SVC_CTX_HASHSZ }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RpcsecGssProc { Data = 0, Init = 1, ContinueInit = 2, Destroy = 3 }
impl RpcsecGssProc {
    #[must_use] pub const fn from_u32(v: u32) -> Option<Self> {
        match v { 0 => Some(Self::Data), 1 => Some(Self::Init), 2 => Some(Self::ContinueInit), 3 => Some(Self::Destroy), _ => None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RpcsecGssService { None = 1, Integrity = 2, Privacy = 3 }
impl RpcsecGssService {
    #[must_use] pub const fn from_u32(v: u32) -> Option<Self> {
        match v { 1 => Some(Self::None), 2 => Some(Self::Integrity), 3 => Some(Self::Privacy), _ => None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GssSeqStatus { Accepted, Duplicate, TooOld, InvalidSeq }

/// Sliding bitmap sequence-number verifier mirroring XNU `win_getbit`/`win_setbit`/`win_resetbit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GssSeqWindow { seq_max: u32, seq_win: u32, bits: Vec<u32> }

impl GssSeqWindow {
    #[must_use]
    pub fn new(seq_win: u32) -> Self {
        let win = if seq_win == 0 { GSS_SVC_SEQWINDOW } else { seq_win };
        Self { seq_max: 0, seq_win: win, bits: vec![0u32; (win as usize).saturating_add(31) / 32] }
    }
    #[inline] #[must_use] pub const fn seq_max(&self) -> u32 { self.seq_max }
    #[inline] #[must_use] pub const fn window_size(&self) -> u32 { self.seq_win }
    #[inline] fn get_bit(&self, bit: u32) -> bool { (self.bits[(bit / 32) as usize] & (1u32 << (bit % 32))) != 0 }
    #[inline] fn set_bit(&mut self, bit: u32) { self.bits[(bit / 32) as usize] |= 1u32 << (bit % 32); }
    #[inline] fn reset_bit(&mut self, bit: u32) { self.bits[(bit / 32) as usize] &= !(1u32 << (bit % 32)); }

    pub fn check_and_update(&mut self, seq: u32) -> GssSeqStatus {
        if seq == 0 || seq > GSS_MAXSEQ { return GssSeqStatus::InvalidSeq; }
        if seq > self.seq_max {
            let delta = seq - self.seq_max;
            if delta >= self.seq_win { self.bits.fill(0); }
            else { for s in (self.seq_max + 1)..=seq { self.reset_bit(s % self.seq_win); } }
            self.set_bit(seq % self.seq_win);
            self.seq_max = seq;
            return GssSeqStatus::Accepted;
        }
        if self.seq_max - seq >= self.seq_win { return GssSeqStatus::TooOld; }
        let bit = seq % self.seq_win;
        if self.get_bit(bit) { return GssSeqStatus::Duplicate; }
        self.set_bit(bit);
        GssSeqStatus::Accepted
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsGssSvcCtx {
    pub handle: u32, pub refcnt: u32, pub proc_kind: RpcsecGssProc, pub service: RpcsecGssService,
    pub uid: u32, pub gids: Vec<u32>, pub incarnation: u64, pub ttl_secs: u64,
    pub seq_window: GssSeqWindow, pub token_len: usize, pub destroyed: bool,
}

impl NfsGssSvcCtx {
    #[must_use]
    pub fn new(handle: u32, service: RpcsecGssService, uid: u32, now_secs: u64) -> Self {
        Self {
            handle, refcnt: 1, proc_kind: RpcsecGssProc::Init, service, uid, gids: Vec::new(),
            incarnation: now_secs, ttl_secs: GSS_CTX_EXPIRE,
            seq_window: GssSeqWindow::new(GSS_SVC_SEQWINDOW), token_len: 0, destroyed: false,
        }
    }
    #[must_use]
    pub fn is_expired(&self, now_secs: u64) -> bool {
        now_secs >= self.incarnation.saturating_add(self.ttl_secs.max(GSS_CTX_TTL_MIN))
    }
    pub fn transition(&mut self, proc_kind: RpcsecGssProc, seq: u32, token_len: usize, now_secs: u64) -> Result<GssSeqStatus, Errno> {
        if self.destroyed || self.is_expired(now_secs) { return Err(EINVAL); }
        if token_len > GSS_MAX_TOKEN_LEN { return Err(EMSGSIZE); }
        self.token_len = token_len;
        match proc_kind {
            RpcsecGssProc::Init | RpcsecGssProc::ContinueInit => { self.proc_kind = proc_kind; Ok(GssSeqStatus::Accepted) }
            RpcsecGssProc::Data => {
                let st = self.seq_window.check_and_update(seq);
                if st == GssSeqStatus::Accepted { self.proc_kind = RpcsecGssProc::Data; }
                Ok(st)
            }
            RpcsecGssProc::Destroy => {
                self.proc_kind = RpcsecGssProc::Destroy; self.destroyed = true;
                self.refcnt = self.refcnt.saturating_sub(1); Ok(GssSeqStatus::Accepted)
            }
        }
    }
}

// ---- 3. bsd/nfs/xdr_subs.h (4-byte padded safe XDR cursor) ----
pub const XDRWORD: usize = 4;

#[inline] #[must_use]
pub const fn xdr_rndup(a: usize) -> Option<usize> {
    match a.checked_add(3) { Some(v) => Some(v & !0x3usize), None => None }
}
#[inline] #[must_use]
pub const fn xdr_pad(a: usize) -> Option<usize> {
    match xdr_rndup(a) { Some(r) => Some(r - a), None => None }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdrError { UnexpectedEof, Overflow, BadOffset, InvalidUtf8, NonZeroPadding }

#[derive(Debug, Default, Clone)]
pub struct XdrWriter { buf: Vec<u8> }

impl XdrWriter {
    #[must_use] pub fn new() -> Self { Self { buf: Vec::new() } }
    #[must_use] pub fn len(&self) -> usize { self.buf.len() }
    #[must_use] pub fn is_empty(&self) -> bool { self.buf.is_empty() }
    #[must_use] pub fn as_slice(&self) -> &[u8] { &self.buf }
    #[must_use] pub fn into_bytes(self) -> Vec<u8> { self.buf }
    pub fn add_u32(&mut self, val: u32) { self.buf.extend_from_slice(&val.to_be_bytes()); }
    pub fn add_u64(&mut self, val: u64) { self.buf.extend_from_slice(&val.to_be_bytes()); }
    pub fn add_bytes_raw(&mut self, data: &[u8]) -> Result<(), XdrError> {
        let pad = xdr_pad(data.len()).ok_or(XdrError::Overflow)?;
        self.buf.extend_from_slice(data);
        self.buf.resize(self.buf.len() + pad, 0);
        Ok(())
    }
    pub fn add_opaque(&mut self, data: &[u8]) -> Result<(), XdrError> {
        self.add_u32(u32::try_from(data.len()).map_err(|_| XdrError::Overflow)?);
        self.add_bytes_raw(data)
    }
    pub fn add_string(&mut self, s: &str) -> Result<(), XdrError> { self.add_opaque(s.as_bytes()) }
    pub fn add_word_array(&mut self, words: &[u32]) -> Result<(), XdrError> {
        self.add_u32(u32::try_from(words.len()).map_err(|_| XdrError::Overflow)?);
        for &w in words { self.add_u32(w); }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct XdrReader<'a> { buf: &'a [u8], pos: usize }

impl<'a> XdrReader<'a> {
    #[must_use] pub const fn new(buf: &'a [u8]) -> Self { Self { buf, pos: 0 } }
    #[must_use] pub const fn offset(&self) -> usize { self.pos }
    #[must_use] pub const fn remaining(&self) -> usize { self.buf.len().saturating_sub(self.pos) }
    pub fn seek(&mut self, offset: usize) -> Result<(), XdrError> {
        if offset > self.buf.len() { return Err(XdrError::BadOffset); }
        self.pos = offset; Ok(())
    }
    pub fn advance(&mut self, len: usize) -> Result<(), XdrError> {
        let end = self.pos.checked_add(len).ok_or(XdrError::Overflow)?;
        if end > self.buf.len() { return Err(XdrError::UnexpectedEof); }
        self.pos = end; Ok(())
    }
    pub fn get_u32(&mut self) -> Result<u32, XdrError> {
        let end = self.pos.checked_add(XDRWORD).ok_or(XdrError::Overflow)?;
        let s = self.buf.get(self.pos..end).ok_or(XdrError::UnexpectedEof)?;
        let arr: [u8; 4] = s.try_into().map_err(|_| XdrError::UnexpectedEof)?;
        self.pos = end; Ok(u32::from_be_bytes(arr))
    }
    pub fn get_u64(&mut self) -> Result<u64, XdrError> {
        let end = self.pos.checked_add(2 * XDRWORD).ok_or(XdrError::Overflow)?;
        let s = self.buf.get(self.pos..end).ok_or(XdrError::UnexpectedEof)?;
        let arr: [u8; 8] = s.try_into().map_err(|_| XdrError::UnexpectedEof)?;
        self.pos = end; Ok(u64::from_be_bytes(arr))
    }
    pub fn get_opaque(&mut self, max_len: usize) -> Result<&'a [u8], XdrError> {
        let len = self.get_u32()? as usize;
        if len > max_len { return Err(XdrError::Overflow); }
        let rnd = xdr_rndup(len).ok_or(XdrError::Overflow)?;
        let end = self.pos.checked_add(rnd).ok_or(XdrError::Overflow)?;
        if end > self.buf.len() { return Err(XdrError::UnexpectedEof); }
        if self.buf[self.pos + len..end].iter().any(|&b| b != 0) { return Err(XdrError::NonZeroPadding); }
        let data = &self.buf[self.pos..self.pos + len];
        self.pos = end; Ok(data)
    }
    pub fn get_string(&mut self, max_len: usize) -> Result<&'a str, XdrError> {
        core::str::from_utf8(self.get_opaque(max_len)?).map_err(|_| XdrError::InvalidUtf8)
    }
    pub fn get_word_array(&mut self, max_words: usize) -> Result<Vec<u32>, XdrError> {
        let count = self.get_u32()? as usize;
        if count > max_words { return Err(XdrError::Overflow); }
        if self.remaining() < count.checked_mul(XDRWORD).ok_or(XdrError::Overflow)? { return Err(XdrError::UnexpectedEof); }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count { out.push(self.get_u32()?); }
        Ok(out)
    }
}

// ---- 4. bsd/nfs/nfsrvcache.h ----
pub const NFSRVCACHESIZ: usize = 64;
pub const RC_UNUSED: u8 = 0; pub const RC_INPROG: u8 = 1; pub const RC_DONE: u8 = 2;
pub const RC_DROPIT: u32 = 0; pub const RC_REPLY: u32 = 1; pub const RC_DOIT: u32 = 2; pub const RC_CHECKIT: u32 = 3;
pub const RC_LOCKED: u8 = 0x01; pub const RC_WANTED: u8 = 0x02; pub const RC_REPSTATUS: u8 = 0x04;
pub const RC_REPMBUF: u8 = 0x08; pub const RC_INETADDR: u8 = 0x20; pub const RC_NAM: u8 = 0x40;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RpcClientAddr { V4([u8; 4]), V6([u8; 16]) }

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RpcCacheKey {
    pub xid: u32, pub prog: u32, pub vers: u32, pub proc: u32,
    pub client_addr: RpcClientAddr, pub payload_cksum: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfsRvCacheEntry {
    pub key: RpcCacheKey, pub state: u8, pub flags: u8,
    pub reply_status: i32, pub reply_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RcOutcome { DoIt, DropIt, Reply { status: i32, bytes: Option<Vec<u8>> } }

/// Bounded LRU duplicate-request cache keyed on `(xid, prog, vers, proc, client_addr, payload_cksum)`.
#[derive(Debug)]
pub struct NfsRvCache { capacity: usize, entries: BTreeMap<RpcCacheKey, NfsRvCacheEntry>, lru: VecDeque<RpcCacheKey> }
impl Default for NfsRvCache { fn default() -> Self { Self::new(NFSRVCACHESIZ) } }

impl NfsRvCache {
    #[must_use] pub fn new(capacity: usize) -> Self {
        Self { capacity: if capacity == 0 { NFSRVCACHESIZ } else { capacity }, entries: BTreeMap::new(), lru: VecDeque::new() }
    }
    #[must_use] pub fn len(&self) -> usize { self.entries.len() }
    #[must_use] pub fn is_empty(&self) -> bool { self.entries.is_empty() }
    /// NFSv3 non-idempotent procs: CREATE(8), MKDIR(9), SYMLINK(10), MKNOD(11), REMOVE(12), RMDIR(13), RENAME(14), LINK(15).
    #[must_use] pub const fn is_non_idempotent_nfsv3_proc(proc_num: u32) -> bool { matches!(proc_num, 8..=15) }

    fn touch_lru(&mut self, key: RpcCacheKey) { self.lru.retain(|k| k != &key); self.lru.push_back(key); }
    fn evict_one(&mut self) -> bool {
        let pos = self.lru.iter().position(|k| self.entries.get(k).is_some_and(|e| (e.flags & RC_LOCKED) == 0));
        if let Some(i) = pos { if let Some(k) = self.lru.remove(i) { self.entries.remove(&k); return true; } }
        false
    }
    pub fn lookup_or_insert(&mut self, key: RpcCacheKey) -> RcOutcome {
        if let Some(e) = self.entries.get(&key) {
            let out = match e.state {
                RC_DONE => RcOutcome::Reply { status: e.reply_status, bytes: e.reply_bytes.clone() },
                RC_INPROG => RcOutcome::DropIt,
                _ if (e.flags & RC_LOCKED) != 0 => RcOutcome::DropIt,
                _ => RcOutcome::DoIt,
            };
            self.touch_lru(key);
            return out;
        }
        if self.entries.len() >= self.capacity && !self.evict_one() { return RcOutcome::DropIt; }
        let af = match key.client_addr { RpcClientAddr::V4(_) => RC_INETADDR, RpcClientAddr::V6(_) => RC_NAM };
        self.entries.insert(key, NfsRvCacheEntry { key, state: RC_INPROG, flags: RC_LOCKED | af, reply_status: 0, reply_bytes: None });
        self.lru.push_back(key);
        RcOutcome::DoIt
    }
    pub fn complete(&mut self, key: &RpcCacheKey, status: i32, reply_bytes: Option<Vec<u8>>) -> Result<(), Errno> {
        let e = self.entries.get_mut(key).ok_or(ENOENT)?;
        e.state = RC_DONE; e.flags = (e.flags & !RC_LOCKED) | RC_REPSTATUS | if reply_bytes.is_some() { RC_REPMBUF } else { 0 };
        e.reply_status = status; e.reply_bytes = reply_bytes; Ok(())
    }
    pub fn abort(&mut self, key: &RpcCacheKey) -> Result<(), Errno> {
        let e = self.entries.get_mut(key).ok_or(ENOENT)?;
        e.state = RC_UNUSED; e.flags &= !RC_LOCKED;
        self.entries.remove(key); self.lru.retain(|k| k != key); Ok(())
    }
}

// ---- 5. bsd/miscfs/{routefs/routefs.h,union/union.h} ----
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutefsMount {
    pub mount_prefix: String, pub route_path: String,
    pub route_mount_id: u64, pub route_rvp: u64, pub route_vpvid: i32,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteTarget { pub target_vnode: u64, pub target_vpvid: i32, pub resolved_path: String }

#[derive(Debug, Default)]
pub struct RoutefsTable { mounts: BTreeMap<String, RoutefsMount> }

impl RoutefsTable {
    #[must_use] pub fn new() -> Self { Self::default() }
    pub fn kernel_mount(&mut self, m: RoutefsMount) -> Result<(), Errno> {
        if m.mount_prefix.is_empty() || !m.mount_prefix.starts_with('/') || m.route_path.is_empty() || !m.route_path.starts_with('/') {
            return Err(EINVAL);
        }
        if self.mounts.contains_key(&m.mount_prefix) { return Err(EEXIST); }
        self.mounts.insert(m.mount_prefix.clone(), m); Ok(())
    }
    pub fn resolve(&self, path: &str, expected_vpvid: Option<i32>) -> Result<RouteTarget, Errno> {
        let best = self.mounts.iter()
            .filter(|(p, _)| path == p.as_str() || (path.starts_with(p.as_str()) && path.as_bytes().get(p.len()) == Some(&b'/')))
            .max_by_key(|(p, _)| p.len()).map(|(_, m)| m).ok_or(ENOENT)?;
        if let Some(vid) = expected_vpvid { if vid != best.route_vpvid { return Err(ESTALE); } }
        let suffix = &path[best.mount_prefix.len()..];
        let mut resolved = best.route_path.clone();
        if !suffix.is_empty() {
            if resolved.ends_with('/') && suffix.starts_with('/') { resolved.pop(); }
            resolved.push_str(suffix);
        }
        Ok(RouteTarget { target_vnode: best.route_rvp, target_vpvid: best.route_vpvid, resolved_path: resolved })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnionEntry { File(Vec<u8>), Whiteout }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnionLayer { Upper, Lower }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnionLookup<'a> { pub layer: UnionLayer, pub data: &'a [u8] }

/// Two-layer upper/lower union filesystem with whiteouts and copy-up writes.
#[derive(Debug, Default)]
pub struct UnionFs { upper: BTreeMap<String, UnionEntry>, lower: BTreeMap<String, Vec<u8>> }

impl UnionFs {
    #[must_use] pub fn new(lower: BTreeMap<String, Vec<u8>>) -> Self { Self { upper: BTreeMap::new(), lower } }
    #[must_use] pub fn lookup(&self, path: &str) -> Option<UnionLookup<'_>> {
        match self.upper.get(path) {
            Some(UnionEntry::File(d)) => Some(UnionLookup { layer: UnionLayer::Upper, data: d }),
            Some(UnionEntry::Whiteout) => None,
            None => self.lower.get(path).map(|d| UnionLookup { layer: UnionLayer::Lower, data: d }),
        }
    }
    pub fn create(&mut self, path: &str, data: Vec<u8>) -> Result<(), Errno> {
        if path.is_empty() || !path.starts_with('/') { return Err(EINVAL); }
        self.upper.insert(path.to_string(), UnionEntry::File(data)); Ok(())
    }
    pub fn copy_up_write(&mut self, path: &str, offset: usize, patch: &[u8]) -> Result<bool, Errno> {
        let need_copy = match self.upper.get(path) {
            Some(UnionEntry::File(_)) => false,
            Some(UnionEntry::Whiteout) => return Err(ENOENT),
            None => true,
        };
        if need_copy {
            let base = self.lower.get(path).ok_or(ENOENT)?.clone();
            self.upper.insert(path.to_string(), UnionEntry::File(base));
        }
        if let Some(UnionEntry::File(buf)) = self.upper.get_mut(path) {
            let end = offset.checked_add(patch.len()).ok_or(EINVAL)?;
            if end > buf.len() { buf.resize(end, 0); }
            buf[offset..end].copy_from_slice(patch);
        }
        Ok(need_copy)
    }
    pub fn unlink(&mut self, path: &str) -> Result<(), Errno> {
        let in_lower = self.lower.contains_key(path);
        match self.upper.get(path) {
            Some(UnionEntry::Whiteout) => Err(ENOENT),
            Some(UnionEntry::File(_)) if in_lower => { self.upper.insert(path.to_string(), UnionEntry::Whiteout); Ok(()) }
            Some(UnionEntry::File(_)) => { self.upper.remove(path); Ok(()) }
            None if in_lower => { self.upper.insert(path.to_string(), UnionEntry::Whiteout); Ok(()) }
            None => Err(ENOENT),
        }
    }
    #[must_use] pub fn lower_data(&self, path: &str) -> Option<&[u8]> { self.lower.get(path).map(Vec::as_slice) }
    #[must_use] pub fn is_whiteout(&self, path: &str) -> bool { matches!(self.upper.get(path), Some(UnionEntry::Whiteout)) }
    #[must_use] pub fn list_visible(&self) -> Vec<String> {
        let mut names: BTreeMap<String, bool> = self.lower.keys().map(|k| (k.clone(), true)).collect();
        for (k, v) in &self.upper {
            names.insert(k.clone(), !matches!(v, UnionEntry::Whiteout));
        }
        names.into_iter().filter_map(|(k, vis)| vis.then_some(k)).collect()
    }
}

// ---- 6. bsd/security/audit/audit_ioctl.h ----
pub const AUDITPIPE_IOBASE: u8 = b'A'; pub const AUDITSDEV_IOBASE: u8 = b'S';
pub const AUDITPIPE_PRESELECT_MODE_TRAIL: i32 = 1; pub const AUDITPIPE_PRESELECT_MODE_LOCAL: i32 = 2;
const IOC_VOID: u32 = 0x2000_0000; const IOC_OUT: u32 = 0x4000_0000;
const IOC_IN: u32 = 0x8000_0000; const IOCPARM_MASK: u32 = 0x1fff;

#[inline] #[must_use]
pub const fn _ioc(inout: u32, group: u8, num: u8, len: u32) -> u32 {
    inout | ((len & IOCPARM_MASK) << 16) | ((group as u32) << 8) | (num as u32)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuMask { pub am_success: u32, pub am_failure: u32 }
impl AuMask {
    #[inline] #[must_use]
    pub const fn matches(self, class_bits: u32, success: bool) -> bool {
        ((if success { self.am_success } else { self.am_failure }) & class_bits) != 0
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditpipeIoctlPreselect { pub aip_auid: u32, pub aip_mask: AuMask }

pub const AUDITPIPE_GET_QLEN: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 1, 4);
pub const AUDITPIPE_GET_QLIMIT: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 2, 4);
pub const AUDITPIPE_SET_QLIMIT: u32 = _ioc(IOC_IN, AUDITPIPE_IOBASE, 3, 4);
pub const AUDITPIPE_GET_QLIMIT_MIN: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 4, 4);
pub const AUDITPIPE_GET_QLIMIT_MAX: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 5, 4);
pub const AUDITPIPE_GET_PRESELECT_FLAGS: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 6, 8);
pub const AUDITPIPE_SET_PRESELECT_FLAGS: u32 = _ioc(IOC_IN, AUDITPIPE_IOBASE, 7, 8);
pub const AUDITPIPE_GET_PRESELECT_NAFLAGS: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 8, 8);
pub const AUDITPIPE_SET_PRESELECT_NAFLAGS: u32 = _ioc(IOC_IN, AUDITPIPE_IOBASE, 9, 8);
pub const AUDITPIPE_GET_PRESELECT_AUID: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 10, 12);
pub const AUDITPIPE_SET_PRESELECT_AUID: u32 = _ioc(IOC_IN, AUDITPIPE_IOBASE, 11, 12);
pub const AUDITPIPE_DELETE_PRESELECT_AUID: u32 = _ioc(IOC_IN, AUDITPIPE_IOBASE, 12, 4);
pub const AUDITPIPE_FLUSH_PRESELECT_AUID: u32 = _ioc(IOC_VOID, AUDITPIPE_IOBASE, 13, 0);
pub const AUDITPIPE_GET_PRESELECT_MODE: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 14, 4);
pub const AUDITPIPE_SET_PRESELECT_MODE: u32 = _ioc(IOC_IN, AUDITPIPE_IOBASE, 15, 4);
pub const AUDITPIPE_FLUSH: u32 = _ioc(IOC_VOID, AUDITPIPE_IOBASE, 16, 0);
pub const AUDITPIPE_GET_MAXAUDITDATA: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 17, 4);
pub const AUDITPIPE_GET_INSERTS: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 100, 8);
pub const AUDITPIPE_GET_READS: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 101, 8);
pub const AUDITPIPE_GET_DROPS: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 102, 8);
pub const AUDITPIPE_GET_TRUNCATES: u32 = _ioc(IOC_OUT, AUDITPIPE_IOBASE, 103, 8);

pub const AUDITSDEV_GET_QLEN: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 1, 4);
pub const AUDITSDEV_GET_QLIMIT: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 2, 4);
pub const AUDITSDEV_SET_QLIMIT: u32 = _ioc(IOC_IN, AUDITSDEV_IOBASE, 3, 4);
pub const AUDITSDEV_GET_QLIMIT_MIN: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 4, 4);
pub const AUDITSDEV_GET_QLIMIT_MAX: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 5, 4);
pub const AUDITSDEV_FLUSH: u32 = _ioc(IOC_VOID, AUDITSDEV_IOBASE, 6, 0);
pub const AUDITSDEV_GET_MAXDATA: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 7, 4);
pub const AUDITSDEV_GET_ALLSESSIONS: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 100, 4);
pub const AUDITSDEV_SET_ALLSESSIONS: u32 = _ioc(IOC_IN, AUDITSDEV_IOBASE, 101, 4);
pub const AUDITSDEV_GET_INSERTS: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 200, 8);
pub const AUDITSDEV_GET_READS: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 201, 8);
pub const AUDITSDEV_GET_DROPS: u32 = _ioc(IOC_OUT, AUDITSDEV_IOBASE, 202, 8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditIoctlArg { None, U32(u32), I32(i32), Mask(AuMask), AuidMask(AuditpipeIoctlPreselect) }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditIoctlReply { Ok, U32(u32), I32(i32), U64(u64), Mask(AuMask) }

/// `/dev/auditpipe` ioctl state machine and preselection filter.
#[derive(Debug)]
pub struct AuditPipe {
    queue: VecDeque<Vec<u8>>, qlimit: u32, qlimit_min: u32, qlimit_max: u32, maxauditdata: usize,
    preselect_mode: i32, trail_flags: AuMask, trail_naflags: AuMask, flags: AuMask, naflags: AuMask,
    auid_masks: BTreeMap<u32, AuMask>, inserts: u64, reads: u64, drops: u64, truncates: u64,
}

impl AuditPipe {
    #[must_use]
    pub fn new(qlimit_min: u32, qlimit_max: u32, qlimit: u32, maxauditdata: usize) -> Self {
        Self {
            queue: VecDeque::new(), qlimit: qlimit.clamp(qlimit_min, qlimit_max), qlimit_min, qlimit_max,
            maxauditdata, preselect_mode: AUDITPIPE_PRESELECT_MODE_TRAIL, trail_flags: AuMask::default(),
            trail_naflags: AuMask::default(), flags: AuMask::default(), naflags: AuMask::default(),
            auid_masks: BTreeMap::new(), inserts: 0, reads: 0, drops: 0, truncates: 0,
        }
    }
    pub fn set_trail_masks(&mut self, flags: AuMask, naflags: AuMask) {
        self.trail_flags = flags; self.trail_naflags = naflags;
    }
    #[must_use]
    pub fn should_select(&self, auid: Option<u32>, class_bits: u32, success: bool) -> bool {
        if self.preselect_mode == AUDITPIPE_PRESELECT_MODE_TRAIL {
            return (if auid.is_some() { self.trail_flags } else { self.trail_naflags }).matches(class_bits, success);
        }
        match auid {
            Some(id) => self.auid_masks.get(&id).copied().unwrap_or(self.flags).matches(class_bits, success),
            None => self.naflags.matches(class_bits, success),
        }
    }
    pub fn submit(&mut self, auid: Option<u32>, class_bits: u32, success: bool, mut record: Vec<u8>) -> bool {
        if !self.should_select(auid, class_bits, success) { return false; }
        if self.queue.len() >= self.qlimit as usize { self.drops = self.drops.saturating_add(1); return false; }
        if record.len() > self.maxauditdata { record.truncate(self.maxauditdata); self.truncates = self.truncates.saturating_add(1); }
        self.queue.push_back(record); self.inserts = self.inserts.saturating_add(1); true
    }
    pub fn read_record(&mut self) -> Option<Vec<u8>> {
        let rec = self.queue.pop_front()?; self.reads = self.reads.saturating_add(1); Some(rec)
    }
    pub fn ioctl(&mut self, cmd: u32, arg: AuditIoctlArg) -> Result<AuditIoctlReply, Errno> {
        match cmd {
            AUDITPIPE_GET_QLEN => Ok(AuditIoctlReply::U32(self.queue.len() as u32)),
            AUDITPIPE_GET_QLIMIT => Ok(AuditIoctlReply::U32(self.qlimit)),
            AUDITPIPE_SET_QLIMIT => match arg {
                AuditIoctlArg::U32(v) if (self.qlimit_min..=self.qlimit_max).contains(&v) => { self.qlimit = v; Ok(AuditIoctlReply::Ok) }
                _ => Err(EINVAL),
            },
            AUDITPIPE_GET_QLIMIT_MIN => Ok(AuditIoctlReply::U32(self.qlimit_min)),
            AUDITPIPE_GET_QLIMIT_MAX => Ok(AuditIoctlReply::U32(self.qlimit_max)),
            AUDITPIPE_GET_PRESELECT_FLAGS => Ok(AuditIoctlReply::Mask(self.flags)),
            AUDITPIPE_SET_PRESELECT_FLAGS => match arg { AuditIoctlArg::Mask(m) => { self.flags = m; Ok(AuditIoctlReply::Ok) } _ => Err(EINVAL) },
            AUDITPIPE_GET_PRESELECT_NAFLAGS => Ok(AuditIoctlReply::Mask(self.naflags)),
            AUDITPIPE_SET_PRESELECT_NAFLAGS => match arg { AuditIoctlArg::Mask(m) => { self.naflags = m; Ok(AuditIoctlReply::Ok) } _ => Err(EINVAL) },
            AUDITPIPE_GET_PRESELECT_AUID => match arg { AuditIoctlArg::U32(id) => self.auid_masks.get(&id).copied().map(AuditIoctlReply::Mask).ok_or(ENOENT), _ => Err(EINVAL) },
            AUDITPIPE_SET_PRESELECT_AUID => match arg { AuditIoctlArg::AuidMask(p) => { self.auid_masks.insert(p.aip_auid, p.aip_mask); Ok(AuditIoctlReply::Ok) } _ => Err(EINVAL) },
            AUDITPIPE_DELETE_PRESELECT_AUID => match arg { AuditIoctlArg::U32(id) => { self.auid_masks.remove(&id); Ok(AuditIoctlReply::Ok) } _ => Err(EINVAL) },
            AUDITPIPE_FLUSH_PRESELECT_AUID => { self.auid_masks.clear(); Ok(AuditIoctlReply::Ok) }
            AUDITPIPE_GET_PRESELECT_MODE => Ok(AuditIoctlReply::I32(self.preselect_mode)),
            AUDITPIPE_SET_PRESELECT_MODE => match arg {
                AuditIoctlArg::I32(m) if m == AUDITPIPE_PRESELECT_MODE_TRAIL || m == AUDITPIPE_PRESELECT_MODE_LOCAL => { self.preselect_mode = m; Ok(AuditIoctlReply::Ok) }
                _ => Err(EINVAL),
            },
            AUDITPIPE_FLUSH => { self.queue.clear(); Ok(AuditIoctlReply::Ok) }
            AUDITPIPE_GET_MAXAUDITDATA => Ok(AuditIoctlReply::U32(self.maxauditdata as u32)),
            AUDITPIPE_GET_INSERTS => Ok(AuditIoctlReply::U64(self.inserts)),
            AUDITPIPE_GET_READS => Ok(AuditIoctlReply::U64(self.reads)),
            AUDITPIPE_GET_DROPS => Ok(AuditIoctlReply::U64(self.drops)),
            AUDITPIPE_GET_TRUNCATES => Ok(AuditIoctlReply::U64(self.truncates)),
            _ => Err(EINVAL),
        }
    }
}
