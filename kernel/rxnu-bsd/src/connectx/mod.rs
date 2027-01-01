#![forbid(unsafe_code)]

//! Stage M78 (`v14.3.0`) — Darwin `#447 connectx` / `#448 disconnectx` / `#449 peeloff`
//! (`xnu/bsd/sys/socket.h` `sa_endpoints_t`, Multi-Endpoint & Zero-RTT TCP Fast Open First-Flight
//! Payload Engine) + NECP Interface-Scoped Route Integration & `IrqRwLock` Association Table.

#[path = "connectx_p63.rs"]
mod connectx_p63;
mod syscalls;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_net::SockAddrIn;

pub use crate::connectx_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::resolve_cwd_path;

/// Number of cache-line-aligned `IrqRwLock` shards for `ConnectxSubsystem::assocs`.
pub const CONNECTX_SHARDS: usize = 16;

#[inline]
const fn connectx_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
pub(super) const fn connectx_shard_index(target: ConnectxSocketTarget) -> usize {
    let key = match target {
        ConnectxSocketTarget::NetSocket(id) => id as u64,
        ConnectxSocketTarget::Vsock(id) => (1u64 << 32) | (id as u64),
    };
    (connectx_splitmix64(key) as usize) & (CONNECTX_SHARDS - 1)
}

/// 64-byte cache-line-aligned `IrqRwLock` shard to eliminate false sharing across CPUs.
#[repr(align(64))]
pub(super) struct AlignedConnectxShard<T>(pub(super) IrqRwLock<T>);

impl<K, V> AlignedConnectxShard<BTreeMap<K, V>> {
    const fn new_map() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

macro_rules! connectx_shard_array {
    () => {
        [
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
            AlignedConnectxShard::new_map(),
        ]
    };
}

/// Underlying kernel socket backing a `connectx` / `disconnectx` / `peeloff` descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConnectxSocketTarget {
    NetSocket(u32),
    Vsock(u32),
}

/// Per-socket association record tracked by `ConnectxSubsystem` under sharded `IrqRwLock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectxAssocRecord {
    pub pid: u32,
    pub fd: i32,
    pub target: ConnectxSocketTarget,
    pub assoc_id: SaeAssocId,
    pub conn_id: SaeConnId,
    pub src_if: u32,
    pub flags: u32,
    pub tfo_bytes: usize,
    pub necp_checked: bool,
    pub connected: bool,
}

/// Darwin Multi-Endpoint & Zero-RTT TCP Fast Open (`#447 connectx`, `#448 disconnectx`, `#449 peeloff`)
/// engine (`xnu/bsd/kern/uipc_syscalls.c`) backed by 16 64B-aligned `IrqRwLock` shards.
pub struct ConnectxSubsystem {
    pub(super) assocs:
        [AlignedConnectxShard<BTreeMap<ConnectxSocketTarget, ConnectxAssocRecord>>; CONNECTX_SHARDS],
    pub(super) active_assocs: AtomicUsize,
    pub(super) total_entries: AtomicUsize,
    pub(super) next_conn_id: AtomicU32,
    pub(super) next_assoc_id: AtomicU32,
    pub(super) connectx_calls: AtomicU64,
    pub(super) tfo_zero_rtt_conns: AtomicU64,
    pub(super) tfo_payload_bytes: AtomicU64,
    pub(super) disconnectx_calls: AtomicU64,
    pub(super) peeloff_calls: AtomicU64,
    pub(super) necp_scoped_conns: AtomicU64,
}

impl Default for ConnectxSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectxSubsystem {
    pub const fn new() -> Self {
        Self {
            assocs: connectx_shard_array!(),
            active_assocs: AtomicUsize::new(0),
            total_entries: AtomicUsize::new(0),
            next_conn_id: AtomicU32::new(1),
            next_assoc_id: AtomicU32::new(1),
            connectx_calls: AtomicU64::new(0),
            tfo_zero_rtt_conns: AtomicU64::new(0),
            tfo_payload_bytes: AtomicU64::new(0),
            disconnectx_calls: AtomicU64::new(0),
            peeloff_calls: AtomicU64::new(0),
            necp_scoped_conns: AtomicU64::new(0),
        }
    }

    /// Returns the memory addresses of all 16 cache-line-aligned association shards.
    pub fn shard_addrs(&self) -> [usize; CONNECTX_SHARDS] {
        let mut addrs = [0usize; CONNECTX_SHARDS];
        for (i, shard) in self.assocs.iter().enumerate() {
            addrs[i] = core::ptr::addr_of!(*shard) as usize;
        }
        addrs
    }

    #[inline]
    pub(super) fn alloc_nonzero_u32(counter: &AtomicU32) -> u32 {
        loop {
            let id = counter.fetch_add(1, Ordering::Relaxed);
            if id != 0 && id != u32::MAX {
                return id;
            }
        }
    }

    pub(super) fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    pub(super) fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }

    pub(crate) fn read_getsockopt_cap(
        proc: &BsdProcess,
        optlen_va: u64,
        default_cap: usize,
    ) -> BsdResult<usize> {
        if optlen_va == 0 {
            return Ok(default_cap);
        }
        let lb = proc
            .task
            .vm
            .lock()
            .read_user_bytes(optlen_va, 4)
            .map_err(Errno::from_kern_return)?;
        let raw_len = i32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]);
        if raw_len < 0 {
            return Err(Errno::Einval);
        }
        Ok(raw_len as usize)
    }

    pub(crate) fn write_clamped_sockopt(
        proc: &BsdProcess,
        optval_va: u64,
        optlen_va: u64,
        payload: &[u8],
    ) -> BsdResult<()> {
        if optval_va == 0 {
            return Ok(());
        }
        if optlen_va == 0 {
            return Err(Errno::Efault);
        }
        let cap = Self::read_getsockopt_cap(proc, optlen_va, payload.len())?;
        let write_len = cap.min(payload.len());
        let mut vm = proc.task.vm.lock();
        if optval_va != 0 && write_len > 0 {
            vm.write_user_bytes(optval_va, &payload[..write_len])
                .map_err(Errno::from_kern_return)?;
        }
        if optlen_va != 0 {
            vm.write_user_bytes(optlen_va, &(write_len as u32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(())
    }

    /// Writes `wire` into `(addr_va, len_va)`, strictly clamping the copied bytes to caller `*len_va`
    /// while updating `*len_va` to the full `wire.len()` per BSD/Darwin `getsockname`/`accept` semantics.
    pub(crate) fn write_clamped_sockaddr(
        proc: &BsdProcess,
        addr_va: u64,
        len_va: u64,
        wire: &[u8],
    ) -> BsdResult<()> {
        let mut vm = proc.task.vm.lock();
        let cap = if len_va != 0 {
            let lb = vm
                .read_user_bytes(len_va, 4)
                .map_err(Errno::from_kern_return)?;
            let raw_len = i32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]);
            if raw_len < 0 {
                return Err(Errno::Einval);
            }
            raw_len as usize
        } else {
            wire.len()
        };
        if addr_va != 0 && cap > 0 && !wire.is_empty() {
            let copy_n = cap.min(wire.len());
            vm.write_user_bytes(addr_va, &wire[..copy_n])
                .map_err(Errno::from_kern_return)?;
        }
        if len_va != 0 {
            vm.write_user_bytes(len_va, &(wire.len() as u32).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(())
    }

    pub(super) fn resolve_socket_target(
        proc: &BsdProcess,
        fd: i32,
    ) -> BsdResult<(ConnectxSocketTarget, bool)> {
        let fg = proc.fds.lock();
        if let Some(vid) = fg.get_vsock_id(fd) {
            return Ok((ConnectxSocketTarget::Vsock(vid), fg.is_fd_nonblocking(fd)));
        }
        let sid = fg.get_socket_id(fd)?;
        Ok((ConnectxSocketTarget::NetSocket(sid), fg.is_fd_nonblocking(fd)))
    }

    pub(super) fn gather_tfo_iovecs(
        proc: &BsdProcess,
        iov_va: u64,
        iovcnt: usize,
    ) -> BsdResult<Vec<u8>> {
        if iovcnt == 0 {
            return Ok(Vec::new());
        }
        let raw_iov = Self::read_user(proc, iov_va, iovcnt * IOVEC64_WIRE_BYTES)?;
        let mut payload = Vec::new();
        for ch in raw_iov.chunks_exact(IOVEC64_WIRE_BYTES) {
            let base_va = u64::from_le_bytes([
                ch[IOV64_OFF_BASE],
                ch[IOV64_OFF_BASE + 1],
                ch[IOV64_OFF_BASE + 2],
                ch[IOV64_OFF_BASE + 3],
                ch[IOV64_OFF_BASE + 4],
                ch[IOV64_OFF_BASE + 5],
                ch[IOV64_OFF_BASE + 6],
                ch[IOV64_OFF_BASE + 7],
            ]);
            let seg_len = u64::from_le_bytes([
                ch[IOV64_OFF_LEN],
                ch[IOV64_OFF_LEN + 1],
                ch[IOV64_OFF_LEN + 2],
                ch[IOV64_OFF_LEN + 3],
                ch[IOV64_OFF_LEN + 4],
                ch[IOV64_OFF_LEN + 5],
                ch[IOV64_OFF_LEN + 6],
                ch[IOV64_OFF_LEN + 7],
            ]);
            if seg_len == 0 {
                continue;
            }
            if base_va == 0 {
                return Err(Errno::Efault);
            }
            let rem = MAX_CONNECTX_TFO_BYTES.saturating_sub(payload.len());
            if rem == 0 {
                break;
            }
            let take = (seg_len as usize).min(rem);
            let seg = Self::read_user(proc, base_va, take)?;
            payload.extend_from_slice(&seg);
        }
        Ok(payload)
    }

    /// Resolves parent symlinks (e.g. `/var -> /private/var`, `/tmp -> /private/tmp`) on an
    /// `AF_UNIX` socket path so `bind("/var/run/...")` and `connect("/private/var/run/...")` match.
    pub(crate) fn canonicalize_unix_socket_path(proc: &BsdProcess, abs_p: &str) -> String {
        if let Ok(resolved) = proc.vfs.resolve_path_with_symlinks(abs_p, true) {
            return resolved;
        }
        if let Some(slash) = abs_p.rfind('/') {
            let parent = if slash == 0 { "/" } else { &abs_p[..slash] };
            let leaf = &abs_p[slash + 1..];
            if !leaf.is_empty() {
                if let Ok(res_parent) = proc.vfs.resolve_path_with_symlinks(parent, true) {
                    return if res_parent == "/" {
                        alloc::format!("/{}", leaf)
                    } else {
                        alloc::format!("{}/{}", res_parent, leaf)
                    };
                }
            }
        }
        String::from(abs_p)
    }

    /// Resolves a `sockaddr_un` (`AF_UNIX = 1`) destination buffer to `(peer_sid, loopback_addr, abs_path)`.
    pub(crate) fn resolve_unix_target(
        proc: &BsdProcess,
        dst_raw: &[u8],
    ) -> BsdResult<(u32, SockAddrIn, String)> {
        if dst_raw.len() < 3 {
            return Err(Errno::Einval);
        }
        let path_slice = &dst_raw[2..];
        let end = path_slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(path_slice.len());
        let sun_p = core::str::from_utf8(&path_slice[..end]).map_err(|_| Errno::Einval)?;
        if sun_p.is_empty() {
            return Err(Errno::Einval);
        }
        let cwd = proc.cwd.lock().clone();
        let abs_p = resolve_cwd_path(&cwd, sun_p)?;
        let canon_p = Self::canonicalize_unix_socket_path(proc, &abs_p);
        let found = proc
            .vfs
            .net_stack
            .resolve_unix_socket_by_path(&canon_p)
            .or_else(|| proc.vfs.net_stack.resolve_unix_socket_by_path(&abs_p));
        let Some((peer_sid, port)) = found else {
            return if proc.vfs.lookup_ex(&canon_p, true).is_ok()
                || proc.vfs.lookup_ex(&abs_p, true).is_ok()
            {
                Err(Errno::Econnrefused)
            } else {
                Err(Errno::Enoent)
            };
        };
        Ok((
            peer_sid,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port,
            },
            canon_p,
        ))
    }

    /// Connects `sid` to an `AF_UNIX` (`sun_family = 1`) filesystem socket endpoint.
    pub(crate) fn connect_unix_destination(
        proc: &BsdProcess,
        sid: u32,
        dst_raw: &[u8],
    ) -> BsdResult<()> {
        let (_, dst_sa, abs_p) = Self::resolve_unix_target(proc, dst_raw)?;
        proc.vfs.net_stack.set_unix_socket_path(sid, &abs_p);
        proc.vfs.net_stack.set_socket_owner_cred(
            sid,
            crate::syscall::net_kq::net_shutdown::snapshot_proc_socket_cred(proc),
        );
        proc.vfs
            .net_stack
            .connect(sid, dst_sa)
            .map_err(Errno::from_net_error)?;
        proc.vfs.net_stack.latch_connected_peer_creds(sid);
        Ok(())
    }
}
