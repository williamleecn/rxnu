//! Darwin BSD Socket Options (`SOL_SOCKET` / `IPPROTO_TCP` / `IPPROTO_IPV6`), `AF_UNIX` & Peer
//! Resolution, `SCM_RIGHTS` `cmsg`-Aware Receive Framing, and Socket Introspection Snapshots.

#![forbid(unsafe_code)]


#[path = "socket_opts_cmsg_p65.rs"]
mod socket_opts_cmsg_p65;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::consts_route::{AF_INET6, IPPROTO_ICMPV6};
use crate::socket_entry::{SocketProtoKind, TcpState};
use crate::wire_proto::{build_tcp_segment, NetError, SockAddrIn};
use crate::{NetStack, NetStackInner, SocketId};

#[derive(Debug, Clone)]
pub struct SocketInspectSnapshot {
    pub sock_id: u32,
    pub owner_pid: u32,
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub connected: bool,
    pub tcp_state: TcpState,
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub rx_queued: usize,
    pub unix_path: String,
}

impl NetStack {
    pub fn set_socket_option(
        &self,
        sid: SocketId,
        level: i32,
        optname: i32,
        val_u32: u32,
    ) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let s = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        match (level, optname) {
            (SOL_SOCKET_DARWIN, SO_NOSIGPIPE) => s.so_nosigpipe = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_REUSEADDR) => s.so_reuseaddr = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_REUSEPORT) => s.so_reuseport = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_KEEPALIVE) => s.so_keepalive = val_u32 != 0,
            (SOL_SOCKET_DARWIN, SO_SNDBUF) => s.so_sndbuf = val_u32.clamp(4_096, 4 * 1024 * 1024),
            (SOL_SOCKET_DARWIN, SO_RCVBUF) => s.so_rcvbuf = val_u32.clamp(4_096, 4 * 1024 * 1024),
            (SOL_SOCKET_DARWIN, SO_NP_EXTENSIONS) => s.so_np_extensions = val_u32,
            (6, 0x01) => s.tcp_nodelay = val_u32 != 0,
            (6, 0x10) => s.tcp_keepalive = val_u32,
            (41, 27) => s.ipv6_v6only = val_u32 != 0,
            _ => {}
        }
        Ok(())
    }

    pub fn get_socket_option_bytes(
        &self,
        sid: SocketId,
        level: i32,
        optname: i32,
    ) -> Result<Vec<u8>, NetError> {
        if (level, optname) == (SOL_SOCKET_DARWIN, SO_ERROR) {
            return Ok(self.take_socket_error(sid)?.to_le_bytes().to_vec());
        }
        let exact_nread = self.readable_bytes(sid);
        let g = self.inner.lock();
        let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        let bytes = match (level, optname) {
            (SOL_SOCKET_DARWIN, SO_TYPE) => s.sock_type.to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_NREAD) => (exact_nread as i32).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_NWRITE) => {
                let nwrite = if s.sock_type == SOCK_STREAM {
                    s.snd_nxt.wrapping_sub(s.snd_una) as i32
                } else {
                    0
                };
                nwrite.to_le_bytes().to_vec()
            }
            (SOL_SOCKET_DARWIN, SO_NOSIGPIPE) => i32::from(s.so_nosigpipe).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_REUSEADDR) => i32::from(s.so_reuseaddr).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_REUSEPORT) => i32::from(s.so_reuseport).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_KEEPALIVE) => i32::from(s.so_keepalive).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_SNDBUF) => (s.so_sndbuf as i32).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_RCVBUF) => (s.so_rcvbuf as i32).to_le_bytes().to_vec(),
            (SOL_SOCKET_DARWIN, SO_NP_EXTENSIONS) => {
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&s.so_np_extensions.to_le_bytes());
                b.to_vec()
            }
            (SOL_SOCKET_DARWIN, SO_LINGER) => vec![0u8; 8],
            (
                SOL_SOCKET_DARWIN,
                SO_DELEGATED_UUID | SO_NECP_CLIENTUUID | SO_NECP_LISTENUUID,
            ) => vec![0u8; 16],
            (6, 0x01) => i32::from(s.tcp_nodelay).to_le_bytes().to_vec(),
            (6, 0x02) => (TCP_DEFAULT_MSS as i32).to_le_bytes().to_vec(),
            (6, 0x10) => (s.tcp_keepalive as i32).to_le_bytes().to_vec(),
            (6, 0x106) => s.encode_darwin_tcp_connection_info().to_vec(),
            (41, 27) => i32::from(s.ipv6_v6only).to_le_bytes().to_vec(),
            (41, 4 | 10) => 64i32.to_le_bytes().to_vec(),
            _ => 0i32.to_le_bytes().to_vec(),
        };
        Ok(bytes)
    }

    /// Finds a bound `AF_UNIX` socket (`TcpState::Listen` or `SOCK_DGRAM`) by canonical VFS path.
    pub fn resolve_unix_socket_by_path(&self, abs_path: &str) -> Option<(u32, u16)> {
        let g = self.inner.lock();
        let mut fallback = None;
        for (&cand_id, s) in &g.sockets {
            if s.unix_path == abs_path {
                if let Some(la) = s.local {
                    if la.port != 0 {
                        if s.tcp_state == TcpState::Listen || s.sock_type == SOCK_DGRAM {
                            return Some((cand_id, la.port));
                        }
                        fallback = Some((cand_id, la.port));
                    }
                }
            }
        }
        fallback
    }

    /// Resolves the connected loopback / `socketpair` peer `sock_id` for `SCM_RIGHTS` FD-passing.
    pub fn connected_peer_socket_id(&self, sid: u32) -> Option<u32> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid)?;
        let la = sock.local?;
        let ra = sock.remote?;
        let sock_domain = sock.domain;
        g.sockets
            .iter()
            .find(|(&other_id, other)| {
                other_id != sid
                    && other.domain == sock_domain
                    && other.local == Some(ra)
                    && other.remote == Some(la)
            })
            .or_else(|| {
                g.sockets.iter().find(|(&other_id, other)| {
                    other_id != sid && other.local == Some(ra) && other.remote == Some(la)
                })
            })
            .map(|(&other_id, _)| other_id)
    }

    #[inline]
    pub fn connected_peer_id(&self, sid: SocketId) -> Option<SocketId> {
        self.connected_peer_socket_id(sid)
    }

    pub fn set_socket_owner_cred(&self, sid: SocketId, cred: crate::SocketPeerCred) {
        let mut g = self.inner.lock();
        if let Some(s) = g.sockets.get_mut(&sid) {
            s.owner_pid = cred.pid;
            s.owner_cred = Some(cred);
        }
    }

    pub fn set_socket_peer_cred(&self, sid: SocketId, cred: crate::SocketPeerCred) {
        if let Some(s) = self.inner.lock().sockets.get_mut(&sid) {
            s.peer_cred = Some(cred);
        }
    }

    /// Latches connected peer credentials symmetrically across `sid` and its connected loopback/Unix peer.
    pub fn latch_connected_peer_creds(&self, sid: SocketId) {
        let peer_opt = self.connected_peer_socket_id(sid);
        let mut g = self.inner.lock();
        let Some(peer_sid) = peer_opt else { return };
        let a_owner = g.sockets.get(&sid).and_then(|s| s.owner_cred);
        let b_owner = g.sockets.get(&peer_sid).and_then(|s| s.owner_cred);
        if let (Some( b_c), Some(sa)) = (b_owner, g.sockets.get_mut(&sid)) {
            sa.peer_cred = Some(b_c);
        }
        if let (Some(a_c), Some(sb)) = (a_owner, g.sockets.get_mut(&peer_sid)) {
            sb.peer_cred = Some(a_c);
        }
    }

    /// Returns the connected peer's credentials (`Some(cred)`) or `None` if unconnected.
    pub fn get_socket_peer_cred(&self, sid: SocketId) -> Option<crate::SocketPeerCred> {
        let peer_opt = self.connected_peer_socket_id(sid);
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid)?;
        if let Some(pc) = sock.peer_cred {
            return Some(pc);
        }
        if let Some(peer_sid) = peer_opt {
            if let Some(oc) = g.sockets.get(&peer_sid).and_then(|p| p.owner_cred) {
                return Some(oc);
            }
        }
        None
    }

    /// Resolves target `peer_sid` for either an explicit `SOCK_DGRAM` destination or a connected peer.
    pub fn resolve_peer_socket_id_for_dst(
        &self,
        sid: u32,
        dst_override: Option<SockAddrIn>,
    ) -> Option<u32> {
        if let Some(dst) = dst_override {
            let g = self.inner.lock();
            let sender_dom = g.sockets.get(&sid).map(|s| s.domain);
            for pass_exact in [true, false] {
                for (&other_id, other) in &g.sockets {
                    if other_id != sid
                        && other.sock_type == SOCK_DGRAM
                        && (!pass_exact || Some(other.domain) == sender_dom)
                    {
                        if let Some(la) = other.local {
                            if la.port == dst.port
                                && (la.ip == dst.ip
                                    || la.ip == [127, 0, 0, 1]
                                    || la.ip == [0, 0, 0, 0])
                            {
                                return Some(other_id);
                            }
                        }
                    }
                }
            }
        }
        self.connected_peer_socket_id(sid)
    }

    pub(crate) fn resolve_and_record_cmsg_locked(
        g: &mut NetStackInner,
        sid: SocketId,
        is_dgram: bool,
        local_addr: SockAddrIn,
        dst_addr: SockAddrIn,
        sent_len: usize,
        has_cmsg: bool,
    ) -> Option<SocketId> {
        let sender_dom = g.sockets.get(&sid).map(|s| s.domain);
        let peer_sid = if is_dgram {
            g.sockets
                .iter()
                .find(|(&oid, other)| {
                    oid != sid
                        && Some(other.domain) == sender_dom
                        && other.sock_type == SOCK_DGRAM
                        && other.local.is_some_and(|la| {
                            la.port == dst_addr.port
                                && (la.ip == dst_addr.ip
                                    || la.ip == [0, 0, 0, 0]
                                    || la.ip == [127, 0, 0, 1])
                        })
                })
                .or_else(|| {
                    g.sockets.iter().find(|(&oid, other)| {
                        oid != sid
                            && other.sock_type == SOCK_DGRAM
                            && other.local.is_some_and(|la| {
                                la.port == dst_addr.port
                                    && (la.ip == dst_addr.ip
                                        || la.ip == [0, 0, 0, 0]
                                        || la.ip == [127, 0, 0, 1])
                            })
                    })
                })
                .map(|(&oid, _)| oid)
        } else {
            g.sockets
                .iter()
                .find(|(&oid, other)| {
                    oid != sid
                        && Some(other.domain) == sender_dom
                        && other.sock_type == SOCK_STREAM
                        && other.tcp_state != TcpState::Listen
                        && other.local == Some(dst_addr)
                        && other.remote == Some(local_addr)
                })
                .or_else(|| {
                    g.sockets.iter().find(|(&oid, other)| {
                        oid != sid
                            && other.sock_type == SOCK_STREAM
                            && other.tcp_state != TcpState::Listen
                            && other.local == Some(dst_addr)
                            && other.remote == Some(local_addr)
                    })
                })
                .map(|(&oid, _)| oid)
        }?;
        if has_cmsg {
            if let Some(peer) = g.sockets.get_mut(&peer_sid) {
                if peer.sock_type == SOCK_DGRAM {
                    let seq = peer.rx_dgrams_pushed.saturating_sub(1);
                    peer.rx_dgram_cmsg_seqs.push_back(seq);
                } else {
                    let end_off = peer
                        .rx_stream_read_total
                        .saturating_add(peer.rx_stream.len() as u64);
                    let start_off = end_off.saturating_sub(sent_len as u64);
                    peer.rx_cmsg_records.push_back((start_off, sent_len));
                }
            }
        }
        Some(peer_sid)
    }

}
