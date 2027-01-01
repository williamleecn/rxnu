#![forbid(unsafe_code)]

//! Track 7: Darwin 25 Extended Socket Options Storage & Cached `O(1)` Loopback Peer Lookup.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::consts_route::*;
use crate::socket_entry::TcpState;
use crate::{NetStackInner, SocketId};

#[derive(Debug, Clone, Default)]
pub(crate) struct SocketOptsExt {
    pub(crate) linger: (i32, i32),
    pub(crate) rcvtimeo_us: u64,
    pub(crate) sndtimeo_us: u64,
    pub(crate) delegated_uuid: [u8; 16],
    pub(crate) necp_client_uuid: [u8; 16],
    pub(crate) necp_listen_uuid: [u8; 16],
    pub(crate) opt_map: BTreeMap<(i32, i32), Vec<u8>>,
}

/// Returns `true` iff `(level, optname)` is a known Darwin 25 (`xnu-12377.121.6`) socket option.
pub fn is_supported_sockopt(level: i32, optname: i32) -> bool {
    match level {
        SOL_SOCKET_DARWIN => matches!(
            optname,
            SO_DEBUG
                | SO_ACCEPTCONN
                | SO_REUSEADDR
                | SO_KEEPALIVE
                | SO_DONTROUTE
                | SO_BROADCAST
                | SO_USELOOPBACK
                | SO_LINGER
                | SO_OOBINLINE
                | SO_REUSEPORT
                | SO_TIMESTAMP
                | SO_TIMESTAMP_MONOTONIC
                | SO_ACCEPTFILTER
                | SO_SNDBUF
                | SO_RCVBUF
                | SO_SNDLOWAT
                | SO_RCVLOWAT
                | SO_SNDTIMEO
                | SO_RCVTIMEO
                | SO_ERROR
                | SO_TYPE
                | SO_NREAD
                | SO_NKE
                | SO_NOSIGPIPE
                | SO_NOADDRERR
                | SO_NWRITE
                | SO_REUSESHAREUID
                | SO_NOTIFYCONFLICT
                | SO_UPCALLCLOSEWAIT
                | SO_LINGER_SEC
                | SO_RESTRICTIONS
                | SO_RANDOMPORT
                | SO_NP_EXTENSIONS
                | SO_TRAFFIC_CLASS
                | SO_DELEGATED
                | SO_DELEGATED_UUID
                | SO_NECP_ATTRIBUTES
                | SO_NECP_CLIENTUUID
                | SO_NUMRCVPKT
                | SO_NET_SERVICE_TYPE
                | SO_NETSVC_MARKING_LEVEL
                | SO_NECP_LISTENUUID
                | SO_RESOLVER_SIGNATURE
                | SO_BINDTODEVICE
                | SO_DONTTRUNC
                | SO_WANTMORE
                | SO_WANTOOBFLAG
        ),
        IPPROTO_IP => matches!(
            optname,
            IP_OPTIONS
                | IP_HDRINCL
                | IP_TOS
                | IP_TTL
                | IP_RECVOPTS
                | IP_RECVRETOPTS
                | IP_RECVDSTADDR
                | IP_RETOPTS
                | IP_MULTICAST_IF
                | IP_MULTICAST_TTL
                | IP_MULTICAST_LOOP
                | IP_ADD_MEMBERSHIP
                | IP_DROP_MEMBERSHIP
                | IP_PORTRANGE
                | IP_RECVIF
                | IP_STRIPHDR
                | IP_RECVTTL
                | IP_BOUND_IF
                | IP_PKTINFO
                | IP_RECVTOS
                | IP_DONTFRAG
                | IP_MULTICAST_IFINDEX
        ),
        IPPROTO_IPV6 => matches!(
            optname,
            IPV6_UNICAST_HOPS
                | IPV6_MULTICAST_IF
                | IPV6_MULTICAST_HOPS
                | IPV6_MULTICAST_LOOP
                | IPV6_JOIN_GROUP
                | IPV6_LEAVE_GROUP
                | IPV6_PORTRANGE
                | IPV6_2292PKTINFO
                | IPV6_2292HOPLIMIT
                | IPV6_2292NEXTHOP
                | IPV6_2292HOPOPTS
                | IPV6_2292DSTOPTS
                | IPV6_2292RTHDR
                | IPV6_2292PKTOPTIONS
                | IPV6_CHECKSUM
                | IPV6_V6ONLY
                | IPV6_RECVTCLASS
                | IPV6_TCLASS
                | IPV6_RECVHOPLIMIT
                | IPV6_3542PKTINFO
                | IPV6_3542HOPLIMIT
                | IPV6_RECVPKTINFO
                | IPV6_DONTFRAG
                | IPV6_PREFER_TEMPADDR
                | IPV6_BOUND_IF
        ),
        6 => matches!(
            optname,
            TCP_NODELAY
                | TCP_MAXSEG
                | TCP_NOPUSH
                | TCP_NOOPT
                | TCP_KEEPALIVE
                | TCP_CONNECTIONTIMEOUT
                | TCP_RXT_CONNDROPTIME
                | TCP_RXT_FINDROP
                | TCP_KEEPINTVL
                | TCP_KEEPCNT
                | TCP_SENDMOREACKS
                | TCP_ENABLE_ECN
                | TCP_FASTOPEN
                | TCP_CONNECTION_INFO
                | TCP_NOTSENT_LOWAT
                | TCP_ADAPTIVE_READ_TIMEOUT
                | TCP_ADAPTIVE_WRITE_TIMEOUT
        ),
        _ => false,
    }
}

pub(crate) fn encode_timeval_us(us: u64) -> Vec<u8> {
    let mut b = [0u8; 16];
    let sec = (us / 1_000_000) as i64;
    let usec = (us % 1_000_000) as i32;
    b[0..8].copy_from_slice(&sec.to_le_bytes());
    b[8..12].copy_from_slice(&usec.to_le_bytes());
    b.to_vec()
}

pub(crate) fn decode_timeval_us(bytes: &[u8]) -> u64 {
    if bytes.len() >= 12 {
        let sec = i64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let usec = i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        (sec.max(0) as u64)
            .saturating_mul(1_000_000)
            .saturating_add(usec.max(0) as u64)
    } else if bytes.len() >= 4 {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64
    } else {
        0
    }
}

pub(crate) fn default_sockopt_bytes(level: i32, optname: i32) -> Vec<u8> {
    match (level, optname) {
        (SOL_SOCKET_DARWIN, SO_LINGER | SO_LINGER_SEC) => vec![0u8; 8],
        (SOL_SOCKET_DARWIN, SO_RCVTIMEO | SO_SNDTIMEO) => vec![0u8; 16],
        (SOL_SOCKET_DARWIN, SO_DELEGATED_UUID | SO_NECP_CLIENTUUID | SO_NECP_LISTENUUID) => {
            vec![0u8; 16]
        }
        (SOL_SOCKET_DARWIN, SO_SNDLOWAT) => 2_048i32.to_le_bytes().to_vec(),
        (SOL_SOCKET_DARWIN, SO_RCVLOWAT) => 1i32.to_le_bytes().to_vec(),
        (IPPROTO_IP, IP_TTL) => 64i32.to_le_bytes().to_vec(),
        (IPPROTO_IP, IP_MULTICAST_TTL | IP_MULTICAST_LOOP) => 1i32.to_le_bytes().to_vec(),
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS) => 64i32.to_le_bytes().to_vec(),
        (IPPROTO_IPV6, IPV6_MULTICAST_HOPS | IPV6_MULTICAST_LOOP) => 1i32.to_le_bytes().to_vec(),
        (IPPROTO_IPV6, IPV6_CHECKSUM) => (-1i32).to_le_bytes().to_vec(),
        (6, TCP_KEEPINTVL) => 75i32.to_le_bytes().to_vec(),
        (6, TCP_KEEPCNT) => 8i32.to_le_bytes().to_vec(),
        (6, TCP_CONNECTIONTIMEOUT) => 75i32.to_le_bytes().to_vec(),
        _ => 0i32.to_le_bytes().to_vec(),
    }
}

impl SocketOptsExt {
    pub(crate) fn set_bytes(&mut self, level: i32, optname: i32, val: &[u8]) {
        match (level, optname) {
            (SOL_SOCKET_DARWIN, SO_LINGER | SO_LINGER_SEC) if val.len() >= 8 => {
                let onoff = i32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                let linger = i32::from_le_bytes([val[4], val[5], val[6], val[7]]);
                self.linger = (onoff, linger);
            }
            (SOL_SOCKET_DARWIN, SO_RCVTIMEO) => self.rcvtimeo_us = decode_timeval_us(val),
            (SOL_SOCKET_DARWIN, SO_SNDTIMEO) => self.sndtimeo_us = decode_timeval_us(val),
            (SOL_SOCKET_DARWIN, SO_DELEGATED_UUID) if val.len() >= 16 => {
                self.delegated_uuid.copy_from_slice(&val[..16]);
            }
            (SOL_SOCKET_DARWIN, SO_NECP_CLIENTUUID) if val.len() >= 16 => {
                self.necp_client_uuid.copy_from_slice(&val[..16]);
            }
            (SOL_SOCKET_DARWIN, SO_NECP_LISTENUUID) if val.len() >= 16 => {
                self.necp_listen_uuid.copy_from_slice(&val[..16]);
            }
            _ => {
                let normalized = normalize_sockopt_value(level, optname, val);
                self.opt_map.insert((level, optname), normalized);
            }
        }
    }

    pub(crate) fn get_bytes(&self, level: i32, optname: i32) -> Vec<u8> {
        match (level, optname) {
            (SOL_SOCKET_DARWIN, SO_LINGER | SO_LINGER_SEC) => {
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&self.linger.0.to_le_bytes());
                b[4..8].copy_from_slice(&self.linger.1.to_le_bytes());
                b.to_vec()
            }
            (SOL_SOCKET_DARWIN, SO_RCVTIMEO) => encode_timeval_us(self.rcvtimeo_us),
            (SOL_SOCKET_DARWIN, SO_SNDTIMEO) => encode_timeval_us(self.sndtimeo_us),
            (SOL_SOCKET_DARWIN, SO_DELEGATED_UUID) => self.delegated_uuid.to_vec(),
            (SOL_SOCKET_DARWIN, SO_NECP_CLIENTUUID) => self.necp_client_uuid.to_vec(),
            (SOL_SOCKET_DARWIN, SO_NECP_LISTENUUID) => self.necp_listen_uuid.to_vec(),
            _ => self
                .opt_map
                .get(&(level, optname))
                .cloned()
                .unwrap_or_else(|| default_sockopt_bytes(level, optname)),
        }
    }
}

/// Checks `g.loopback_peers` in `O(1)` (with tuple validation), populating the cache on first miss.
pub(crate) fn lookup_loopback_peer_cached(
    g: &mut NetStackInner,
    sid: SocketId,
    stream_only: bool,
) -> Option<SocketId> {
    let (sock_domain, sock_type, la, ra, sock_is_v4mapped_v6) = {
        let sock = g.sockets.get(&sid)?;
        let la = sock.local?;
        let ra = sock.remote?;
        let v4mapped = sock.domain == AF_INET6
            && sock
                .remote_v6
                .is_some_and(|rv6| rv6.addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
        (sock.domain, sock.sock_type, la, ra, v4mapped)
    };
    let matches_peer = |other: &crate::socket_entry::SocketEntry| -> bool {
        if (stream_only && (other.sock_type != SOCK_STREAM || other.tcp_state == TcpState::Listen))
            || other.local != Some(ra)
            || other.remote != Some(la)
        {
            return false;
        }
        if !stream_only {
            return true;
        }
        other.domain == sock_domain
            || (sock_is_v4mapped_v6 && other.domain == AF_INET)
            || (sock_domain == AF_INET
                && other.domain == AF_INET6
                && other.remote_v6.is_some_and(|rv6| {
                    rv6.addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]
                }))
    };

    if let Some(&cached) = g.loopback_peers.get(&sid) {
        if cached != sid && g.sockets.get(&cached).is_some_and(matches_peer) {
            return Some(cached);
        }
        g.loopback_peers.remove(&sid);
        if cached != sid {
            if g.loopback_peers.get(&cached) == Some(&sid) {
                g.loopback_peers.remove(&cached);
            }
        }
    }

    let found = g
        .sockets
        .iter()
        .find(|(&oid, other)| {
            oid != sid && other.domain == sock_domain && other.sock_type == sock_type && matches_peer(other)
        })
        .or_else(|| g.sockets.iter().find(|(&oid, other)| oid != sid && matches_peer(other)))
        .map(|(&oid, _)| oid);

    if let Some(peer_id) = found {
        g.loopback_peers.insert(sid, peer_id);
        g.loopback_peers.insert(peer_id, sid);
    }
    found
}

fn normalize_sockopt_value(level: i32, optname: i32, val: &[u8]) -> Vec<u8> {
    let as_i32 = if val.len() >= 4 {
        i32::from_le_bytes([val[0], val[1], val[2], val[3]])
    } else if !val.is_empty() {
        val[0] as i32
    } else {
        0
    };
    let clamped = match (level, optname) {
        (IPPROTO_IP, IP_TTL) => as_i32.clamp(1, 255),
        (IPPROTO_IP, IP_MULTICAST_TTL) => as_i32.clamp(0, 255),
        (IPPROTO_IP, IP_TOS) | (IPPROTO_IPV6, IPV6_TCLASS) => as_i32 & 0xFF,
        (IPPROTO_IP, IP_MULTICAST_LOOP | IP_RECVOPTS | IP_RECVDSTADDR | IP_PKTINFO | IP_RECVTOS | IP_DONTFRAG) => {
            i32::from(as_i32 != 0)
        }
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS | IPV6_MULTICAST_HOPS) => as_i32.clamp(-1, 255),
        (
            IPPROTO_IPV6,
            IPV6_MULTICAST_LOOP
                | IPV6_RECVTCLASS
                | IPV6_RECVPKTINFO
                | IPV6_PKTINFO
                | IPV6_RECVHOPLIMIT
                | IPV6_HOPLIMIT
                | IPV6_DONTFRAG
                | IPV6_PREFER_TEMPADDR,
        ) => i32::from(as_i32 != 0),
        (6, TCP_NOPUSH | TCP_NOOPT | TCP_SENDMOREACKS | TCP_ENABLE_ECN | TCP_FASTOPEN) => {
            i32::from(as_i32 != 0)
        }
        (6, TCP_CONNECTIONTIMEOUT | TCP_KEEPINTVL | TCP_KEEPCNT | TCP_NOTSENT_LOWAT) => {
            as_i32.max(0)
        }
        (6, TCP_ADAPTIVE_READ_TIMEOUT | TCP_ADAPTIVE_WRITE_TIMEOUT) => as_i32.clamp(0, 10),
        _ => return val.to_vec(),
    };
    clamped.to_le_bytes().to_vec()
}
