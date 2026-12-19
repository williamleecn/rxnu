#![forbid(unsafe_code)]

use super::*;

impl NetStack {
    pub fn getsockname_wire(&self, sid: SocketId) -> Result<Vec<u8>, NetError> {
        {
            let g = self.inner.lock();
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            if s.domain == 1 {
                return Ok(SocketEntry::encode_darwin_sockaddr_un(&s.unix_path));
            }
        }
        if self.is_ipv6_or_icmp6_socket(sid) {
            Ok(self.getsockname_v6(sid)?.encode_darwin().to_vec())
        } else {
            Ok(self.getsockname(sid)?.encode_darwin().to_vec())
        }
    }

    pub fn getpeername_wire(&self, sid: SocketId) -> Result<Vec<u8>, NetError> {
        {
            let g = self.inner.lock();
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            if s.domain == 1 {
                let la = s.local.ok_or(NetError::NotConnected)?;
                let ra = s.remote.ok_or(NetError::NotConnected)?;
                let mut path = s.unix_path.clone();
                if path.is_empty() {
                    if let Some((_, peer)) = g
                        .sockets
                        .iter()
                        .find(|(&oid, o)| oid != sid && o.local == Some(ra) && o.remote == Some(la))
                    {
                        path = peer.unix_path.clone();
                    }
                }
                return Ok(SocketEntry::encode_darwin_sockaddr_un(&path));
            }
        }
        if self.is_ipv6_or_icmp6_socket(sid) {
            Ok(self.getpeername_v6(sid)?.encode_darwin().to_vec())
        } else {
            Ok(self.getpeername(sid)?.encode_darwin().to_vec())
        }
    }

    pub fn accept_with_wire_addr(&self, listen_sid: SocketId) -> Result<(u32, Vec<u8>), NetError> {
        let (peer_sid, peer_sa4) = self.accept(listen_sid)?;
        let g = self.inner.lock();
        let s = g.sockets.get(&peer_sid).ok_or(NetError::BadDescriptor)?;
        let wire = if s.domain == 1 {
            SocketEntry::encode_darwin_sockaddr_un(&s.unix_path)
        } else if s.domain == AF_INET6 {
            s.remote_v6
                .unwrap_or_else(|| SockAddrIn6::loopback(peer_sa4.port))
                .encode_darwin()
                .to_vec()
        } else {
            peer_sa4.encode_darwin().to_vec()
        };
        Ok((peer_sid, wire))
    }
}
