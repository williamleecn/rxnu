//! `NetStack` Dual-Stack `AF_INET6`, `ICMPv6` Echo, & Darwin `PF_SYSTEM` Socket Operations.

use super::{compute_icmpv6_checksum, SockAddrIn6};
use crate::socket_entry::SocketProtoKind;
use crate::*;

impl NetStack {
    /// Validates whether `(raw_addr, raw_scope_id)` belongs to a local IPv6 interface (`::1`, `::` when
    /// `allow_unspec`, `fe80::1` on `lo0`, `link_local_eui64(local_mac, 2)` on `en0`, or `fe80::` scoped to `lo0`/`en0`).
    pub(crate) fn validate_local_ipv6_addr(
        local_mac: [u8; 6],
        raw_addr: [u8; 16],
        raw_scope_id: u32,
        allow_unspec: bool,
    ) -> Option<([u8; 16], u32)> {
        let (clean, emb) = SockAddrIn6::strip_kame_scope(raw_addr);
        let scope = if raw_scope_id != 0 { raw_scope_id } else { emb };
        if allow_unspec && clean == SockAddrIn6::UNSPEC_ADDR && scope == 0 {
            return Some((clean, 0));
        }
        if clean == SockAddrIn6::LOOPBACK_ADDR && (scope == 0 || scope == 1) {
            return Some((clean, scope));
        }
        let lo0_ll = SockAddrIn6::link_local_lo0(false);
        let en0_ll = SockAddrIn6::link_local_eui64(local_mac, 2, false);
        if clean == lo0_ll && (scope == 0 || scope == 1) {
            return Some((clean, scope));
        }
        if clean == en0_ll && (scope == 0 || scope == 2) {
            return Some((clean, scope));
        }
        let is_fe80 = clean[0] == 0xFE && (clean[1] & 0xC0) == 0x80;
        if is_fe80
            && clean != SockAddrIn6::UNSPEC_ADDR
            && clean != lo0_ll
            && clean != en0_ll
            && (scope == 1 || scope == 2)
        {
            return Some((clean, scope));
        }
        None
    }

    pub fn socket_domain(&self, sid: u32) -> Result<u8, NetError> {
        let g = self.inner.lock();
        Ok(g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?.domain)
    }

    pub fn is_ipv6_or_icmp6_socket(&self, sid: u32) -> bool {
        let g = self.inner.lock();
        g.sockets
            .get(&sid)
            .map(|s| s.domain == AF_INET6)
            .unwrap_or(false)
    }

    /// Connects a `PF_SYSTEM` (`AF_SYSTEM = 32`) `SYSPROTO_CONTROL` socket to `struct sockaddr_ctl`
    /// (`sc_len = 32`, `sc_family = 32`, `ss_sysaddr = AF_SYS_CONTROL (2)`, `sc_id: u32`, `sc_unit: u32`).
    pub fn connect_pf_system(&self, sid: u32, raw_sa: &[u8]) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.domain != AF_SYSTEM {
            return Err(NetError::BadFamily);
        }
        if raw_sa.len() >= 12 {
            let sysaddr = u16::from_le_bytes([raw_sa[2], raw_sa[3]]);
            let ctl_id = u32::from_le_bytes([raw_sa[4], raw_sa[5], raw_sa[6], raw_sa[7]]);
            let unit = u32::from_le_bytes([raw_sa[8], raw_sa[9], raw_sa[10], raw_sa[11]]);
            if sysaddr != AF_SYS_CONTROL || ctl_id == 0 {
                return Err(NetError::BadPacket);
            }
            sock.kctl_id = ctl_id;
            sock.kctl_unit = if unit == 0 { 1 } else { unit };
        }
        Ok(())
    }

    pub fn getsockname_v6(&self, sid: u32) -> Result<SockAddrIn6, NetError> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        if let Some(v6) = sock.local_v6 {
            return Ok(v6);
        }
        let port = sock.local.map(|s| s.port).unwrap_or(0);
        let addr = if sock.local.is_some() {
            SockAddrIn6::LOOPBACK_ADDR
        } else {
            SockAddrIn6::UNSPEC_ADDR
        };
        Ok(SockAddrIn6 {
            port,
            flowinfo: 0,
            addr,
            scope_id: 0,
        })
    }

    pub fn getpeername_v6(&self, sid: u32) -> Result<SockAddrIn6, NetError> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        if let Some(v6) = sock.remote_v6 {
            return Ok(v6);
        }
        let rem = sock.remote.ok_or(NetError::NotConnected)?;
        Ok(SockAddrIn6::loopback(rem.port))
    }

    pub fn set_kev_filter(&self, sid: u32, vendor: u32, class: u32, subclass: u32) -> Result<(), NetError> {
        let mut g = self.inner.lock();
        let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.domain != AF_SYSTEM {
            return Err(NetError::BadFamily);
        }
        sock.kev_filter = (vendor, class, subclass);
        Ok(())
    }

    pub fn get_kev_filter(&self, sid: u32) -> Result<(u32, u32, u32), NetError> {
        let g = self.inner.lock();
        let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
        if sock.domain != AF_SYSTEM {
            return Err(NetError::BadFamily);
        }
        Ok(sock.kev_filter)
    }

    pub fn bind_v6(&self, sid: u32, mut sa6: SockAddrIn6) -> Result<(), NetError> {
        let clean_sa6 = {
            let g = self.inner.lock();
            let s = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            if s.domain != AF_INET6 {
                return Err(NetError::BadFamily);
            }
            let (clean_addr, norm_scope) =
                Self::validate_local_ipv6_addr(g.local_mac, sa6.addr, sa6.scope_id, true)
                    .ok_or(NetError::AddrNotAvail)?;
            sa6.addr = clean_addr;
            sa6.scope_id = norm_scope;
            sa6
        };
        let ip4 = if clean_sa6.addr == SockAddrIn6::UNSPEC_ADDR {
            [0, 0, 0, 0]
        } else {
            [127, 0, 0, 1]
        };
        self.bind_with_domain(
            sid,
            Some(AF_INET6),
            SockAddrIn {
                ip: ip4,
                port: clean_sa6.port,
            },
            Some(clean_sa6),
        )
        .map(|_| ())
    }

    pub fn connect_v6(&self, sid: u32, mut dst6: SockAddrIn6) -> Result<(), NetError> {
        let (is_icmp6, prev_local_v6, prev_remote_v6) = {
            let mut g = self.inner.lock();
            let local_mac = g.local_mac;
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
            if sock.domain != AF_INET6 {
                return Err(NetError::BadFamily);
            }
            let (mut clean_addr, emb) = SockAddrIn6::strip_kame_scope(dst6.addr);
            let norm_scope = if dst6.scope_id != 0 { dst6.scope_id } else { emb };
            if clean_addr == SockAddrIn6::UNSPEC_ADDR && norm_scope == 0 {
                clean_addr = SockAddrIn6::LOOPBACK_ADDR;
            }
            let (valid_addr, valid_scope) =
                Self::validate_local_ipv6_addr(local_mac, clean_addr, norm_scope, false)
                    .ok_or(NetError::Unreachable)?;
            dst6.addr = valid_addr;
            dst6.scope_id = valid_scope;

            if sock.sock_type == SOCK_STREAM {
                if sock.tcp_state == TcpState::SynSent {
                    return Err(NetError::AlreadyConnecting);
                }
                if sock.tcp_state == TcpState::Established {
                    return Err(NetError::AlreadyConnected);
                }
                if sock.last_error == 61 {
                    return Err(NetError::ConnRefused);
                }
            }
            let prev_l6 = sock.local_v6;
            let prev_r6 = sock.remote_v6;
            sock.remote_v6 = Some(dst6);
            match sock.local_v6 {
                None => {
                    sock.local_v6 = Some(SockAddrIn6 {
                        port: 0,
                        flowinfo: 0,
                        addr: dst6.addr,
                        scope_id: dst6.scope_id,
                    });
                }
                Some(mut lv6) if lv6.addr == SockAddrIn6::UNSPEC_ADDR => {
                    lv6.addr = dst6.addr;
                    lv6.scope_id = dst6.scope_id;
                    sock.local_v6 = Some(lv6);
                }
                Some(_) => {}
            }
            (
                sock.proto_kind == SocketProtoKind::Icmp,
                prev_l6,
                prev_r6,
            )
        };
        if is_icmp6 {
            return Ok(());
        }
        if let Err(e) = self.connect(
            sid,
            SockAddrIn {
                ip: [127, 0, 0, 1],
                port: dst6.port,
            },
        ) {
            let mut g = self.inner.lock();
            if let Some(sock) = g.sockets.get_mut(&sid) {
                sock.local_v6 = prev_local_v6;
                sock.remote_v6 = prev_remote_v6;
            }
            return Err(e);
        }
        Ok(())
    }

    /// Sends an IPv6 stream segment, datagram, or `IPPROTO_ICMPV6` (`58`) packet on `sid`.
    /// Responds synchronously to local/link-local `ICMP6_ECHO_REQUEST` (`128`) with a verified
    /// RFC 4443 `ICMP6_ECHO_REPLY` (`129`)!
    pub fn sendto_v6(
        &self,
        sid: u32,
        payload: &[u8],
        dst_override: Option<SockAddrIn6>,
    ) -> Result<usize, NetError> {
        let (is_icmp, sock_type, dst6, local_mac) = {
            let g = self.inner.lock();
            let sock = g.sockets.get(&sid).ok_or(NetError::BadDescriptor)?;
            let d = dst_override
                .or(sock.remote_v6)
                .unwrap_or_else(|| SockAddrIn6::loopback(0));
            (
                sock.proto_kind == SocketProtoKind::Icmp,
                sock.sock_type,
                d,
                g.local_mac,
            )
        };
        if !is_icmp {
            let dst4 = if sock_type == SOCK_DGRAM {
                if let Some(d6) = dst_override {
                    let (mut clean, emb) = SockAddrIn6::strip_kame_scope(d6.addr);
                    let sc = if d6.scope_id != 0 { d6.scope_id } else { emb };
                    if clean == SockAddrIn6::UNSPEC_ADDR && sc == 0 {
                        clean = SockAddrIn6::LOOPBACK_ADDR;
                    }
                    if Self::validate_local_ipv6_addr(local_mac, clean, sc, false).is_none() {
                        return Err(NetError::Unreachable);
                    }
                    Some(SockAddrIn {
                        ip: [127, 0, 0, 1],
                        port: d6.port,
                    })
                } else {
                    None
                }
            } else {
                None
            };
            return self.sendto(sid, payload, dst4);
        }
        if payload.len() < 8 {
            return Err(NetError::BadPacket);
        }
        let en0_ll = SockAddrIn6::link_local_eui64(local_mac, 2, false);
        let lo0_ll = SockAddrIn6::link_local_lo0(false);
        let is_local_v6 = dst6.addr == SockAddrIn6::LOOPBACK_ADDR
            || dst6.addr == lo0_ll
            || dst6.addr == en0_ll;
        let if_idx: u32 = if dst6.addr == en0_ll || dst6.scope_id == 2 {
            2
        } else {
            1
        };
        let pf_ifn: &[u8] = if if_idx == 2 { b"en0" } else { b"lo0" };
        if self.pf.is_running() {
            let (sp, dp) = crate::pf::extract_pf_l4_ports(IPPROTO_ICMPV6, payload);
            let now_us = self.inner.lock().clock_us;
            if self.pf.evaluate_ipv6(PF_OUT, pf_ifn, IPPROTO_ICMPV6, dst6.addr, sp, dst6.addr, dp, 40 + payload.len(), now_us) == PF_DROP {
                return Err(NetError::PacketFiltered);
            }
        }

        if payload[0] == ICMP6_ECHO_REQUEST && is_local_v6 {
            let mut reply = payload.to_vec();
            reply[0] = ICMP6_ECHO_REPLY;
            reply[1] = 0;
            reply[2] = 0;
            reply[3] = 0;
            let cksum = compute_icmpv6_checksum(dst6.addr, dst6.addr, &reply);
            reply[2..4].copy_from_slice(&cksum.to_be_bytes());

            let mut from6 = dst6;
            if from6.scope_id == 0 && from6.addr[0] == 0xFE {
                from6.scope_id = if_idx;
            }
            if self.pf.is_running() {
                let (sp, dp) = crate::pf::extract_pf_l4_ports(IPPROTO_ICMPV6, &reply);
                let now_us = self.inner.lock().clock_us;
                if self.pf.evaluate_ipv6(PF_IN, pf_ifn, IPPROTO_ICMPV6, dst6.addr, sp, dst6.addr, dp, 40 + reply.len(), now_us) == PF_DROP {
                    return Ok(payload.len());
                }
            }
            let mut g = self.inner.lock();
            g.packets_routed += 2;
            for sock in g.sockets.values_mut() {
                if sock.domain == AF_INET6 && sock.proto_kind == SocketProtoKind::Icmp {
                    sock.rx_dgrams_v6.push_back((from6, if_idx, reply.clone()));
                    sock.rx_dgrams.push_back((
                        SockAddrIn {
                            ip: [127, 0, 0, 1],
                            port: 0,
                        },
                        reply.clone(),
                    ));
                }
            }
        }
        Ok(payload.len())
    }

    pub fn recvfrom_v6(
        &self,
        sid: u32,
        dst: &mut [u8],
    ) -> Result<(usize, Option<(SockAddrIn6, u32)>), NetError> {
        let saved_remote_v6 = {
            let mut g = self.inner.lock();
            let sock = g.sockets.get_mut(&sid).ok_or(NetError::BadDescriptor)?;
            if let Some((from6, if_idx, pkt)) = sock.rx_dgrams_v6.pop_front() {
                let _ = sock.rx_dgrams.pop_front();
                let n = dst.len().min(pkt.len());
                dst[..n].copy_from_slice(&pkt[..n]);
                return Ok((n, Some((from6, if_idx))));
            }
            sock.remote_v6
        };
        let (n, peer4) = self.recvfrom(sid, dst)?;
        let peer6 = match (saved_remote_v6, peer4) {
            (Some(rv6), Some(_)) => {
                let if_idx = if rv6.scope_id == 2 { 2 } else { 1 };
                Some((rv6, if_idx))
            }
            (None, Some(p4)) => Some((SockAddrIn6::loopback(p4.port), 1u32)),
            (_, None) => None,
        };
        Ok((n, peer6))
    }
}
