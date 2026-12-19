#![forbid(unsafe_code)]

//! `ConnectxSubsystem` Source-Bind, NECP Interface-Scoped Route Policy, Multi-Family Connect,
//! and Zero-RTT TCP Fast Open First-Flight Payload Transport (extracted from `connectx/mod.rs`).

use alloc::vec;
use core::sync::atomic::Ordering;

use rxnu_hal::time::monotonic_ns;
use rxnu_net::{SockAddrIn, SockAddrIn6, SOCK_DGRAM};

use super::{ConnectxSocketTarget, ConnectxSubsystem};
use crate::connectx_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::necp_consts::{
    NECP_IFINDEX_EN0, NECP_IFINDEX_EN1, NECP_IFINDEX_LO0, NECP_IPPROTO_TCP, NECP_IPPROTO_UDP,
    NECP_KERNEL_POLICY_RESULT_DROP,
};
use crate::proc::BsdProcess;
use crate::vfs::{pump_hw_network_io, resolve_cwd_path};

impl ConnectxSubsystem {
    #[inline]
    pub(crate) fn extract_bsd_family(raw: &[u8]) -> u8 {
        if raw.len() >= 2 && raw[1] != 0 {
            raw[1]
        } else if !raw.is_empty() {
            raw[0]
        } else {
            0
        }
    }

    #[inline]
    pub(crate) fn ifname_for_index(ifindex: u32) -> Option<&'static str> {
        match ifindex {
            NECP_IFINDEX_LO0 => Some("lo0"),
            NECP_IFINDEX_EN0 => Some("en0"),
            NECP_IFINDEX_EN1 => Some("en1"),
            _ => None,
        }
    }

    pub(crate) fn bind_optional_source(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        src_raw: &[u8],
    ) -> BsdResult<()> {
        match target {
            ConnectxSocketTarget::Vsock(vid) => proc.vfs.vsock.bind(vid, src_raw),
            ConnectxSocketTarget::NetSocket(sid) => {
                let fam = Self::extract_bsd_family(src_raw);
                if fam == CONNECTX_AF_UNIX {
                    let path_slice = &src_raw[2..];
                    let end = path_slice
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(path_slice.len());
                    if let Ok(sun_p) = core::str::from_utf8(&path_slice[..end]) {
                        if !sun_p.is_empty() {
                            let cwd = proc.cwd.lock().clone();
                            if let Ok(abs_p) = resolve_cwd_path(&cwd, sun_p) {
                                let _ = proc.vfs.insert_file_with_mode(
                                    &abs_p,
                                    CONNECTX_UNIX_SOCKET_MODE,
                                    vec![],
                                );
                                proc.vfs.net_stack.set_unix_socket_path(sid, &abs_p);
                            }
                        }
                    }
                    let sa = SockAddrIn {
                        ip: [127, 0, 0, 1],
                        port: 0,
                    };
                    proc.vfs
                        .net_stack
                        .bind(sid, sa)
                        .map_err(Errno::from_net_error)
                } else if fam == CONNECTX_AF_INET6 {
                    if src_raw.len() < SockAddrIn6::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa6 = SockAddrIn6::decode_darwin(&src_raw[..SockAddrIn6::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .bind_v6(sid, sa6)
                        .map_err(Errno::from_net_error)
                } else if fam == CONNECTX_AF_INET {
                    if src_raw.len() < SockAddrIn::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa = SockAddrIn::decode_darwin(&src_raw[..SockAddrIn::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .bind(sid, sa)
                        .map_err(Errno::from_net_error)
                } else {
                    Err(Errno::Eafnosupport)
                }
            }
        }
    }

    pub(crate) fn evaluate_necp_for_connectx(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        src_if: u32,
        dst_raw: &[u8],
    ) -> BsdResult<bool> {
        let proto = match target {
            ConnectxSocketTarget::NetSocket(sid) => {
                if proc.vfs.net_stack.socket_type(sid) == Ok(SOCK_DGRAM) {
                    NECP_IPPROTO_UDP
                } else {
                    NECP_IPPROTO_TCP
                }
            }
            ConnectxSocketTarget::Vsock(_) => 0,
        };
        let dst_ipv4 = if Self::extract_bsd_family(dst_raw) == CONNECTX_AF_INET
            && dst_raw.len() >= SockAddrIn::SIZE
        {
            SockAddrIn::decode_darwin(&dst_raw[..SockAddrIn::SIZE])
                .ok()
                .map(|sa| sa.ip)
        } else {
            None
        };
        let (policy_res, _, _) = proc.vfs.necp.evaluate_socket_route(
            proc.pid,
            proc.euid.load(Ordering::Relaxed),
            proto,
            None,
            Self::ifname_for_index(src_if),
            dst_ipv4,
        );
        if policy_res == NECP_KERNEL_POLICY_RESULT_DROP {
            return Err(Errno::Eperm);
        }
        Ok(true)
    }

    pub(crate) fn connect_destination(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        is_nb: bool,
        dst_raw: &[u8],
    ) -> BsdResult<()> {
        match target {
            ConnectxSocketTarget::Vsock(vid) => proc.vfs.vsock.connect(vid, dst_raw),
            ConnectxSocketTarget::NetSocket(sid) => {
                let fam = Self::extract_bsd_family(dst_raw);
                if fam == CONNECTX_AF_SYSTEM
                    || proc.vfs.net_stack.socket_domain(sid) == Ok(CONNECTX_AF_SYSTEM)
                {
                    return proc
                        .vfs
                        .net_stack
                        .connect_pf_system(sid, dst_raw)
                        .map_err(Errno::from_net_error);
                }
                if fam == CONNECTX_AF_UNIX {
                    return Self::connect_unix_destination(proc, sid, dst_raw);
                }
                if fam == CONNECTX_AF_INET6 {
                    if dst_raw.len() < SockAddrIn6::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa6 = SockAddrIn6::decode_darwin(&dst_raw[..SockAddrIn6::SIZE])
                        .map_err(Errno::from_net_error)?;
                    return proc
                        .vfs
                        .net_stack
                        .connect_v6(sid, sa6)
                        .map_err(Errno::from_net_error);
                }
                if fam == CONNECTX_AF_INET {
                    if dst_raw.len() < SockAddrIn::SIZE {
                        return Err(Errno::Einval);
                    }
                    let sa = SockAddrIn::decode_darwin(&dst_raw[..SockAddrIn::SIZE])
                        .map_err(Errno::from_net_error)?;
                    proc.vfs
                        .net_stack
                        .connect(sid, sa)
                        .map_err(Errno::from_net_error)?;
                    pump_hw_network_io();
                    let (_, wr_ready) = proc.vfs.net_stack.poll_readiness(sid);
                    if sa.ip[0] != 127 && !wr_ready {
                        if is_nb {
                            return Err(Errno::Einprogress);
                        }
                        let deadline =
                            monotonic_ns().saturating_add(CONNECTX_NONLOOPBACK_TIMEOUT_NS);
                        while monotonic_ns() < deadline {
                            pump_hw_network_io();
                            let (_, w) = proc.vfs.net_stack.poll_readiness(sid);
                            if w {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                    return Ok(());
                }
                Err(Errno::Eafnosupport)
            }
        }
    }

    pub(crate) fn send_first_flight_payload(
        proc: &BsdProcess,
        target: ConnectxSocketTarget,
        payload: &[u8],
    ) -> BsdResult<usize> {
        if payload.is_empty() {
            return Ok(0);
        }
        match target {
            ConnectxSocketTarget::Vsock(vid) => {
                let mut total_sent = 0usize;
                while total_sent < payload.len() {
                    match proc.vfs.vsock.send_stream(vid, &payload[total_sent..]) {
                        Ok(0) => break,
                        Ok(n) => total_sent += n,
                        Err(Errno::Eagain) if total_sent > 0 => break,
                        Err(e) => return Err(e),
                    }
                }
                Ok(total_sent)
            }
            ConnectxSocketTarget::NetSocket(sid) => {
                let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(sid);
                let mut total_sent = 0usize;
                while total_sent < payload.len() {
                    let res = if is_v6 {
                        proc.vfs
                            .net_stack
                            .sendto_v6(sid, &payload[total_sent..], None)
                    } else {
                        let r = proc
                            .vfs
                            .net_stack
                            .sendto(sid, &payload[total_sent..], None);
                        pump_hw_network_io();
                        r
                    };
                    match res {
                        Ok(0) => break,
                        Ok(n) => total_sent += n,
                        Err(rxnu_net::NetError::WouldBlock) if total_sent > 0 => break,
                        Err(e) => return Err(Errno::from_net_error(e)),
                    }
                }
                Ok(total_sent)
            }
        }
    }
}
