#![forbid(unsafe_code)]

//! Phase LXI (`M302`, `v60.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Dual-Stack IPv4/IPv6 `PROC_PIDFDSOCKETINFO` (`INI_IPV4`/`INI_IPV6`, `SOI_S_ACCEPTCONN`) &
//! `AF_UNIX` Peer `unsi_caddr` Introspection Engine.

use alloc::vec;
use alloc::vec::Vec;

use rxnu_net::{
    SockAddrIn6, TcpState, AF_INET, AF_INET6, SOCK_STREAM, SOL_SOCKET_DARWIN, SO_KEEPALIVE,
    SO_NWRITE, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF,
};

use crate::errno::{BsdResult, Errno};
use crate::syscall::proc_info_consts::*;
use crate::vfs::{RamFs, VfsEntry};

const SOCKET_KERNEL_HANDLE_BASE: u64 = 0xFFFF_8000_534F_0000;
const SO_OPT_ACCEPTCONN_DARWIN: i16 = 0x0002;
const SO_OPT_REUSEADDR_DARWIN: i16 = 0x0004;
const SO_OPT_KEEPALIVE_DARWIN: i16 = 0x0008;
const SO_OPT_REUSEPORT_DARWIN: i16 = 0x0200;

#[inline]
fn is_ipv6_loopback_addr(addr: &[u8; 16], scope_id: u32) -> bool {
    let is_v6_lo = *addr == SockAddrIn6::LOOPBACK_ADDR;
    let is_v4_mapped_lo =
        addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF] && addr[12] == 127;
    let is_lo0_ll =
        *addr == [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] && scope_id <= 1;
    is_v6_lo || is_v4_mapped_lo || is_lo0_ll
}

fn encode_sockaddr_un_into(dst256: &mut [u8], path: &str, anonymous_bound: bool) {
    if !path.is_empty() {
        let pb = path.as_bytes();
        let take = pb.len().min(103);
        dst256[0] = (2 + take) as u8;
        dst256[1] = 1;
        dst256[2..2 + take].copy_from_slice(&pb[..take]);
    } else if anonymous_bound {
        dst256[0] = 2;
        dst256[1] = 1;
    }
}

impl RamFs {
    fn sock_opt_u32(&self, sid: u32, optname: i32, default_val: u32) -> u32 {
        self.net_stack
            .get_socket_option_bytes(sid, SOL_SOCKET_DARWIN, optname)
            .ok()
            .filter(|b| b.len() >= 4)
            .map_or(default_val, |b| {
                i32::from_le_bytes([b[0], b[1], b[2], b[3]]).max(0) as u32
            })
    }

    /// Encodes a 792-byte Darwin 25 `socket_fdinfo` (`PROC_PIDFDSOCKETINFO = 3`) supporting
    /// Dual-Stack `AF_INET` (`INI_IPV4`) & `AF_INET6` (`INI_IPV6`), `SOI_S_ACCEPTCONN`,
    /// loopback-aware `tcpsi_mss`, and `AF_UNIX` peer `unsi_conn_so`/`unsi_conn_pcb`/`unsi_caddr`.
    pub(super) fn encode_proc_pidfdsocketinfo(
        &self,
        pfi: &[u8; SIZEOF_PROC_FILEINFO],
        vfs_entry: &VfsEntry,
        uid: u32,
        gid: u32,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        let sid = match *vfs_entry {
            VfsEntry::Socket(s) => s,
            VfsEntry::Vsock(vid) => {
                if buffersize == 0 {
                    return Ok((Vec::new(), SIZEOF_SOCKET_FDINFO as i64));
                }
                let mut out = vec![0u8; SIZEOF_SOCKET_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(pfi);
                let psi = &mut out[SIZEOF_PROC_FILEINFO..SIZEOF_SOCKET_FDINFO];
                let vst = super::encode_vinfo_stat(
                    0, 0o140666, 0x5653_0000 + (vid as u64), uid, gid, 0, 0, 1_733_529_600,
                );
                psi[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
                let h = SOCKET_KERNEL_HANDLE_BASE | 0x0100_0000 | (vid as u64);
                psi[136..144].copy_from_slice(&h.to_le_bytes());
                psi[144..152].copy_from_slice(&(h + 0x100).to_le_bytes());
                if let Ok(st) = self.vsock.socket_type(vid) {
                    psi[152..156].copy_from_slice(&st.to_le_bytes());
                }
                psi[160..164]
                    .copy_from_slice(&(crate::vsock_consts::AF_VSOCK_DARWIN as i32).to_le_bytes());
                psi[232..236].copy_from_slice(&SOCKINFO_GENERIC.to_le_bytes());
                let take = out.len().min(buffersize);
                out.truncate(take);
                return Ok((out, take as i64));
            }
            _ => return Err(Errno::Einval),
        };

        if buffersize == 0 {
            return Ok((Vec::new(), SIZEOF_SOCKET_FDINFO as i64));
        }

        let mut out = vec![0u8; SIZEOF_SOCKET_FDINFO];
        out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(pfi);
        let psi = &mut out[SIZEOF_PROC_FILEINFO..SIZEOF_SOCKET_FDINFO];
        let vst = super::encode_vinfo_stat(
            0, 0o140666, 0x534F_0000 + (sid as u64), uid, gid, 0, 0, 1_733_529_600,
        );
        psi[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
        let handle = SOCKET_KERNEL_HANDLE_BASE | (sid as u64);
        psi[136..144].copy_from_slice(&handle.to_le_bytes());
        psi[144..152].copy_from_slice(&(handle + 0x100).to_le_bytes());

        let snap_opt = self.net_stack.inspect_socket(sid);
        if let Some(snap) = snap_opt {
            psi[152..156].copy_from_slice(&snap.sock_type.to_le_bytes());
            psi[156..160].copy_from_slice(&snap.protocol.to_le_bytes());
            psi[160..164].copy_from_slice(&snap.family.to_le_bytes());

            let is_listening = snap.tcp_state == TcpState::Listen;
            let peer_sid_opt = self.net_stack.connected_peer_socket_id(sid);
            let is_connected = snap.connected
                || peer_sid_opt.is_some()
                || (snap.family == AF_INET6 as i32 && self.net_stack.getpeername_v6(sid).is_ok());

            let mut so_opts: i16 = 0;
            if is_listening {
                so_opts |= SO_OPT_ACCEPTCONN_DARWIN;
            }
            if self.sock_opt_u32(sid, SO_REUSEADDR, 0) != 0 {
                so_opts |= SO_OPT_REUSEADDR_DARWIN;
            }
            if self.sock_opt_u32(sid, SO_KEEPALIVE, 0) != 0 {
                so_opts |= SO_OPT_KEEPALIVE_DARWIN;
            }
            if self.sock_opt_u32(sid, SO_REUSEPORT, 0) != 0 {
                so_opts |= SO_OPT_REUSEPORT_DARWIN;
            }
            psi[164..166].copy_from_slice(&so_opts.to_le_bytes());

            let mut soi_state: i16 = 0;
            if is_listening {
                soi_state |= SOI_S_ACCEPTCONN;
                let qlen = (self.net_stack.readable_bytes(sid).min(i16::MAX as usize)) as i16;
                psi[170..172].copy_from_slice(&qlen.to_le_bytes());
                psi[174..176].copy_from_slice(&128i16.to_le_bytes());
            }
            if is_connected {
                soi_state |= SOI_S_ISCONNECTED;
            }
            if self.net_stack.is_socket_shut_wr(sid) {
                soi_state |= SOI_S_CANTSENDMORE;
            }
            if self.net_stack.is_socket_shut_rd(sid) {
                soi_state |= SOI_S_CANTRCVMORE;
            }
            psi[168..170].copy_from_slice(&soi_state.to_le_bytes());

            let rcv_cc = if is_listening {
                0u32
            } else {
                (self.net_stack.readable_bytes(sid).max(snap.rx_queued)) as u32
            };
            let rcv_hiwat = self.sock_opt_u32(sid, SO_RCVBUF, 65_536);
            let snd_cc = self.sock_opt_u32(sid, SO_NWRITE, 0);
            let snd_hiwat = self.sock_opt_u32(sid, SO_SNDBUF, 65_536);
            psi[184..188].copy_from_slice(&rcv_cc.to_le_bytes());
            psi[188..192].copy_from_slice(&rcv_hiwat.to_le_bytes());
            psi[208..212].copy_from_slice(&snd_cc.to_le_bytes());
            psi[212..216].copy_from_slice(&snd_hiwat.to_le_bytes());

            if snap.family == AF_INET as i32 || snap.family == AF_INET6 as i32 {
                let is_tcp = snap.sock_type == SOCK_STREAM;
                let kind = if is_tcp { SOCKINFO_TCP } else { SOCKINFO_IN };
                psi[232..236].copy_from_slice(&kind.to_le_bytes());
                let proto = &mut psi[240..];
                proto[8..16].copy_from_slice(&(sid as u64).to_le_bytes());
                proto[25] = 64;

                let is_loopback = if snap.family == AF_INET as i32 {
                    let (fport, lport) = (snap.remote_port, snap.local_port);
                    proto[0..4].copy_from_slice(&((fport.to_be() as u32) as i32).to_le_bytes());
                    proto[4..8].copy_from_slice(&((lport.to_be() as u32) as i32).to_le_bytes());
                    proto[24] = INI_IPV4;
                    proto[44..48].copy_from_slice(&snap.remote_ip);
                    proto[60..64].copy_from_slice(&snap.local_ip);
                    (fport != 0 && snap.remote_ip[0] == 127)
                        || (lport != 0 && snap.local_ip[0] == 127)
                } else {
                    let local6 = self.net_stack.getsockname_v6(sid).unwrap_or(SockAddrIn6 {
                        port: snap.local_port,
                        flowinfo: 0,
                        addr: SockAddrIn6::UNSPEC_ADDR,
                        scope_id: 0,
                    });
                    let remote6_opt = self.net_stack.getpeername_v6(sid).ok();
                    let (fport, faddr6, fflow, fscope) = remote6_opt.map_or(
                        (0u16, SockAddrIn6::UNSPEC_ADDR, 0u32, 0u32),
                        |r| (r.port, r.addr, r.flowinfo, r.scope_id),
                    );
                    let lport = local6.port;
                    let flow = if fflow != 0 { fflow } else { local6.flowinfo };
                    let scope = if fscope != 0 { fscope } else { local6.scope_id };
                    proto[0..4].copy_from_slice(&((fport.to_be() as u32) as i32).to_le_bytes());
                    proto[4..8].copy_from_slice(&((lport.to_be() as u32) as i32).to_le_bytes());
                    proto[20..24].copy_from_slice(&flow.to_le_bytes());
                    proto[24] = INI_IPV6;
                    proto[32..48].copy_from_slice(&faddr6);
                    proto[48..64].copy_from_slice(&local6.addr);
                    proto[68] = 64;
                    if scope != 0 {
                        proto[76..78].copy_from_slice(&(scope as u16).to_le_bytes());
                    }
                    (fport != 0 && is_ipv6_loopback_addr(&faddr6, fscope))
                        || (lport != 0 && is_ipv6_loopback_addr(&local6.addr, local6.scope_id))
                };

                if is_tcp {
                    let shut_wr = self.net_stack.is_socket_shut_wr(sid);
                    let ts = match snap.tcp_state {
                        TcpState::Closed => TSI_S_CLOSED,
                        TcpState::Listen => TSI_S_LISTEN,
                        TcpState::SynSent => TSI_S_SYN_SENT,
                        TcpState::SynReceived => TSI_S_SYN_RECEIVED,
                        TcpState::Established => TSI_S_ESTABLISHED,
                        TcpState::CloseWait => {
                            if shut_wr { TSI_S_LAST_ACK } else { TSI_S_CLOSE_WAIT }
                        }
                        TcpState::FinWait1 => TSI_S_FIN_WAIT_1,
                    };
                    let mss = if is_loopback { DARWIN_TCP_LOOPBACK_MSS } else { DARWIN_TCP_DEFAULT_MSS };
                    proto[80..84].copy_from_slice(&ts.to_le_bytes());
                    proto[100..104].copy_from_slice(&mss.to_le_bytes());
                    proto[112..120].copy_from_slice(&(handle + 0x200).to_le_bytes());
                }
            } else if snap.family == 1 {
                psi[232..236].copy_from_slice(&SOCKINFO_UN.to_le_bytes());
                let proto = &mut psi[240..];
                let peer_snap_opt = peer_sid_opt.and_then(|psid| self.net_stack.inspect_socket(psid));
                if let Some(psid) = peer_sid_opt {
                    let peer_so = SOCKET_KERNEL_HANDLE_BASE | (psid as u64);
                    let peer_pcb = peer_so + 0x100;
                    proto[0..8].copy_from_slice(&peer_so.to_le_bytes());
                    proto[8..16].copy_from_slice(&peer_pcb.to_le_bytes());
                }
                let anon_bound = peer_sid_opt.is_some() && snap.unix_path.is_empty();
                encode_sockaddr_un_into(&mut proto[16..16 + UN_SOCKINFO_ADDR_UNION_SIZE], &snap.unix_path, anon_bound);
                if is_connected && !is_listening {
                    let peer_path = peer_snap_opt
                        .as_ref()
                        .map(|p| p.unix_path.as_str())
                        .filter(|p| !p.is_empty())
                        .or_else(|| (!snap.unix_path.is_empty()).then_some(snap.unix_path.as_str()))
                        .unwrap_or("");
                    encode_sockaddr_un_into(
                        &mut proto[272..272 + UN_SOCKINFO_ADDR_UNION_SIZE],
                        peer_path,
                        peer_path.is_empty(),
                    );
                }
            } else {
                psi[232..236].copy_from_slice(&SOCKINFO_GENERIC.to_le_bytes());
            }
        }

        let take = out.len().min(buffersize);
        out.truncate(take);
        Ok((out, take as i64))
    }
}

#[path = "socket_coalition_info_p63.rs"]
mod socket_coalition_info_p63;
