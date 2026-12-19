#![forbid(unsafe_code)]

//! Extracted `TCP_CONNECTION_INFO` (`0x106`) Builder & `setsockopt` / `getsockopt` Handlers (`Phase LXIII`).

use super::*;
use crate::connectx::ConnectxSubsystem;
use crate::proc::BsdProcess;
use rxnu_net::TcpState;

pub fn build_tcp_connection_info(net_stack: &NetStack, sid: u32) -> BsdResult<TcpConnectionInfoWire> {
    let snap = ensure_inet_tcp(net_stack, sid)?;
    let meta = sync_socket_opt_meta(net_stack, sid);
    let has_peer = net_stack.getpeername_wire(sid).is_ok();
    let eof_self = net_stack.socket_eof_and_error(sid).0;
    let shut_wr = net_stack.is_socket_shut_wr(sid);
    let _ = net_stack.poll_readiness(sid);
    let rd_avail = net_stack.readable_bytes(sid) as u32;

    let tcpi_state = match snap.tcp_state {
        TcpState::Listen => TCPS_LISTEN,
        TcpState::SynSent => TCPS_SYN_SENT,
        TcpState::SynReceived => TCPS_SYN_RECEIVED,
        TcpState::Established => TCPS_ESTABLISHED,
        TcpState::CloseWait => if shut_wr { TCPS_LAST_ACK } else { TCPS_CLOSE_WAIT },
        TcpState::FinWait1 => TCPS_FIN_WAIT_1,
        TcpState::Closed => if has_peer && !eof_self && !shut_wr { TCPS_ESTABLISHED } else { TCPS_CLOSED },
    };

    let (is_lo, is_neg) = (is_loopback_tcp(net_stack, sid, &snap), tcpi_state >= TCPS_SYN_RECEIVED);
    let (snd_wnd_raw, rcv_wnd_raw, srtt_us, rto_us, unacked_len) =
        net_stack.socket_tcp_info(sid).unwrap_or((65_535, 65_535, 0, 200_000, 0));
    let (cwnd_raw, ssthresh_raw) =
        net_stack.socket_congestion_info(sid).unwrap_or((DARWIN_DEFAULT_CWND, 65_535));
    let sbbytes = net_stack
        .get_socket_option_bytes(sid, SOL_SOCKET_LEVEL, SO_NWRITE_OPT)
        .ok()
        .filter(|b| b.len() >= 4)
        .map_or(0, |b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]).max(0) as u32);

    let snd_wnd = if !is_neg || snd_wnd_raw == 0 {
        0
    } else if is_lo {
        (snd_wnd_raw as u32).max(DARWIN_DEFAULT_SOCK_WND)
    } else {
        snd_wnd_raw as u32
    };
    let (rttcur, srtt, rttvar) = if is_neg {
        let s = ((srtt_us / 1_000) as u32).max(1);
        (s, s, (s / 2).max(1))
    } else {
        (0, 0, 0)
    };
    let ws = if is_neg { DARWIN_DEFAULT_WSCALE } else { 0 };
    let opts = if is_neg { TCPCI_DEFAULT_ESTABLISHED_OPTS } else { 0 };
    let flags = u32::from(unacked_len > 0 && net_stack.tcp_transport_metrics().retransmissions > 0)
        * TCPCI_FLAG_LOSSRECOVERY;
    let rto = if is_neg || tcpi_state == TCPS_SYN_SENT {
        ((rto_us / 1_000) as u32).max(DARWIN_DEFAULT_RTO_MS)
    } else {
        0
    };
    let maxseg = if is_lo { DARWIN_LOOPBACK_TCP_MAXSEG } else { DARWIN_ETHERNET_TCP_MAXSEG };
    let ssthresh = if ssthresh_raw >= 65_535 { DARWIN_DEFAULT_SSTHRESH } else { ssthresh_raw };
    let cwnd = if is_neg && is_lo { cwnd_raw.max(DARWIN_DEFAULT_CWND) } else { cwnd_raw };
    let rcv_wnd = if is_neg && is_lo { DARWIN_DEFAULT_SOCK_WND.saturating_sub(rd_avail) } else { rcv_wnd_raw as u32 };

    Ok(TcpConnectionInfoWire {
        tcpi_state, tcpi_snd_wscale: ws, tcpi_rcv_wscale: ws, tcpi_options: opts,
        tcpi_flags: flags, tcpi_rto: rto, tcpi_maxseg: maxseg, tcpi_snd_ssthresh: ssthresh,
        tcpi_snd_cwnd: cwnd, tcpi_snd_wnd: snd_wnd, tcpi_snd_sbbytes: sbbytes, tcpi_rcv_wnd: rcv_wnd,
        tcpi_rttcur: rttcur, tcpi_srtt: srtt, tcpi_rttvar: rttvar,
        tcpi_txpackets: meta.tx_packets, tcpi_txbytes: meta.tx_bytes,
        tcpi_rxpackets: meta.rx_packets, tcpi_rxbytes: meta.rx_bytes,
        ..Default::default()
    })
}

fn read_user_opt(proc: &BsdProcess, va: u64, optlen: usize, want: usize) -> BsdResult<[u8; 8]> {
    if optlen < 4 {
        return Err(Errno::Einval);
    }
    if va == 0 {
        return Err(Errno::Efault);
    }
    let n = want.min(8);
    let raw = proc.task.vm.lock().read_user_bytes(va, n).map_err(Errno::from_kern_return)?;
    let mut out = [0u8; 8];
    out[..n].copy_from_slice(&raw);
    Ok(out)
}

pub fn try_handle_setsockopt(
    proc: &BsdProcess, sid: u32, level: i32, optname: i32, optval_va: u64, optlen: usize,
) -> Option<BsdResult<i64>> {
    if level == IPPROTO_TCP_LEVEL {
        if let Err(e) = ensure_inet_tcp(&proc.vfs.net_stack, sid) {
            return Some(Err(e));
        }
        if optname == TCP_CONNECTION_INFO || optname == TCP_MAXSEG_OPT {
            return Some(Err(Errno::Enoprotoopt));
        }
        let raw = match read_user_opt(proc, optval_va, optlen, 4) {
            Ok(b) => b,
            Err(e) => return Some(Err(e)),
        };
        let slot = tcp_opt_slot(optname)?;
        let raw_val = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let val = if optname == TCP_NODELAY_OPT { u32::from(raw_val != 0) } else { raw_val };
        let key = socket_opt_table_key(&proc.vfs.net_stack, sid);
        TCP_SOCKET_OPT_TABLE.lock().entry(key).or_default().tcp_opts[slot] = val;
        if optname == TCP_NODELAY_OPT || optname == TCP_KEEPALIVE {
            let _ = proc.vfs.net_stack.set_socket_option(sid, level, optname, val);
        }
        return Some(Ok(0));
    }
    (level == SOL_SOCKET_LEVEL).then(|| match optname {
        SO_NREAD_OPT | SO_NWRITE_OPT | SO_NUMRCVPKT => Some(Err(Errno::Enoprotoopt)),
        SO_NP_EXTENSIONS_OPT => {
            if proc.vfs.net_stack.inspect_socket(sid).is_none() {
                return Some(Err(Errno::Enotsock));
            }
            let want = if optlen >= SO_NP_EXTENSIONS_WIRE_SIZE { 8 } else { 4 };
            let raw = match read_user_opt(proc, optval_va, optlen, want) {
                Ok(b) => b,
                Err(e) => return Some(Err(e)),
            };
            let flags = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let key = socket_opt_table_key(&proc.vfs.net_stack, sid);
            {
                let mut table = TCP_SOCKET_OPT_TABLE.lock();
                let meta = table.entry(key).or_default();
                meta.np_extensions.npx_flags = flags;
                if want == 8 {
                    meta.np_extensions.npx_mask = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
                }
            }
            let _ = proc.vfs.net_stack.set_socket_option(sid, level, optname, flags);
            Some(Ok(0))
        }
        _ => None,
    })?
}

pub fn try_handle_getsockopt(
    proc: &BsdProcess, sid: u32, level: i32, optname: i32, optval_va: u64, optlen_va: u64,
) -> Option<BsdResult<i64>> {
    let write_opt = |bytes: &[u8]| -> BsdResult<i64> {
        ConnectxSubsystem::write_clamped_sockopt(proc, optval_va, optlen_va, bytes).map(|()| 0)
    };
    if level == IPPROTO_TCP_LEVEL {
        if let Err(e) = ensure_inet_tcp(&proc.vfs.net_stack, sid) {
            return Some(Err(e));
        }
        if optname == TCP_CONNECTION_INFO {
            return Some(build_tcp_connection_info(&proc.vfs.net_stack, sid).and_then(|i| write_opt(&i.encode_le())));
        }
        if optname == TCP_MAXSEG_OPT {
            return Some(build_tcp_connection_info(&proc.vfs.net_stack, sid).and_then(|i| write_opt(&i.tcpi_maxseg.to_le_bytes())));
        }
        let slot = tcp_opt_slot(optname)?;
        let val = sync_socket_opt_meta(&proc.vfs.net_stack, sid).tcp_opts[slot];
        return Some(write_opt(&val.to_le_bytes()));
    }
    if level != SOL_SOCKET_LEVEL {
        return None;
    }
    let Some(snap) = proc.vfs.net_stack.inspect_socket(sid) else {
        return Some(Err(Errno::Enotsock));
    };
    match optname {
        SO_NREAD_OPT => {
            let ((poll_rd, _), exact_rd) = (proc.vfs.net_stack.poll_readiness(sid), proc.vfs.net_stack.readable_bytes(sid));
            let eof = proc.vfs.net_stack.socket_eof_and_error(sid).0;
            let nread = if eof && exact_rd == 0 { 0i32 } else { exact_rd.max(poll_rd.min(exact_rd)) as i32 };
            Some(write_opt(&nread.to_le_bytes()))
        }
        SO_NWRITE_OPT => Some(
            proc.vfs.net_stack.get_socket_option_bytes(sid, SOL_SOCKET_LEVEL, SO_NWRITE_OPT)
                .map_err(Errno::from_net_error).and_then(|b| write_opt(&b)),
        ),
        SO_NUMRCVPKT => {
            let (meta, exact_rd) = (sync_socket_opt_meta(&proc.vfs.net_stack, sid), proc.vfs.net_stack.readable_bytes(sid));
            let cnt = if snap.sock_type == SOCK_STREAM {
                if meta.rx_packets > 0 { meta.rx_packets as i32 } else { i32::from(exact_rd > 0) }
            } else {
                (meta.rx_packets as usize).max(snap.rx_queued) as i32
            };
            Some(write_opt(&cnt.to_le_bytes()))
        }
        SO_NP_EXTENSIONS_OPT => Some(write_opt(&sync_socket_opt_meta(&proc.vfs.net_stack, sid).np_extensions.encode_le())),
        _ => None,
    }
}
