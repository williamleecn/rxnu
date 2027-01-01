#![forbid(unsafe_code)]

//! Phase LXV Modularity Split — sock_batch packet dequeue & syscall handlers.

use super::*;

impl SockBatchNetagentSubsystem {
    pub(crate) fn pop_queued_packet(&self, key: u64) -> Option<Vec<u8>> {
        if self.active_queues.load(Ordering::Acquire) == 0 {
            return None;
        }
        if !self.packet_queues.read().contains_key(&key) {
            return None;
        }
        let mut g = self.write_packet_queues();
        let pkt = g.get_mut(&key).and_then(VecDeque::pop_front);
        if g.get(&key).is_some_and(VecDeque::is_empty) {
            g.remove(&key);
        }
        pkt
    }

    pub(crate) fn pop_next_endpoint_packet(
        &self,
        proc: &BsdProcess,
        endpoint: &RecvEndpoint,
        cap_hint: usize,
    ) -> BsdResult<Option<Vec<u8>>> {
        match endpoint {
            RecvEndpoint::PipeRead(pipe) => {
                let key = Self::pipe_endpoint_key(pipe);
                if let Some(pkt) = self.pop_queued_packet(key) {
                    return Ok(Some(pkt));
                }
                if pipe.readable_bytes() > 0 {
                    let want = cap_hint.clamp(1, MAX_SENDMSG_X_HWM_BYTES);
                    let mut buf = vec![0u8; want];
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(Errno::Eagain) => return Ok(None),
                        Ok(n) => {
                            buf.truncate(n);
                            return Ok(Some(buf));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(None)
            }
            RecvEndpoint::Socket(sid) => {
                pump_hw_network_io();
                let key = Self::socket_endpoint_key(*sid);
                let is_v6 = proc.vfs.net_stack.is_ipv6_or_icmp6_socket(*sid);
                if let Some(pkt) = self.pop_queued_packet(key) {
                    let mut drain = vec![0u8; pkt.len().max(1)];
                    if is_v6 {
                        let _ = proc.vfs.net_stack.recvfrom_v6(*sid, &mut drain);
                    } else {
                        let _ = proc.vfs.net_stack.recvfrom(*sid, &mut drain);
                    }
                    return Ok(Some(pkt));
                }
                let is_dgram = proc.vfs.net_stack.socket_type(*sid) == Ok(SOCK_DGRAM);
                let scratch_len = if is_dgram {
                    MAX_SOCKET_DGRAM_SCRATCH_BYTES
                } else {
                    cap_hint.clamp(1, MAX_SOCKET_DGRAM_SCRATCH_BYTES)
                };
                let mut scratch = vec![0u8; scratch_len];
                let res = if is_v6 {
                    proc.vfs
                        .net_stack
                        .recvfrom_v6(*sid, &mut scratch)
                        .map(|(n, _)| n)
                } else {
                    proc.vfs
                        .net_stack
                        .recvfrom(*sid, &mut scratch)
                        .map(|(n, _)| n)
                };
                match res {
                    Ok(0) | Err(NetError::WouldBlock) => Ok(None),
                    Ok(n) => {
                        scratch.truncate(n);
                        Ok(Some(scratch))
                    }
                    Err(e) => Err(Errno::from_net_error(e)),
                }
            }
            RecvEndpoint::Vsock(vid) => {
                let key = Self::vsock_endpoint_key(*vid);
                if let Some(pkt) = self.pop_queued_packet(key) {
                    let mut drain = vec![0u8; pkt.len().max(1)];
                    let _ = proc.vfs.vsock.recv_stream(*vid, &mut drain);
                    return Ok(Some(pkt));
                }
                let mut scratch = vec![0u8; cap_hint.clamp(1, MAX_SOCKET_DGRAM_SCRATCH_BYTES)];
                match proc.vfs.vsock.recv_stream(*vid, &mut scratch) {
                    Ok(0) | Err(Errno::Eagain) => Ok(None),
                    Ok(n) => {
                        scratch.truncate(n);
                        Ok(Some(scratch))
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }
}
