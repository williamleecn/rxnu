#![forbid(unsafe_code)]

//! IPv6 & ICMPv6 `sendmsg` / `recvmsg` (`IPV6_PKTINFO` / `IPV6_HOPLIMIT` Control Messages) Helpers.

use super::super::*;
use super::{is_stream_send_broken_pipe, map_net_err, maybe_post_sigpipe};
use rxnu_net::SockAddrIn6;

impl XnuSyscallRouter {
    pub(super) fn handle_v6_sendmsg(
        proc: &Arc<BsdProcess>,
        fd: i32,
        sid: u32,
        msg_va: u64,
    ) -> BsdResult<i64> {
        let (payload, dst6_opt) = {
            let mut vm = proc.task.vm.lock();
            let mh = vm
                .read_user_bytes(msg_va, 48)
                .map_err(Errno::from_kern_return)?;
            let name_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
            let namelen = (u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize).min(128);
            let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
            let iovlen =
                (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize).min(32);
            let dst6 = if name_va != 0 && namelen >= SockAddrIn6::SIZE {
                let raw_sa = vm
                    .read_user_bytes(name_va, SockAddrIn6::SIZE)
                    .map_err(Errno::from_kern_return)?;
                Some(SockAddrIn6::decode_darwin(&raw_sa).map_err(map_net_err)?)
            } else if name_va != 0 && namelen > 0 {
                return Err(Errno::Einval);
            } else {
                None
            };
            let raw_iov = if iovlen > 0 {
                vm.read_user_bytes(iov_va, iovlen * 16)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let mut all = Vec::new();
            for ch in raw_iov.chunks_exact(16) {
                let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize).min(65536);
                if b_ln > 0 {
                    all.extend_from_slice(
                        &vm.read_user_bytes(b_va, b_ln)
                            .map_err(Errno::from_kern_return)?,
                    );
                }
            }
            (all, dst6)
        };
        if dst6_opt.is_none() && is_stream_send_broken_pipe(proc, sid) {
            maybe_post_sigpipe(proc, fd, sid);
            return Err(Errno::Epipe);
        }
        let sent = proc
            .vfs
            .net_stack
            .sendto_v6(sid, &payload, dst6_opt)
            .map_err(map_net_err)?;
        pump_hw_network_io();
        Ok(sent as i64)
    }

    pub(super) fn handle_v6_recvmsg(
        proc: &Arc<BsdProcess>,
        sid: u32,
        msg_va: u64,
    ) -> BsdResult<i64> {
        pump_hw_network_io();
        let is_icmp = proc.vfs.net_stack.is_icmp_socket(sid);
        let (name_va, namelen, ctrl_va, ctrllen, iovs, total_cap) = {
            let mut vm = proc.task.vm.lock();
            let mh = vm
                .read_user_bytes(msg_va, 48)
                .map_err(Errno::from_kern_return)?;
            let n_va = u64::from_le_bytes(mh[0..8].try_into().unwrap());
            let n_ln = u32::from_le_bytes(mh[8..12].try_into().unwrap()) as usize;
            let iov_va = u64::from_le_bytes(mh[16..24].try_into().unwrap());
            let iovlen =
                (i32::from_le_bytes(mh[24..28].try_into().unwrap()).max(0) as usize).min(32);
            let c_va = u64::from_le_bytes(mh[32..40].try_into().unwrap());
            let c_ln = (u32::from_le_bytes(mh[40..44].try_into().unwrap()) as usize).min(4096);
            let raw_iov = if iovlen > 0 {
                vm.read_user_bytes(iov_va, iovlen * 16)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            let mut list = Vec::with_capacity(iovlen);
            let mut cap = 0usize;
            for ch in raw_iov.chunks_exact(16) {
                let b_va = u64::from_le_bytes(ch[0..8].try_into().unwrap());
                let b_ln = (u64::from_le_bytes(ch[8..16].try_into().unwrap()) as usize).min(65536);
                cap = cap.saturating_add(b_ln);
                list.push((b_va, b_ln));
            }
            (n_va, n_ln, c_va, c_ln, list, cap.min(65536))
        };
        let mut kbuf = vec![0u8; total_cap];
        let (n, peer6_opt) = proc
            .vfs
            .net_stack
            .recvfrom_v6(sid, &mut kbuf)
            .map_err(map_net_err)?;
        let mut vm = proc.task.vm.lock();
        let mut pos = 0usize;
        for (b_va, b_ln) in iovs {
            if pos >= n {
                break;
            }
            let take = (n - pos).min(b_ln);
            if take > 0 {
                vm.write_user_bytes(b_va, &kbuf[pos..pos + take])
                    .map_err(Errno::from_kern_return)?;
                pos += take;
            }
        }
        if name_va != 0 && namelen > 0 {
            if let Some((peer6, _)) = peer6_opt {
                let enc = peer6.encode_darwin();
                let copy_n = namelen.min(SockAddrIn6::SIZE);
                vm.write_user_bytes(name_va, &enc[..copy_n])
                    .map_err(Errno::from_kern_return)?;
                vm.write_user_bytes(msg_va + 8, &(SockAddrIn6::SIZE as u32).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
        }
        let mut written_ctrl = 0u32;
        if is_icmp && ctrl_va != 0 && ctrllen >= 16 {
            let (addr6, if_idx) = peer6_opt
                .map(|(p, idx)| (p.addr, idx))
                .unwrap_or((SockAddrIn6::LOOPBACK_ADDR, 1));
            let cmsgs = rxnu_net::encode_darwin_ipv6_pktinfo_hoplimit_cmsgs(addr6, if_idx);
            let mut fit = 0usize;
            while fit + 12 <= cmsgs.len() {
                let cl = u32::from_le_bytes(cmsgs[fit..fit + 4].try_into().unwrap()) as usize;
                let aligned = (cl + 3) & !3;
                if cl < 12 || fit + aligned > ctrllen || fit + cl > cmsgs.len() {
                    break;
                }
                fit += aligned;
            }
            if fit > 0 {
                vm.write_user_bytes(ctrl_va, &cmsgs[..fit])
                    .map_err(Errno::from_kern_return)?;
                written_ctrl = fit as u32;
            }
        }
        let _ = vm.write_user_bytes(msg_va + 40, &written_ctrl.to_le_bytes());
        let _ = vm.write_user_bytes(msg_va + 44, &0i32.to_le_bytes());
        Ok(n as i64)
    }
}
