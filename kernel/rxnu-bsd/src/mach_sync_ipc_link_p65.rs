#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `mach_sync_ipc_link.rs`.

use super::*;

impl MachSyncIpcLinkSubsystem {
    pub(crate) fn handle_ioc_chain_control(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachSyncHandoffChainWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MSYNC_OP_BIND_WAIT_EDGE => {
                if caller_pid == 0
                    || req.client_tid == 0
                    || req.server_tid == 0
                    || !is_valid_msync_qos(req.client_qos)
                    || !is_valid_msync_qos(req.server_base_qos)
                    || !is_valid_msync_flags(req.flags)
                {
                    return Err(Errno::Einval);
                }

                let mut st = self.state.write();
                if (req.flags & MSYNC_FLAG_FORCE_RT_FLOOR) != 0 && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                let chain_depth = match st.audit_cycle_and_chain_depth(req.client_tid, req.server_tid)
                {
                    Ok(depth) => depth,
                    Err(Errno::Edeadlk) => {
                        st.cycle_deadlocks_prevented =
                            st.cycle_deadlocks_prevented.saturating_add(1);
                        req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                        req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                        drop(st);
                        req.encode_into(arg_buf);
                        return Err(Errno::Edeadlk);
                    }
                    Err(err) => return Err(err),
                };

                if chain_depth > MSYNC_MAX_CHAIN_DEPTH {
                    return Err(Errno::Einval);
                }

                if let Some(existing) = st.edges.get(&req.client_tid) {
                    if existing.owner_pid != caller_pid && caller_euid != 0 {
                        st.perm_denials = st.perm_denials.saturating_add(1);
                        return Err(Errno::Eperm);
                    }
                } else if st.edges.len() >= MSYNC_MAX_EDGES {
                    return Err(Errno::Enomem);
                }

                let eff_qos = if (req.flags & MSYNC_FLAG_FORCE_RT_FLOOR) != 0 {
                    req.client_qos
                        .max(req.server_base_qos)
                        .max(MSYNC_RT_FLOOR_QOS)
                } else {
                    req.client_qos.max(req.server_base_qos)
                };

                let token = st.mint_unique_send_once_token(
                    caller_pid,
                    req.client_tid,
                    req.server_tid,
                    req.flags,
                );

                st.edges.insert(
                    req.client_tid,
                    SyncWaitEdge {
                        owner_pid: caller_pid,
                        client_tid: req.client_tid,
                        server_tid: req.server_tid,
                        client_qos: req.client_qos,
                        server_base_qos: req.server_base_qos,
                        effective_server_qos: eff_qos,
                        flags: req.flags,
                        send_once_token: token,
                    },
                );

                req.send_once_token = token;
                req.out_chain_depth = chain_depth as u32;
                req.out_effective_server_qos = eff_qos;
                req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_SYNC_CHAIN_WIRE_LEN)
            }
            MSYNC_OP_COMPLETE_REPLY_ONCE => {
                let mut st = self.state.write();
                if req.send_once_token != 0
                    && st
                        .consumed_tombstones
                        .iter()
                        .any(|&t| constant_time_token_eq(t, req.send_once_token))
                {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    st.reply_replays_blocked = st.reply_replays_blocked.saturating_add(1);
                    req.out_chain_depth = 0;
                    req.out_effective_server_qos = 0;
                    req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                    req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                    drop(st);
                    req.encode_into(arg_buf);
                    return Err(Errno::Eperm);
                }

                let matched_client_tid = st
                    .edges
                    .iter()
                    .find(|(_, e)| constant_time_token_eq(e.send_once_token, req.send_once_token))
                    .map(|(&ctid, _)| ctid)
                    .ok_or(Errno::Enoent)?;

                let removed = st
                    .edges
                    .remove(&matched_client_tid)
                    .ok_or(Errno::Enoent)?;
                st.record_consumed_tombstone(removed.send_once_token);
                st.send_once_redeemed = st.send_once_redeemed.saturating_add(1);

                req.out_chain_depth = 0;
                req.out_effective_server_qos =
                    st.restored_server_qos(removed.server_tid, removed.server_base_qos);
                req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_SYNC_CHAIN_WIRE_LEN)
            }
            MSYNC_OP_UNLINK_EDGE => {
                let mut st = self.state.write();
                let edge = *st.edges.get(&req.client_tid).ok_or(Errno::Enoent)?;
                if edge.owner_pid != caller_pid && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                st.edges.remove(&req.client_tid);

                req.out_chain_depth = 0;
                req.out_effective_server_qos =
                    st.restored_server_qos(edge.server_tid, edge.server_base_qos);
                req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_SYNC_CHAIN_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub(crate) fn handle_ioc_direct_handoff(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachSyncDirectHandoffWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.client_tid == 0
            || req.server_tid == 0
            || !is_valid_donated_quantum_us(req.donated_quantum_us)
            || !is_valid_server_waiting_flag(req.server_waiting)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let edge = match st.edges.get(&req.client_tid).copied() {
            Some(e) if e.server_tid == req.server_tid => e,
            _ => return Err(Errno::Enoent),
        };

        if !constant_time_token_eq(edge.send_once_token, req.send_once_token) {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if req.server_waiting == 1 {
            st.direct_handoffs = st.direct_handoffs.saturating_add(1);
            req.out_direct_handoff_ok = 1;
            req.out_granted_quantum_us = req.donated_quantum_us;
        } else {
            req.out_direct_handoff_ok = 0;
            req.out_granted_quantum_us = 0;
        }
        req.out_effective_qos = edge.effective_server_qos;
        req.out_direct_handoffs_total = st.direct_handoffs as u32;
        drop(st);

        req.encode_into(arg_buf);
        Ok(MACH_SYNC_DIRECT_WIRE_LEN)
    }
}
