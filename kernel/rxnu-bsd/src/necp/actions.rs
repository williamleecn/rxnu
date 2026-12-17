#![forbid(unsafe_code)]

//! `#502 necp_client_action` & `#523 necp_session_action` Syscall Handlers and `necp` Telemetry.

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec;

impl NecpSubsystem {
    /// `#502 necp_client_action(int necp_fd, uint32_t action, uuid_t client_id, size_t client_id_len, uint8_t *buffer, size_t buffer_size)`
    pub fn handle_client_action(&self, proc: &BsdProcess, handle_id: u64, frame: &SyscallFrame) -> BsdResult<i64> {
        let hid = if handle_id != 0 {
            handle_id
        } else {
            self.lookup_pid_fd(proc.pid, frame.arg0_rdi as i32).ok_or(Errno::Ebadf)?
        };
        if !self.client_handles.lock().contains_key(&hid) {
            return Err(if self.session_handles.lock().contains_key(&hid) {
                Errno::Einval
            } else {
                Errno::Ebadf
            });
        }

        let (action, cid_uptr, cid_len) = (frame.arg1_rsi as u32, frame.arg2_rdx, frame.arg3_r10 as usize);
        let (buf_uptr, buf_size) = (frame.arg4_r8, frame.arg5_r9 as usize);

        match action {
            NECP_CLIENT_ACTION_ADD => {
                if cid_uptr == 0 || cid_len != NECP_UUID_BYTES || buf_size > NECP_MAX_BUFFER_SIZE {
                    return Err(Errno::Einval);
                }
                let raw_params = if buf_size > 0 {
                    if buf_uptr == 0 {
                        return Err(Errno::Einval);
                    }
                    Self::read_user(proc, buf_uptr, buf_size)?
                } else {
                    Vec::new()
                };
                let query = NecpMatchQuery::from_tlvs(proc.pid, proc.euid.load(Ordering::Relaxed), &raw_params)?;
                let cached_result = self.evaluate_query(&query);
                let client_id = self.mint_uuid(hid, proc.pid);
                {
                    let mut guards = self.client_handles.lock();
                    let cfd = guards.get_mut(&hid).ok_or(Errno::Ebadf)?;
                    if cfd.clients.len() >= NECP_MAX_CLIENTS_PER_FD {
                        return Err(Errno::Enomem);
                    }
                    cfd.clients.insert(
                        client_id,
                        NecpClientRecord {
                            client_id,
                            raw_parameters: raw_params,
                            query,
                            cached_result,
                            flows: BTreeSet::new(),
                            rx_packets: 1,
                            rx_bytes: 64,
                            tx_packets: 1,
                            tx_bytes: 64,
                        },
                    );
                }
                Self::write_user(proc, cid_uptr, &client_id)?;
                self.clients_registered.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            NECP_CLIENT_ACTION_REMOVE => {
                let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                let removed = self.client_handles.lock().get_mut(&hid).ok_or(Errno::Ebadf)?.clients.remove(&cid).ok_or(Errno::Enoent)?;
                self.subtract_flows(removed.flows.len() as u64);
                Ok(0)
            }
            NECP_CLIENT_ACTION_COPY_PARAMETERS => {
                let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                if buf_uptr == 0 || buf_size == 0 {
                    return Err(Errno::Einval);
                }
                let raw = {
                    let guards = self.client_handles.lock();
                    let cfd = guards.get(&hid).ok_or(Errno::Ebadf)?;
                    if let Some(c) = cfd.clients.get(&cid) {
                        c.raw_parameters.clone()
                    } else if (cfd.flags as i32 & NECP_OPEN_FLAG_OBSERVER) != 0 {
                        guards.values().find_map(|f| f.clients.get(&cid).map(|c| c.raw_parameters.clone())).ok_or(Errno::Enoent)?
                    } else {
                        return Err(Errno::Enoent);
                    }
                };
                if buf_size < raw.len() {
                    return Err(Errno::Enomem);
                }
                if !raw.is_empty() {
                    Self::write_user(proc, buf_uptr, &raw)?;
                }
                Ok(raw.len() as i64)
            }
            NECP_CLIENT_ACTION_COPY_RESULT | NECP_CLIENT_ACTION_COPY_UPDATED_RESULT => {
                if buf_uptr == 0 || buf_size < NECP_AGGREGATE_RESULT_BYTES {
                    return Err(Errno::Einval);
                }
                let res = if cid_uptr == 0 && cid_len == 0 {
                    NecpAggregateResult {
                        policy_result: NECP_KERNEL_POLICY_RESULT_PASS,
                        policy_result_parameter: 0,
                        routed_ifindex: NECP_IFINDEX_EN0,
                        matched_policy_id: 0,
                        filter_control_unit: 0,
                        flow_divert_unit: 0,
                    }
                } else {
                    let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                    self.client_handles
                        .lock()
                        .get(&hid)
                        .ok_or(Errno::Ebadf)?
                        .clients
                        .get(&cid)
                        .map(|c| c.cached_result)
                        .ok_or(Errno::Enoent)?
                };
                Self::write_user(proc, buf_uptr, &res.to_bytes())?;
                Ok(NECP_AGGREGATE_RESULT_BYTES as i64)
            }
            NECP_CLIENT_ACTION_COPY_LIST => {
                if buf_uptr == 0 || buf_size < 4 {
                    return Err(Errno::Einval);
                }
                let uuids: Vec<[u8; NECP_UUID_BYTES]> = {
                    let guards = self.client_handles.lock();
                    let cfd = guards.get(&hid).ok_or(Errno::Ebadf)?;
                    if (cfd.flags as i32 & NECP_OPEN_FLAG_OBSERVER) != 0 {
                        guards.values().flat_map(|f| f.clients.values().map(|c| c.client_id)).collect()
                    } else {
                        cfd.clients.values().map(|c| c.client_id).collect()
                    }
                };
                let count = uuids.len().min((buf_size - 4) / NECP_UUID_BYTES);
                let mut out = Vec::with_capacity(4 + count * NECP_UUID_BYTES);
                out.extend_from_slice(&(uuids.len() as u32).to_le_bytes());
                for u in uuids.iter().take(count) {
                    out.extend_from_slice(u);
                }
                Self::write_user(proc, buf_uptr, &out)?;
                Ok(out.len() as i64)
            }
            NECP_CLIENT_ACTION_COPY_INTERFACE => {
                let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                if buf_uptr == 0 || buf_size < NECP_INTERFACE_INFO_BYTES {
                    return Err(Errno::Einval);
                }
                let ifindex = self.client_handles.lock().get(&hid).ok_or(Errno::Ebadf)?.clients.get(&cid).map(|c| c.cached_result.routed_ifindex).ok_or(Errno::Enoent)?;
                let mtu = if ifindex == NECP_IFINDEX_LO0 { NECP_DEFAULT_MTU_LO0 } else { NECP_DEFAULT_MTU_ETHER };
                let mut info = [0u8; NECP_INTERFACE_INFO_BYTES];
                info[0..4].copy_from_slice(&ifindex.to_le_bytes());
                info[4..8].copy_from_slice(&mtu.to_le_bytes());
                info[8..12].copy_from_slice(&NECP_IFF_UP_RUNNING.to_le_bytes());
                let nb = ifindex_to_ifname(ifindex).as_bytes();
                let copy_n = nb.len().min(11);
                info[12..12 + copy_n].copy_from_slice(&nb[..copy_n]);
                Self::write_user(proc, buf_uptr, &info)?;
                Ok(NECP_INTERFACE_INFO_BYTES as i64)
            }
            NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS => {
                let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                if buf_uptr == 0 || buf_size < NECP_ROUTE_STATS_BYTES {
                    return Err(Errno::Einval);
                }
                let stats = {
                    let guards = self.client_handles.lock();
                    let c = guards.get(&hid).ok_or(Errno::Ebadf)?.clients.get(&cid).ok_or(Errno::Enoent)?;
                    let mut buf = [0u8; NECP_ROUTE_STATS_BYTES];
                    buf[0..8].copy_from_slice(&c.rx_packets.to_le_bytes());
                    buf[8..16].copy_from_slice(&c.rx_bytes.to_le_bytes());
                    buf[16..24].copy_from_slice(&c.tx_packets.to_le_bytes());
                    buf[24..32].copy_from_slice(&c.tx_bytes.to_le_bytes());
                    buf
                };
                Self::write_user(proc, buf_uptr, &stats)?;
                Ok(NECP_ROUTE_STATS_BYTES as i64)
            }
            NECP_CLIENT_ACTION_SET_STATISTICS => Ok(0),
            NECP_CLIENT_ACTION_UPDATE_CACHE => {
                let queries: Vec<([u8; NECP_UUID_BYTES], NecpMatchQuery)> = {
                    let guards = self.client_handles.lock();
                    let cfd = guards.get(&hid).ok_or(Errno::Ebadf)?;
                    if cid_uptr != 0 && cid_len == NECP_UUID_BYTES {
                        let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                        cfd.clients
                            .get(&cid)
                            .map(|c| vec![(cid, c.query.clone())])
                            .unwrap_or_default()
                    } else {
                        cfd.clients.values().map(|c| (c.client_id, c.query.clone())).collect()
                    }
                };
                let refreshed: Vec<_> = queries.into_iter().map(|(cid, q)| (cid, self.evaluate_query(&q))).collect();
                if !refreshed.is_empty() {
                    if let Some(cfd) = self.client_handles.lock().get_mut(&hid) {
                        for (cid, agg) in refreshed {
                            if let Some(c) = cfd.clients.get_mut(&cid) {
                                c.cached_result = agg;
                            }
                        }
                    }
                }
                Ok(0)
            }
            NECP_CLIENT_ACTION_ADD_FLOW => {
                let cid = Self::read_uuid(proc, cid_uptr, cid_len)?;
                let flow_id = self.mint_uuid(hid, proc.pid);
                {
                    let mut guards = self.client_handles.lock();
                    let c = guards.get_mut(&hid).ok_or(Errno::Ebadf)?.clients.get_mut(&cid).ok_or(Errno::Enoent)?;
                    if c.flows.len() >= NECP_MAX_FLOWS_PER_CLIENT {
                        return Err(Errno::Enomem);
                    }
                    c.flows.insert(flow_id);
                    c.tx_packets = c.tx_packets.saturating_add(1);
                    c.tx_bytes = c.tx_bytes.saturating_add(128);
                    c.rx_packets = c.rx_packets.saturating_add(1);
                    c.rx_bytes = c.rx_bytes.saturating_add(128);
                }
                if buf_uptr != 0 {
                    if buf_size < NECP_UUID_BYTES {
                        return Err(Errno::Einval);
                    }
                    Self::write_user(proc, buf_uptr, &flow_id)?;
                }
                self.active_flows.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            NECP_CLIENT_ACTION_REMOVE_FLOW => {
                let id = Self::read_uuid(proc, cid_uptr, cid_len)?;
                let explicit_flow = if buf_uptr != 0 && buf_size >= NECP_UUID_BYTES {
                    Some(Self::read_uuid(proc, buf_uptr, NECP_UUID_BYTES)?)
                } else {
                    None
                };
                let mut removed_one = false;
                {
                    let mut guards = self.client_handles.lock();
                    let cfd = guards.get_mut(&hid).ok_or(Errno::Ebadf)?;
                    if let Some(fid) = explicit_flow {
                        if let Some(c) = cfd.clients.get_mut(&id) {
                            removed_one = c.flows.remove(&fid);
                        }
                    } else {
                        for c in cfd.clients.values_mut() {
                            if c.flows.remove(&id) {
                                removed_one = true;
                                break;
                            }
                        }
                        if !removed_one {
                            if let Some(c) = cfd.clients.get_mut(&id) {
                                if let Some(first_fid) = c.flows.iter().next().copied() {
                                    removed_one = c.flows.remove(&first_fid);
                                }
                            }
                        }
                    }
                }
                if !removed_one {
                    return Err(Errno::Enoent);
                }
                self.subtract_flows(1);
                Ok(0)
            }
            NECP_CLIENT_ACTION_COPY_CLIENT_UPDATE
            | NECP_CLIENT_ACTION_COPY_AGENT
            | NECP_CLIENT_ACTION_REQUEST_NEXUS_INSTANCE => Err(Errno::Enoent),
            NECP_CLIENT_ACTION_AGENT
            | NECP_CLIENT_ACTION_AGENT_USE
            | NECP_CLIENT_ACTION_CLAIM
            | NECP_CLIENT_ACTION_SIGN => {
                if buf_uptr != 0 && buf_size > 0 {
                    let zlen = buf_size.min(NECP_MAX_BUFFER_SIZE);
                    Self::write_user(proc, buf_uptr, &vec![0u8; zlen])?;
                }
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// `#523 necp_session_action(int necp_fd, uint32_t action, uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_len)`
    pub fn handle_session_action(&self, proc: &BsdProcess, handle_id: u64, frame: &SyscallFrame) -> BsdResult<i64> {
        let hid = if handle_id != 0 {
            handle_id
        } else {
            self.lookup_pid_fd(proc.pid, frame.arg0_rdi as i32).ok_or(Errno::Ebadf)?
        };
        let (session_id, session_priority) = {
            let guards = self.session_handles.lock();
            if let Some(sfd) = guards.get(&hid) {
                if sfd.locked_to_pid.is_some_and(|lp| lp != proc.pid) {
                    return Err(Errno::Eperm);
                }
                (sfd.session_id, sfd.priority)
            } else {
                return Err(if self.client_handles.lock().contains_key(&hid) { Errno::Einval } else { Errno::Ebadf });
            }
        };

        let (action, in_uptr, in_len) = (frame.arg1_rsi as u32, frame.arg2_rdx, frame.arg3_r10 as usize);
        let (out_uptr, out_len) = (frame.arg4_r8, frame.arg5_r9 as usize);

        match action {
            NECP_SESSION_ACTION_POLICY_ADD => {
                if in_uptr == 0 || in_len == 0 || in_len > NECP_MAX_BUFFER_SIZE || (out_uptr != 0 && out_len < NECP_POLICY_ID_BYTES) {
                    return Err(Errno::Einval);
                }
                let in_bytes = Self::read_user(proc, in_uptr, in_len)?;
                let pid_out = self.next_policy_id.fetch_add(1, Ordering::Relaxed);
                let policy = NecpKernelPolicy::from_spec_tlvs(pid_out, session_id, session_priority, &in_bytes)?;
                {
                    let mut guards = self.session_handles.lock();
                    let sfd = guards.get_mut(&hid).ok_or(Errno::Ebadf)?;
                    if sfd.staged_policies.len() >= NECP_MAX_POLICIES_PER_SESSION {
                        return Err(Errno::Enomem);
                    }
                    sfd.staged_policies.insert(pid_out, policy);
                }
                if out_uptr != 0 {
                    Self::write_user(proc, out_uptr, &pid_out.to_le_bytes())?;
                }
                Ok(0)
            }
            NECP_SESSION_ACTION_POLICY_GET => {
                if in_uptr == 0 || in_len < NECP_POLICY_ID_BYTES || out_uptr == 0 {
                    return Err(Errno::Einval);
                }
                let id_b = Self::read_user(proc, in_uptr, NECP_POLICY_ID_BYTES)?;
                let pol_id = u32::from_le_bytes([id_b[0], id_b[1], id_b[2], id_b[3]]);
                let snap = {
                    let guards = self.session_handles.lock();
                    let sfd = guards.get(&hid).ok_or(Errno::Ebadf)?;
                    if let Some(p) = sfd.staged_policies.get(&pol_id) {
                        p.encode_tlv_snapshot()
                    } else if let Some(p) = self.kernel_policies.read().get(&pol_id) {
                        p.encode_tlv_snapshot()
                    } else {
                        return Err(Errno::Enoent);
                    }
                };
                if out_len < snap.len() {
                    return Err(Errno::Enomem);
                }
                Self::write_user(proc, out_uptr, &snap)?;
                Ok(snap.len() as i64)
            }
            NECP_SESSION_ACTION_POLICY_DELETE => {
                if in_uptr == 0 || in_len < NECP_POLICY_ID_BYTES {
                    return Err(Errno::Einval);
                }
                let id_b = Self::read_user(proc, in_uptr, NECP_POLICY_ID_BYTES)?;
                let pol_id = u32::from_le_bytes([id_b[0], id_b[1], id_b[2], id_b[3]]);
                let removed_staged = self.session_handles.lock().get_mut(&hid).ok_or(Errno::Ebadf)?.staged_policies.remove(&pol_id).is_some();
                let removed_active = {
                    let mut kp = self.kernel_policies.write();
                    if kp.get(&pol_id).map(|p| p.session_id) == Some(session_id) { kp.remove(&pol_id).is_some() } else { false }
                };
                if !removed_staged && !removed_active {
                    return Err(Errno::Enoent);
                }
                Ok(0)
            }
            NECP_SESSION_ACTION_POLICY_APPLY_ALL => {
                let (to_publish, newly_applied) = {
                    let mut guards = self.session_handles.lock();
                    let sfd = guards.get_mut(&hid).ok_or(Errno::Ebadf)?;
                    let prio = sfd.priority;
                    let mut newly = 0u64;
                    let mut list = Vec::with_capacity(sfd.staged_policies.len());
                    for pol in sfd.staged_policies.values_mut() {
                        pol.session_priority = prio;
                        if !pol.applied {
                            pol.applied = true;
                            newly += 1;
                        }
                        list.push(pol.clone());
                    }
                    (list, newly)
                };
                {
                    let mut kp = self.kernel_policies.write();
                    kp.retain(|_, p| p.session_id != session_id);
                    for pol in to_publish {
                        kp.insert(pol.policy_id, pol);
                    }
                }
                if newly_applied > 0 {
                    self.applied_policies.fetch_add(newly_applied, Ordering::Relaxed);
                }
                Ok(0)
            }
            NECP_SESSION_ACTION_POLICY_LIST_ALL => {
                if out_uptr == 0 || out_len < 4 {
                    return Err(Errno::Einval);
                }
                let mut ids: Vec<(u32, u32)> = self
                    .session_handles
                    .lock()
                    .get(&hid)
                    .ok_or(Errno::Ebadf)?
                    .staged_policies
                    .values()
                    .map(|p| (p.order, p.policy_id))
                    .collect();
                ids.sort_unstable();
                let take_n = ids.len().min((out_len - 4) / NECP_POLICY_ID_BYTES);
                let mut out = Vec::with_capacity(4 + take_n * NECP_POLICY_ID_BYTES);
                out.extend_from_slice(&(ids.len() as u32).to_le_bytes());
                for (_, pid) in ids.iter().take(take_n) {
                    out.extend_from_slice(&pid.to_le_bytes());
                }
                Self::write_user(proc, out_uptr, &out)?;
                Ok(out.len() as i64)
            }
            NECP_SESSION_ACTION_POLICY_DELETE_ALL => {
                self.session_handles.lock().get_mut(&hid).ok_or(Errno::Ebadf)?.staged_policies.clear();
                self.kernel_policies.write().retain(|_, p| p.session_id != session_id);
                Ok(0)
            }
            NECP_SESSION_ACTION_SET_SESSION_PRIORITY => {
                if in_uptr == 0 || in_len < 4 {
                    return Err(Errno::Einval);
                }
                let b = Self::read_user(proc, in_uptr, 4)?;
                let prio = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if prio == NECP_SESSION_PRIORITY_UNKNOWN || prio > NECP_SESSION_MAX_PRIORITY {
                    return Err(Errno::Einval);
                }
                {
                    let mut guards = self.session_handles.lock();
                    let sfd = guards.get_mut(&hid).ok_or(Errno::Ebadf)?;
                    sfd.priority = prio;
                    for pol in sfd.staged_policies.values_mut() {
                        pol.session_priority = prio;
                    }
                }
                for pol in self.kernel_policies.write().values_mut() {
                    if pol.session_id == session_id {
                        pol.session_priority = prio;
                    }
                }
                Ok(0)
            }
            NECP_SESSION_ACTION_LOCK_SESSION_TO_PROC => {
                self.session_handles.lock().get_mut(&hid).ok_or(Errno::Ebadf)?.locked_to_pid = Some(proc.pid);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn open_client_count(&self) -> usize {
        self.client_handles.lock().len()
    }

    pub fn open_session_count(&self) -> usize {
        self.session_handles.lock().len()
    }

    pub fn active_policy_count(&self) -> usize {
        self.kernel_policies.read().len()
    }

    pub fn policy_evals(&self) -> u64 {
        self.policy_evals.load(Ordering::Relaxed)
    }

    pub fn rw_fast_matches(&self) -> u64 {
        self.rw_fast_matches.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.necp_summary` (`[1, 152]`).
    pub fn telemetry_summary(&self) -> String {
        let open_clients = self.client_handles.lock().len();
        let open_sessions = self.session_handles.lock().len();
        let active_policies = self.kernel_policies.read().len();
        format!(
            "open_clients={} open_sessions={} active_policies={} applied_policies={} clients_registered={} active_flows={} match_evals={} pass_matches={} drop_matches={} en1_scoped_matches={}",
            open_clients,
            open_sessions,
            active_policies,
            self.applied_policies.load(Ordering::Relaxed),
            self.clients_registered.load(Ordering::Relaxed),
            self.active_flows.load(Ordering::Relaxed),
            self.policy_evals.load(Ordering::Relaxed),
            self.pass_matches.load(Ordering::Relaxed),
            self.drop_matches.load(Ordering::Relaxed),
            self.en1_scoped_matches.load(Ordering::Relaxed),
        )
    }
}
