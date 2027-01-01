#![forbid(unsafe_code)]

//! `#523 necp_session_action` syscall handler and `necp` telemetry summary accessors.

use super::*;
use alloc::format;
use alloc::string::String;

impl NecpSubsystem {
    /// `#523 necp_session_action(int necp_fd, uint32_t action, uint8_t *in_buf, size_t in_len, uint8_t *out_buf, size_t out_len)`
    pub fn handle_session_action(&self, proc: &BsdProcess, handle_id: u64, frame: &SyscallFrame) -> BsdResult<i64> {
        let hid = if handle_id != 0 {
            handle_id
        } else {
            self.lookup_pid_fd(proc.pid, frame.arg0_rdi as i32).ok_or(Errno::Ebadf)?
        };
        let (session_id, session_priority) = {
            let guards = self.session_shard(hid).handles.read();
            if let Some(sfd) = guards.get(&hid) {
                if sfd.locked_to_pid.is_some_and(|lp| lp != proc.pid) {
                    return Err(Errno::Eperm);
                }
                (sfd.session_id, sfd.priority)
            } else {
                drop(guards);
                return Err(if self.client_shard(hid).handles.read().contains_key(&hid) { Errno::Einval } else { Errno::Ebadf });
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
                    let mut guards = self.session_shard(hid).handles.write();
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
                let staged_snap = {
                    let guards = self.session_shard(hid).handles.read();
                    let sfd = guards.get(&hid).ok_or(Errno::Ebadf)?;
                    sfd.staged_policies.get(&pol_id).map(|p| p.encode_tlv_snapshot())
                };
                let snap = if let Some(s) = staged_snap {
                    s
                } else if let Some(p) = self.kernel_policies.read().get(&pol_id) {
                    p.encode_tlv_snapshot()
                } else {
                    return Err(Errno::Enoent);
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
                let removed_staged = self.session_shard(hid).handles.write().get_mut(&hid).ok_or(Errno::Ebadf)?.staged_policies.remove(&pol_id).is_some();
                let removed_active = {
                    let mut kp = self.kernel_policies.write();
                    let removed = if kp.get(&pol_id).map(|p| p.session_id) == Some(session_id) {
                        kp.remove(&pol_id).is_some()
                    } else {
                        false
                    };
                    if removed {
                        self.policy_count.store(kp.len(), Ordering::Release);
                    }
                    removed
                };
                if !removed_staged && !removed_active {
                    return Err(Errno::Enoent);
                }
                Ok(0)
            }
            NECP_SESSION_ACTION_POLICY_APPLY_ALL => {
                let (to_publish, newly_applied) = {
                    let mut guards = self.session_shard(hid).handles.write();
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
                    self.policy_count.store(kp.len(), Ordering::Release);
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
                    .session_shard(hid)
                    .handles
                    .read()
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
                self.session_shard(hid).handles.write().get_mut(&hid).ok_or(Errno::Ebadf)?.staged_policies.clear();
                {
                    let mut kp = self.kernel_policies.write();
                    kp.retain(|_, p| p.session_id != session_id);
                    self.policy_count.store(kp.len(), Ordering::Release);
                }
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
                    let mut guards = self.session_shard(hid).handles.write();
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
                self.session_shard(hid).handles.write().get_mut(&hid).ok_or(Errno::Ebadf)?.locked_to_pid = Some(proc.pid);
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn open_client_count(&self) -> usize {
        self.client_shards.iter().map(|s| s.handles.read().len()).sum()
    }

    pub fn open_session_count(&self) -> usize {
        self.session_shards.iter().map(|s| s.handles.read().len()).sum()
    }

    pub fn active_policy_count(&self) -> usize {
        self.policy_count.load(Ordering::Acquire)
    }

    pub fn policy_evals(&self) -> u64 {
        self.policy_evals.load(Ordering::Relaxed)
    }

    pub fn rw_fast_matches(&self) -> u64 {
        self.rw_fast_matches.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.necp_summary` (`[1, 152]`).
    pub fn telemetry_summary(&self) -> String {
        let open_clients = self.open_client_count();
        let open_sessions = self.open_session_count();
        let active_policies = self.active_policy_count();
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
