#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `net_agent_eyeballs.rs`.

use super::*;

impl NetAgentEyeballsSubsystem {
    /// Unasserts a registered `NetworkAgent` on behalf of `caller_pid` (`NETAGENT_MSG_UNASSERT`):
    /// - Looks up `agent_id` (`Err(Errno::Enoent)` if missing).
    /// - Requires `caller_pid` holds an assertion on `agent_id` (else `Err(Errno::Einval)`).
    /// - Decrements `assert_count` & global `active_assertions`, clearing
    ///   `NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED` when `assert_count == 0`.
    pub fn unassert_agent(&self, caller_pid: u32, agent_id: u32) -> BsdResult<NetAgentSnapshot> {
        if agent_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut tbl = self.state.write();
        let Some(slot_idx) = tbl
            .slots
            .iter()
            .position(|s| s.active && s.agent_id == agent_id)
        else {
            return Err(Errno::Enoent);
        };
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }

        let Some(rec_idx) = tbl
            .assertions
            .iter()
            .position(|r| r.agent_id == agent_id && r.pid == caller_pid && r.count > 0)
        else {
            return Err(Errno::Einval);
        };

        tbl.assertions[rec_idx].count -= 1;
        if tbl.assertions[rec_idx].count == 0 {
            tbl.assertions.swap_remove(rec_idx);
        }

        tbl.slots[slot_idx].assert_count = tbl.slots[slot_idx].assert_count.saturating_sub(1);
        tbl.active_assertions = tbl.active_assertions.saturating_sub(1);
        if tbl.slots[slot_idx].assert_count == 0 {
            tbl.slots[slot_idx].effective_flags &=
                !(NETAGENT_FLAG_ACTIVE | NETAGENT_FLAG_KERNEL_ACTIVATED);
        }
        Ok(tbl.slots[slot_idx].to_snapshot())
    }

    /// Queries a read-only snapshot of `agent_id` (`Err(Errno::Enoent)` if not registered).
    pub fn get_agent(&self, agent_id: u32) -> BsdResult<NetAgentSnapshot> {
        self.state
            .read()
            .find_slot(agent_id)
            .copied()
            .map(NetAgentSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Executes a `NAGENT_IOC_CONTROL` (`NetAgentControlWire`, `48` bytes) request in-place.
    pub fn control_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut NetAgentControlWire,
    ) -> BsdResult<()> {
        match req.op {
            NETAGENT_MSG_REGISTER => {
                let snap = self.register_agent(
                    caller_pid,
                    caller_euid,
                    req.flags,
                    req.if_index,
                    req.agent_uuid,
                )?;
                req.agent_id = snap.agent_id;
                req.out_effective_flags = snap.effective_flags;
                req.out_assert_count = 0;
                req.out_triggers = 0;
                Ok(())
            }
            NETAGENT_MSG_UNREGISTER => {
                self.unregister_agent(caller_euid, req.agent_id)?;
                req.out_effective_flags = 0;
                req.out_assert_count = 0;
                req.out_triggers = 0;
                Ok(())
            }
            NETAGENT_MSG_ASSERT => {
                let snap = self.assert_agent(caller_pid, req.agent_id)?;
                req.out_effective_flags = snap.effective_flags;
                req.out_assert_count = snap.assert_count;
                req.out_triggers = snap.triggers;
                Ok(())
            }
            NETAGENT_MSG_UNASSERT => {
                let snap = self.unassert_agent(caller_pid, req.agent_id)?;
                req.out_effective_flags = snap.effective_flags;
                req.out_assert_count = snap.assert_count;
                req.out_triggers = snap.triggers;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Evaluates an IETF RFC 8305 `Happy Eyeballs v2` dual-stack / `CLAT46` connection race
    /// (`NAGENT_IOC_EYEBALLS_RACE`, `40` bytes) in-place.
    pub fn evaluate_eyeballs_race(&self, race: &mut HappyEyeballsRaceWire) -> BsdResult<()> {
        if race.delay_budget_us > HEV2_MAX_DELAY_BUDGET_US {
            return Err(Errno::Einval);
        }
        if race.v6_if_index == 0 && race.v4_if_index == 0 {
            return Err(Errno::Einval);
        }
        if race.v6_reachable == 0 && race.v4_reachable == 0 && race.clat46_available == 0 {
            return Err(Errno::Enetunreach);
        }

        let budget = if race.delay_budget_us == 0 {
            HEV2_CONN_ATTEMPT_DELAY_US
        } else {
            race.delay_budget_us
        };

        if race.v6_reachable != 0
            && ((race.v4_reachable == 0 && race.clat46_available == 0)
                || race.v6_srtt_us <= race.v4_srtt_us.saturating_add(budget))
        {
            race.out_winner_family = HEV2_WINNER_AF_INET6;
            race.out_winner_if_index = race.v6_if_index;
            race.out_effective_latency_us = race.v6_srtt_us;
            race.out_v4_fallback_used = 0;
            self.v6_wins.fetch_add(1, Ordering::Relaxed);
        } else if race.v4_reachable != 0 {
            race.out_winner_family = HEV2_WINNER_AF_INET;
            race.out_winner_if_index = race.v4_if_index;
            race.out_effective_latency_us = if race.v6_reachable != 0 {
                race.v4_srtt_us.saturating_add(budget).min(race.v6_srtt_us)
            } else {
                race.v4_srtt_us
            };
            race.out_v4_fallback_used = 1;
            self.v4_fallbacks.fetch_add(1, Ordering::Relaxed);
        } else {
            race.out_winner_family = HEV2_WINNER_CLAT46;
            race.out_winner_if_index = if race.v6_if_index != 0 {
                race.v6_if_index
            } else {
                race.v4_if_index
            };
            race.out_effective_latency_us = race.v4_srtt_us;
            race.out_v4_fallback_used = 1;
            self.v4_fallbacks.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
}
