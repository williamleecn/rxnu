#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_workloop_gate.rs`.

use super::*;

impl IoKitWorkLoopGateSubsystem {
    pub(crate) fn handle_post_irq_filter(&self, req: &mut IoWorkLoopGateConfigWire) -> BsdResult<()> {
        if req.gate_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id_in)
            .ok_or(Errno::Enoent)?;

        if !is_valid_irq_burst_count(req.irq_burst_count) {
            return Err(Errno::Einval);
        }

        st.gates[idx].pending_irqs = st.gates[idx]
            .pending_irqs
            .saturating_add(req.irq_burst_count);

        req.out_gate_id = st.gates[idx].gate_id;
        req.out_active_gates = st.gates.len() as u32;
        req.out_pending_irqs = st.gates[idx].pending_irqs;
        req.out_coalesced_irqs = IoKitWorkLoopGateState::saturating_u32(st.coalesced_irqs);
        req.reserved_out = 0;
        Ok(())
    }

    pub(crate) fn handle_destroy_gate(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoWorkLoopGateConfigWire,
    ) -> BsdResult<()> {
        if req.gate_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id_in)
            .ok_or(Errno::Enoent)?;

        if st.gates[idx].owner_pid != caller_pid && caller_euid != 0 {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        let removed = st.gates.remove(idx);

        req.out_gate_id = removed.gate_id;
        req.out_active_gates = st.gates.len() as u32;
        req.out_pending_irqs = 0;
        req.out_coalesced_irqs = IoKitWorkLoopGateState::saturating_u32(st.coalesced_irqs);
        req.reserved_out = 0;
        Ok(())
    }

    pub(crate) fn handle_run_action(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = IoCommandActionRunWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.caller_tid == 0 || !is_valid_drain_irqs_flag(req.drain_irqs) {
            return Err(Errno::Einval);
        }
        if req.gate_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .gates
            .iter()
            .position(|g| g.gate_id == req.gate_id)
            .ok_or(Errno::Enoent)?;

        if st.gates[idx].enable_state == IOCGATE_STATE_DISABLED_DRAINING {
            return Err(Errno::Ebusy);
        }

        if req.simulated_held_tid == req.caller_tid
            && !allows_recursive_reentrancy(st.gates[idx].flags)
        {
            st.reentrancy_deadlocks_blocked = st.reentrancy_deadlocks_blocked.saturating_add(1);
            req.out_actions_executed =
                IoKitWorkLoopGateState::saturating_u32(st.actions_serialized);
            req.out_drained_irqs = 0;
            req.out_deadlocks_blocked =
                IoKitWorkLoopGateState::saturating_u32(st.reentrancy_deadlocks_blocked);
            req.out_gate_state = st.gates[idx].enable_state;
            drop(st);
            arg_buf[..IOCOMMAND_ACTION_WIRE_LEN].copy_from_slice(&req.encode());
            return Err(Errno::Edeadlk);
        }

        st.actions_serialized = st.actions_serialized.saturating_add(1);
        st.gates[idx].actions_executed = st.gates[idx].actions_executed.saturating_add(1);
        st.gates[idx].last_caller_tid = req.caller_tid;
        st.gates[idx].last_action_tag = req.action_tag;

        let drained = if req.drain_irqs == 1 && st.gates[idx].pending_irqs > 0 {
            let d = st.gates[idx].pending_irqs;
            st.gates[idx].pending_irqs = 0;
            st.gates[idx].coalesced_irqs = st.gates[idx].coalesced_irqs.saturating_add(d as u64);
            st.coalesced_irqs = st.coalesced_irqs.saturating_add(d as u64);
            d
        } else {
            0
        };

        req.out_actions_executed = IoKitWorkLoopGateState::saturating_u32(st.actions_serialized);
        req.out_drained_irqs = drained;
        req.out_deadlocks_blocked =
            IoKitWorkLoopGateState::saturating_u32(st.reentrancy_deadlocks_blocked);
        req.out_gate_state = st.gates[idx].enable_state;
        drop(st);

        arg_buf[..IOCOMMAND_ACTION_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(IOCOMMAND_ACTION_WIRE_LEN)
    }
}
