#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_darkwake.rs`.

use super::*;

impl IoKitDarkWakeSubsystem {
    pub(crate) fn handle_query(&self, req: &mut DarkWakeTransitionWire) {
        let st = self.state.read();
        st.populate_transition_outputs(req);
    }

    pub(crate) fn handle_driver_register(
        &self,
        caller_pid: u32,
        req: &mut DriverSleepAckBarrierWire,
    ) -> BsdResult<()> {
        if caller_pid == 0 {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if st.drivers.len() >= DWAKE_MAX_DRIVERS {
            return Err(Errno::Enomem);
        }
        let timeout_ms = if req.timeout_ms == 0 {
            DWAKE_DEFAULT_ACK_TIMEOUT_MS
        } else {
            req.timeout_ms
        };
        let driver_id = st.alloc_driver_id()?;
        let ack_cookie = st.current_ack_cookie;
        st.drivers.push(RegisteredDriverState {
            driver_id,
            owner_pid: caller_pid,
            ack_cookie,
            timeout_ms,
            pending_ack: false,
        });

        req.driver_id = driver_id;
        req.ack_cookie = ack_cookie;
        req.timeout_ms = timeout_ms;
        req.out_remaining_acks = st.pending_acks_count();
        req.out_tardy_timeouts = st.tardy_timeouts;
        Ok(())
    }

    pub(crate) fn handle_driver_ack_prep(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut DriverSleepAckBarrierWire,
    ) -> BsdResult<()> {
        if req.driver_id == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .drivers
            .iter()
            .position(|d| d.driver_id == req.driver_id)
            .ok_or(Errno::Enoent)?;
        if st.drivers[idx].owner_pid != caller_pid && caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        st.drivers[idx].pending_ack = false;
        let cookie = st.drivers[idx].ack_cookie;

        req.ack_cookie = cookie;
        req.out_remaining_acks = st.pending_acks_count();
        req.out_tardy_timeouts = st.tardy_timeouts;
        Ok(())
    }

    pub(crate) fn handle_driver_expire_tardy(
        &self,
        caller_euid: u32,
        req: &mut DriverSleepAckBarrierWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        let mut st = self.state.write();
        let mut expired = 0u32;
        for drv in st.drivers.iter_mut() {
            if drv.pending_ack && req.elapsed_ms >= drv.timeout_ms {
                drv.pending_ack = false;
                expired = expired.saturating_add(1);
            }
        }
        if expired > 0 {
            st.tardy_timeouts = st.tardy_timeouts.saturating_add(expired);
        }

        req.out_remaining_acks = st.pending_acks_count();
        req.out_tardy_timeouts = st.tardy_timeouts;
        Ok(())
    }
}
