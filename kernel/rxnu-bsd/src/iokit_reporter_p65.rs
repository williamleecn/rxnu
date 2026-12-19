#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_reporter.rs`.

use super::*;

impl IoKitReporterSubsystem {
    pub(crate) fn handle_read_snapshot(&self, req: &mut IoReportChannelSampleWire) -> BsdResult<()> {
        if req.channel_id == 0 {
            return Err(Errno::Enoent);
        }
        let tbl = self.table.read();
        let ch = tbl.channels.get(&req.channel_id).ok_or(Errno::Enoent)?;
        ch.populate_wire_outputs(req);
        Ok(())
    }

    pub(crate) fn handle_subscribe(
        &self,
        caller_pid: u32,
        req: &mut IoServiceInterestWire,
    ) -> BsdResult<()> {
        if caller_pid == 0
            || req.registry_entry_id == 0
            || !is_valid_interest_type(req.interest_type)
        {
            return Err(Errno::Einval);
        }

        let mut tbl = self.table.write();
        if tbl.subscriptions.len() >= IOREPORT_MAX_SUBSCRIPTIONS {
            return Err(Errno::Enospc);
        }
        let sub_id = tbl.alloc_sub_id()?;
        tbl.subscriptions.push(InterestSubscriptionState {
            sub_id,
            owner_pid: caller_pid,
            registry_entry_id: req.registry_entry_id,
            interest_type: req.interest_type,
            queue: VecDeque::new(),
        });

        req.sub_id = sub_id;
        req.out_pending_events = 0;
        Ok(())
    }

    pub(crate) fn handle_post_event(
        &self,
        caller_euid: u32,
        req: &mut IoServiceInterestWire,
    ) -> BsdResult<()> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        let msg_type = req.msg_type_or_fanout;
        if req.registry_entry_id == 0
            || !is_valid_interest_type(req.interest_type)
            || msg_type == 0
        {
            return Err(Errno::Einval);
        }

        let fanout = {
            let mut tbl = self.table.write();
            let mut delivered = 0u32;
            for sub in tbl.subscriptions.iter_mut() {
                if sub.registry_entry_id == req.registry_entry_id
                    && sub.interest_type == req.interest_type
                    && sub.queue.len() < IOREPORT_SUB_QUEUE_CAP
                {
                    sub.queue.push_back(msg_type);
                    delivered = delivered.saturating_add(1);
                }
            }
            delivered
        };

        if fanout > 0 {
            self.interest_events
                .fetch_add(u64::from(fanout), Ordering::Relaxed);
        }
        req.msg_type_or_fanout = fanout;
        Ok(())
    }

    pub(crate) fn handle_dequeue_event(
        &self,
        caller_pid: u32,
        req: &mut IoServiceInterestWire,
    ) -> BsdResult<()> {
        if req.sub_id == 0 {
            return Err(Errno::Enoent);
        }
        let mut tbl = self.table.write();
        let sub = tbl
            .subscriptions
            .iter_mut()
            .find(|s| s.sub_id == req.sub_id)
            .ok_or(Errno::Enoent)?;
        if sub.owner_pid != caller_pid {
            return Err(Errno::Eperm);
        }
        let msg_type = sub.queue.pop_front().ok_or(Errno::Eagain)?;
        req.interest_type = sub.interest_type;
        req.registry_entry_id = sub.registry_entry_id;
        req.msg_type_or_fanout = msg_type;
        req.out_pending_events = sub.queue.len() as u32;
        Ok(())
    }
}
