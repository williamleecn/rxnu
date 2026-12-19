#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `iokit_connect_memmap.rs`.

use super::*;

impl IoKitConnectMemMapSubsystem {
    pub(crate) fn handle_unmap_task(
        &self,
        caller_pid: u32,
        req: &mut IoConnectMapMemoryWire,
    ) -> BsdResult<()> {
        if req.backing_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .backings
            .iter()
            .position(|b| b.backing_id == req.backing_id_in)
            .ok_or(Errno::Enoent)?;

        if st.backings[idx].retainer_count == 0 {
            return Err(Errno::Einval);
        }

        let prefer_pid = if req.target_pid != 0 {
            req.target_pid
        } else {
            caller_pid
        };
        if let Some(pos) = st.backings[idx]
            .retainer_pids
            .iter()
            .rposition(|&p| p == prefer_pid)
        {
            st.backings[idx].retainer_pids.remove(pos);
        } else {
            st.backings[idx].retainer_pids.pop();
        }
        st.backings[idx].retainer_count -= 1;
        st.unmaps_completed = st.unmaps_completed.saturating_add(1);

        req.out_mapped_uaddr = st.backings[idx].mapped_uaddr;
        req.out_backing_id = st.backings[idx].backing_id;
        req.out_retainer_count = st.backings[idx].retainer_count;
        req.reserved_out = 0;
        Ok(())
    }

    pub(crate) fn handle_destroy_backing(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoConnectMapMemoryWire,
    ) -> BsdResult<()> {
        if req.backing_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .backings
            .iter()
            .position(|b| b.backing_id == req.backing_id_in)
            .ok_or(Errno::Enoent)?;

        if st.backings[idx].owner_pid != caller_pid && caller_euid != 0 {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if st.backings[idx].retainer_count > 0 {
            st.ebusy_teardown_interlocks = st.ebusy_teardown_interlocks.saturating_add(1);
            return Err(Errno::Ebusy);
        }

        let removed = st.backings.remove(idx);
        req.out_mapped_uaddr = removed.mapped_uaddr;
        req.out_backing_id = removed.backing_id;
        req.out_retainer_count = 0;
        req.reserved_out = 0;
        Ok(())
    }

    pub(crate) fn handle_query_backing(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = IoMemoryMapQueryWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.backing_id == 0 {
            return Err(Errno::Enoent);
        }

        let st = self.state.read();
        let backing = st
            .backings
            .iter()
            .find(|b| b.backing_id == req.backing_id)
            .ok_or(Errno::Enoent)?;

        req.out_retainer_count = backing.retainer_count;
        req.out_map_options = backing.map_options;
        req.out_owner_pid = backing.owner_pid;
        req.out_byte_len = backing.byte_len;
        req.out_mapped_uaddr = backing.mapped_uaddr;
        req.out_ebusy_interlocks =
            IoKitConnectMemMapState::saturating_u32(st.ebusy_teardown_interlocks);
        req.out_guard_denials = IoKitConnectMemMapState::saturating_u32(st.guard_denials);
        drop(st);

        arg_buf[..IOMEMMAP_QUERY_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(IOMEMMAP_QUERY_WIRE_LEN)
    }
}
