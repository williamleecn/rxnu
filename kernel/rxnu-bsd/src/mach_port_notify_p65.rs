#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `mach_port_notify.rs`.

use super::*;

impl MachPortNotifySubsystem {
    pub(crate) fn handle_ioc_queue_op(&self, caller_pid: u32, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachPortQlimitWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MQUEUE_OP_SET_QLIMIT => {
                let mut st = self.state.write();
                let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                if port.owner_pid != caller_pid {
                    return Err(Errno::Eperm);
                }
                if req.qlimit_in > MACH_PORT_QLIMIT_MAX {
                    return Err(Errno::Einval);
                }
                port.mpl_qlimit = req.qlimit_in;
                req.out_qlimit = port.mpl_qlimit;
                req.out_queued_msgs = port.queued_msgs;
                req.out_backpressures = port.backpressures;
                drop(st);

                arg_buf[..MACH_PORT_QLIMIT_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PORT_QLIMIT_WIRE_LEN)
            }
            MQUEUE_OP_ENQUEUE_USER_MSG => {
                let mut st = self.state.write();
                let hit_backpressure = {
                    let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                    if port.queued_msgs >= port.mpl_qlimit {
                        port.backpressures = port.backpressures.saturating_add(1);
                        req.out_qlimit = port.mpl_qlimit;
                        req.out_queued_msgs = port.queued_msgs;
                        req.out_backpressures = port.backpressures;
                        true
                    } else {
                        port.queued_msgs = port.queued_msgs.saturating_add(1);
                        req.out_qlimit = port.mpl_qlimit;
                        req.out_queued_msgs = port.queued_msgs;
                        req.out_backpressures = port.backpressures;
                        false
                    }
                };

                if hit_backpressure {
                    st.qlimit_backpressures = st.qlimit_backpressures.saturating_add(1);
                    drop(st);
                    arg_buf[12..16].copy_from_slice(&req.out_qlimit.to_le_bytes());
                    arg_buf[16..20].copy_from_slice(&req.out_queued_msgs.to_le_bytes());
                    arg_buf[20..24].copy_from_slice(&req.out_backpressures.to_le_bytes());
                    Err(Errno::Eagain)
                } else {
                    st.user_msgs_enqueued = st.user_msgs_enqueued.saturating_add(1);
                    drop(st);
                    arg_buf[..MACH_PORT_QLIMIT_WIRE_LEN].copy_from_slice(&req.encode());
                    Ok(MACH_PORT_QLIMIT_WIRE_LEN)
                }
            }
            MQUEUE_OP_DEQUEUE_MSG => {
                let mut st = self.state.write();
                let port = st.ports.get_mut(&req.port_name).ok_or(Errno::Enoent)?;
                if port.owner_pid != caller_pid {
                    return Err(Errno::Eperm);
                }
                if port.queued_msgs == 0 {
                    req.out_qlimit = port.mpl_qlimit;
                    req.out_queued_msgs = 0;
                    req.out_backpressures = port.backpressures;
                    drop(st);
                    arg_buf[12..16].copy_from_slice(&req.out_qlimit.to_le_bytes());
                    arg_buf[16..20].copy_from_slice(&req.out_queued_msgs.to_le_bytes());
                    arg_buf[20..24].copy_from_slice(&req.out_backpressures.to_le_bytes());
                    return Err(Errno::Eagain);
                }
                port.queued_msgs -= 1;
                req.out_qlimit = port.mpl_qlimit;
                req.out_queued_msgs = port.queued_msgs;
                req.out_backpressures = port.backpressures;
                drop(st);

                arg_buf[..MACH_PORT_QLIMIT_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MACH_PORT_QLIMIT_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }
}
