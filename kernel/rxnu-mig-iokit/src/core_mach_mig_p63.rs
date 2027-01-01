#![forbid(unsafe_code)]

//! Core Mach MIG `dyld` Image Registration (`3439`), Thread Info (`3603`/`3612`), Special Ports (`3409`), & Bootstrap (`404`).

use crate::*;

impl IokitMigServer {
    pub(crate) fn srv_3439_register_dyld_image_infos(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64().unwrap_or(0);
        let size = r.read_u64().unwrap_or(0);
        task.set_dyld_all_image_info(addr, size);
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `MIG 3603` (`thread_info` / `thread_get_state`) & `MIG 3612` (`thread_info` on macOS 15.2).
    pub(crate) fn srv_3612_thread_info_or_state(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32().unwrap_or(0);
        let cnt = (r.read_u32().unwrap_or(32) as usize).min(144);
        let mut words = alloc::vec![0u32; cnt];
        let is_x86_thread_state = req_hdr.msgh_id == MIG_THREAD_GET_STATE && cnt >= 42;

        if !is_x86_thread_state
            && matches!(req_hdr.msgh_id, MIG_THREAD_GET_STATE | MIG_THREAD_INFO)
        {
            let tid = caller
                .ipc
                .lock()
                .lookup_receive_or_send(req_hdr.msgh_remote_port)
                .ok()
                .and_then(|p| match *p.kobject() {
                    KernelObject::Thread { tid, .. } => Some(tid),
                    _ => None,
                })
                .unwrap_or(((caller.pid as u64) << 16) | 1);
            match flavor {
                3 if cnt >= 10 => {
                    let susp_cnt = caller.thread_suspend_count(tid) + u32::from(caller.is_suspended());
                    words[1] = 5_000;
                    words[3] = 2_000;
                    words[4] = 15;
                    words[5] = 1;
                    words[6] = if susp_cnt > 0 { 5 } else { 1 };
                    words[8] = susp_cnt;
                    words.truncate(10);
                }
                4 if cnt >= 16 => {
                    let out_cnt = cnt.min(28);
                    words[0] = 5_000_000;
                    words[2] = 2_000_000;
                    words[4] = 15;
                    words[5] = 1;
                    words[6] = 1;
                    words[9] = 31;
                    words[10] = 31;
                    words[11] = 63;
                    words.truncate(out_cnt);
                }
                4 if cnt >= 6 => {
                    words[0] = tid as u32;
                    words[1] = (tid >> 32) as u32;
                    words[2] = tid as u32;
                    words[3] = (tid >> 32) as u32;
                    words.truncate(6);
                }
                5 if cnt >= 28 => {
                    words[0] = 5_000_000;
                    words[2] = 2_000_000;
                    words[4] = 15;
                    words[5] = 1;
                    words[6] = 1;
                    words[9] = 31;
                    words[10] = 31;
                    words[11] = 63;
                    words.truncate(28);
                }
                10 if cnt >= 5 => {
                    // THREAD_SCHED_TIMESHARE_INFO: max_pri, base_pri, cur_pri, depressed, depress_pri
                    words[..5].copy_from_slice(&[63, 31, 31, 0, 0]);
                    words.truncate(5);
                }
                11 if cnt >= 5 => {
                    // THREAD_SCHED_RR_INFO: max_pri, base_pri, quantum, depressed, depress_pri
                    words[..5].copy_from_slice(&[63, 31, 10, 0, 0]);
                    words.truncate(5);
                }
                12 if cnt >= 3 => {
                    // THREAD_SCHED_FIFO_INFO: max_pri, base_pri, depressed
                    words[..3].copy_from_slice(&[63, 31, 0]);
                    words.truncate(3);
                }
                _ => {}
            }
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    pub(crate) fn srv_3409_task_get_special_port_for(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let which = r.read_u32()? as i32;
        if let Some(explicit_port) = target.get_special_port(which) {
            let pn = caller.ipc.lock().insert_send_right(explicit_port)?;
            return Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None));
        }
        if which == TASK_BOOTSTRAP_PORT && target.pid != 1 {
            if let Some(root_bp) = self.get_host_special_port(TASK_BOOTSTRAP_PORT) {
                let pn = caller.ipc.lock().insert_send_right(root_bp)?;
                return Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None));
            }
        }
        if which == TASK_BOOTSTRAP_PORT && target.is_single_user_null_bootstrap() {
            return Ok(Self::encode_single_port_complex_reply(
                req_hdr,
                PortName::NULL,
                None,
            ));
        }
        let kobj = match which {
            TASK_BOOTSTRAP_PORT => KernelObject::Bootstrap(Arc::clone(&self.bootstrap)),
            TASK_KERNEL_PORT => KernelObject::Task {
                pid: target.pid,
                uid: target.uid,
            },
            TASK_HOST_PORT => KernelObject::Host,
            1..=32 => {
                return Ok(Self::encode_single_port_complex_reply(
                    req_hdr,
                    PortName::NULL,
                    None,
                ))
            }
            _ => return Err(KernReturn::InvalidArgument),
        };
        let port_name = caller.ipc.lock().insert_send_right(IpcPort::new_kobject(kobj))?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, port_name, None))
    }

    pub(crate) fn srv_404_bootstrap_register(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() {
            return self.srv_bootstrap_look_up_with_fallback(task, req_hdr, body);
        }
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let dc = r.read_u32()?;
        if dc != 1 {
            return Err(KernReturn::MigTypeError);
        }
        let svc_desc = MachPortDescriptorWire::decode(r.read_bytes(MachPortDescriptorWire::SIZE)?)?;
        r.skip_ndr()?;
        let name_len = r.read_u32()? as usize;
        if name_len == 0 || name_len > 256 {
            return Err(KernReturn::InvalidArgument);
        }
        let raw_name = r.read_bytes(name_len)?;
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let svc_name =
            core::str::from_utf8(&raw_name[..end]).map_err(|_| KernReturn::InvalidArgument)?;

        let shared_port = task.ipc.lock().lookup_receive_or_send(svc_desc.name)?;
        self.bootstrap.register_checked(svc_name, shared_port, task.uid)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }
}
