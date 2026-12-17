#![forbid(unsafe_code)]

//! Core Mach MIG Subsystems (Host `200`/`400`, Clock `1000`, MachPort `3200`, Task `3400`, Thread `3600`).
//! (`MachVM 4800` and `MemoryEntry 4900` handlers live in `crate::vm_mig` and are re-exported below.)

use super::*;
#[allow(unused_imports)]
pub use crate::vm_mig::*;

impl IokitMigServer {
    pub(crate) fn encode_simple_word_array_reply(
        req_hdr: &MachMsgHeaderWire,
        words: &[u32],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(40 + words.len() * 4);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(super) fn srv_201_host_kernel_version(
        &self,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let mut out = Vec::with_capacity(560);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        let ver = b"Darwin Kernel Version 24.2.0: RXNU Pure-Rust x86_64 Framekernel\0";
        out.extend_from_slice(&0u32.to_le_bytes()); // mig string offset
        out.extend_from_slice(&(ver.len() as u32).to_le_bytes());
        out.extend_from_slice(ver);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(crate) fn encode_single_u32_reply(req_hdr: &MachMsgHeaderWire, val: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(40);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&val.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(crate) fn encode_single_u64_reply(req_hdr: &MachMsgHeaderWire, val: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(44);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&val.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(super) fn srv_1000_clock_get_time(
        &self,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
        let packed = (sec as u64 & 0xFFFF_FFFF) | (((usec as u64) * 1000) << 32);
        Ok(Self::encode_single_u64_reply(req_hdr, packed))
    }

    pub(super) fn srv_1001_clock_get_attributes(
        &self,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let mut out = Vec::with_capacity(44);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_202_host_page_size(
        &self,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        Ok(Self::encode_single_u32_reply(req_hdr, 4096))
    }

    /// `MIG 3201`: handles both `libsystem_kernel` `_kernelrpc_mach_port_type_mig(task, name, &ptype)`
    /// (when `arg0` is a `PortName` / `0` / `DEAD`) AND direct `mach_port_allocate(task, right, &name)`
    /// (when `arg0` is `MACH_PORT_RIGHT_RECEIVE = 1`, `MACH_PORT_RIGHT_PORT_SET = 3`, or `DEAD_NAME = 4`,
    /// all of which have `PortName(arg0).slot_index().is_none()` since valid `PortName`s are `>= 0x107`).
    pub(super) fn srv_3206_mach_port_type(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let arg0 = r.read_u32()?;
        if PortName(arg0).slot_index().is_none() && matches!(arg0, 1 | 3 | 4) {
            let p = if arg0 == rxnu_mach::MACH_PORT_RIGHT_PORT_SET {
                task.ipc.lock().allocate_port_set()
            } else {
                task.ipc.lock().allocate_receive_port()
            };
            return Ok(Self::encode_single_u32_reply(req_hdr, p.raw()));
        }
        let ptype = task.ipc.lock().port_type_mask(PortName(arg0)).unwrap_or(0);
        Ok(Self::encode_single_u32_reply(req_hdr, ptype))
    }

    pub(super) fn srv_3218_mach_port_get_attributes(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _name = r.read_u32()?;
        let _flavor = r.read_u32()?;
        let cnt = (r.read_u32()? as usize).min(17);
        let mut words = alloc::vec![0u32; cnt];
        if !words.is_empty() {
            words[0] = 5; // qlimit = MACH_PORT_QLIMIT_DEFAULT
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    pub(super) fn srv_3405_task_info(
        &self,
        task: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let cnt = (r.read_u32()? as usize).min(94);
        let mut words = alloc::vec![0u32; cnt];
        let (vmas, res_pages, fallback_pages, dfaults, cfaults, ffaults) = {
            let vm = task.vm.lock();
            (
                vm.vma_count() as u64,
                vm.resident_page_count() as u64,
                vm.mapped_footprint_fallback_pages(),
                vm.demand_faults_resolved as u32,
                vm.cow_faults_resolved as u32,
                vm.file_faults_resolved as u32,
            )
        };
        let eff_res_pages = if res_pages >= 4 {
            res_pages
        } else {
            res_pages.max(fallback_pages)
        };
        let res_bytes = eff_res_pages.max(1) * 4096;
        let virt_bytes = (vmas.max(1) * 65536).max(res_bytes);
        let susp = u32::from(task.is_suspended());

        match flavor {
            1 if cnt >= 8 => {
                words[0] = 5_000_000;
                words[2] = 2_000_000;
                words[4] = 5_000_000;
                words[6] = 2_000_000;
                words.truncate(8);
            }
            2 if cnt >= 8 => {
                words[0] = dfaults.saturating_add(cfaults).max(1);
                words[1] = ffaults;
                words[2] = cfaults;
                words[5] = 16;
                words[6] = 32;
                words[7] = 8;
                words.truncate(8);
            }
            3 if cnt >= 4 => {
                words[1] = 5_000;
                words[3] = 2_000;
                words.truncate(4);
            }
            4 | 5 if cnt >= 10 => {
                words[0] = susp;
                words[1] = virt_bytes as u32;
                words[2] = (virt_bytes >> 32) as u32;
                words[3] = res_bytes as u32;
                words[4] = (res_bytes >> 32) as u32;
                words[6] = 5_000;
                words[8] = 2_000;
                words[9] = 1;
                words.truncate(10);
            }
            7 => {
                // `TASK_KERNELMEMORY_INFO` (`8` `u32` words = `32` B):
                // `[total_palloc: u64, total_pfree: u64, total_salloc: u64, total_sfree: u64]`.
                let out_cnt = cnt.min(8);
                let palloc: u64 = 16_384 + vmas.min(64) * 256;
                let pfree: u64 = 4_096;
                let salloc: u64 = 8_192;
                let sfree: u64 = 0;
                let km = [
                    palloc as u32,
                    (palloc >> 32) as u32,
                    pfree as u32,
                    (pfree >> 32) as u32,
                    salloc as u32,
                    (salloc >> 32) as u32,
                    sfree as u32,
                    (sfree >> 32) as u32,
                ];
                words.clear();
                words.extend_from_slice(&km[..out_cnt]);
            }
            15 if cnt >= 8 => {
                words[..8].copy_from_slice(&task.current_audit_token().vals);
                words.truncate(8);
            }
            17 if cnt >= 5 => {
                let (addr, sz) = if caller.pid != task.pid && caller.suppress_remote_dyld_walk() {
                    (0, 0)
                } else {
                    task.dyld_all_image_info()
                };
                words[0] = addr as u32;
                words[1] = (addr >> 32) as u32;
                words[2] = sz as u32;
                words[3] = (sz >> 32) as u32;
                words[4] = 1;
                words.truncate(5);
            }
            20 if cnt >= 12 => {
                words[0] = virt_bytes as u32;
                words[1] = (virt_bytes >> 32) as u32;
                words[2] = res_bytes as u32;
                words[3] = (res_bytes >> 32) as u32;
                words[4] = res_bytes as u32;
                words[5] = (res_bytes >> 32) as u32;
                words[7] = 5_000;
                words[9] = 2_000;
                words[10] = 1;
                words[11] = susp;
                words.truncate(12);
            }
            18 | 21 => {
                // `TASK_POWER_INFO` (`18`) / `TASK_POWER_INFO_V2` (`21`, `12` `u32` words = `48` B).
                let out_cnt = cnt.min(12);
                let mut pw = [0u32; 12];
                pw[0] = 5_000_000; // total_user
                pw[2] = 2_000_000; // total_system
                pw[4] = 4; // task_interrupt_wakeups
                pw[6] = 1; // task_platform_idle_wakeups
                words.clear();
                words.extend_from_slice(&pw[..out_cnt]);
            }
            22 | 23 => {
                // `#pragma pack(4)` `struct task_vm_info` (`93` `u32` words = `372` B on macOS 26.7.3 `top`):
                // - `+48`  (`w[12..13]`): `internal`, `+56` (`w[14..15]`): `internal_peak`
                // - `+64`  (`w[16..17]`): `external`, `+72` (`w[18..19]`): `external_peak`
                // - `+104` (`w[26..27]`): `purgeable_volatile_resident` (`PURG` = `0`)
                // - `+120` (`w[30..31]`): `phys_footprint` (`MEM` in `top`!)
                // - `+144` (`w[36..37]`): `compressed` (`CMPRS` = `0`)
                let out_cnt = cnt.min(94);
                let ext_bytes = ((ffaults as u64).max(1) * 4096).min((res_bytes / 4).max(4096));
                let int_bytes = res_bytes.saturating_sub(ext_bytes).max(4096);
                let eff_res = res_bytes.max(int_bytes + ext_bytes);
                let eff_virt = virt_bytes.max(eff_res);
                let footprint = int_bytes;
                let mut w = [0u32; 94];
                w[0] = eff_virt as u32;
                w[1] = (eff_virt >> 32) as u32;
                w[2] = vmas.max(1) as u32;
                w[3] = 4096;
                w[4] = eff_res as u32;
                w[5] = (eff_res >> 32) as u32;
                w[6] = eff_res as u32;
                w[7] = (eff_res >> 32) as u32;
                w[12] = int_bytes as u32;
                w[13] = (int_bytes >> 32) as u32;
                w[14] = int_bytes as u32;
                w[15] = (int_bytes >> 32) as u32;
                w[16] = ext_bytes as u32;
                w[17] = (ext_bytes >> 32) as u32;
                w[18] = ext_bytes as u32;
                w[19] = (ext_bytes >> 32) as u32;
                w[30] = footprint as u32;
                w[31] = (footprint >> 32) as u32;
                w[46] = footprint as u32;
                w[47] = (footprint >> 32) as u32;
                w[70] = footprint as u32;
                w[71] = (footprint >> 32) as u32;
                words.clear();
                words.extend_from_slice(&w[..out_cnt]);
            }
            28 if cnt >= 1 => {
                // `TASK_FLAGS_INFO` (`0x1c`): `TF_LP64 (0x1) | TF_64B_DATA (0x2)` for 64-bit Darwin x86_64 tasks.
                words[0] = 0x3;
                words.truncate(1);
            }
            _ => {}
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    pub(super) fn srv_3439_register_dyld_image_infos(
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
    pub(super) fn srv_3612_thread_info_or_state(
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
                _ => {}
            }
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    pub(super) fn srv_3409_task_get_special_port_for(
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
            if let Some(root_bp) = self
                .host_special_ports
                .lock()
                .get(&TASK_BOOTSTRAP_PORT)
                .filter(|p| p.is_active())
                .cloned()
            {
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

    pub(super) fn srv_404_bootstrap_register(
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
