//! Core Mach MIG Subsystems (Host `200`/`400`, Clock `1000`, MachPort `3200`, Task `3400`, Thread `3600`, MachVM `4800`).

use super::*;

impl IokitMigServer {
    pub(super) fn encode_simple_word_array_reply(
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

    pub(super) fn srv_201_host_kernel_version(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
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

    pub(super) fn encode_single_u32_reply(req_hdr: &MachMsgHeaderWire, val: u32) -> Vec<u8> {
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

    pub(super) fn encode_single_u64_reply(req_hdr: &MachMsgHeaderWire, val: u64) -> Vec<u8> {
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

    pub(super) fn srv_1000_clock_get_time(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
        let (sec, usec) = rxnu_hal::time::wall_clock_unix_us();
        let packed = (sec as u64 & 0xFFFF_FFFF) | (((usec as u64) * 1000) << 32);
        Ok(Self::encode_single_u64_reply(req_hdr, packed))
    }

    pub(super) fn srv_1001_clock_get_attributes(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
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

    pub(super) fn srv_202_host_page_size(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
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
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let cnt = (r.read_u32()? as usize).min(94);
        let mut words = alloc::vec![0u32; cnt];
        let (vmas, res_pages, dfaults, cfaults, ffaults) = {
            let vm = task.vm.lock();
            (
                vm.vma_count() as u64,
                vm.resident_page_count() as u64,
                vm.demand_faults_resolved as u32,
                vm.cow_faults_resolved as u32,
                vm.file_faults_resolved as u32,
            )
        };
        let res_bytes = res_pages.max(1) * 4096;
        let virt_bytes = (vmas.max(1) * 65536).max(res_bytes);
        let susp = u32::from(task.is_suspended());

        match flavor {
            1 if cnt >= 8 => {
                // `TASK_ABSOLUTETIME_INFO` (8 words)
                words[0] = 5_000_000;
                words[2] = 2_000_000;
                words[4] = 5_000_000;
                words[6] = 2_000_000;
                words.truncate(8);
            }
            2 if cnt >= 8 => {
                // `TASK_EVENTS_INFO` (8 words: faults, pageins, cow_faults, msgs_sent, msgs_rcvd, mach, unix, csw)
                words[0] = dfaults.saturating_add(cfaults).max(1);
                words[1] = ffaults;
                words[2] = cfaults;
                words[5] = 16;
                words[6] = 32;
                words[7] = 8;
                words.truncate(8);
            }
            3 if cnt >= 4 => {
                // `TASK_THREAD_TIMES_INFO` (4 words)
                words[1] = 5_000;
                words[3] = 2_000;
                words.truncate(4);
            }
            4 | 5 if cnt >= 10 => {
                // `TASK_BASIC_INFO_64` (`#pragma pack(4)`: suspend_count, virtual_size(u64), resident_size(u64), user_time, sys_time, policy)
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
            15 if cnt >= 8 => {
                words[..8].copy_from_slice(&task.current_audit_token().vals);
                words.truncate(8);
            }
            17 if cnt >= 5 => {
                let (addr, sz) = task.dyld_all_image_info();
                words[0] = addr as u32;
                words[1] = (addr >> 32) as u32;
                words[2] = sz as u32;
                words[3] = (sz >> 32) as u32;
                words[4] = 1;
                words.truncate(5);
            }
            20 if cnt >= 12 => {
                // `MACH_TASK_BASIC_INFO` (12 words = 48 bytes)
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
            22 | 23 => {
                // `TASK_VM_INFO` (`22`) / `TASK_VM_INFO_PURGEABLE` (`23`, `93` words = `372` bytes `#pragma pack(4)`)
                let out_cnt = cnt.min(93);
                let ext_bytes = ((ffaults as u64).max(1) * 4096).min((res_bytes / 2).max(4096));
                let int_bytes = res_bytes.saturating_sub(ext_bytes).max(4096);
                let eff_res = res_bytes.max(int_bytes + ext_bytes);
                let eff_virt = virt_bytes.max(eff_res);
                let footprint = int_bytes;
                let mut w = [0u32; 93];
                w[0] = eff_virt as u32;
                w[1] = (eff_virt >> 32) as u32;
                w[2] = vmas.max(1) as u32;
                w[3] = 4096; // page_size (eliminates libtop divide-by-zero!)
                w[4] = eff_res as u32;
                w[5] = (eff_res >> 32) as u32;
                w[6] = eff_res as u32;
                w[7] = (eff_res >> 32) as u32;
                w[16] = int_bytes as u32;
                w[17] = (int_bytes >> 32) as u32;
                w[18] = ext_bytes as u32;
                w[19] = (ext_bytes >> 32) as u32;
                w[46] = footprint as u32;
                w[47] = (footprint >> 32) as u32;
                words.clear();
                words.extend_from_slice(&w[..out_cnt]);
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

    /// `MIG 3603` (`thread_info` / `thread_get_state`) & `MIG 3612` (`thread_info` on macOS 15.2):
    /// Populates `THREAD_BASIC_INFO (3)` (`10` words = `40` bytes) and `THREAD_EXTENDED_INFO (4 | 5)` /
    /// `THREAD_IDENTIFIER_INFO (4, cnt=6)` on both `3603` and `3612` while preserving `cnt >= 42`
    /// `x86_THREAD_STATE64` / `x86_FLOAT_STATE64` / `x86_AVX_STATE64` replies on `3603`.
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
                    // `THREAD_BASIC_INFO` (10 words = 40 bytes)
                    words[1] = 5_000;
                    words[3] = 2_000;
                    words[4] = 15;
                    words[5] = 1;
                    words[6] = 1; // TH_STATE_RUNNING
                    words.truncate(10);
                }
                4 if cnt >= 16 => {
                    // `THREAD_EXTENDED_INFO` requested via flavor `4`
                    let out_cnt = cnt.min(28);
                    words[0] = 5_000_000;
                    words[2] = 2_000_000;
                    words[4] = 15;
                    words[5] = 1;
                    words[6] = 1; // TH_STATE_RUNNING
                    words[9] = 31;
                    words[10] = 31;
                    words[11] = 63;
                    words.truncate(out_cnt);
                }
                4 if cnt >= 6 => {
                    // `THREAD_IDENTIFIER_INFO` (6 words)
                    words[0] = tid as u32;
                    words[1] = (tid >> 32) as u32;
                    words[2] = tid as u32;
                    words[3] = (tid >> 32) as u32;
                    words.truncate(6);
                }
                5 if cnt >= 28 => {
                    // `THREAD_EXTENDED_INFO` (28 words = 112 bytes)
                    words[0] = 5_000_000;
                    words[2] = 2_000_000;
                    words[4] = 15;
                    words[5] = 1;
                    words[6] = 1; // TH_STATE_RUNNING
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

    pub(super) fn srv_4800_mach_vm_allocate(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let flags = r.read_u32()? as i32;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy(
            addr_in,
            anywhere,
            overwrite,
            size.max(4096),
            0xFFF,
            rxnu_mach::vm::VmProt::RW,
        )?;
        Ok(Self::encode_single_u64_reply(req_hdr, out_va))
    }

    pub(super) fn srv_4801_mach_vm_deallocate(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64()?;
        let size = r.read_u64()? as usize;
        if size > 0 {
            let page_va = addr & !0xFFFu64;
            let span = size.saturating_add((addr & 0xFFF) as usize);
            let _ = task.vm.lock().unmap_range(page_va, span);
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(super) fn srv_4802_mach_vm_protect(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let addr = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let _set_max = r.read_u32()?;
        let new_prot = (r.read_u32()? as i32) & 0x07;
        if size > 0 {
            let prot = rxnu_mach::vm::VmProt::from_mach_prot(new_prot)?;
            let page_va = addr & !0xFFFu64;
            let span = size.saturating_add((addr & 0xFFF) as usize);
            task.vm.lock().mprotect_region(page_va, span, prot)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(super) fn srv_4811_mach_vm_map(
        &self,
        task: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut obj_port = PortName::NULL;
        let start = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            if let Ok(pd) = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            ) {
                obj_port = pd.name;
            }
            MachMsgHeaderWire::SIZE + 4 + MachPortDescriptorWire::SIZE
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let mask = r.read_u64()?;
        let flags = r.read_u32()? as i32;
        let offset = r.read_u64()?;
        let copy = r.read_u32()?;
        let cur_prot = (r.read_u32()? as i32) & 0x07;
        let prot = rxnu_mach::vm::VmProt::from_mach_prot(cur_prot)?;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let named_entry = if obj_port.raw() != 0 {
            caller
                .ipc
                .lock()
                .lookup_receive_or_send(obj_port)
                .ok()
                .and_then(|p| match *p.kobject() {
                    KernelObject::NamedMemoryEntry(ref e) => Some(Arc::clone(e)),
                    _ => None,
                })
        } else {
            None
        };
        let out_va = if let Some(entry) = named_entry {
            let map_len = if size == 0 {
                entry.byte_len.saturating_sub(offset as usize)
            } else {
                size
            }
            .max(4096);
            match (&entry.backing, copy != 0) {
                (
                    rxnu_mach::NamedEntryBacking::SharedPages {
                        phys_addrs,
                        keep_alive_frames,
                        sim_rw_pages,
                    },
                    false,
                ) => task.vm.lock().map_mmap_shared_shm(
                    if anywhere { 0 } else { addr_in },
                    overwrite,
                    map_len,
                    prot,
                    offset & !0xFFFu64,
                    Arc::clone(phys_addrs),
                    keep_alive_frames.clone(),
                    sim_rw_pages.clone(),
                )?,
                _ => {
                    let slice = entry.read_copy_slice(offset as usize, map_len);
                    let mut tvm = task.vm.lock();
                    let va = tvm.map_mach_vm_anonymous_lazy(
                        addr_in,
                        anywhere,
                        overwrite,
                        map_len,
                        mask,
                        rxnu_mach::vm::VmProt::RW,
                    )?;
                    if !slice.is_empty() {
                        let _ = tvm.write_user_bytes(va, &slice);
                    }
                    if prot != rxnu_mach::vm::VmProt::RW {
                        let _ = tvm.mprotect_region(va, map_len, prot);
                    }
                    va
                }
            }
        } else {
            task.vm.lock().map_mach_vm_anonymous_lazy(
                addr_in,
                anywhere,
                overwrite,
                size.max(4096),
                mask,
                prot,
            )?
        };
        Ok(Self::encode_single_u64_reply(req_hdr, out_va))
    }

    pub(super) fn srv_4813_mach_vm_remap(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut src_task = Arc::clone(target);
        let start = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            if let Ok(pd) = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            ) {
                if pd.name.raw() != 0 {
                    if let Ok(p) = caller.ipc.lock().lookup_receive_or_send(pd.name) {
                        if let KernelObject::Task { pid, .. } = *p.kobject() {
                            if pid == caller.pid {
                                src_task = Arc::clone(caller);
                            } else if let Some(t) = self.tasks_by_pid.lock().get(&pid).and_then(|w| w.upgrade()) {
                                src_task = t;
                            }
                        }
                    }
                }
            }
            MachMsgHeaderWire::SIZE + 16
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let target_addr_in = r.read_u64()?;
        let size = r.read_u64()? as usize;
        let mask = r.read_u64()?;
        let flags = r.read_u32()? as i32;
        let src_addr = r.read_u64()?;
        let _copy = r.read_u32()?;
        let req_cur_prot = if req_hdr.msgh_id == 4821 {
            Some((r.read_u32().unwrap_or(3) as i32) & 0x07)
        } else {
            None
        };
        let src_off = (src_addr & 0xFFF) as usize;
        let span = size.saturating_add(src_off).max(4096);
        let src_page = src_addr & !0xFFFu64;
        let (src_prot, copied) = {
            let mut svm = src_task.vm.lock();
            let p = svm
                .query_vm_region(src_page)
                .map(|(_, _, pr)| pr)
                .unwrap_or(rxnu_mach::vm::VmProt::RW);
            let bytes = svm.read_user_bytes(src_page, span).unwrap_or_default();
            (p, bytes)
        };
        let final_prot = if let Some(cp) = req_cur_prot {
            rxnu_mach::vm::VmProt::from_mach_prot(cp).unwrap_or(src_prot)
        } else {
            src_prot
        };
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_page = {
            let mut tvm = target.vm.lock();
            let va = tvm.map_mach_vm_anonymous_lazy(
                target_addr_in & !0xFFFu64,
                anywhere,
                overwrite,
                span,
                mask,
                rxnu_mach::vm::VmProt::RW,
            )?;
            if !copied.is_empty() {
                let _ = tvm.write_user_bytes(va, &copied);
            }
            if final_prot != rxnu_mach::vm::VmProt::RW {
                let _ = tvm.mprotect_region(va, span, final_prot);
            }
            va
        };
        let out_va = out_page + (src_off as u64);
        let mut out = Vec::with_capacity(52);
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
        out.extend_from_slice(&out_va.to_le_bytes());
        out.extend_from_slice(&(final_prot.to_mach_prot() as u32).to_le_bytes());
        out.extend_from_slice(&7u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_4817_mach_make_memory_entry(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut parent_port = PortName::NULL;
        let start = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            if let Ok(pd) = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            ) {
                parent_port = pd.name;
            }
            MachMsgHeaderWire::SIZE + 16
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let (req_size, offset_va, permission) = if req_hdr.msgh_id == 203 {
            let _internal = r.read_u32()?;
            let sz = r.read_u32()? as usize;
            let perm = r.read_u32()? as i32;
            (sz, 0u64, perm | 0x0002_0000)
        } else if req_hdr.msgh_id == 215 {
            let _internal = r.read_u32()?;
            let sz = r.read_u64()? as usize;
            let perm = r.read_u32()? as i32;
            (sz, 0u64, perm | 0x0002_0000)
        } else {
            let sz = r.read_u64()? as usize;
            let off = r.read_u64()?;
            let perm = r.read_u32()? as i32;
            (sz, off, perm)
        };

        let (entry, out_size) = if parent_port.raw() != 0 {
            if let Ok(p) = caller.ipc.lock().lookup_receive_or_send(parent_port) {
                if let KernelObject::NamedMemoryEntry(ref pe) = *p.kobject() {
                    let sub = pe.read_copy_slice(offset_va as usize, req_size);
                    let e = Arc::new(rxnu_mach::MachNamedMemoryEntry {
                        byte_len: sub.len(),
                        protection: permission & 0x07,
                        backing: rxnu_mach::NamedEntryBacking::CopyBytes(Arc::new(sub)),
                    });
                    let len = e.byte_len as u64;
                    (e, len)
                } else {
                    target
                        .vm
                        .lock()
                        .create_mach_named_memory_entry(req_size, offset_va, permission)?
                }
            } else {
                target
                    .vm
                    .lock()
                    .create_mach_named_memory_entry(req_size, offset_va, permission)?
            }
        } else {
            target
                .vm
                .lock()
                .create_mach_named_memory_entry(req_size, offset_va, permission)?
        };

        let port_name = caller
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::NamedMemoryEntry(entry)))?;
        if req_hdr.msgh_id == 203 || req_hdr.msgh_id == 215 {
            return Ok(Self::encode_single_port_complex_reply(req_hdr, port_name, None));
        }
        let mut out = Vec::with_capacity(56);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: port_name,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_4815_mach_vm_region_recurse(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let query_addr = r.read_u64()?;
        let _depth = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(19);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
        let pages = ((vma_sz / 4096).max(1)).min(u32::MAX as u64) as u32;
        let mut words = alloc::vec![0u32; req_cnt];
        if !words.is_empty() {
            words[0] = vma_prot.to_mach_prot() as u32;
        }
        if words.len() > 1 {
            words[1] = 7; // max_protection
        }
        if words.len() > 2 {
            words[2] = 1; // VM_INHERIT_COPY
        }
        if words.len() > 6 {
            words[6] = pages; // pages_resident
        }
        if words.len() > 13 {
            words[13] = 2; // share_mode = SM_PRIVATE (2) at byte +52, is_submap = 0 at byte +53
        }
        let mut out = Vec::with_capacity(60 + words.len() * 4);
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
        out.extend_from_slice(&vma_start.to_le_bytes());
        out.extend_from_slice(&vma_sz.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // nesting_depth = 0
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_4816_mach_vm_region(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let query_addr = r.read_u64()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(16);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
        let pages = ((vma_sz / 4096).max(1)).min(u32::MAX as u64) as u32;
        let out_cnt = match flavor {
            12 => req_cnt.min(5),
            10 | 11 | 13 => req_cnt.min(11),
            _ => req_cnt.min(10),
        };
        let mut words = alloc::vec![0u32; out_cnt];
        match flavor {
            12 => {
                // `VM_REGION_TOP_INFO` (`5` words): `obj_id`, `ref_count`, `private_pages_resident`,
                // `shared_pages_resident`, `share_mode` (`SM_PRIVATE = 2` in low byte at `+16`)
                if !words.is_empty() {
                    words[0] = ((vma_start >> 12) as u32).max(1);
                }
                if words.len() > 1 {
                    words[1] = 1;
                }
                if words.len() > 2 {
                    words[2] = pages;
                }
                if words.len() > 3 {
                    words[3] = 0;
                }
                if words.len() > 4 {
                    words[4] = 2; // SM_PRIVATE = 2
                }
            }
            10 | 11 | 13 => {
                // `VM_REGION_EXTENDED_INFO` (`9..=11` words): `share_mode` at byte `+28` (`words[7]`)
                if !words.is_empty() {
                    words[0] = vma_prot.to_mach_prot() as u32;
                }
                if words.len() > 1 {
                    words[1] = 0;
                }
                if words.len() > 2 {
                    words[2] = pages;
                }
                if words.len() > 7 {
                    words[7] = 2; // SM_PRIVATE = 2
                }
                if words.len() > 8 {
                    words[8] = 1;
                }
            }
            _ => {
                // `VM_REGION_BASIC_INFO_64` (`9` words)
                if !words.is_empty() {
                    words[0] = vma_prot.to_mach_prot() as u32;
                }
                if words.len() > 1 {
                    words[1] = 7; // max_protection
                }
                if words.len() > 2 {
                    words[2] = 1; // VM_INHERIT_COPY
                }
            }
        }
        let mut out = Vec::with_capacity(68 + words.len() * 4);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes()); // 1 port descriptor (`object_name = NULL`)
        MachPortDescriptorWire {
            name: PortName::NULL,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&vma_start.to_le_bytes());
        out.extend_from_slice(&vma_sz.to_le_bytes());
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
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
            // Non-complex `MIG 404` -> `bootstrap_look_up` (including `"com.apple.bsd.dirhelper"` fallback)!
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
        let svc_name = core::str::from_utf8(&raw_name[..end]).map_err(|_| KernReturn::InvalidArgument)?;

        let shared_port = task.ipc.lock().lookup_receive_or_send(svc_desc.name)?;
        self.bootstrap.register_checked(svc_name, shared_port, task.uid)?;
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

}
