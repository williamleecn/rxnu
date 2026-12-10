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

    pub(super) fn srv_200_host_info(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(68);
        let mut words = alloc::vec![0u32; req_cnt];
        if req_hdr.msgh_id == MIG_HOST_INFO {
            match flavor {
                1 => {
                    // HOST_BASIC_INFO (up to 12 words)
                    let vals: [u32; 12] = [
                        2,                 // max_cpus
                        2,                 // avail_cpus
                        0x4000_0000,       // memory_size (1 GiB)
                        0x0100_0007,       // CPU_TYPE_X86_64
                        3,                 // CPU_SUBTYPE_X86_64_ALL
                        3,                 // thread_cpu_subtype
                        2,                 // physical_cpu
                        2,                 // physical_cpu_max
                        2,                 // logical_cpu
                        2,                 // logical_cpu_max
                        0x4000_0000,       // max_mem low 32
                        0,                 // max_mem high 32
                    ];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                }
                5 => {
                    // HOST_PRIORITY_INFO (8 words)
                    let vals: [u32; 8] = [80, 63, 63, 31, 0, 0, 0, 63];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                }
                _ => {
                    if !words.is_empty() {
                        words[0] = 180_000; // free_count for VM info
                    }
                }
            }
        } else if !words.is_empty() {
            words[0] = 180_000; // free_count
            if words.len() > 1 {
                words[1] = 16_000; // active_count
            }
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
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
        let mut padded = [0u8; 512];
        padded[..ver.len()].copy_from_slice(ver);
        out.extend_from_slice(&padded);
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

    pub(super) fn srv_202_host_page_size(&self, req_hdr: &MachMsgHeaderWire) -> Result<Vec<u8>, KernReturn> {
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
        out.extend_from_slice(&4096u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_3206_mach_port_type(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let pname = PortName(r.read_u32()?);
        let ptype = task.ipc.lock().port_type_mask(pname).unwrap_or(0);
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
        out.extend_from_slice(&ptype.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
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
        if flavor == 15 && cnt >= 8 {
            // TASK_AUDIT_TOKEN (`audit_token_t`: [auid, euid, egid, ruid, rgid, pid, asid, pidversion])
            words[0] = task.uid;
            words[1] = task.uid;
            words[2] = 0;
            words[3] = task.uid;
            words[4] = 0;
            words[5] = task.pid;
            words[6] = 100_000;
            words[7] = 1;
        } else if flavor == 17 && cnt >= 5 {
            // TASK_DYLD_INFO
            let (addr, sz) = task.dyld_all_image_info();
            words[0] = addr as u32;
            words[1] = (addr >> 32) as u32;
            words[2] = sz as u32;
            words[3] = (sz >> 32) as u32;
            words[4] = 1; // TASK_DYLD_ALL_IMAGE_INFO_64
        } else if flavor == 22 && cnt >= 6 {
            // TASK_VM_INFO: virtual_size(u64), region_count(i32), page_size(i32), resident_size(u64)
            let (vmas, res) = {
                let vm = task.vm.lock();
                (vm.vma_count() as u32, vm.resident_page_count() as u64)
            };
            let res_bytes = res * 4096;
            words[2] = vmas;
            words[3] = 4096;
            words[4] = res_bytes as u32;
            words[5] = (res_bytes >> 32) as u32;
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

    pub(super) fn srv_3612_thread_info_or_state(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _flavor = r.read_u32().unwrap_or(0);
        let cnt = (r.read_u32().unwrap_or(32) as usize).min(144);
        let words = alloc::vec![0u32; cnt];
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
        let mut out = Vec::with_capacity(48);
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
        finalize_mach_msg_size(&mut out);
        Ok(out)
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
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let start = if req_hdr.is_complex() {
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
        let _offset = r.read_u64()?;
        let _copy = r.read_u32()?;
        let cur_prot = (r.read_u32()? as i32) & 0x07;
        let prot = rxnu_mach::vm::VmProt::from_mach_prot(cur_prot)?;
        let anywhere = (flags & 0x0001) != 0;
        let overwrite = (flags & 0x4000) != 0;
        let out_va = task.vm.lock().map_mach_vm_anonymous_lazy(
            addr_in,
            anywhere,
            overwrite,
            size.max(4096),
            mask,
            prot,
        )?;
        let mut out = Vec::with_capacity(48);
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
        let _flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(10);
        let Some((vma_start, vma_sz, vma_prot)) = task.vm.lock().query_vm_region(query_addr) else {
            return Err(KernReturn::InvalidAddress);
        };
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
            return Err(KernReturn::MigTypeError);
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

    pub(super) fn srv_405_bootstrap_look_up(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let name_len = r.read_u32()? as usize;
        if name_len == 0 || name_len > 256 {
            return Err(KernReturn::InvalidArgument);
        }
        let raw_name = r.read_bytes(name_len)?;
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let svc_name = core::str::from_utf8(&raw_name[..end]).map_err(|_| KernReturn::InvalidArgument)?;

        let shared_port = self.bootstrap.look_up(svc_name)?;
        let caller_port_name = task.ipc.lock().insert_send_right(shared_port)?;
        Ok(Self::encode_single_port_complex_reply(req_hdr, caller_port_name, None))
    }
}
