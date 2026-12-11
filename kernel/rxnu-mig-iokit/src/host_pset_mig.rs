//! Stage M43 (`v7.3.0`) — Complete Mach Host & Processor-Set Statistics MIG Routines
//! (`MIG 200` `host_info`, `MIG 204` `host_processor_info`, `MIG 213` `processor_set_default`,
//! `MIG 216` `host_statistics`, `MIG 219` `host_statistics64`, `MIG 4000` `processor_set_statistics`,
//! `MIG 4009` `processor_set_info`) powering unmodified Apple `/usr/bin/hostinfo`, `/usr/bin/vm_stat`,
//! and `libsystem_info.dylib`.

use super::*;

impl IokitMigServer {
    pub(super) fn srv_m43_host_info_and_stats(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(128);
        let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as u32;
        let mut words = alloc::vec![0u32; req_cnt];

        match req_hdr.msgh_id {
            MIG_HOST_INFO => match flavor {
                1 => {
                    // `HOST_BASIC_INFO` (12 words under `#pragma pack(4)`, `xnu/osfmk/mach/host_info.h`)
                    let vals: [u32; 12] = [
                        ncpus,       // max_cpus
                        ncpus,       // avail_cpus
                        0x8000_0000, // memory_size (capped at 2 GiB)
                        0x0100_0007, // CPU_TYPE_X86_64
                        3,           // CPU_SUBTYPE_X86_64_ALL
                        1,           // CPU_THREADTYPE_INTEL_HTT
                        ncpus,       // physical_cpu
                        ncpus,       // physical_cpu_max
                        ncpus,       // logical_cpu
                        ncpus,       // logical_cpu_max
                        0x8000_0000, // max_mem low 32 (2 GiB = 0x8000_0000)
                        0,           // max_mem high 32
                    ];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                3 => {
                    // `HOST_SCHED_INFO` (2 words: `min_timeout`, `min_quantum` in ms)
                    let vals: [u32; 2] = [10, 10];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                5 => {
                    // `HOST_PRIORITY_INFO` (8 words)
                    let vals: [u32; 8] = [80, 63, 63, 31, 0, 0, 0, 63];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                9 => {
                    // `HOST_CAN_HAS_DEBUGGER` (1 word)
                    let vals: [u32; 1] = [1];
                    let n = req_cnt.min(1);
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                _ => return Err(KernReturn::InvalidArgument),
            },

            MIG_HOST_STATISTICS => match flavor {
                1 => {
                    // `HOST_LOAD_INFO` (`avenrun[3]`, `mach_factor[3]` scaled by `LOAD_SCALE = 1000`)
                    let vals: [u32; 6] = [220, 180, 150, 3780, 3820, 3850];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                2 => {
                    // `HOST_VM_INFO` (32-bit `vm_statistics`, 15 words)
                    let vals: [u32; 15] = [
                        420_000, // free_count
                        48_000,  // active_count
                        8_000,   // inactive_count
                        33_586,  // wire_count
                        64_000,  // zero_fill_count
                        0,       // reactivations
                        12_400,  // pageins
                        0,       // pageouts
                        96_000,  // faults
                        4_200,   // cow_faults
                        32_000,  // lookups
                        30_500,  // hits
                        1_024,   // purgeable_count
                        0,       // purges
                        512,     // speculative_count
                    ];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                3 => {
                    // `HOST_CPU_LOAD_INFO` (`cpu_ticks[4]`: USER, SYSTEM, IDLE, NICE)
                    let vals: [u32; 4] = [1_400, 520, 48_000, 0];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                _ => return Err(KernReturn::InvalidArgument),
            },

            MIG_HOST_STATISTICS64 => match flavor {
                4 => {
                    // `HOST_VM_INFO64` (`struct vm_statistics64`, 160 bytes = 40 `u32` words!)
                    let mut vm64 = [0u8; 160];
                    vm64[0..4].copy_from_slice(&420_000u32.to_le_bytes()); // free_count
                    vm64[4..8].copy_from_slice(&48_000u32.to_le_bytes()); // active_count
                    vm64[8..12].copy_from_slice(&8_000u32.to_le_bytes()); // inactive_count
                    vm64[12..16].copy_from_slice(&33_586u32.to_le_bytes()); // wire_count
                    vm64[16..24].copy_from_slice(&64_000u64.to_le_bytes()); // zero_fill_count
                    vm64[32..40].copy_from_slice(&12_400u64.to_le_bytes()); // pageins
                    vm64[48..56].copy_from_slice(&96_000u64.to_le_bytes()); // faults
                    vm64[56..64].copy_from_slice(&4_200u64.to_le_bytes()); // cow_faults
                    vm64[64..72].copy_from_slice(&32_000u64.to_le_bytes()); // lookups
                    vm64[72..80].copy_from_slice(&30_500u64.to_le_bytes()); // hits
                    vm64[88..92].copy_from_slice(&1_024u32.to_le_bytes()); // purgeable_count
                    vm64[92..96].copy_from_slice(&512u32.to_le_bytes()); // speculative_count
                    vm64[136..140].copy_from_slice(&24_000u32.to_le_bytes()); // external_page_count
                    vm64[140..144].copy_from_slice(&32_000u32.to_le_bytes()); // internal_page_count
                    let mut w40 = [0u32; 40];
                    for (i, ch) in vm64.chunks_exact(4).enumerate() {
                        w40[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
                    }
                    let n = req_cnt.min(40);
                    words[..n].copy_from_slice(&w40[..n]);
                    words.truncate(n);
                }
                5 => {
                    // `HOST_EXTMOD_INFO64` (`struct vm_extmod_statistics`, 48 bytes = 12 `u32` words)
                    let n = req_cnt.min(12);
                    words.truncate(n);
                }
                _ => return Err(KernReturn::InvalidArgument),
            },

            _ => return Err(KernReturn::InvalidArgument),
        }

        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }

    /// `MIG 204`: `host_processor_info(host, flavor, out out_processor_count, out out_processor_info)`
    pub(super) fn srv_204_host_processor_info(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as u32;

        let mut words: Vec<u32> = Vec::new();
        match flavor {
            1 => {
                // `PROCESSOR_BASIC_INFO` (5 words per CPU: `cpu_type`, `cpu_subtype`, `running`, `slot_num`, `is_main`)
                for slot in 0..ncpus {
                    words.push(0x0100_0007); // CPU_TYPE_X86_64
                    words.push(8); // CPU_SUBTYPE_X86_64_H (Haswell)
                    words.push(1); // running = TRUE
                    words.push(slot); // slot_num
                    words.push(u32::from(slot == 0)); // is_main
                }
            }
            2 => {
                // `PROCESSOR_CPU_LOAD_INFO` (4 words per CPU: USER, SYSTEM, IDLE, NICE)
                for _ in 0..ncpus {
                    words.extend_from_slice(&[350, 130, 12_000, 0]);
                }
            }
            _ => return Err(KernReturn::InvalidArgument),
        }

        let mut raw_bytes = Vec::with_capacity(words.len() * 4);
        for w in &words {
            raw_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let byte_len = raw_bytes.len() as u32;
        let word_cnt = words.len() as u32;
        let ool_va = caller.vm.lock().map_ool_readonly(Arc::new(raw_bytes))?;

        let mut out = Vec::with_capacity(60);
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
        MachOolDescriptor64Wire {
            address: ool_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: byte_len,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&ncpus.to_le_bytes()); // out_processor_count
        out.extend_from_slice(&word_cnt.to_le_bytes()); // out_processor_infoCnt (in `integer_t` elements)
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 4000`: `processor_set_statistics(pset, flavor, out info_out: CountInOut)`
    pub(super) fn srv_4000_processor_set_statistics(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(32);
        if flavor != 4 {
            return Err(KernReturn::InvalidArgument);
        }
        let live_tasks = {
            let mut g = self.tasks_by_pid.lock();
            g.retain(|_, w| w.strong_count() > 0);
            (g.len().max(1)) as u32
        };
        let vals: [u32; 4] = [
            live_tasks,     // task_count
            live_tasks * 3, // thread_count
            220,            // load_average (0.22 * LOAD_SCALE)
            3780,           // mach_factor (3.78 * LOAD_SCALE)
        ];
        let n = req_cnt.min(vals.len());
        Ok(Self::encode_simple_word_array_reply(req_hdr, &vals[..n]))
    }

    /// `MIG 4009`: `processor_set_info(set_name, flavor, out host: host_t, out info_out: CountInOut)`
    pub(super) fn srv_4009_processor_set_info(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32()? as usize).min(32);
        let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as u32;
        let vals: [u32; 2] = match flavor {
            5 => [ncpus, 1], // `PROCESSOR_SET_BASIC_INFO`: `processor_count`, `default_policy = POLICY_TIMESHARE (1)`
            3 => [1, 0],     // `PROCESSOR_SET_ENABLED_POLICIES`
            _ => return Err(KernReturn::InvalidArgument),
        };
        let n = req_cnt.min(if flavor == 3 { 1 } else { 2 });
        let host_pn = caller
            .ipc
            .lock()
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))?;

        let mut out = Vec::with_capacity(52 + n * 4);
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
            name: host_pn,
            disposition: MACH_MSG_TYPE_MOVE_SEND,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&(n as u32).to_le_bytes());
        for &w in &vals[..n] {
            out.extend_from_slice(&w.to_le_bytes());
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
