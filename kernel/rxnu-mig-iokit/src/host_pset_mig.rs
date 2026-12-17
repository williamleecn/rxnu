#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`), Stage M47 (`v8.2.0`) & Phase LV (`M273-A`, `v54.0.0`) —
//! Live Hardware Mach Host & Processor-Set Statistics MIG Routines
//! (`MIG 200` `host_info`, `MIG 204` `host_processor_info` RW OOL, `MIG 213` `processor_set_default`,
//! `MIG 216` `host_statistics`, `MIG 219` `host_statistics64`, `MIG 407` `host_processors`,
//! `MIG 419` `host_processor_sets`, `MIG 420` `host_processor_set_priv`, `MIG 4000` `processor_set_statistics`,
//! `MIG 4004/4005` `processor_set_tasks`, `MIG 4006` `processor_set_threads`, `MIG 4009` `processor_set_info`,
//! `MIG 4008/4010` `processor_set_tasks_with_flavor`) powering unmodified Apple `/usr/bin/hostinfo`,
//! `/usr/bin/vm_stat`, `/usr/bin/memory_pressure`, `/usr/bin/top`, and `libsystem_info.dylib`.

use super::*;

fn snapshot_live_vm_counts() -> (u32, u32, u32, u32, u32, u32, u32, u32, u64, u64, u64, u64, u64, u64) {
    let total_pages = (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288);
    let alloc_raw = rxnu_hal::mm::allocated_frame_count() as u64;
    let alloc_pages = alloc_raw
        .max(16_384)
        .min(total_pages.saturating_sub(4_096)) as u32;
    let (demand_faults, cow_faults, file_pageins) = rxnu_mach::vm::global_vm_fault_stats();
    let (cached_file_pages, cache_hits, cache_misses) = rxnu_mach::vm::global_page_cache_stats();

    let wire_pages = 12_288u32.min(alloc_pages / 2);
    let external_pages = (cached_file_pages as u32).max(1_024);
    let active_pages = alloc_pages
        .saturating_sub(wire_pages)
        .max(external_pages.saturating_add(512));
    let internal_pages = active_pages.saturating_sub(external_pages);
    let inactive_pages = 2_048u32;
    let purgeable_pages = 512u32;
    let speculative_pages = 256u32;
    let used_sum = active_pages
        .saturating_add(inactive_pages)
        .saturating_add(wire_pages);
    let free_pages = (total_pages as u32)
        .saturating_sub(used_sum)
        .max(speculative_pages + 1_024);

    let zero_fills = demand_faults.saturating_sub(file_pageins).max(64);
    let pageins = file_pageins.max(16);
    let cow = cow_faults.max(8);
    let faults = (demand_faults + cow_faults).max(zero_fills + pageins + cow);
    let lookups = (cache_hits + cache_misses).max(32);
    let hits = cache_hits.max(lookups.saturating_sub(cache_misses.max(1)));

    (
        free_pages,
        active_pages,
        inactive_pages,
        wire_pages,
        purgeable_pages,
        speculative_pages,
        external_pages,
        internal_pages,
        zero_fills,
        pageins,
        faults,
        cow,
        lookups,
        hits,
    )
}

fn snapshot_per_cpu_load_ticks(slot: usize) -> [u32; 4] {
    let disp = rxnu_hal::smp_tlb::cpu_ring3_dispatch_count(slot);
    let sysc = rxnu_hal::smp_tlb::cpu_preempt_syscall_count(slot);
    let pticks = rxnu_hal::smp_tlb::cpu_preempt_tick_count(slot);
    let user_t = ((pticks.saturating_add(disp)) as u32).saturating_add(60);
    let sys_t = ((sysc / 4).max(disp) as u32).saturating_add(25);
    [user_t, sys_t, 12_000, 0]
}

fn populate_host_statistics_32(
    flavor: u32,
    req_cnt: usize,
    ncpus: u32,
    words: &mut Vec<u32>,
) -> Result<(), KernReturn> {
    match flavor {
        1 => {
            let vals: [u32; 6] = [220, 180, 150, 3780, 3820, 3850];
            let n = req_cnt.min(vals.len());
            words[..n].copy_from_slice(&vals[..n]);
            words.truncate(n);
            Ok(())
        }
        2 => {
            let (
                free_p,
                active_p,
                inactive_p,
                wire_p,
                purge_p,
                spec_p,
                _ext_p,
                _int_p,
                zf,
                pi,
                flts,
                cow,
                lkp,
                hits,
            ) = snapshot_live_vm_counts();
            let vals: [u32; 15] = [
                free_p,
                active_p,
                inactive_p,
                wire_p,
                zf as u32,
                0,
                pi as u32,
                0,
                flts as u32,
                cow as u32,
                lkp as u32,
                hits as u32,
                purge_p,
                0,
                spec_p,
            ];
            let n = req_cnt.min(vals.len());
            words[..n].copy_from_slice(&vals[..n]);
            words.truncate(n);
            Ok(())
        }
        3 => {
            let mut tot = [0u32; 4];
            for s in 0..(ncpus as usize) {
                let c = snapshot_per_cpu_load_ticks(s);
                for i in 0..4 {
                    tot[i] = tot[i].saturating_add(c[i]);
                }
            }
            let n = req_cnt.min(4);
            words[..n].copy_from_slice(&tot[..n]);
            words.truncate(n);
            Ok(())
        }
        _ => Err(KernReturn::InvalidArgument),
    }
}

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
                    let vals: [u32; 12] = [
                        ncpus,
                        ncpus,
                        0x8000_0000,
                        0x0100_0007,
                        3,
                        1,
                        ncpus,
                        ncpus,
                        ncpus,
                        ncpus,
                        0x8000_0000,
                        0,
                    ];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                3 => {
                    let vals: [u32; 2] = [10, 10];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                5 => {
                    let vals: [u32; 8] = [80, 63, 63, 31, 0, 0, 0, 63];
                    let n = req_cnt.min(vals.len());
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                9 => {
                    let vals: [u32; 1] = [1];
                    let n = req_cnt.min(1);
                    words[..n].copy_from_slice(&vals[..n]);
                    words.truncate(n);
                }
                _ => return Err(KernReturn::InvalidArgument),
            },

            MIG_HOST_STATISTICS => {
                populate_host_statistics_32(flavor, req_cnt, ncpus, &mut words)?;
            }

            MIG_HOST_STATISTICS64 => match flavor {
                // Forward `HOST_LOAD_INFO (1)`, `HOST_VM_INFO (2)`, `HOST_CPU_LOAD_INFO (3)` to 32-bit `host_statistics`!
                1..=3 => {
                    populate_host_statistics_32(flavor, req_cnt, ncpus, &mut words)?;
                }
                4 => {
                    // `HOST_VM_INFO64` (`struct vm_statistics64`: 40 `u32` words on Darwin 24,
                    // widened to 62 `u32` words = 248 bytes for Darwin 25 `/usr/bin/memory_pressure`).
                    let (
                        free_p,
                        active_p,
                        inactive_p,
                        wire_p,
                        purge_p,
                        spec_p,
                        ext_p,
                        int_p,
                        zf,
                        pi,
                        flts,
                        cow,
                        lkp,
                        hits,
                    ) = snapshot_live_vm_counts();
                    let mut vm64 = [0u8; 248];
                    vm64[0..4].copy_from_slice(&free_p.to_le_bytes());
                    vm64[4..8].copy_from_slice(&active_p.to_le_bytes());
                    vm64[8..12].copy_from_slice(&inactive_p.to_le_bytes());
                    vm64[12..16].copy_from_slice(&wire_p.to_le_bytes());
                    vm64[16..24].copy_from_slice(&zf.to_le_bytes());
                    vm64[32..40].copy_from_slice(&pi.to_le_bytes());
                    vm64[48..56].copy_from_slice(&flts.to_le_bytes());
                    vm64[56..64].copy_from_slice(&cow.to_le_bytes());
                    vm64[64..72].copy_from_slice(&lkp.to_le_bytes());
                    vm64[72..80].copy_from_slice(&hits.to_le_bytes());
                    vm64[88..92].copy_from_slice(&purge_p.to_le_bytes());
                    vm64[92..96].copy_from_slice(&spec_p.to_le_bytes());
                    vm64[136..140].copy_from_slice(&ext_p.to_le_bytes());
                    vm64[140..144].copy_from_slice(&int_p.to_le_bytes());
                    let mut w62 = [0u32; 62];
                    for (i, ch) in vm64.chunks_exact(4).enumerate() {
                        w62[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
                    }
                    let n = req_cnt.min(62);
                    words[..n].copy_from_slice(&w62[..n]);
                    words.truncate(n);
                }
                5 => {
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
    /// Maps the returned `processor_info_array_t` OOL allocation via `map_ool_copy_rw` (`VmProt::RW`)
    /// so Darwin 25 `/usr/bin/hostinfo` and subsequent `vm_deallocate` / `mach_vm_deallocate` calls succeed.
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
                for slot in 0..ncpus {
                    words.push(0x0100_0007);
                    words.push(8);
                    words.push(1);
                    words.push(slot);
                    words.push(u32::from(slot == 0));
                }
            }
            2 => {
                for slot in 0..(ncpus as usize) {
                    words.extend_from_slice(&snapshot_per_cpu_load_ticks(slot));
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
        let ool_va = caller.vm.lock().map_ool_copy_rw(Arc::new(raw_bytes))?;
        debug_assert_eq!(ool_va & 0xFFF, 0);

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
        out.extend_from_slice(&ncpus.to_le_bytes());
        out.extend_from_slice(&word_cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 407`: `host_processors(host_priv, out processor_list)`
    pub(super) fn srv_407_host_processors(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as usize;
        let mut ports = Vec::with_capacity(ncpus);
        for _ in 0..ncpus {
            ports.push(Some(IpcPort::new_kobject(KernelObject::Host)));
        }
        Self::encode_ool_ports_reply(caller, req_hdr, &ports)
    }

    /// `MIG 419`: `host_processor_sets(host_priv, out processor_sets)`
    pub(super) fn srv_419_host_processor_sets(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let pset = IpcPort::new_kobject(KernelObject::Host);
        Self::encode_ool_ports_reply(caller, req_hdr, &[Some(pset)])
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
        let vals: [u32; 4] = [live_tasks, live_tasks * 2, 220, 3780];
        let n = req_cnt.min(vals.len());
        Ok(Self::encode_simple_word_array_reply(req_hdr, &vals[..n]))
    }

    /// `MIG 4004`/`4005` (`processor_set_tasks`) & `MIG 4008`/`4010` (`processor_set_tasks_with_flavor`):
    /// - Root returns all registered live tasks for all flavors (`0..=3`).
    /// - Non-root on `with_flavor` (`4008`/`4010`) permits `flavor = 1..=3`:
    ///   - `TASK_FLAVOR_READ (1)`: filters returned task ports to caller-UID tasks.
    ///   - `TASK_FLAVOR_INSPECT (2)` / `TASK_FLAVOR_NAME (3)`: returns all registered live tasks.
    ///   - `TASK_FLAVOR_CONTROL (0)` (or unflavored `4004`/`4005`): returns `KernReturn::NoAccess`.
    pub(super) fn srv_4005_processor_set_tasks(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let is_root = caller.uid == 0 || caller.effective_uid() == 0;
        let is_with_flavor = matches!(
            req_hdr.msgh_id,
            4008 | MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR
        );
        let mut filter_caller_uid_only = false;

        if is_with_flavor {
            let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
            let flavor = if r.remaining() >= 12 {
                r.skip_ndr()?;
                r.read_u32()?
            } else {
                0
            };
            if flavor > 3 {
                return Err(KernReturn::InvalidArgument);
            }
            if !is_root {
                match flavor {
                    1 => filter_caller_uid_only = true,
                    2 | 3 => {}
                    _ => return Err(KernReturn::NoAccess),
                }
            }
        } else if !is_root {
            return Err(KernReturn::NoAccess);
        }

        let caller_euid = caller.effective_uid();
        let entries: Vec<(u32, u32)> = {
            let mut g = self.tasks_by_pid.lock();
            g.retain(|_, w| w.strong_count() > 0);
            g.values()
                .filter_map(|w| {
                    w.upgrade().and_then(|t| {
                        let t_euid = t.effective_uid();
                        if filter_caller_uid_only
                            && t.uid != caller.uid
                            && t_euid != caller_euid
                            && t.pid != caller.pid
                        {
                            None
                        } else {
                            Some((t.pid, t.uid))
                        }
                    })
                })
                .collect()
        };
        let mut ports = Vec::with_capacity(entries.len().max(1));
        if entries.is_empty() {
            ports.push(Some(IpcPort::new_kobject(KernelObject::Task {
                pid: caller.pid,
                uid: caller.uid,
            })));
        } else {
            for (pid, uid) in entries {
                ports.push(Some(IpcPort::new_kobject(KernelObject::Task { pid, uid })));
            }
        }
        Self::encode_ool_ports_reply(caller, req_hdr, &ports)
    }

    /// `MIG 4006`: `processor_set_threads(pset, out thread_list)` (root-only)
    pub(super) fn srv_4006_processor_set_threads(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        if caller.uid != 0 && caller.effective_uid() != 0 {
            return Err(KernReturn::NoAccess);
        }
        let pids: Vec<u32> = {
            let mut g = self.tasks_by_pid.lock();
            g.retain(|_, w| w.strong_count() > 0);
            g.keys().copied().collect()
        };
        let mut ports = Vec::with_capacity(pids.len().max(1));
        if pids.is_empty() {
            ports.push(Some(IpcPort::new_kobject(KernelObject::Thread {
                tid: ((caller.pid as u64) << 16) | 1,
                pid: caller.pid,
            })));
        } else {
            for pid in pids {
                ports.push(Some(IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((pid as u64) << 16) | 1,
                    pid,
                })));
            }
        }
        Self::encode_ool_ports_reply(caller, req_hdr, &ports)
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
            5 => [ncpus, 1],
            3 => [1, 0],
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
