//! Live Hardware Mach Processor Info (`MIG 204`) & Processor-Set (`MIG 407`/`419`/`4000`..=`4010`)
//! MIG Handlers for `IokitMigServer`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_MOVE_SEND,
    MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSG_VIRTUAL_COPY, NDR_RECORD_X86_64,
};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};

use crate::consts::MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR;
use crate::encode_live_per_cpu_load_words;
use crate::wire_helpers::WireReader;
use crate::IokitMigServer;

impl IokitMigServer {
    /// `MIG 204`: `host_processor_info(host, flavor, out out_processor_count, out out_processor_info)`
    /// Maps the returned `processor_info_array_t` OOL allocation via `map_ool_copy_rw` (`VmProt::RW`)
    /// so Darwin 25 `/usr/bin/hostinfo`, `Activity Monitor.app`, and `mach_vm_deallocate` calls succeed.
    pub(crate) fn srv_204_host_processor_info(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let mut ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as u32;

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
                let (live_ncpus, per_cpu, _tot) = encode_live_per_cpu_load_words();
                ncpus = live_ncpus;
                words = per_cpu;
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
    pub(crate) fn srv_407_host_processors(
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
    pub(crate) fn srv_419_host_processor_sets(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let pset = IpcPort::new_kobject(KernelObject::Host);
        Self::encode_ool_ports_reply(caller, req_hdr, &[Some(pset)])
    }

    /// `MIG 4000`: `processor_set_statistics(pset, flavor, out info_out: CountInOut)`
    pub(crate) fn srv_4000_processor_set_statistics(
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
    pub(crate) fn srv_4005_processor_set_tasks(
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
    #[allow(dead_code)]
    pub(crate) fn srv_4006_processor_set_threads(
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
    pub(crate) fn srv_4009_processor_set_info(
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
