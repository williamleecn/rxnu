#![forbid(unsafe_code)]

//! Darwin `mach_port` (`3213`, `3223`, `3224`, `3230`/`3239`) Detailed Port-Space,
//! Dead-Name Request Info, Notification Registration, and KObject Introspection Handlers.

use super::super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_mach::kmsg::copyin_port_right;

impl IokitMigServer {
    pub(super) fn srv_3223_mach_port_space_info(
        caller: &MachTaskContext,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        const IPC_INFO_NAME_BYTES: usize = 28; // 7 * sizeof(natural_t)
        let entries: Vec<(u32, u32, u32)> = {
            let ipc = target.ipc.lock();
            let (names, types) = ipc.port_names_and_types();
            let mut list = Vec::with_capacity(names.len());
            for (&raw_name, &ptype) in names.iter().zip(types.iter()) {
                let obj_id = ipc
                    .lookup_any_port(PortName(raw_name))
                    .map(|p| ((p.kuid() as u32).wrapping_mul(0x9E37_79B1)) | 1)
                    .unwrap_or(1);
                list.push((raw_name, ptype, obj_id));
            }
            list
        };

        let max_idx = entries
            .iter()
            .map(|&(n, _, _)| (n >> 8) as usize)
            .max()
            .unwrap_or(0);
        let use_indexed = max_idx <= 4096;
        let table_cnt = if use_indexed {
            (max_idx + 1).max(1)
        } else {
            entries.len() + 1
        };

        let mut table_bytes = alloc::vec![0u8; table_cnt * IPC_INFO_NAME_BYTES];
        // Slot 0 sentinel matching XNU `mach_port_space_info` (`iin_name = 0xff, iin_type = 0`).
        table_bytes[0..4].copy_from_slice(&0x0000_00FFu32.to_le_bytes());

        for (seq_i, &(raw_name, ptype, obj_id)) in entries.iter().enumerate() {
            let slot = if use_indexed {
                ((raw_name >> 8) as usize).min(table_cnt - 1)
            } else {
                seq_i + 1
            };
            let base = slot * IPC_INFO_NAME_BYTES;
            let words = [raw_name, 0u32, ptype, 1u32, obj_id, 0u32, 0u32];
            for (wi, &w) in words.iter().enumerate() {
                table_bytes[base + wi * 4..base + (wi + 1) * 4].copy_from_slice(&w.to_le_bytes());
            }
        }

        let table_byte_len = table_bytes.len() as u32;
        let table_va = caller.vm.lock().map_ool_copy_rw(Arc::new(table_bytes))?;
        let table_cnt_u32 = table_cnt as u32;
        let table_next_u32 = table_cnt_u32.next_power_of_two().max(64);
        let space_info_words = [0x0000_00FFu32, table_cnt_u32, table_next_u32, 0, 0, 0];

        let mut out = Vec::with_capacity(100);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&2u32.to_le_bytes());
        MachOolDescriptor64Wire {
            address: table_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: table_byte_len,
        }
        .encode(&mut out);
        MachOolDescriptor64Wire {
            address: 0,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: 0,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        for w in space_info_words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&table_cnt_u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_3224_mach_port_dnrequest_info(
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.skip_ndr().is_err() {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::MigBadArguments));
        }
        let Ok(raw_name) = r.read_u32() else {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::MigBadArguments));
        };
        let used = match target.ipc.lock().lookup_any_port(PortName(raw_name)) {
            Ok(port) => port.dead_name_watcher_count() as u32,
            Err(kr) => return Ok(encode_mig_error_reply(req_hdr, kr)),
        };
        let total = if used == 0 {
            0
        } else {
            used.next_power_of_two().max(16)
        };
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
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&used.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn srv_3213_mach_port_request_notification(
        caller: &MachTaskContext,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        packet: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let body_slice = &packet[MachMsgHeaderWire::SIZE..];
        if body_slice.len() < 36 {
            return Ok(Self::encode_single_port_complex_reply_with_disp(
                req_hdr,
                PortName::NULL,
                MACH_MSG_TYPE_MOVE_SEND_ONCE,
                None,
            ));
        }
        let pd = MachPortDescriptorWire::decode(&body_slice[4..16])?;
        let target_raw =
            u32::from_le_bytes([body_slice[24], body_slice[25], body_slice[26], body_slice[27]]);
        let msgid =
            i32::from_le_bytes([body_slice[28], body_slice[29], body_slice[30], body_slice[31]]);
        let sync =
            u32::from_le_bytes([body_slice[32], body_slice[33], body_slice[34], body_slice[35]]);
        let notify_port_opt = if pd.name.raw() == 0 || pd.name == PortName::DEAD {
            None
        } else {
            let disp = if pd.disposition == 0 {
                MACH_MSG_TYPE_MAKE_SEND_ONCE
            } else {
                pd.disposition
            };
            copyin_port_right(&mut caller.ipc.lock(), pd.name, disp)
                .ok()
                .flatten()
                .map(|ir| ir.consume().0)
        };
        let (tp, t_pid) = {
            let mut ipc = target.ipc.lock();
            let p = ipc.lookup_any_port(PortName(target_raw))?;
            if matches!(msgid, 66 | 72) {
                ipc.set_dead_name_uref_granted(PortName(target_raw), notify_port_opt.is_some());
            }
            (p, ipc.task_pid())
        };
        let prev_port = tp.request_notification_for_task(
            t_pid,
            msgid,
            sync,
            PortName(target_raw),
            notify_port_opt,
        )?;
        let mut prev_name = PortName::NULL;
        if let Some(pp) = prev_port {
            if pp.is_active() {
                prev_name = caller.ipc.lock().adopt_inflight_send_once(pp);
            }
        }
        Ok(Self::encode_single_port_complex_reply_with_disp(
            req_hdr,
            prev_name,
            MACH_MSG_TYPE_MOVE_SEND_ONCE,
            None,
        ))
    }

    pub(super) fn srv_3230_kobject_from_user(
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Vec<u8> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        let mut ktype = 0u32;
        let mut kaddr = 0u64;
        if r.skip_ndr().is_ok() {
            if let Ok(raw) = r.read_u32() {
                if let Ok(p) = target.ipc.lock().lookup_receive_or_send(PortName(raw)) {
                    match p.kobject() {
                        KernelObject::None => {}
                        KernelObject::Task { pid, .. } => {
                            ktype = 0x2d;
                            kaddr = 0x5258_4E55_0001_0000 | (*pid as u64);
                        }
                        KernelObject::Thread { tid, .. } => {
                            ktype = 1;
                            kaddr = 0x5258_4E55_0002_0000 | *tid;
                        }
                        KernelObject::Host => {
                            ktype = 3;
                            kaddr = 0x5258_4E55_0003_0001;
                        }
                        KernelObject::Semaphore(_) => {
                            ktype = 19;
                            kaddr = 0x5258_4E55_0000_0000 | p.kuid();
                        }
                        _ => {
                            ktype = 30;
                            kaddr = 0x5258_4E55_0000_0000 | p.kuid();
                        }
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(if req_hdr.msgh_id == 3239 { 60 } else { 48 });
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
        out.extend_from_slice(&ktype.to_le_bytes());
        out.extend_from_slice(&kaddr.to_le_bytes());
        if req_hdr.msgh_id == 3239 {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&[0u8; 4]);
        }
        finalize_mach_msg_size(&mut out);
        out
    }
}
