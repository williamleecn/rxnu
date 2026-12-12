//! Stage M57 (`v10.2.0`) — Dedicated MIG Exception Port Management Handlers
//! (`host_set/get/swap_exception_ports` `414..416`, `task_set/get/swap_exception_ports` `3413..3415`,
//! and `thread_set/get/swap_exception_ports` `3613..3615`) with Strict `EXC_MASK_VALID` & Behavior Validation.

use super::*;
use core::sync::atomic::{AtomicU64, Ordering};

const EXC_MASK_VALID_KERNEL: u32 = 0x0000_3FFE;
const MACH_EXC_MODIFIER_MASK: u32 = 0xE000_0000;

static GLOBAL_MACH_EXC_PORT_OPS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub fn mach_exc_ports_ops_count() -> u64 {
    GLOBAL_MACH_EXC_PORT_OPS.load(Ordering::Acquire)
}

#[inline]
fn validate_exc_mask_and_behavior(mask: u32, has_port: bool, behavior: i32) -> Result<(), KernReturn> {
    if (mask & !EXC_MASK_VALID_KERNEL) != 0 {
        return Err(KernReturn::InvalidArgument);
    }
    if has_port {
        let base_beh = ((behavior as u32) & !MACH_EXC_MODIFIER_MASK) as i32;
        if !(1..=5).contains(&base_beh) {
            return Err(KernReturn::InvalidArgument);
        }
    }
    Ok(())
}

impl IokitMigServer {
    pub(super) fn srv_host_exception_ports(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        GLOBAL_MACH_EXC_PORT_OPS.fetch_add(1, Ordering::Relaxed);
        match req_hdr.msgh_id {
            414 => {
                if caller.uid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                if !req_hdr.is_complex() || body.len() < MachMsgHeaderWire::SIZE + 16 + 20 {
                    return Err(KernReturn::InvalidArgument);
                }
                let pd = MachPortDescriptorWire::decode(
                    &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                )?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                r.skip_ndr()?;
                let mask = r.read_u32()?;
                let beh = r.read_u32()? as i32;
                let flv = r.read_u32()? as i32;
                let has_port = pd.name.raw() != 0;
                validate_exc_mask_and_behavior(mask, has_port, beh)?;
                let p_opt = if !has_port {
                    None
                } else {
                    Some(
                        caller
                            .ipc
                            .lock()
                            .lookup_receive_or_send(pd.name)
                            .map_err(|_| KernReturn::InvalidRight)?,
                    )
                };
                let mut g = self.host_exception_ports.lock();
                g.retain(|(m, _, _, _)| (*m & mask) == 0);
                if let Some(p) = p_opt {
                    g.push((mask, p, beh, flv));
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            415 | 416 => {
                if req_hdr.msgh_id == 416 && caller.uid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                let mut r = WireReader::new(
                    body,
                    if req_hdr.is_complex() {
                        MachMsgHeaderWire::SIZE + 16
                    } else {
                        MachMsgHeaderWire::SIZE
                    },
                );
                let mask = if r.skip_ndr().is_ok() {
                    r.read_u32().unwrap_or(EXC_MASK_VALID_KERNEL)
                } else {
                    EXC_MASK_VALID_KERNEL
                };
                if (mask & !EXC_MASK_VALID_KERNEL) != 0 && mask != 0xFFFF_FFFF {
                    return Err(KernReturn::InvalidArgument);
                }
                let old: Vec<(u32, Arc<IpcPort>, i32, i32)> = self
                    .host_exception_ports
                    .lock()
                    .iter()
                    .filter(|(m, p, _, _)| (*m & mask) != 0 && p.is_active())
                    .cloned()
                    .collect();
                if req_hdr.msgh_id == 416 && req_hdr.is_complex() && body.len() >= 40 {
                    let pd = MachPortDescriptorWire::decode(&body[28..40])?;
                    let beh = r.read_u32().unwrap_or(1) as i32;
                    let flv = r.read_u32().unwrap_or(0) as i32;
                    let has_port = pd.name.raw() != 0;
                    validate_exc_mask_and_behavior(mask & EXC_MASK_VALID_KERNEL, has_port, beh)?;
                    let p_opt = if !has_port {
                        None
                    } else {
                        caller.ipc.lock().lookup_receive_or_send(pd.name).ok()
                    };
                    let mut g = self.host_exception_ports.lock();
                    g.retain(|(m, _, _, _)| (*m & mask) == 0);
                    if let Some(p) = p_opt {
                        g.push((mask & EXC_MASK_VALID_KERNEL, p, beh, flv));
                    }
                }
                Ok(Self::encode_exception_ports_reply(caller, req_hdr, &old))
            }
            _ => Err(KernReturn::MigBadId),
        }
    }

    pub(super) fn srv_task_or_thread_exception_ports(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        GLOBAL_MACH_EXC_PORT_OPS.fetch_add(1, Ordering::Relaxed);
        match req_hdr.msgh_id {
            3413 | 3613 => {
                if !req_hdr.is_complex() || body.len() < MachMsgHeaderWire::SIZE + 16 + 20 {
                    return Err(KernReturn::InvalidArgument);
                }
                let pd = MachPortDescriptorWire::decode(
                    &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
                )?;
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                r.skip_ndr()?;
                let mask = r.read_u32()?;
                let behavior = r.read_u32()? as i32;
                let flavor = r.read_u32()? as i32;
                let has_port = pd.name.raw() != 0;
                validate_exc_mask_and_behavior(mask, has_port, behavior)?;
                let p_opt = if !has_port {
                    None
                } else {
                    Some(
                        caller
                            .ipc
                            .lock()
                            .lookup_receive_or_send(pd.name)
                            .map_err(|_| KernReturn::InvalidRight)?,
                    )
                };
                if req_hdr.msgh_id == 3413 {
                    target.set_exception_port(mask, p_opt, behavior, flavor);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3414 | 3415 | 3614 | 3615 => {
                let mut r = WireReader::new(
                    body,
                    if req_hdr.is_complex() {
                        MachMsgHeaderWire::SIZE + 16
                    } else {
                        MachMsgHeaderWire::SIZE
                    },
                );
                let mask = if r.skip_ndr().is_ok() {
                    r.read_u32().unwrap_or(EXC_MASK_VALID_KERNEL)
                } else {
                    EXC_MASK_VALID_KERNEL
                };
                if (mask & !EXC_MASK_VALID_KERNEL) != 0 && mask != 0xFFFF_FFFF {
                    return Err(KernReturn::InvalidArgument);
                }
                let old = if req_hdr.msgh_id == 3414 || req_hdr.msgh_id == 3415 {
                    target.get_exception_ports(mask)
                } else {
                    Vec::new()
                };
                if (req_hdr.msgh_id == 3415 || req_hdr.msgh_id == 3615)
                    && req_hdr.is_complex()
                    && body.len() >= MachMsgHeaderWire::SIZE + 16 + 20
                {
                    let pd = MachPortDescriptorWire::decode(&body[28..40])?;
                    let beh = r.read_u32().unwrap_or(1) as i32;
                    let flv = r.read_u32().unwrap_or(0) as i32;
                    let has_port = pd.name.raw() != 0;
                    let eff_mask = mask & EXC_MASK_VALID_KERNEL;
                    validate_exc_mask_and_behavior(eff_mask, has_port, beh)?;
                    let p_opt = if !has_port {
                        None
                    } else {
                        Some(
                            caller
                                .ipc
                                .lock()
                                .lookup_receive_or_send(pd.name)
                                .map_err(|_| KernReturn::InvalidRight)?,
                        )
                    };
                    if req_hdr.msgh_id == 3415 {
                        target.set_exception_port(eff_mask, p_opt, beh, flv);
                    }
                }
                Ok(Self::encode_exception_ports_reply(caller, req_hdr, &old))
            }
            _ => Err(KernReturn::MigBadId),
        }
    }
}
