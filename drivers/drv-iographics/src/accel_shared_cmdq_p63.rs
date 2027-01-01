#![forbid(unsafe_code)]

//! `IGAccelCommandQueue` (`connect_type = 8`) UserClient endpoint for `IOAcceleratorFamily2`.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use rio_kit::{MethodArgs, MethodSpec, RegistryEntry, UserClient};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::wire::{mach_msgh_bits, MACH_MSG_TYPE_COPY_SEND};
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};

use super::super::{any_method, read_le_u32};
use crate::accelerator::{AccelCommandSubmission, AccelCore};
use crate::consts::*;

static CMDQ_METHODS: [MethodSpec; 3] = [
    any_method(K_IOACCEL_CMDQ_SET_NOTIFICATION_PORT),
    any_method(K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS),
    any_method(K_IOACCEL_CMDQ_SET_PRIORITY_AND_BACKGROUND),
];

/// Connect type `8`: `IGAccelCommandQueue`.
pub struct IoAccelCommandQueueClient {
    pub(crate) core: Arc<AccelCore>,
    pub(crate) queue_id: u32,
    pub(crate) priority: AtomicU32,
    pub(crate) background: AtomicBool,
    pub(crate) has_notify_port: AtomicBool,
    pub(crate) notify_port: IrqRwLock<Option<(Arc<IpcPort>, u64)>>,
    pub(crate) linked_shared: IrqRwLock<Option<String>>,
    pub(crate) last_fence: AtomicU64,
}

impl IoAccelCommandQueueClient {
    #[inline]
    pub fn has_notify_port(&self) -> bool {
        self.has_notify_port.load(Ordering::Acquire)
    }
}

impl UserClient for IoAccelCommandQueueClient {
    fn client_class_name(&self) -> &'static str {
        "IGAccelCommandQueue"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &CMDQ_METHODS
    }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.core.service_entry()
    }
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOACCEL_CMDQ_SET_NOTIFICATION_PORT => {
                if self.has_notify_port.load(Ordering::Acquire) {
                    if let Some(&refcon) = args.scalars_in.first() {
                        if let Some((_, ref mut rc)) = *self.notify_port.write() {
                            *rc = refcon;
                        }
                    }
                }
                Ok(())
            }
            K_IOACCEL_CMDQ_SUBMIT_COMMAND_BUFFERS => {
                let (shmem_id, cmd_offset, cmd_size) = if args.struct_in.len() >= 12 {
                    (
                        read_le_u32(args.struct_in, 0).unwrap_or(0),
                        read_le_u32(args.struct_in, 4).unwrap_or(0),
                        read_le_u32(args.struct_in, 8).unwrap_or(args.struct_in.len() as u32),
                    )
                } else {
                    (
                        args.scalars_in.first().copied().unwrap_or(0) as u32,
                        args.scalars_in.get(1).copied().unwrap_or(0) as u32,
                        args.scalars_in
                            .get(2)
                            .copied()
                            .unwrap_or(args.struct_in.len() as u64) as u32,
                    )
                };
                let fence_req = self.core.next_fence.fetch_add(1, Ordering::AcqRel);
                let sub = AccelCommandSubmission {
                    queue_id: self.queue_id,
                    shmem_id,
                    cmd_offset,
                    cmd_size,
                    fence_value: fence_req,
                    payload: args.struct_in.to_vec(),
                };
                let completed_fence = self.core.backend.submit_command_buffer(&sub)?;
                self.last_fence.store(completed_fence, Ordering::Release);
                args.scalars_out.push(completed_fence);

                if self.has_notify_port.load(Ordering::Acquire) {
                    if let Some((port, refcon)) = self.notify_port.read().clone() {
                        let mut payload = Vec::with_capacity(16);
                        payload.extend_from_slice(&refcon.to_le_bytes());
                        payload.extend_from_slice(&completed_fence.to_le_bytes());
                        let _ = port.enqueue_message(MachMessage {
                            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
                            msgh_id: K_IOACCEL_FENCE_NOTIFY_ID,
                            remote_port: PortName::NULL,
                            local_port: PortName::NULL,
                            payload,
                        });
                    }
                }
                Ok(())
            }
            K_IOACCEL_CMDQ_SET_PRIORITY_AND_BACKGROUND => {
                let prio = args
                    .scalars_in
                    .first()
                    .copied()
                    .map(|v| v as u32)
                    .or_else(|| read_le_u32(args.struct_in, 0))
                    .unwrap_or(1);
                let bg = args
                    .scalars_in
                    .get(1)
                    .copied()
                    .map(|v| v != 0)
                    .or_else(|| read_le_u32(args.struct_in, 4).map(|v| v != 0))
                    .unwrap_or(false);
                self.priority.store(prio, Ordering::Release);
                self.background.store(bg, Ordering::Release);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn register_notification_port_arc(
        &self,
        _notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        *self.notify_port.write() = Some((port, refcon));
        self.has_notify_port.store(true, Ordering::Release);
        Ok(())
    }

    fn add_client(&self, other: &Arc<dyn UserClient>) -> Result<(), KernReturn> {
        let peer_cls = other.client_class_name().to_string();
        *self.linked_shared.write() = Some(peer_cls.clone());
        self.core
            .linked_pairs
            .write()
            .push((self.client_class_name().to_string(), peer_cls));
        Ok(())
    }

    fn client_close(&self) {
        self.has_notify_port.store(false, Ordering::Release);
        *self.notify_port.write() = None;
    }
}
