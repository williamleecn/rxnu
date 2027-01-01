#![forbid(unsafe_code)]

//! Authentic Darwin `IOHIDEventServiceUserClient` (`connect_type = 0x6573_7563` = `'esuc'`)
//! backing `/usr/libexec/hidd` (`IOHIDEventServicePlugin.plugin`) so `IOHIDEventSystemClient`
//! consumers (`System Settings`, `MouseExtension.appex`, `KeyboardSettings.appex`) discover
//! and configure RXNU VirtIO Mouse/Tablet and Keyboard HID services natively.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use drv_iographics::shmem_wire::SharedPageBuffer;
use rio_kit::{
    CountSpec, MemCacheMode, MethodArgs, MethodSpec, ServiceInstance, SharedMemGrant, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::{IpcPort, KernReturn};
use rxnu_osserialize::{OsValue, PropMap};

use crate::HidEventQueue;

/// `kIOHIDEventServiceUserClientType` (`'esuc'` = `0x65737563`), passed by Apple's
/// `IOHIDEventServicePlugin.plugin` to `IOServiceOpen(service, task, type, &connect)`.
pub const K_IOHID_EVENT_SERVICE_USER_CLIENT_TYPE: u32 = 0x6573_7563;

/// Number of 4 KiB pages backing the `IODataQueueMemory` shared ring (16 KiB).
pub const HID_EVENT_SERVICE_QUEUE_PAGES: usize = 4;
pub const HID_EVENT_SERVICE_QUEUE_BYTES: usize = HID_EVENT_SERVICE_QUEUE_PAGES * 4096;

/// `DATA_QUEUE_MEMORY_HEADER_SIZE` (12 B: `queueSize`, `head`, `tail`) +
/// `DATA_QUEUE_MEMORY_APPENDIX_SIZE` (28 B: `version` + 24-byte `mach_msg_header_t`),
/// rounded up to 8-byte alignment so `queueSize` fits cleanly inside the 16 KiB mapping.
pub const HID_EVENT_SERVICE_QUEUE_DATA_SIZE: u32 = (HID_EVENT_SERVICE_QUEUE_BYTES - 48) as u32;

pub const K_IOHID_ESUC_OPEN: u32 = 0;
pub const K_IOHID_ESUC_CLOSE: u32 = 1;
pub const K_IOHID_ESUC_COPY_EVENT: u32 = 2;
pub const K_IOHID_ESUC_SET_ELEMENT_VALUE: u32 = 3;
pub const K_IOHID_ESUC_COPY_MATCHING_EVENT: u32 = 4;
pub const K_IOHID_ESUC_SET_PROPERTY: u32 = 5;

const fn esuc_method(selector: u32) -> MethodSpec {
    MethodSpec {
        selector,
        scalar_in: CountSpec::Any,
        struct_in: SizeSpec::Any,
        scalar_out: CountSpec::Any,
        struct_out: SizeSpec::Any,
        allow_async: false,
    }
}

static HID_EVENT_SERVICE_UC_METHODS: [MethodSpec; 6] = [
    esuc_method(K_IOHID_ESUC_OPEN),
    esuc_method(K_IOHID_ESUC_CLOSE),
    esuc_method(K_IOHID_ESUC_COPY_EVENT),
    esuc_method(K_IOHID_ESUC_SET_ELEMENT_VALUE),
    esuc_method(K_IOHID_ESUC_COPY_MATCHING_EVENT),
    esuc_method(K_IOHID_ESUC_SET_PROPERTY),
];

/// Merges dictionary entries from `props` into `dst`, and best-effort forwards HID tuning
/// parameters (`HIDMouseAcceleration`, `HIDPointerButtonMode`, etc.) to `IOHIDSystem`.
pub(crate) fn apply_hid_service_properties(
    extra_props: &IrqSpinLock<PropMap>,
    hid_queue: &HidEventQueue,
    creds: &TaskCredentials,
    props: &OsValue,
) -> Result<(), KernReturn> {
    if let OsValue::Dict(entries) = props {
        let mut guard = extra_props.lock();
        for (k, v) in entries {
            guard.insert(k.as_str(), v.clone());
        }
    }
    if let Some(svc) = hid_queue.attached_hid_system() {
        let _ = svc.set_properties(creds, props);
    }
    Ok(())
}

/// Safe Rust `IOHIDEventServiceUserClient` backing `IOHIDEventServicePlugin.plugin` inside `hidd`.
pub struct IoHidEventServiceUserClient {
    hid_queue: Arc<HidEventQueue>,
    extra_props: Arc<IrqSpinLock<PropMap>>,
    queue_buf: IrqSpinLock<SharedPageBuffer>,
    has_notify_port: AtomicBool,
    notify_port: IrqRwLock<Option<Arc<IpcPort>>>,
}

impl IoHidEventServiceUserClient {
    pub fn new(hid_queue: Arc<HidEventQueue>, extra_props: Arc<IrqSpinLock<PropMap>>) -> Self {
        let mut buf = SharedPageBuffer::new(HID_EVENT_SERVICE_QUEUE_PAGES);
        // Initialize authentic `IODataQueueMemory` header:
        // offset 0: `queueSize`, offset 4: `head = 0`, offset 8: `tail = 0`.
        buf.write_u32(0, HID_EVENT_SERVICE_QUEUE_DATA_SIZE);
        buf.write_u32(4, 0);
        buf.write_u32(8, 0);
        Self {
            hid_queue,
            extra_props,
            queue_buf: IrqSpinLock::new(buf),
            has_notify_port: AtomicBool::new(false),
            notify_port: IrqRwLock::new(None),
        }
    }

    #[inline]
    pub fn has_notification_port(&self) -> bool {
        self.has_notify_port.load(Ordering::Acquire)
    }

    #[inline]
    pub fn notification_port(&self) -> Option<Arc<IpcPort>> {
        if !self.has_notify_port.load(Ordering::Acquire) {
            return None;
        }
        self.notify_port.read().clone()
    }
}

impl UserClient for IoHidEventServiceUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOHIDEventServiceUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &HID_EVENT_SERVICE_UC_METHODS
    }

    fn call_sync(&self, selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_IOHID_ESUC_OPEN
            | K_IOHID_ESUC_CLOSE
            | K_IOHID_ESUC_COPY_EVENT
            | K_IOHID_ESUC_SET_ELEMENT_VALUE
            | K_IOHID_ESUC_COPY_MATCHING_EVENT
            | K_IOHID_ESUC_SET_PROPERTY => Ok(()),
            _ => Err(KernReturn::IoUnsupported),
        }
    }

    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type != 0 {
            return Err(KernReturn::IoUnsupported);
        }
        let frames = self.queue_buf.lock().phys_frames();
        Ok(SharedMemGrant::new(frames, true))
    }

    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteBack, 0, 0)
    }

    fn register_notification_port_arc(
        &self,
        _notify_type: u32,
        port: Arc<IpcPort>,
        _refcon: u64,
    ) -> Result<(), KernReturn> {
        *self.notify_port.write() = Some(port);
        self.has_notify_port.store(true, Ordering::Release);
        Ok(())
    }

    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        apply_hid_service_properties(&self.extra_props, &self.hid_queue, creds, props)
    }
}
