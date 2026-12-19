//! Shared test helpers for `layer1_graphics_mig_part2_tests`.

use rio_kit::*;
use rxnu_mach::wire::*;
use alloc::vec;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::{IpcPort, KernReturn, MachMessage, PortName};
use rxnu_osserialize::OsValue;

pub(crate) struct MockFbUserClient {
    pub(crate) linked_clients: IrqSpinLock<Vec<String>>,
    pub(crate) last_prop_key: IrqSpinLock<Option<String>>,
    pub(crate) notify_port: IrqSpinLock<Option<Arc<IpcPort>>>,
    pub(crate) notify_type: AtomicU32,
    pub(crate) notify_refcon: AtomicU64,
    pub(crate) registry: Arc<IoRegistry>,
}

impl MockFbUserClient {
    pub(crate) fn new(registry: Arc<IoRegistry>) -> Arc<Self> {
        Arc::new(Self {
            linked_clients: IrqSpinLock::new(Vec::new()),
            last_prop_key: IrqSpinLock::new(None),
            notify_port: IrqSpinLock::new(None),
            notify_type: AtomicU32::new(0),
            notify_refcon: AtomicU64::new(0),
            registry,
        })
    }

    pub(crate) fn emit_vblank_notification(&self, seq: u64) -> Result<(), KernReturn> {
        let port = self
            .notify_port
            .lock()
            .clone()
            .ok_or(KernReturn::InvalidRight)?;
        let refcon = self.notify_refcon.load(Ordering::Acquire);
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&refcon.to_le_bytes());
        payload.extend_from_slice(&seq.to_le_bytes());
        port.enqueue_message(MachMessage {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, 0),
            msgh_id: K_OS_NOTIFICATION_MESSAGE_ID,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload,
        })
    }
}

impl UserClient for MockFbUserClient {
    fn client_class_name(&self) -> &'static str {
        "IOFramebufferUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }
    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Ok(())
    }
    fn client_memory_for_type(
        &self,
        memory_type: u32,
        _flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        if memory_type == 1 {
            // Simulate kIOFBCursorMemory publishing "WindowServer"
            self.registry.publish_resource("WindowServer");
        }
        Ok(SharedMemGrant {
            phys_frames: vec![0x9000_0000, 0x9000_1000],
            writable: true,
        })
    }
    fn client_memory_attrs(&self, memory_type: u32) -> (MemCacheMode, usize, usize) {
        if memory_type == 0 {
            (MemCacheMode::WriteCombining, 0, 8192)
        } else {
            (MemCacheMode::WriteBack, 64, 2048)
        }
    }
    fn add_client(&self, other: &Arc<dyn UserClient>) -> Result<(), KernReturn> {
        self.linked_clients
            .lock()
            .push(String::from(other.client_class_name()));
        Ok(())
    }
    fn register_notification_port_arc(
        &self,
        notify_type: u32,
        port: Arc<IpcPort>,
        refcon: u64,
    ) -> Result<(), KernReturn> {
        self.notify_type.store(notify_type, Ordering::Release);
        self.notify_refcon.store(refcon, Ordering::Release);
        *self.notify_port.lock() = Some(port);
        Ok(())
    }
    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        if let OsValue::Dict(entries) = props {
            if let Some((k, _)) = entries.first() {
                *self.last_prop_key.lock() = Some(k.clone());
                return Ok(());
            }
        }
        Err(KernReturn::IoBadArgument)
    }
}

pub(crate) struct MockAccelUserClient;

impl UserClient for MockAccelUserClient {
    fn client_class_name(&self) -> &'static str {
        "IGAccelSharedUserClient"
    }
    fn method_table(&self) -> &'static [MethodSpec] {
        &[]
    }
    fn call_sync(&self, _selector: u32, _args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        Ok(())
    }
}

pub(crate) struct MockFbService {
    pub(crate) client: Arc<MockFbUserClient>,
}

impl ServiceInstance for MockFbService {
    fn class_name(&self) -> &'static str {
        "AppleIntelFramebuffer"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IOFramebuffer", "IOGraphicsDevice", "IOService"]
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::clone(&self.client) as Arc<dyn UserClient>)
    }
}

pub(crate) struct MockDisplayConnectSvc;

impl ServiceInstance for MockDisplayConnectSvc {
    fn class_name(&self) -> &'static str {
        "IODisplayConnect"
    }
}

pub(crate) struct MockAppleDisplaySvc;

impl ServiceInstance for MockAppleDisplaySvc {
    fn class_name(&self) -> &'static str {
        "AppleDisplay"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &["IODisplay", "IOService"]
    }
}

pub(crate) struct MockAccelService;

impl ServiceInstance for MockAccelService {
    fn class_name(&self) -> &'static str {
        "IntelAccelerator"
    }
    fn superclasses(&self) -> &'static [&'static str] {
        &[
            "IOGraphicsAccelerator2",
            "IOAccelerator2",
            "IOAccelerator",
            "IOService",
        ]
    }
    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(MockAccelUserClient))
    }
}
