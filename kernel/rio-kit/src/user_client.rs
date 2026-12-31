//! `UserClient` endpoint trait, shared-memory descriptors, method validation, and `UserClientKObject`.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::future::Future;
use core::pin::Pin;

use rxnu_mach::{IpcPort, KObjectOps, KernReturn, KernelObject, PortName};
use rxnu_osserialize::OsValue;

use crate::{consts, RegistryEntry};

#[derive(Debug, Clone)]
pub struct TaskCredentials {
    pub pid: u32,
    pub uid: u32,
    pub is_root: bool,
}

impl TaskCredentials {
    pub const KERNEL_SELF: Self = Self {
        pid: 0,
        uid: 0,
        is_root: true,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountSpec {
    Exact(u32),
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeSpec {
    Exact(usize),
    Max(usize),
    Any,
}

#[derive(Debug, Clone, Copy)]
pub struct MethodSpec {
    pub selector: u32,
    pub scalar_in: CountSpec,
    pub struct_in: SizeSpec,
    pub scalar_out: CountSpec,
    pub struct_out: SizeSpec,
    pub allow_async: bool,
}

pub struct MethodArgs<'a> {
    pub scalars_in: &'a [u64],
    pub struct_in: &'a [u8],
    pub scalars_out: &'a mut Vec<u64>,
    pub struct_out: &'a mut Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OwnedMethodArgs {
    pub scalars_in: Vec<u64>,
    pub struct_in: Arc<Vec<u8>>,
    pub wake_port: PortName,
    pub async_ref: [u64; 8],
}

#[derive(Debug, Clone)]
pub struct AsyncResult {
    pub scalars_out: Vec<u64>,
    pub struct_out: Vec<u8>,
}

/// Hardware cacheability attribute for `IOConnectMapMemory64` mappings (`IODeviceMemory` / `IOMemoryMap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemCacheMode {
    #[default]
    WriteBack,
    WriteCombining,
    Uncacheable,
}

/// Physical page grant returned by `UserClient::client_memory_for_type` for `IOConnectMapMemory64` (MIG `2863`).
#[derive(Debug, Clone)]
pub struct SharedMemGrant {
    pub phys_frames: Vec<u64>,
    pub writable: bool,
}

impl SharedMemGrant {
    #[inline]
    pub fn new(phys_frames: Vec<u64>, writable: bool) -> Self {
        Self {
            phys_frames,
            writable,
        }
    }
}

/// Extended shared-memory mapping descriptor combining physical frames with cache mode and byte bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedMemDescriptor {
    pub phys_frames: Vec<u64>,
    pub writable: bool,
    pub cache_mode: MemCacheMode,
    pub byte_offset: usize,
    pub byte_len: usize,
}

impl SharedMemDescriptor {
    pub fn new_wb(
        phys_frames: Vec<u64>,
        writable: bool,
        byte_offset: usize,
        byte_len: usize,
    ) -> Self {
        Self {
            phys_frames,
            writable,
            cache_mode: MemCacheMode::WriteBack,
            byte_offset,
            byte_len,
        }
    }

    pub fn new_wc(
        phys_frames: Vec<u64>,
        writable: bool,
        byte_offset: usize,
        byte_len: usize,
    ) -> Self {
        Self {
            phys_frames,
            writable,
            cache_mode: MemCacheMode::WriteCombining,
            byte_offset,
            byte_len,
        }
    }

    pub fn new_uc(
        phys_frames: Vec<u64>,
        writable: bool,
        byte_offset: usize,
        byte_len: usize,
    ) -> Self {
        Self {
            phys_frames,
            writable,
            cache_mode: MemCacheMode::Uncacheable,
            byte_offset,
            byte_len,
        }
    }
}

/// Active `io_connect_t` driver connection endpoint (`IOUserClient` replacement).
pub trait UserClient: Send + Sync + 'static {
    fn client_class_name(&self) -> &'static str;
    fn method_table(&self) -> &'static [MethodSpec];

    /// Fast synchronous `IOConnectCallMethod` (MIG `2865` & `2872`) dispatch.
    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn>;

    /// Async `IOConnectCallAsyncMethod` (MIG `2866`) dispatch returning a stackless `Future`.
    fn call_async<'a>(
        &'a self,
        selector: u32,
        args: OwnedMethodArgs,
    ) -> Pin<Box<dyn Future<Output = Result<AsyncResult, KernReturn>> + Send + 'a>> {
        let _ = (selector, args);
        Box::pin(async { Err(KernReturn::IoUnsupported) })
    }

    /// Backs `IOConnectMapMemory64` (MIG `2863`).
    fn client_memory_for_type(
        &self,
        memory_type: u32,
        flags: u32,
    ) -> Result<SharedMemGrant, KernReturn> {
        let _ = (memory_type, flags);
        Err(KernReturn::IoUnsupported)
    }

    /// Optional cacheability and sub-range byte attributes for `IOConnectMapMemory64` (MIG `2863`):
    /// returns `(cache_mode, byte_offset, byte_len)`, where `byte_len == 0` spans all granted pages.
    fn client_memory_attrs(&self, _memory_type: u32) -> (MemCacheMode, usize, usize) {
        (MemCacheMode::WriteBack, 0, 0)
    }

    /// Full shared-memory descriptor combining `client_memory_for_type` and `client_memory_attrs`.
    fn client_memory_descriptor(
        &self,
        memory_type: u32,
        flags: u32,
    ) -> Result<SharedMemDescriptor, KernReturn> {
        let grant = self.client_memory_for_type(memory_type, flags)?;
        let (cache_mode, byte_offset, byte_len) = self.client_memory_attrs(memory_type);
        let effective_len = if byte_len == 0 {
            grant
                .phys_frames
                .len()
                .saturating_mul(consts::PAGE_SIZE_BYTES)
                .saturating_sub(byte_offset)
        } else {
            byte_len
        };
        Ok(SharedMemDescriptor {
            phys_frames: grant.phys_frames,
            writable: grant.writable,
            cache_mode,
            byte_offset,
            byte_len: effective_len,
        })
    }

    /// Backs `IOConnectAddClient` (MIG `2820`), linking a peer UserClient (e.g. Accelerator -> Framebuffer).
    fn add_client(&self, _other: &Arc<dyn UserClient>) -> Result<(), KernReturn> {
        Ok(())
    }

    /// Backs `IOConnectSetNotificationPort` (MIG `2867`).
    fn register_notification_port(
        &self,
        notification_type: u32,
        port: PortName,
        reference: u64,
    ) -> Result<(), KernReturn> {
        let _ = (notification_type, port, reference);
        Ok(())
    }

    /// Backs `IOConnectSetNotificationPort` (MIG `2867`) with a resolved kernel `Arc<IpcPort>`,
    /// allowing drivers (`IOFramebufferUserClient`, `IOHIDUserClient`) to enqueue Mach messages directly.
    fn register_notification_port_arc(
        &self,
        _notify_type: u32,
        _port: Arc<IpcPort>,
        _refcon: u64,
    ) -> Result<(), KernReturn> {
        Ok(())
    }

    /// Backs `IOConnectSetCFProperties` (MIG `2821` / `2828`).
    fn set_properties(&self, creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let _ = (creds, props);
        Err(KernReturn::IoUnsupported)
    }

    /// Optional backing `RegistryEntry` returned by `IOConnectGetService` (MIG `2817`).
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        None
    }

    /// Optional hook receiving the owning user `MachTaskContext` when opened via `IOServiceOpen`.
    fn bind_owner_task(&self, _task: Arc<rxnu_mach::vm::MachTaskContext>) {}

    /// Optional hook invoked when closed via `IOServiceClose` (MIG `2816`).
    fn on_client_close(&self) {}

    /// Fast-path Mach Trap `#100` (`iokit_user_client_trap`, up to 6 `u64` args).
    #[allow(clippy::too_many_arguments)]
    fn call_trap(
        &self,
        index: u32,
        p1: u64,
        p2: u64,
        p3: u64,
        p4: u64,
        p5: u64,
        p6: u64,
    ) -> Result<u64, KernReturn> {
        let _ = (index, p1, p2, p3, p4, p5, p6);
        Err(KernReturn::IoUnsupported)
    }

    fn client_close(&self) {}

    /// Releases an exported Mach-port token (e.g. `IOSurfaceCreateMachPort` `sel=35/13`)
    /// when all send rights to its `KernelObject` port have been destroyed (`on_no_senders`).
    fn release_mach_port_token(&self, _token: u64) {}
}

pub fn validate_method_inputs(
    client: &dyn UserClient,
    selector: u32,
    scalars_in_len: usize,
    struct_in_len: usize,
    require_async: bool,
) -> Result<&'static MethodSpec, KernReturn> {
    let spec = client
        .method_table()
        .iter()
        .find(|m| m.selector == selector)
        .ok_or(KernReturn::IoUnsupported)?;

    if require_async && !spec.allow_async {
        return Err(KernReturn::IoUnsupported);
    }
    if let CountSpec::Exact(n) = spec.scalar_in {
        if scalars_in_len != (n as usize) {
            return Err(KernReturn::IoBadArgument);
        }
    }
    match spec.struct_in {
        SizeSpec::Exact(sz) if struct_in_len != sz => {
            return Err(KernReturn::IoBadArgument);
        }
        SizeSpec::Max(max_sz) if struct_in_len > max_sz => {
            return Err(KernReturn::IoBadArgument);
        }
        _ => {}
    }
    Ok(spec)
}

pub fn dispatch_sync_checked(
    client: &dyn UserClient,
    selector: u32,
    args: &mut MethodArgs<'_>,
) -> Result<(), KernReturn> {
    let spec = validate_method_inputs(
        client,
        selector,
        args.scalars_in.len(),
        args.struct_in.len(),
        false,
    )?;

    client.call_sync(selector, args)?;

    if let CountSpec::Exact(n) = spec.scalar_out {
        if args.scalars_out.len() != (n as usize) {
            return Err(KernReturn::IoBadArgument);
        }
    }
    Ok(())
}

pub struct UserClientKObject {
    client: Arc<dyn UserClient>,
    service_entry: Option<Arc<RegistryEntry>>,
}

impl UserClientKObject {
    pub fn into_port(client: Arc<dyn UserClient>) -> Arc<IpcPort> {
        let entry = client.service_entry();
        Self::into_port_with_service(client, entry)
    }

    pub fn into_port_with_service(
        client: Arc<dyn UserClient>,
        service_entry: Option<Arc<RegistryEntry>>,
    ) -> Arc<IpcPort> {
        IpcPort::new_kobject(KernelObject::IoUserClient(Arc::new(Self {
            client,
            service_entry,
        })))
    }

    #[inline]
    pub fn client(&self) -> &Arc<dyn UserClient> {
        &self.client
    }

    #[inline]
    pub fn service_entry(&self) -> Option<Arc<RegistryEntry>> {
        self.service_entry
            .clone()
            .or_else(|| self.client.service_entry())
    }
}

impl KObjectOps for UserClientKObject {
    fn type_name(&self) -> &'static str {
        self.client.client_class_name()
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn on_no_senders(&self) {
        self.client.client_close();
    }
}
