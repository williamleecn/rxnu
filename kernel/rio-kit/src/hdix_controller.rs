#![forbid(unsafe_code)]

//! Apple `DiskImages.kext` (`com.apple.driver.DiskImages`) `IOHDIXController` &
//! `IOHDIXControllerUserClient` (`createDrive64`, selector `0`) backing `/usr/sbin/hdik ram://<sectors>`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{decode_auto, OsValue, PropMap};

use crate::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};

pub const HDI_IMAGE_CREATE_BLOCK64_SIGNATURE: u32 = 0xBEEF_FEED;
pub const HDI_IMAGE_CREATE_BLOCK64_SIZE: usize = 256;
pub const HDI_MAX_XML_DATA_SIZE: usize = 262_144;
pub const HDI_MAX_CREATE_DRIVE64_INPUT_BYTES: usize =
    HDI_IMAGE_CREATE_BLOCK64_SIZE + HDI_MAX_XML_DATA_SIZE;
pub const HDI_MAX_RAMDISK_SECTORS_512: u64 = 524_288;
pub const HDIX_CONTROLLER_CLASS_NAME: &str = "IOHDIXController";
pub const HDIX_USER_CLIENT_CLASS_NAME: &str = "IOHDIXControllerUserClient";
pub const HDIX_BUNDLE_ID: &str = "com.apple.driver.DiskImages";
pub const K_HDIX_LOAD_RESOURCE_KEY: &str = "com.apple.AppleDiskImageController.load";

#[derive(Clone)]
pub struct HdixRamDiskRequest {
    pub sectors_512: u64,
    pub block_size: u32,
    pub unique_id: String,
    pub image_path_bytes: Vec<u8>,
    pub autodiskmount: bool,
    pub system_image: bool,
    pub hdix_entry: Arc<RegistryEntry>,
}

pub type HdixAttachHookFn = fn(HdixRamDiskRequest) -> Result<u32, KernReturn>;

static HAS_HDIX_ATTACH_HOOK: AtomicBool = AtomicBool::new(false);
static HDIX_ATTACH_HOOK: IrqRwLock<Option<HdixAttachHookFn>> = IrqRwLock::new(None);
static NEXT_SYNTHETIC_HDIX_UNIT: AtomicU32 = AtomicU32::new(4);

pub fn has_hdix_attach_hook() -> bool {
    HAS_HDIX_ATTACH_HOOK.load(Ordering::Acquire)
}

pub fn hdix_attach_hook() -> Option<HdixAttachHookFn> {
    if !HAS_HDIX_ATTACH_HOOK.load(Ordering::Acquire) {
        return None;
    }
    *HDIX_ATTACH_HOOK.read()
}

pub fn register_hdix_attach_hook(hook: HdixAttachHookFn) {
    *HDIX_ATTACH_HOOK.write() = Some(hook);
    HAS_HDIX_ATTACH_HOOK.store(true, Ordering::Release);
}

pub fn clear_hdix_attach_hook() {
    HAS_HDIX_ATTACH_HOOK.store(false, Ordering::Release);
    *HDIX_ATTACH_HOOK.write() = None;
}

static HDIX_USER_CLIENT_METHODS: [MethodSpec; 1] = [MethodSpec {
    selector: 0,
    scalar_in: CountSpec::Exact(0),
    struct_in: SizeSpec::Max(HDI_MAX_CREATE_DRIVE64_INPUT_BYTES),
    scalar_out: CountSpec::Exact(0),
    struct_out: SizeSpec::Exact(4),
    allow_async: false,
}];

struct HdixDriveInKernelSvc;
impl ServiceInstance for HdixDriveInKernelSvc {
    fn class_name(&self) -> &'static str { "IOHDIXHDDriveInKernel" }
    fn superclasses(&self) -> &'static [&'static str] { &["IOHDIXHDDrive", "IOService", "IORegistryEntry", "OSObject"] }
}

struct HdixDriveNubSvc;
impl ServiceInstance for HdixDriveNubSvc {
    fn class_name(&self) -> &'static str { "IOHDIXHDDriveNub" }
    fn superclasses(&self) -> &'static [&'static str] { &["IOBlockStorageDevice", "IOService", "IORegistryEntry", "OSObject"] }
}

pub struct IoHdixControllerService {
    self_entry: IrqSpinLock<Weak<RegistryEntry>>,
    registry: IrqSpinLock<Weak<IoRegistry>>,
    custom_props: IrqSpinLock<BTreeMap<String, OsValue>>,
}

impl Default for IoHdixControllerService {
    fn default() -> Self {
        Self {
            self_entry: IrqSpinLock::new(Weak::new()),
            registry: IrqSpinLock::new(Weak::new()),
            custom_props: IrqSpinLock::new(BTreeMap::new()),
        }
    }
}

impl IoHdixControllerService {
    pub fn new() -> Arc<Self> { Arc::new(Self::default()) }
    pub fn bind_entry(&self, entry: &Arc<RegistryEntry>) { *self.self_entry.lock() = Arc::downgrade(entry); }
    pub fn bind_registry(&self, registry: &Arc<IoRegistry>) { *self.registry.lock() = Arc::downgrade(registry); }
}

impl ServiceInstance for IoHdixControllerService {
    fn class_name(&self) -> &'static str { HDIX_CONTROLLER_CLASS_NAME }
    fn superclasses(&self) -> &'static [&'static str] { &["IOService"] }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOName", OsValue::string(HDIX_CONTROLLER_CLASS_NAME));
        out.insert("IOUserClientClass", OsValue::string(HDIX_USER_CLIENT_CLASS_NAME));
        for (k, v) in self.custom_props.lock().iter() {
            out.insert(k.as_str(), v.clone());
        }
    }

    fn set_properties(&self, _creds: &TaskCredentials, props: &OsValue) -> Result<(), KernReturn> {
        let OsValue::Dict(entries) = props else { return Err(KernReturn::IoBadArgument); };
        let mut g = self.custom_props.lock();
        for (k, v) in entries {
            g.insert(k.clone(), v.clone());
        }
        Ok(())
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        if connect_type != 0 {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Arc::new(IoHdixControllerUserClient {
            entry: self.self_entry.lock().clone(),
            registry: self.registry.lock().clone(),
        }))
    }
}

/// Publishes `IOHDIXController` (`bundle_id = "com.apple.driver.DiskImages"`) under `/IOResources` idempotently.
pub fn publish_io_hdix_controller(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    let io_res = registry.io_resources_entry();
    if let Some(existing) = io_res.children().into_iter().find(|c| c.class_name() == HDIX_CONTROLLER_CLASS_NAME) {
        return existing;
    }
    let svc = IoHdixControllerService::new();
    svc.bind_registry(registry);
    let entry = io_res.publish_named_child(HDIX_CONTROLLER_CLASS_NAME, HDIX_BUNDLE_ID, Arc::clone(&svc) as Arc<dyn ServiceInstance>);
    svc.bind_entry(&entry);
    entry
}

pub struct IoHdixControllerUserClient {
    entry: Weak<RegistryEntry>,
    registry: Weak<IoRegistry>,
}

fn parse_ram_url_sectors_512(raw_bytes: &[u8]) -> Result<u64, KernReturn> {
    let end = raw_bytes.iter().position(|&b| b == 0).unwrap_or(raw_bytes.len());
    let lower = core::str::from_utf8(&raw_bytes[..end]).map_err(|_| KernReturn::IoBadArgument)?.trim().to_ascii_lowercase();
    let num_part = lower
        .strip_prefix("ram://")
        .or_else(|| lower.strip_prefix("ram:/"))
        .or_else(|| lower.strip_prefix("ramdisk://"))
        .or_else(|| lower.strip_prefix("ramdisk:/"))
        .ok_or(KernReturn::IoBadArgument)?;
    let sectors: u64 = num_part.trim_matches('/').parse().map_err(|_| KernReturn::IoBadArgument)?;
    if !(1..=HDI_MAX_RAMDISK_SECTORS_512).contains(&sectors) {
        return Err(KernReturn::IoBadArgument);
    }
    Ok(sectors)
}

fn extract_bool_opt(dict: &OsValue, key: &str, default_val: bool) -> Result<bool, KernReturn> {
    match dict.dict_get(key) {
        None => Ok(default_val),
        Some(OsValue::Bool(b)) => Ok(*b),
        Some(OsValue::Number { value, .. }) => Ok(*value != 0),
        _ => Err(KernReturn::IoBadArgument),
    }
}

impl UserClient for IoHdixControllerUserClient {
    fn client_class_name(&self) -> &'static str { HDIX_USER_CLIENT_CLASS_NAME }
    fn method_table(&self) -> &'static [MethodSpec] { &HDIX_USER_CLIENT_METHODS }
    fn service_entry(&self) -> Option<Arc<RegistryEntry>> { self.entry.upgrade() }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        if selector != 0 {
            return Err(KernReturn::IoUnsupported);
        }
        if args.struct_in.len() < HDI_IMAGE_CREATE_BLOCK64_SIZE
            || u32::from_le_bytes(args.struct_in[0..4].try_into().unwrap()) != HDI_IMAGE_CREATE_BLOCK64_SIGNATURE
        {
            return Err(KernReturn::IoBadArgument);
        }
        let _flags = u32::from_le_bytes(args.struct_in[4..8].try_into().unwrap());
        let _xml_va = u64::from_le_bytes(args.struct_in[8..16].try_into().unwrap());
        let xml_len = u64::from_le_bytes(args.struct_in[16..24].try_into().unwrap()) as usize;
        if xml_len == 0 || xml_len > HDI_MAX_XML_DATA_SIZE || args.struct_in.len() < HDI_IMAGE_CREATE_BLOCK64_SIZE + xml_len {
            return Err(KernReturn::IoBadArgument);
        }
        let dict = decode_auto(&args.struct_in[HDI_IMAGE_CREATE_BLOCK64_SIZE..HDI_IMAGE_CREATE_BLOCK64_SIZE + xml_len])
            .map_err(|_| KernReturn::IoBadArgument)?;

        let image_path_bytes = match dict.dict_get("image-path") {
            Some(OsValue::Data(b)) if !b.is_empty() => b.clone(),
            Some(OsValue::Str(s) | OsValue::Symbol(s)) if !s.is_empty() => s.as_bytes().to_vec(),
            _ => return Err(KernReturn::IoBadArgument),
        };
        let sectors_512 = parse_ram_url_sectors_512(&image_path_bytes)?;
        let unique_id = match dict.dict_get("hdik-unique-identifier") {
            Some(OsValue::Str(s) | OsValue::Symbol(s)) => s.clone(),
            Some(OsValue::Data(b)) => {
                let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                core::str::from_utf8(&b[..end]).map_err(|_| KernReturn::IoBadArgument)?.to_string()
            }
            None => format!("rxnu-hdik-{}", sectors_512),
            _ => return Err(KernReturn::IoBadArgument),
        };
        let autodiskmount = extract_bool_opt(&dict, "autodiskmount", true)?;
        let system_image = extract_bool_opt(&dict, "system-image", false)?;
        let block_size = match dict.dict_get("blocksize").or_else(|| dict.dict_get("block-size")) {
            None => 512u32,
            Some(OsValue::Number { value, .. }) => {
                let bs = *value as u32;
                if !(512..=65_536).contains(&bs) || !bs.is_power_of_two() { return Err(KernReturn::IoBadArgument); }
                bs
            }
            _ => return Err(KernReturn::IoBadArgument),
        };

        let hdix_entry = self.entry.upgrade().unwrap_or_else(|| {
            RegistryEntry::new(HDIX_CONTROLLER_CLASS_NAME, HDIX_CONTROLLER_CLASS_NAME, PropMap::new())
        });
        let hook_opt = hdix_attach_hook();
        let out_drive_id = if let Some(hook) = hook_opt {
            hook(HdixRamDiskRequest {
                sectors_512, block_size, unique_id, image_path_bytes, autodiskmount, system_image, hdix_entry,
            })?
        } else {
            let unit = NEXT_SYNTHETIC_HDIX_UNIT.fetch_add(1, Ordering::Relaxed);
            attach_hdix_iomedia_subtree_nodes(
                &hdix_entry, self.registry.upgrade().as_ref(), unit, unit,
                sectors_512.saturating_mul(512), block_size, &unique_id, &image_path_bytes, autodiskmount, system_image,
            );
            unit
        };
        args.struct_out.clear();
        args.struct_out.extend_from_slice(&out_drive_id.to_le_bytes());
        Ok(())
    }
}

/// Attaches `KDIURL` -> `IOHDIXHDDriveInKernel` -> `IOHDIXHDDriveNub` -> `IOBlockStorageDriver` -> `IOMedia`
/// (with empty `"Content": ""` on `IOMedia` so Darwin 25 `/usr/sbin/hdik` populates `content-hint` without NULL deref).
#[allow(clippy::too_many_arguments)]
pub fn attach_hdix_iomedia_subtree(
    hdix_entry: &Arc<RegistryEntry>,
    registry: &Arc<IoRegistry>,
    drive_id: u32,
    bsd_unit: u32,
    total_bytes: u64,
    block_size: u32,
    unique_id: &str,
    image_path: &[u8],
    autodiskmount: bool,
    system_image: bool,
) -> Arc<RegistryEntry> {
    attach_hdix_iomedia_subtree_nodes(
        hdix_entry, Some(registry), drive_id, bsd_unit, total_bytes, block_size, unique_id, image_path, autodiskmount, system_image,
    )
}

#[allow(clippy::too_many_arguments)]
fn attach_hdix_iomedia_subtree_nodes(
    hdix_entry: &Arc<RegistryEntry>,
    registry_opt: Option<&Arc<IoRegistry>>,
    drive_id: u32,
    bsd_unit: u32,
    total_bytes: u64,
    block_size: u32,
    unique_id: &str,
    image_path: &[u8],
    autodiskmount: bool,
    system_image: bool,
) -> Arc<RegistryEntry> {
    if let Some(reg) = registry_opt {
        if hdix_entry.parent().is_none() {
            RegistryEntry::attach_child(reg.io_resources_entry(), Arc::clone(hdix_entry));
        }
    }
    let mut url_props = PropMap::new();
    url_props.insert("CFBundleIdentifier", OsValue::string(HDIX_BUNDLE_ID));
    url_props.insert("IOName", OsValue::string("KDIURL"));
    url_props.insert("hdik-unique-identifier", OsValue::string(unique_id));
    url_props.insert("image-path", OsValue::Data(image_path.to_vec()));
    url_props.insert("autodiskmount", OsValue::Bool(autodiskmount));
    url_props.insert("system-image", OsValue::Bool(system_image));
    let kdi_url = RegistryEntry::new("KDIURL", "KDIURL", url_props);
    RegistryEntry::attach_child(hdix_entry, Arc::clone(&kdi_url));

    let drive = kdi_url.publish_named_child("IOHDIXHDDriveInKernel", HDIX_BUNDLE_ID, Arc::new(HdixDriveInKernelSvc));
    drive.set_property("IOName", OsValue::string("IOHDIXHDDriveInKernel"));
    drive.set_property("IOLocation", OsValue::string(&format!("{}", drive_id)));
    drive.set_property("Drive ID", OsValue::u64(drive_id as u64));
    drive.set_property("hdik-unique-identifier", OsValue::string(unique_id));
    drive.set_property("autodiskmount", OsValue::Bool(autodiskmount));
    drive.set_property("system-image", OsValue::Bool(system_image));

    let nub = drive.publish_named_child("IOHDIXHDDriveNub", HDIX_BUNDLE_ID, Arc::new(HdixDriveNubSvc));
    nub.set_property("IOName", OsValue::string("IOHDIXHDDriveNub"));
    nub.set_property("Protocol Characteristics", OsValue::Dict(vec![
        ("Physical Interconnect".to_string(), OsValue::string("Virtual Interface")),
        ("Physical Interconnect Location".to_string(), OsValue::string("RAM")),
    ]));
    nub.set_property("Device Characteristics", OsValue::Dict(vec![
        ("Vendor Name".to_string(), OsValue::string("Apple")),
        ("Product Name".to_string(), OsValue::string("Disk Image")),
        ("Medium Type".to_string(), OsValue::string("Solid State")),
        ("Logical Block Size".to_string(), OsValue::u64(512)),
        ("Physical Block Size".to_string(), OsValue::u64(512)),
    ]));

    let mut drv_props = PropMap::new();
    drv_props.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
    drv_props.insert("IOName", OsValue::string("IOBlockStorageDriver"));
    let blk_drv = RegistryEntry::new("IOBlockStorageDriver", "IOBlockStorageDriver", drv_props);
    RegistryEntry::attach_child(&nub, Arc::clone(&blk_drv));

    let mut media_props = PropMap::new();
    media_props.insert("CFBundleIdentifier", OsValue::string("com.apple.iokit.IOStorageFamily"));
    media_props.insert("IOName", OsValue::string("IOMedia"));
    media_props.insert("BSD Name", OsValue::string(&format!("disk{}", bsd_unit)));
    media_props.insert("BSD Major", OsValue::u64(1));
    media_props.insert("BSD Minor", OsValue::u64((bsd_unit as u64) * 16));
    media_props.insert("BSD Unit", OsValue::u64(bsd_unit as u64));
    media_props.insert("Base", OsValue::u64(0));
    media_props.insert("Size", OsValue::u64(total_bytes));
    media_props.insert("Preferred Block Size", OsValue::u64(block_size as u64));
    media_props.insert("Content", OsValue::string(""));
    media_props.insert("Whole", OsValue::Bool(true));
    media_props.insert("Leaf", OsValue::Bool(true));
    media_props.insert("Writable", OsValue::Bool(true));
    media_props.insert("Removable", OsValue::Bool(true));
    media_props.insert("Ejectable", OsValue::Bool(true));
    media_props.insert("Open", OsValue::Bool(true));
    let iomedia = RegistryEntry::new("Apple Disk Image Media", "IOMedia", media_props);
    RegistryEntry::attach_child(&blk_drv, Arc::clone(&iomedia));
    iomedia
}
