//! Generic `Bus`, `Driver<B>`, and `BusManager<B>` matching and lifecycle orchestration.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::PropMap;

use crate::{IoRegistry, RegistryEntry, ServiceInstance};

pub trait Bus: Sized + Send + Sync + 'static {
    const NAME: &'static str;
    const PROVIDER_CLASS: &'static str;
    type Device: Send + Sync + 'static;
    type MatchRule: Send + Sync + 'static;

    fn matches(&self, dev: &Self::Device, rule: &Self::MatchRule) -> bool;
    fn device_name(&self, dev: &Self::Device) -> String;
    fn populate_bus_properties(&self, dev: &Self::Device, props: &mut PropMap);
}

pub trait Driver<B: Bus>: Send + Sync + 'static {
    fn driver_name(&self) -> &'static str;
    fn bundle_id(&self) -> &'static str;
    fn match_rules(&self) -> &[B::MatchRule];

    fn probe(&self, dev: &Arc<B::Device>) -> Result<Arc<dyn ServiceInstance>, KernReturn>;
}

struct BoundDeviceRecord<B: Bus> {
    device: Arc<B::Device>,
    bus_entry: Arc<RegistryEntry>,
    bound_driver_bundle: Option<String>,
}

pub struct BusManager<B: Bus> {
    bus: B,
    bus_root_entry: Arc<RegistryEntry>,
    devices: IrqRwLock<Vec<BoundDeviceRecord<B>>>,
    drivers: IrqRwLock<Vec<Arc<dyn Driver<B>>>>,
    device_count: AtomicUsize,
    driver_count: AtomicUsize,
}

impl<B: Bus> BusManager<B> {
    pub fn new(bus: B, registry: &IoRegistry) -> Arc<Self> {
        let bus_entry = RegistryEntry::new(B::NAME, "IOBusBridge", PropMap::new());
        RegistryEntry::attach_child(registry.root(), Arc::clone(&bus_entry));
        Arc::new(Self {
            bus,
            bus_root_entry: bus_entry,
            devices: IrqRwLock::new(Vec::new()),
            drivers: IrqRwLock::new(Vec::new()),
            device_count: AtomicUsize::new(0),
            driver_count: AtomicUsize::new(0),
        })
    }

    pub fn add_device(&self, dev: B::Device) -> Arc<RegistryEntry> {
        let dev_arc = Arc::new(dev);
        let mut props = PropMap::new();
        self.bus.populate_bus_properties(&dev_arc, &mut props);
        let name = self.bus.device_name(&dev_arc);
        let entry = RegistryEntry::new(&name, B::PROVIDER_CLASS, props);
        RegistryEntry::attach_child(&self.bus_root_entry, Arc::clone(&entry));

        let mut bound_bundle = None;
        for drv in self.drivers.read().iter() {
            if self.try_probe_pair(&dev_arc, &entry, drv) {
                bound_bundle = Some(drv.bundle_id().to_string());
                break;
            }
        }

        self.devices.write().push(BoundDeviceRecord {
            device: dev_arc,
            bus_entry: Arc::clone(&entry),
            bound_driver_bundle: bound_bundle,
        });
        self.device_count.fetch_add(1, Ordering::Release);
        entry
    }

    pub fn register_driver(&self, driver: Arc<dyn Driver<B>>) -> usize {
        let mut bound_count = 0usize;
        {
            let mut devs = self.devices.write();
            for rec in devs.iter_mut() {
                if rec.bound_driver_bundle.is_none()
                    && self.try_probe_pair(&rec.device, &rec.bus_entry, &driver)
                {
                    rec.bound_driver_bundle = Some(driver.bundle_id().to_string());
                    bound_count += 1;
                }
            }
        }
        self.drivers.write().push(driver);
        self.driver_count.fetch_add(1, Ordering::Release);
        bound_count
    }

    fn try_probe_pair(
        &self,
        dev: &Arc<B::Device>,
        bus_entry: &Arc<RegistryEntry>,
        drv: &Arc<dyn Driver<B>>,
    ) -> bool {
        let matched = drv
            .match_rules()
            .iter()
            .any(|rule| self.bus.matches(dev, rule));
        if !matched {
            return false;
        }
        match drv.probe(dev) {
            Ok(service) => {
                let svc_entry =
                    RegistryEntry::with_service(drv.driver_name(), drv.bundle_id(), service);
                RegistryEntry::attach_child(bus_entry, svc_entry);
                true
            }
            Err(_) => false,
        }
    }

    pub fn device_count(&self) -> usize {
        self.device_count.load(Ordering::Acquire)
    }

    pub fn driver_count(&self) -> usize {
        self.driver_count.load(Ordering::Acquire)
    }
}
