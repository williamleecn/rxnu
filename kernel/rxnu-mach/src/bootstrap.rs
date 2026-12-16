#![forbid(unsafe_code)]

//! System/domain Mach Bootstrap service directory (`launchd` XPC / Mach service namespace).

use crate::{IpcPort, KernReturn};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use rxnu_hal::sync::IrqSpinLock;

/// System/domain Mach Bootstrap service directory (`launchd` XPC / Mach service namespace).
pub struct BootstrapSpace {
    services: IrqSpinLock<BTreeMap<String, Arc<IpcPort>>>,
}

impl BootstrapSpace {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            services: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    pub fn register(&self, name: &str, port: Arc<IpcPort>) -> Result<(), KernReturn> {
        self.register_checked(name, port, 0)
    }

    /// Privilege-aware Mach Bootstrap registration (`launchd` / `bootstrap_register` `#404`):
    /// - Rejects unprivileged (`caller_uid != 0`) callers attempting to claim system-reserved
    ///   `com.apple.*` or `org.rxnu.system.*` namespaces;
    /// - Rejects unprivileged (`caller_uid != 0`) callers attempting to overwrite/hijack an
    ///   already-active registered service endpoint!
    pub fn register_checked(
        &self,
        name: &str,
        port: Arc<IpcPort>,
        caller_uid: u32,
    ) -> Result<(), KernReturn> {
        if name.is_empty() || name.len() > 255 || !port.is_active() {
            return Err(KernReturn::InvalidArgument);
        }
        if caller_uid != 0
            && (name.starts_with("com.apple.") || name.starts_with("org.rxnu.system."))
        {
            return Err(KernReturn::BootstrapNotPrivileged);
        }
        let mut g = self.services.lock();
        if caller_uid != 0 {
            if let Some(existing) = g.get(name) {
                if existing.is_active() {
                    return Err(KernReturn::BootstrapServiceActive);
                }
            }
        }
        g.insert(String::from(name), port);
        Ok(())
    }

    pub fn look_up(&self, name: &str) -> Result<Arc<IpcPort>, KernReturn> {
        let port = self
            .services
            .lock()
            .get(name)
            .cloned()
            .ok_or(KernReturn::BootstrapUnknownService)?;
        if !port.is_active() {
            return Err(KernReturn::InvalidRight);
        }
        Ok(port)
    }
}
