#![forbid(unsafe_code)]

//! BSD `#381 __mac_syscall` Router & `AppleMobileFileIntegrity` IOKit UserClient / Service (`Phase LXIII`).

use super::*;
use crate::proc::BsdProcess;
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Evaluates BSD `#381 __mac_syscall(const char *policy, int call, void *arg)` (`xnu/security/mac_base.c`).
pub fn evaluate_mac_syscall(
    proc: &BsdProcess,
    policy_uptr: u64,
    call: i32,
    arg_uptr: u64,
) -> BsdResult<i64> {
    let inner = global_amfi_inner();
    inner.mac_policy_queries.fetch_add(1, Ordering::Relaxed);

    if policy_uptr < 0x1000 {
        return Err(Errno::Efault);
    }
    let policy = proc
        .task
        .vm
        .lock()
        .read_user_cstring(policy_uptr, 64)
        .unwrap_or_default();

    match policy.as_str() {
        "Sandbox" => return crate::sandbox::evaluate_sandbox_mac_syscall(proc, call, arg_uptr),
        "ASP" => return crate::sandbox::evaluate_syspolicy_mac_syscall(proc, call, arg_uptr),
        "Quarantine" => return super::quarantine_resp::evaluate_quarantine_mac_syscall(proc, call, arg_uptr),
        "AMFI" => match call {
            AMFI_SYSCALL_CHECK_DYLD_POLICY_SELF => {
                if arg_uptr >= 0x1000 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(arg_uptr, 16)
                        .map_err(Errno::from_kern_return)?;
                    let out_uptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                    if out_uptr >= 0x1000 {
                        let mask = compute_amfi_dyld_policy_self_mask(proc);
                        proc.task
                            .vm
                            .lock()
                            .write_user_bytes(out_uptr, &mask.to_le_bytes())
                            .map_err(Errno::from_kern_return)?;
                    }
                }
                return Ok(0);
            }
            AMFI_SYSCALL_GET_DEVELOPMENT_MODE => return Ok(0),
            AMFI_SYSCALL_CDHASH_IN_TRUSTCACHE => {
                if arg_uptr >= 0x1000 {
                    let raw = proc
                        .task
                        .vm
                        .lock()
                        .read_user_bytes(arg_uptr, 32)
                        .map_err(Errno::from_kern_return)?;
                    let non_zero = proc.task.is_native_ipc() && raw[..20].iter().any(|&b| b != 0);
                    let mut cdhash = [0u8; 20];
                    cdhash.copy_from_slice(&raw[..20]);
                    let trusted = u64::from(non_zero || is_cdhash_in_trust_cache(&cdhash));
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(arg_uptr + 24, &trusted.to_le_bytes())
                        .map_err(Errno::from_kern_return)?;
                }
                return Ok(0);
            }
            AMFI_SYSCALL_LAUNCH_CONSTRAINT_MATCHES_PROCESS => {
                if arg_uptr >= 0x1000 {
                    let raw_res = proc.task.vm.lock().read_user_bytes(arg_uptr, 64);
                    if let Ok(raw) = raw_res {
                        let out_err_ptr = u64::from_le_bytes(raw[48..56].try_into().unwrap());
                        let out_err_len = u64::from_le_bytes(raw[56..64].try_into().unwrap());
                        if out_err_ptr >= 0x1000 && out_err_len >= 4 {
                            let _ = proc
                                .task
                                .vm
                                .lock()
                                .write_user_bytes(out_err_ptr, &0u32.to_le_bytes());
                        }
                    }
                }
                return Ok(0);
            }
            _ => return Ok(0),
        },
        _ => {}
    }
    Ok(0)
}

#[derive(Clone)]
pub struct AppleMobileFileIntegrityService {
    inner: Arc<AmfiTrustCacheInner>,
}

impl Default for AppleMobileFileIntegrityService {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleMobileFileIntegrityService {
    pub fn new() -> Self {
        Self {
            inner: global_amfi_inner(),
        }
    }
}

static AMFI_METHODS: [MethodSpec; 2] = [
    MethodSpec {
        selector: K_AMFI_VERIFY_CDHASH,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(CS_CDHASH_LEN),
        scalar_out: CountSpec::Exact(1),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
    MethodSpec {
        selector: K_AMFI_GET_TRUST_STATE,
        scalar_in: CountSpec::Exact(0),
        struct_in: SizeSpec::Exact(0),
        scalar_out: CountSpec::Exact(3),
        struct_out: SizeSpec::Exact(0),
        allow_async: false,
    },
];

pub struct AppleMobileFileIntegrityUserClient {
    inner: Arc<AmfiTrustCacheInner>,
}

impl UserClient for AppleMobileFileIntegrityUserClient {
    fn client_class_name(&self) -> &'static str {
        "AppleMobileFileIntegrityUserClient"
    }

    fn method_table(&self) -> &'static [MethodSpec] {
        &AMFI_METHODS
    }

    fn call_sync(&self, selector: u32, args: &mut MethodArgs<'_>) -> Result<(), KernReturn> {
        match selector {
            K_AMFI_VERIFY_CDHASH => {
                if args.struct_in.len() != CS_CDHASH_LEN {
                    return Err(KernReturn::IoBadArgument);
                }
                let mut cdh = [0u8; CS_CDHASH_LEN];
                cdh.copy_from_slice(args.struct_in);
                let trusted = self.inner.trusted_cdhashes.lock().contains(&cdh);
                args.scalars_out.push(u64::from(trusted));
                Ok(())
            }
            K_AMFI_GET_TRUST_STATE => {
                args.scalars_out
                    .push(self.inner.trusted_cdhashes.lock().len() as u64);
                args.scalars_out
                    .push(self.inner.verified_binaries.load(Ordering::Acquire));
                args.scalars_out.push(HOST_AMFID_PORT as u64);
                Ok(())
            }
            _ => Err(KernReturn::IoUnsupported),
        }
    }
}

impl ServiceInstance for AppleMobileFileIntegrityService {
    fn class_name(&self) -> &'static str {
        "AppleMobileFileIntegrity"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert(
            "IOUserClientClass",
            OsValue::string("AppleMobileFileIntegrityUserClient"),
        );
        out.insert("HostSpecialPort", OsValue::u64(HOST_AMFID_PORT as u64));
        out.insert("AMFIAllowNonPlatform", OsValue::Bool(true));
        out.insert(
            "TrustedCdHashes",
            OsValue::u64(self.inner.trusted_cdhashes.lock().len() as u64),
        );
        out.insert(
            "VerifiedBinaries",
            OsValue::u64(self.inner.verified_binaries.load(Ordering::Acquire)),
        );
    }

    fn new_user_client(
        &self,
        _creds: &TaskCredentials,
        _connect_type: u32,
        _init_props: Option<&OsValue>,
    ) -> Result<Arc<dyn UserClient>, KernReturn> {
        Ok(Arc::new(AppleMobileFileIntegrityUserClient {
            inner: Arc::clone(&self.inner),
        }))
    }
}

/// Registers `AppleMobileFileIntegrity` into `IoRegistry` under `Root` (`IORegistryEntry`).
pub fn register_amfi_service(registry: &Arc<IoRegistry>) -> Arc<RegistryEntry> {
    let svc = Arc::new(AppleMobileFileIntegrityService::new());
    let node = RegistryEntry::with_service(
        "AppleMobileFileIntegrity",
        "com.apple.driver.AppleMobileFileIntegrity",
        svc,
    );
    RegistryEntry::attach_child(registry.root(), Arc::clone(&node));
    node
}
