//! Stage M45 (`v8.0.0` GA) — 100% `#![forbid(unsafe_code)]` `AppleMobileFileIntegrity` (`AMFI`)
//! Kernel Trust Cache, `IORegistry` Service (`AppleMobileFileIntegrity`), Ad-Hoc Mach-O Signer,
//! and BSD `#381 __mac_syscall` Policy Evaluator backing `/usr/libexec/amfid`, `/usr/bin/codesign`, and `dyld`!

pub use crate::amfi_consts::*;
use crate::codesign::{
    build_macho_cs_superblob_execseg, MachOCodeSignature, CS_ADHOC, CS_CDHASH_LEN, CS_RESTRICT,
    CS_RUNTIME, LC_CODE_SIGNATURE,
};
use crate::errno::{BsdResult, Errno};
use crate::mach_fat::unwrap_fat_macho_source;
use crate::proc::BsdProcess;
use crate::vfs::RamFs;
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rio_kit::{
    CountSpec, IoRegistry, MethodArgs, MethodSpec, RegistryEntry, ServiceInstance, SizeSpec,
    TaskCredentials, UserClient,
};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

struct AmfiTrustCacheInner {
    trusted_cdhashes: IrqSpinLock<BTreeSet<[u8; CS_CDHASH_LEN]>>,
    verified_binaries: AtomicU64,
    mac_policy_queries: AtomicU64,
}

static GLOBAL_AMFI_CACHE: IrqSpinLock<Option<Arc<AmfiTrustCacheInner>>> = IrqSpinLock::new(None);

fn global_amfi_inner() -> Arc<AmfiTrustCacheInner> {
    let mut g = GLOBAL_AMFI_CACHE.lock();
    if let Some(existing) = g.as_ref() {
        return Arc::clone(existing);
    }
    let created = Arc::new(AmfiTrustCacheInner {
        trusted_cdhashes: IrqSpinLock::new(BTreeSet::new()),
        verified_binaries: AtomicU64::new(0),
        mac_policy_queries: AtomicU64::new(0),
    });
    *g = Some(Arc::clone(&created));
    created
}

/// Records a verified 20-byte `CDHash` in the kernel `AMFI` trust cache.
pub fn record_trusted_cdhash(cdhash: [u8; CS_CDHASH_LEN]) {
    if cdhash == [0u8; CS_CDHASH_LEN] {
        return;
    }
    let inner = global_amfi_inner();
    inner.trusted_cdhashes.lock().insert(cdhash);
    inner.verified_binaries.fetch_add(1, Ordering::Relaxed);
}

/// Returns `true` if `cdhash` has been validated and cached in the kernel `AMFI` trust store.
pub fn is_cdhash_in_trust_cache(cdhash: &[u8; CS_CDHASH_LEN]) -> bool {
    global_amfi_inner().trusted_cdhashes.lock().contains(cdhash)
}

/// Performs full-file `LC_CODE_SIGNATURE` + `CS_CodeDirectory` all-page SHA-256 verification
/// on `vfs_path` and caches its `CDHash` in the `AMFI` trust cache!
pub fn verify_and_cache_macho_path(
    vfs: &RamFs,
    vfs_path: &str,
) -> BsdResult<(MachOCodeSignature, usize)> {
    let src = vfs.open_file_page_source(vfs_path)?;
    let is_platform = vfs_path.starts_with("/bin/")
        || vfs_path.starts_with("/sbin/")
        || vfs_path.starts_with("/usr/")
        || vfs_path.starts_with("/System/");
    let sig = MachOCodeSignature::extract_from_source(&src, is_platform).ok_or(Errno::Ebadexec)?;
    let verified_pages = sig.verify_all_source_pages(&src)?;
    record_trusted_cdhash(sig.cdhash);
    Ok((sig, verified_pages))
}

/// Re-signs a 64-bit Mach-O binary (`src_path` -> `dst_path`) with an Apple `v0x20400` SHA-256
/// `CS_CodeDirectory` (`CS_ADHOC`) + updated `__LINKEDIT` bounds and registers its `CDHash` in `AMFI`,
/// enabling offline static cryptographic verification by unmodified Apple `/usr/bin/codesign -v -v`!
pub fn provision_adhoc_signed_macho_copy(
    vfs: &RamFs,
    src_path: &str,
    dst_path: &str,
    identity: &str,
) -> BsdResult<MachOCodeSignature> {
    let raw_src = vfs.open_file_page_source(src_path)?;
    let slice_src = unwrap_fat_macho_source(raw_src)?;
    let flen = slice_src.file_len() as usize;
    if !(64..=16 * 1024 * 1024).contains(&flen) {
        return Err(Errno::Ebadexec);
    }
    let mut img = vec![0u8; flen];
    let got = slice_src
        .read_at(0, &mut img)
        .map_err(Errno::from_kern_return)?;
    if got != flen || u32::from_le_bytes(img[0..4].try_into().unwrap()) != 0xFEED_FACF {
        return Err(Errno::Ebadexec);
    }
    let ncmds = u32::from_le_bytes(img[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(img[20..24].try_into().unwrap()) as usize;
    let end = (32 + sizeofcmds).min(img.len());

    let mut text_off = 0u64;
    let mut text_sz = 4096u64;
    let mut linkedit_cmd_off: Option<usize> = None;
    let mut linkedit_fileoff = 0u64;
    let mut cs_cmd_off: Option<usize> = None;
    let mut cs_dataoff = 0usize;

    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > end {
            break;
        }
        let cmd = u32::from_le_bytes(img[off..off + 4].try_into().unwrap());
        let cmdsz = u32::from_le_bytes(img[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsz < 8 || off + cmdsz > end {
            break;
        }
        if cmd == 0x19 && cmdsz >= 72 {
            let seg = &img[off + 8..off + 24];
            let f_off = u64::from_le_bytes(img[off + 40..off + 48].try_into().unwrap());
            let f_sz = u64::from_le_bytes(img[off + 48..off + 56].try_into().unwrap());
            if seg.starts_with(b"__TEXT\0") {
                text_off = f_off;
                text_sz = f_sz;
            } else if seg.starts_with(b"__LINKEDIT\0") {
                linkedit_cmd_off = Some(off);
                linkedit_fileoff = f_off;
            }
        } else if cmd == LC_CODE_SIGNATURE && cmdsz >= 16 {
            cs_cmd_off = Some(off);
            cs_dataoff = u32::from_le_bytes(img[off + 8..off + 12].try_into().unwrap()) as usize;
        }
        off += cmdsz;
    }

    let (le_off, sig_cmd) = match (linkedit_cmd_off, cs_cmd_off) {
        (Some(l), Some(c)) if cs_dataoff > 0 && cs_dataoff <= img.len() => (l, c),
        _ => return Err(Errno::Ebadexec),
    };
    img.truncate(cs_dataoff);

    let probe_sb = build_macho_cs_superblob_execseg(
        &img,
        identity,
        12,
        CS_ADHOC,
        text_off,
        text_sz,
        None,
        None,
    );
    let sb_len = probe_sb.len();
    let new_file_len = (cs_dataoff + sb_len) as u64;
    let new_le_filesz = new_file_len.saturating_sub(linkedit_fileoff);
    let new_le_vmsz = (new_le_filesz + 0xFFFu64) & !0xFFFu64;

    img[le_off + 32..le_off + 40].copy_from_slice(&new_le_vmsz.to_le_bytes());
    img[le_off + 48..le_off + 56].copy_from_slice(&new_le_filesz.to_le_bytes());
    img[sig_cmd + 12..sig_cmd + 16].copy_from_slice(&(sb_len as u32).to_le_bytes());

    let final_sb = build_macho_cs_superblob_execseg(
        &img,
        identity,
        12,
        CS_ADHOC,
        text_off,
        text_sz,
        None,
        None,
    );
    img.extend_from_slice(&final_sb);
    vfs.insert_file_with_mode(dst_path, 0o100755, img)?;
    let (sig, _) = verify_and_cache_macho_path(vfs, dst_path)?;
    Ok(sig)
}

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
        return Ok(0);
    }
    let policy = proc
        .task
        .vm
        .lock()
        .read_user_cstring(policy_uptr, 64)
        .unwrap_or_default();

    if policy == "AMFI" {
        match call {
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
                        let cs_flags = proc.code_sig.lock().status_flags;
                        let mask = if (cs_flags & (CS_RESTRICT | CS_RUNTIME)) != 0 {
                            AMFI_DYLD_OUTPUT_ALLOW_AT_PATH
                        } else {
                            AMFI_DYLD_DEFAULT_UNRESTRICTED_MASK
                        };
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
            _ => return Ok(0),
        }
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
