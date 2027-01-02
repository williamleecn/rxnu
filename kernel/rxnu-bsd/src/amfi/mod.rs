#![forbid(unsafe_code)]

//! Stage M45 (`v8.0.0` GA), Stage M50 (`v9.0.0` GA), Phase LIII (`M263`) & Phase LXII (`M306`) —
//! 100% `#![forbid(unsafe_code)]` `AppleMobileFileIntegrity` (`AMFI`) Kernel Trust Cache,
//! `IORegistry` Service, Ad-Hoc Mach-O Signer, Compatibility `MH_DYLIB` Synthesizer,
//! Darwin 25 Boot-Args / Sysctl Dyld Policy Engine, and BSD `#381 __mac_syscall` Policy Router.

mod dyld_policy_bootargs;
mod quarantine_resp;
mod stub_mac_iokit;
pub use self::dyld_policy_bootargs::*;
pub use self::stub_mac_iokit::*;
pub use crate::amfi_consts::*;

use crate::codesign::{
    build_macho_cs_superblob_execseg, MachOCodeSignature, CS_ADHOC, CS_CDHASH_LEN,
    LC_CODE_SIGNATURE,
};
use crate::errno::{BsdResult, Errno};
use crate::mach_fat::unwrap_fat_macho_source;
use crate::vfs::RamFs;
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

pub const AMFI_TRUST_SHARDS: usize = 16;

#[repr(align(64))]
struct AlignedAmfiTrustShard(IrqRwLock<BTreeSet<[u8; CS_CDHASH_LEN]>>);

impl AlignedAmfiTrustShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeSet::new()))
    }
}

#[inline]
pub fn amfi_trust_shard_align_bytes() -> usize {
    core::mem::align_of::<AlignedAmfiTrustShard>()
}

#[inline]
fn amfi_trust_shard_index(cdhash: &[u8; CS_CDHASH_LEN]) -> usize {
    let mut z = u64::from_le_bytes([
        cdhash[0], cdhash[1], cdhash[2], cdhash[3], cdhash[4], cdhash[5], cdhash[6], cdhash[7],
    ])
    .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (AMFI_TRUST_SHARDS - 1)
}

struct AmfiTrustCacheCompat {
    shards: Arc<[AlignedAmfiTrustShard; AMFI_TRUST_SHARDS]>,
    active_cdhashes: Arc<AtomicUsize>,
}

impl AmfiTrustCacheCompat {
    #[inline]
    pub(crate) fn read(&self) -> &Self {
        self
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn lock(&self) -> &Self {
        self
    }

    #[inline]
    pub(crate) fn contains(&self, cdhash: &[u8; CS_CDHASH_LEN]) -> bool {
        if self.active_cdhashes.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.shards[amfi_trust_shard_index(cdhash)]
            .0
            .read()
            .contains(cdhash)
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.active_cdhashes.load(Ordering::Acquire)
    }
}

struct AmfiTrustCacheInner {
    shards: Arc<[AlignedAmfiTrustShard; AMFI_TRUST_SHARDS]>,
    active_cdhashes: Arc<AtomicUsize>,
    trusted_cdhashes: AmfiTrustCacheCompat,
    verified_binaries: AtomicU64,
    mac_policy_queries: AtomicU64,
}

static HAS_GLOBAL_AMFI_CACHE: AtomicBool = AtomicBool::new(false);
static AMFI_ACTIVE_CDHASHES: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_AMFI_CACHE: IrqRwLock<Option<Arc<AmfiTrustCacheInner>>> = IrqRwLock::new(None);

fn global_amfi_inner() -> Arc<AmfiTrustCacheInner> {
    if HAS_GLOBAL_AMFI_CACHE.load(Ordering::Acquire) {
        if let Some(existing) = GLOBAL_AMFI_CACHE.read().as_ref() {
            return Arc::clone(existing);
        }
    }
    let mut g = GLOBAL_AMFI_CACHE.write();
    if let Some(existing) = g.as_ref() {
        return Arc::clone(existing);
    }
    let shards = Arc::new([
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
        AlignedAmfiTrustShard::new(),
    ]);
    let active_cdhashes = Arc::new(AtomicUsize::new(0));
    let created = Arc::new(AmfiTrustCacheInner {
        trusted_cdhashes: AmfiTrustCacheCompat {
            shards: Arc::clone(&shards),
            active_cdhashes: Arc::clone(&active_cdhashes),
        },
        shards,
        active_cdhashes,
        verified_binaries: AtomicU64::new(0),
        mac_policy_queries: AtomicU64::new(0),
    });
    *g = Some(Arc::clone(&created));
    HAS_GLOBAL_AMFI_CACHE.store(true, Ordering::Release);
    created
}

/// Records a verified 20-byte `CDHash` in the kernel `AMFI` trust cache.
pub fn record_trusted_cdhash(cdhash: [u8; CS_CDHASH_LEN]) {
    if cdhash == [0u8; CS_CDHASH_LEN] {
        return;
    }
    let inner = global_amfi_inner();
    let mut shard = inner.shards[amfi_trust_shard_index(&cdhash)].0.write();
    if shard.insert(cdhash) {
        inner.active_cdhashes.fetch_add(1, Ordering::Release);
        AMFI_ACTIVE_CDHASHES.fetch_add(1, Ordering::Release);
    }
    inner.verified_binaries.fetch_add(1, Ordering::Relaxed);
}

/// Returns `true` if `cdhash` has been validated and cached in the kernel `AMFI` trust store.
pub fn is_cdhash_in_trust_cache(cdhash: &[u8; CS_CDHASH_LEN]) -> bool {
    if crate::codesign::is_cs_crypto_verify_disabled()
        || is_amfi_allow_any_signature()
        || live_bootargs_allow_amfi_dyld_override()
    {
        return true;
    }
    if !HAS_GLOBAL_AMFI_CACHE.load(Ordering::Acquire)
        || AMFI_ACTIVE_CDHASHES.load(Ordering::Acquire) == 0
    {
        return false;
    }
    let inner = global_amfi_inner();
    let hit = inner.shards[amfi_trust_shard_index(cdhash)]
        .0
        .read()
        .contains(cdhash);
    hit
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
    let bypass = crate::codesign::is_cs_crypto_verify_disabled();
    let sig = match MachOCodeSignature::extract_from_source(&src, is_platform) {
        Some(s) => s,
        None if bypass => MachOCodeSignature::default(),
        None => return Err(Errno::Ebadexec),
    };
    let verified_pages = if bypass {
        0
    } else {
        sig.verify_all_source_pages(&src)?
    };
    record_trusted_cdhash(sig.cdhash);
    let mut hdr_probe = [0u8; 4096];
    if let Ok(got) = src.read_at(0, &mut hdr_probe) {
        if let Some(uuid) = vfs.uuid_policy.extract_macho_lc_uuid(&hdr_probe[..got]) {
            let mask = if is_platform {
                crate::uuid_policy_consts::ENTITLEMENT_TASK_FOR_PID_ALLOW
                    | crate::uuid_policy_consts::ENTITLEMENT_NETWORK_CLIENT
                    | crate::uuid_policy_consts::ENTITLEMENT_SANDBOX_EXEMPT
                    | crate::uuid_policy_consts::ENTITLEMENT_KAS_INFO_ALLOW
            } else {
                crate::uuid_policy_consts::ENTITLEMENT_NETWORK_CLIENT
            };
            vfs.uuid_policy.cache_uuid_entitlements(uuid, mask);
        }
    }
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

/// Signs any 64-bit Mach-O image (whether or not it already carries `LC_CODE_SIGNATURE`) with an
/// Apple `v0x20400` SHA-256 `CS_CodeDirectory` (`CS_ADHOC`) using `codesign_alloc::assure_macho64_signature_space`!
pub fn sign_macho64_bytes_adhoc(raw_macho: &[u8], identity: &str) -> BsdResult<Vec<u8>> {
    let mut base = crate::codesign_alloc::remove_macho64_signature_space(raw_macho)?;
    if base.len() < 32 || u32::from_le_bytes(base[0..4].try_into().unwrap()) != 0xFEED_FACF {
        return Err(Errno::Ebadexec);
    }
    let ncmds = u32::from_le_bytes(base[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(base[20..24].try_into().unwrap()) as usize;
    let end = (32 + sizeofcmds).min(base.len());
    let mut text_off = 0u64;
    let mut text_sz = 4096u64;
    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > end {
            break;
        }
        let cmd = u32::from_le_bytes(base[off..off + 4].try_into().unwrap());
        let cmdsz = u32::from_le_bytes(base[off + 4..off + 8].try_into().unwrap()) as usize;
        if cmdsz < 8 || off + cmdsz > end {
            break;
        }
        if cmd == 0x19 && cmdsz >= 72 && base[off + 8..off + 24].starts_with(b"__TEXT\0") {
            text_off = u64::from_le_bytes(base[off + 40..off + 48].try_into().unwrap());
            text_sz = u64::from_le_bytes(base[off + 48..off + 56].try_into().unwrap());
        }
        off += cmdsz;
    }

    let aligned_code_end = (base.len() + 15) & !15usize;
    base.resize(aligned_code_end, 0);
    let probe_sb =
        build_macho_cs_superblob_execseg(&base, identity, 12, CS_ADHOC, text_off, text_sz, None, None);
    let alloc_len = (probe_sb.len() + 15) & !15usize;
    let mut allocated = crate::codesign_alloc::assure_macho64_signature_space(&base, alloc_len)?;
    let sig_off = allocated.len().saturating_sub(alloc_len);
    let final_sb = build_macho_cs_superblob_execseg(
        &allocated[..sig_off], identity, 12, CS_ADHOC, text_off, text_sz, None, None,
    );
    allocated[sig_off..sig_off + final_sb.len()].copy_from_slice(&final_sb);
    Ok(allocated)
}

/// Signs `raw_macho` ad-hoc (`CS_ADHOC`), writes it to `dst_path` (`0o100755`), and registers its `CDHash` in `AMFI`!
pub fn provision_adhoc_signed_macho_bytes(
    vfs: &RamFs,
    dst_path: &str,
    raw_macho: &[u8],
    identity: &str,
) -> BsdResult<MachOCodeSignature> {
    let signed = sign_macho64_bytes_adhoc(raw_macho, identity)?;
    vfs.insert_file_with_mode(dst_path, 0o100755, signed)?;
    let (sig, _) = verify_and_cache_macho_path(vfs, dst_path)?;
    Ok(sig)
}

/// Builds a `< 0.2 ms` self-contained 64-bit `MH_EXECUTE | MH_PIE` `exit(0)` Mach-O binary signed with `CS_CodeDirectory`
/// (`xor edi, edi; mov eax, 0x02000001; syscall`), eliminating `8.6s` of `/bin/sh` + `dyld` boot-task overhead!
pub fn build_adhoc_signed_static_exit0_macho(identity: &str) -> BsdResult<Vec<u8>> {
    let base_va: u64 = 0x0000_0001_0000_0000;
    let mut cmds = Vec::with_capacity(352);
    let push_seg =
        |c: &mut Vec<u8>, name: &[u8], va: u64, vmsz: u64, foff: u64, fsz: u64, prot: u32| {
            c.extend_from_slice(&0x19u32.to_le_bytes());
            c.extend_from_slice(&72u32.to_le_bytes());
            let mut nb = [0u8; 16];
            nb[..name.len()].copy_from_slice(name);
            c.extend_from_slice(&nb);
            c.extend_from_slice(&va.to_le_bytes());
            c.extend_from_slice(&vmsz.to_le_bytes());
            c.extend_from_slice(&foff.to_le_bytes());
            c.extend_from_slice(&fsz.to_le_bytes());
            c.extend_from_slice(&prot.to_le_bytes());
            c.extend_from_slice(&prot.to_le_bytes());
            c.extend_from_slice(&0u64.to_le_bytes());
        };
    push_seg(&mut cmds, b"__PAGEZERO", 0, base_va, 0, 0, 0);
    push_seg(&mut cmds, b"__TEXT", base_va, 0x1000, 0, 0x1000, 5);
    push_seg(&mut cmds, b"__DATA", base_va + 0x1000, 0x1000, 0x1000, 0x1000, 3);
    push_seg(&mut cmds, b"__LINKEDIT", base_va + 0x2000, 0x4000, 0x2000, 0x40, 1);
    cmds.extend_from_slice(&0x8000_0028u32.to_le_bytes()); // LC_MAIN
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(&0x200u64.to_le_bytes());
    cmds.extend_from_slice(&(64u64 * 1024).to_le_bytes());
    cmds.extend_from_slice(&0x1Bu32.to_le_bytes()); // LC_UUID
    cmds.extend_from_slice(&24u32.to_le_bytes());
    cmds.extend_from_slice(b"RXNU_FASTEXIT046");

    let mut raw = vec![0u8; 0x2040];
    raw[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    raw[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
    raw[8..12].copy_from_slice(&3u32.to_le_bytes());
    raw[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    raw[16..20].copy_from_slice(&6u32.to_le_bytes());
    raw[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
    raw[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE
    raw[32..32 + cmds.len()].copy_from_slice(&cmds);
    let code: [u8; 11] = [0x31, 0xFF, 0xB8, 0x01, 0x00, 0x00, 0x02, 0x0F, 0x05, 0x0F, 0x0B];
    raw[0x200..0x200 + code.len()].copy_from_slice(&code);
    sign_macho64_bytes_adhoc(&raw, identity)
}
