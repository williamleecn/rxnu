#![forbid(unsafe_code)]

//! Mounted APFS `SystemVersion.plist` Darwin OS Identity Resolver, 144-byte `stat64`
//! Wire Encoder, `dirfd` Path Resolver, and Re-exported `sysctlbyname` Name-to-MIB Lookup Table.

#[allow(unused_imports)]
use super::*;
#[path = "darwin_ident_p63.rs"]
mod darwin_ident_p63;
pub(in crate::syscall) use self::darwin_ident_p63::map_sysctl_name_to_mib;

use crate::errno::BsdResult;
use crate::proc::BsdProcess;
use crate::syscall::consts::AT_FDCWD_DARWIN;
use crate::vfs::{resolve_cwd_path, VfsStatInfo};
use alloc::string::String;
use alloc::vec::Vec;

const SYSTEM_VERSION_PLIST_PATH: &str = "/System/Library/CoreServices/SystemVersion.plist";

#[derive(Clone)]
pub(super) struct DynamicDarwinOsIdentity {
    pub(super) osrelease_nul: Vec<u8>,
    pub(super) osversion_nul: Vec<u8>,
    pub(super) osproductversion_nul: Vec<u8>,
    pub(super) kern_version_nul: Vec<u8>,
    pub(super) iossupportversion_nul: Option<Vec<u8>>,
}

static APFS_ROOT_OS_IDENTITY_CACHE: rxnu_hal::sync::IrqRwLock<
    alloc::collections::BTreeMap<u64, Option<DynamicDarwinOsIdentity>>,
> = rxnu_hal::sync::IrqRwLock::new(alloc::collections::BTreeMap::new());

fn derive_darwin_osrelease_from_build(build_ver: &str) -> Option<String> {
    let bytes = build_ver.as_bytes();
    let digit_len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if digit_len == 0 {
        return None;
    }
    let major: u32 = build_ver[..digit_len].parse().ok()?;
    let minor: u32 = match bytes.get(digit_len) {
        Some(&ch) if ch.is_ascii_alphabetic() => (ch.to_ascii_uppercase() - b'A') as u32,
        _ => 0,
    };
    Some(alloc::format!("{}.{}.0", major, minor))
}

fn extract_plist_xml_key_string<'a>(xml: &'a str, target_key: &str) -> Option<&'a str> {
    let mut cursor = xml;
    while let Some(k_pos) = cursor.find("<key>") {
        let after_k = &cursor[k_pos + 5..];
        let k_end = after_k.find("</key>")?;
        let found_key = after_k[..k_end].trim();
        let rest = after_k[k_end + 6..].trim_start();
        if found_key == target_key {
            let after_s = rest.strip_prefix("<string>")?;
            let s_end = after_s.find("</string>")?;
            return Some(after_s[..s_end].trim());
        }
        cursor = rest;
    }
    None
}

fn parse_darwin_system_version_plist(raw: &[u8]) -> Option<DynamicDarwinOsIdentity> {
    let clean = match raw.iter().position(|&b| b == 0) {
        Some(end) => &raw[..end],
        None => raw,
    };
    let xml = core::str::from_utf8(clean)
        .ok()?
        .trim_start_matches('\u{feff}')
        .trim();
    let parsed_dict = rxnu_osserialize::decode_xml_subset(xml).ok();
    let lookup_field = |key: &str| -> Option<String> {
        if let Some(ref d) = parsed_dict {
            if let Some(v) = d.dict_get(key).and_then(|v| v.as_str()) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(String::from(t));
                }
            }
        }
        extract_plist_xml_key_string(xml, key)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };

    let product_ver =
        lookup_field("ProductVersion").or_else(|| lookup_field("ProductUserVisibleVersion"))?;
    if product_ver.starts_with("15.") {
        return None;
    }
    let build_ver = lookup_field("ProductBuildVersion")?;
    let osrelease = derive_darwin_osrelease_from_build(&build_ver)?;
    let ios_ver = lookup_field("iOSSupportVersion");

    Some(DynamicDarwinOsIdentity {
        osrelease_nul: alloc::format!("{}\0", osrelease).into_bytes(),
        osversion_nul: alloc::format!("{}\0", build_ver).into_bytes(),
        osproductversion_nul: alloc::format!("{}\0", product_ver).into_bytes(),
        kern_version_nul: alloc::format!(
            "Darwin Kernel Version {}: RXNU v40.0.0 Pure-Rust x86_64 Framekernel\0",
            osrelease
        )
        .into_bytes(),
        iossupportversion_nul: ios_ver.map(|v| alloc::format!("{}\0", v).into_bytes()),
    })
}

pub(super) fn resolve_mounted_apfs_os_identity(vfs: &crate::vfs::RamFs) -> Option<DynamicDarwinOsIdentity> {
    let apfs_root = vfs.mounted_apfs_root()?;
    let ns = apfs_root.volume_cache_ns;
    if let Some(cached) = APFS_ROOT_OS_IDENTITY_CACHE.read().get(&ns).cloned() {
        return cached;
    }
    let parsed = vfs
        .read_file_bytes(SYSTEM_VERSION_PLIST_PATH)
        .ok()
        .and_then(|bytes| parse_darwin_system_version_plist(&bytes));
    let mut cache = APFS_ROOT_OS_IDENTITY_CACHE.write();
    if let Some(cached) = cache.get(&ns).cloned() {
        return cached;
    }
    if cache.len() >= 64 && !cache.contains_key(&ns) {
        cache.clear();
    }
    cache.insert(ns, parsed.clone());
    parsed
}

pub(crate) fn darwin_var_folder_owner_uid(norm_path: &str) -> Option<u32> {
    const B32: &[u8; 32] = b"0123456789_bcdfghjklmnpqrstvwxyz";
    let rest = norm_path
        .strip_prefix("/private/var/folders/")
        .or_else(|| norm_path.strip_prefix("/var/folders/"))?;
    let (bucket, after_bucket) = rest.split_once('/')?;
    let leaf = after_bucket.split('/').next()?;
    if bucket.len() != 2 || leaf.len() != 30 {
        return None;
    }
    let mut v = 0u64;
    for &ch in &leaf.as_bytes()[22..30] {
        v = (v << 5) | (B32.iter().position(|&c| c == ch)? as u64);
    }
    Some((v & 0xFFFF_FFFF) as u32)
}

pub(in crate::syscall) fn encode_darwin_stat64_info(
    info: VfsStatInfo,
    norm_path: &str,
    dev_id: i32,
    uid: u32,
    gid: u32,
    st_flags: u32,
) -> [u8; 144] {
    let is_dir_or_root_sys = (info.mode & 0o170000) == 0o040000 || info.mode == 0o100600;
    let (eff_uid, eff_gid) = if let Some(owner_uid) = darwin_var_folder_owner_uid(norm_path) {
        (owner_uid, owner_uid)
    } else if is_dir_or_root_sys {
        (0, 0)
    } else {
        (uid, gid)
    };
    let norm_mode = if matches!(norm_path, "/private/var/db/mds" | "/var/db/mds")
        && (info.mode & 0o170000) == 0o040000
    {
        0o040755
    } else {
        info.mode
    };
    let mut b = [0u8; 144];
    b[0..4].copy_from_slice(&dev_id.to_le_bytes());
    b[4..6].copy_from_slice(&norm_mode.to_le_bytes());
    let default_nlink: u16 = if (norm_mode & 0o170000) == 0o040000 { 2 } else { 1 };
    b[6..8].copy_from_slice(&default_nlink.to_le_bytes());
    b[8..16].copy_from_slice(&info.ino.to_le_bytes());
    b[16..20].copy_from_slice(&eff_uid.to_le_bytes());
    b[20..24].copy_from_slice(&eff_gid.to_le_bytes());
    let rdev = crate::macos_cli_top_ps::darwin_rdev_for_dev_path(norm_path, info.ino, norm_mode);
    if rdev != 0 {
        b[24..28].copy_from_slice(&rdev.to_le_bytes());
    }
    let sec: i64 = info.mtime_sec;
    let nsec: i64 = info.mtime_nsec.clamp(0, 999_999_999);
    b[32..40].copy_from_slice(&sec.to_le_bytes());
    b[40..48].copy_from_slice(&nsec.to_le_bytes());
    b[48..56].copy_from_slice(&sec.to_le_bytes());
    b[56..64].copy_from_slice(&nsec.to_le_bytes());
    b[64..72].copy_from_slice(&sec.to_le_bytes());
    b[72..80].copy_from_slice(&nsec.to_le_bytes());
    b[80..88].copy_from_slice(&sec.to_le_bytes());
    b[88..96].copy_from_slice(&nsec.to_le_bytes());
    b[96..104].copy_from_slice(&(info.size as i64).to_le_bytes());
    let blocks = ((info.size + 511) / 512) as i64;
    b[104..112].copy_from_slice(&blocks.to_le_bytes());
    b[112..116].copy_from_slice(&4096i32.to_le_bytes());
    b[116..120].copy_from_slice(&st_flags.to_le_bytes());
    b
}

pub(in crate::syscall) fn resolve_dirfd_path(
    proc: &BsdProcess,
    dirfd: i32,
    raw_path: &str,
) -> BsdResult<String> {
    if raw_path.starts_with('/') {
        return resolve_cwd_path("/", raw_path);
    }
    if dirfd == AT_FDCWD_DARWIN {
        let cwd = proc.cwd.lock().clone();
        return resolve_cwd_path(&cwd, raw_path);
    }
    let base = proc.fds.lock().get_fd_path(dirfd)?;
    resolve_cwd_path(&base, raw_path)
}
