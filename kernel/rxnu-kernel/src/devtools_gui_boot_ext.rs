//! Darwin `/private/var/folders` Provisioner, Graphical RecoveryOS CDHash Prewarmer,
//! External Disks + `launchd` Bootstrap, and Tahoe `IOHDIXController` / `dirhelper` Hooks.

use alloc::{format, string::String, sync::Arc};
use rxnu_bsd::{codesign::MachOCodeSignature, vfs::RamFs};
use rxnu_hal::kprintln;
use rxnu_storage::BlockDevice;

use super::{
    mount_external_macos_devtools_disk, RXNUDEV1_DEFAULT_SATA_PORT_IDX,
    RXNUDEV1_MIN_WINDOW_SECTORS,
};

/// Verified Darwin 24 (`macOS 15.2`) `/private/var/folders/<2>/<30>` system & console UID table
/// matching `libsystem_info` (`_mbr_uid_to_uuid @ 0x1223`) and `libsystem_coreservices` (`___user_local_dirname @ 0x14ab`).
pub const DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS: &[(u32, &str)] = &[
    (0, "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000"),
    (55, "/private/var/folders/zz/zyxvpxvq6csfxvn_n000006w00001q"),
    (65, "/private/var/folders/zz/zyxvpxvq6csfxvn_n0000084000021"),
    (88, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b000002r"),
    (89, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000b400002s"),
    (92, ""),
    (200, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000s0000068"),
    (202, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000s800006_"),
    (205, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000sm00006d"),
    (208, ""),
    (240, ""),
    (241, ""),
    (242, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00000y800007k"),
    (261, ""),
    (282, ""),
    (501, "/private/var/folders/zz/zyxvpxvq6csfxvn_n00001ym0000gn"),
];

/// Computes `/private/var/folders/<2>/<30>` matching Darwin `libsystem_info` (`_mbr_uid_to_uuid`)
/// and `libsystem_coreservices` (`___user_local_dirname @ 0x14ab`) bit-for-bit.
#[allow(dead_code)]
pub fn darwin_var_folder_for_uid(uid: u32) -> String {
    let be = uid.to_be_bytes();
    let uuid = [
        0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC,
        0xBB, 0xBB, 0xAA, 0xAA, be[0], be[1], be[2], be[3],
    ];
    darwin_var_folder_for_uuid_uid(uuid, uid)
}

/// Encodes `(uuid[0..16] || uid.to_be_bytes()[0..4])` (`160` bits = `32 x 5`-bit MSB-first symbols)
/// with Apple's vowel-free alphabet `"0123456789_bcdfghjklmnpqrstvwxyz"` into `/private/var/folders/<2>/<30>`.
#[allow(dead_code)]
pub fn darwin_var_folder_for_uuid_uid(uuid: [u8; 16], uid: u32) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789_bcdfghjklmnpqrstvwxyz";
    let mut raw = [0u8; 20];
    raw[..16].copy_from_slice(&uuid);
    raw[16..20].copy_slice_be_u32_fallback(uid);
    let mut out = String::with_capacity(54);
    out.push_str("/private/var/folders/");
    for chunk_idx in 0..4 {
        let b = &raw[chunk_idx * 5..chunk_idx * 5 + 5];
        let v = ((b[0] as u64) << 32)
            | ((b[1] as u64) << 24)
            | ((b[2] as u64) << 16)
            | ((b[3] as u64) << 8)
            | (b[4] as u64);
        for step in 0..8 {
            let idx = ((v >> (35 - step * 5)) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
            if chunk_idx == 0 && step == 1 {
                out.push('/');
            }
        }
    }
    out
}

trait CopyBeU32Ext {
    fn copy_slice_be_u32_fallback(&mut self, val: u32);
}

impl CopyBeU32Ext for [u8] {
    #[inline]
    fn copy_slice_be_u32_fallback(&mut self, val: u32) {
        self.copy_from_slice(&val.to_be_bytes());
    }
}

#[inline]
fn mkdir_with_mode(vfs: &RamFs, path: &str, mode: u16) {
    let _ = vfs.mkdir(path);
    let _ = vfs.chmod_path(path, mode, false);
}

/// Pre-creates Darwin `bsd.dirhelper` `/private/var/folders/<2>/<30>/{0,T,C,X,"Cleanup At Startup"}`
/// hierarchies with exact `0o0755` bucket/leaf permissions and `0o0700` private subdirectory permissions
/// so `libsystem_coreservices` (`__dirhelper_internal` & `___create_or_fix_relative_directory`) succeeds
/// in-process without `com.apple.bsd.dirhelper` Mach IPC roundtrips.
#[allow(dead_code)]
pub fn provision_darwin_var_folders_for_uids(vfs: &RamFs, entries: &[(u32, &str)]) {
    let _ = vfs.mkdir("/private");
    let _ = vfs.mkdir("/private/var");
    mkdir_with_mode(vfs, "/private/var/folders", 0o0755);

    for &(uid, raw_spec) in entries {
        let trimmed = raw_spec.trim_matches('/');
        let base = if trimmed.is_empty() {
            darwin_var_folder_for_uid(uid)
        } else if let Some(rest) = raw_spec.strip_prefix("/private/var/folders/") {
            let clean = rest.trim_matches('/');
            if clean.is_empty() { darwin_var_folder_for_uid(uid) } else { format!("/private/var/folders/{}", clean) }
        } else if let Some(rest) = raw_spec.strip_prefix("/var/folders/") {
            let clean = rest.trim_matches('/');
            if clean.is_empty() { darwin_var_folder_for_uid(uid) } else { format!("/private/var/folders/{}", clean) }
        } else if trimmed.contains('/') {
            format!("/private/var/folders/{}", trimmed)
        } else if trimmed.len() >= 2 {
            format!("/private/var/folders/{}/{}", &trimmed[..2], trimmed)
        } else {
            darwin_var_folder_for_uid(uid)
        };

        if let Some(parent_slash) = base.rfind('/') {
            if parent_slash > "/private/var/folders".len() {
                mkdir_with_mode(vfs, &base[..parent_slash], 0o0755);
            }
        }
        mkdir_with_mode(vfs, &base, 0o0755);

        for sub in ["0", "T", "C", "X"] {
            mkdir_with_mode(vfs, &format!("{}/{}", base, sub), 0o0700);
        }
        mkdir_with_mode(vfs, &format!("{}/Cleanup At Startup", base), 0o0755);

        if uid == 88 {
            mkdir_with_mode(vfs, &format!("{}/T/com.apple.WindowServer", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/C/com.apple.WindowServer", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/T/WindowServer", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/C/WindowServer", base), 0o0700);
        } else if uid == 0 {
            mkdir_with_mode(vfs, &format!("{}/T/com.apple.tccd", base), 0o0700);
            mkdir_with_mode(vfs, &format!("{}/C/com.apple.tccd", base), 0o0700);
        }
    }
}

fn prewarm_gui_recovery_cdhashes(vfs: &RamFs) {
    for gui_bin in [
        "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
        "/usr/libexec/hidd", "/usr/libexec/recoveryosd", "/usr/sbin/securityd",
        "/usr/libexec/runningboardd", "/System/Library/PrivateFrameworks/TCC.framework/Support/tccd",
        "/System/Library/CoreServices/RecoveryOS Agent.app/Contents/MacOS/RecoveryOS Agent",
        "/System/Library/CoreServices/Language Chooser.app/Contents/MacOS/Language Chooser",
        "/System/Installation/CDIS/Recovery Springboard.app/Contents/MacOS/Recovery Springboard",
        "/System/Installation/CDIS/launchprogresswindow",
        "/usr/sbin/systemkeychain",
    ] {
        if let Ok(src) = vfs.open_file_page_source(gui_bin) {
            let _ = MachOCodeSignature::verify_page0_and_extract(&src, true);
        }
    }
}

/// Mounts SATA Port 4 `RXNUTD01` test/sentinel disk, applies the declarative `RXNUOVL1`
/// GPT Partition 2 rootfs overlay from `BaseSystem_15.2_rxnu.img` (selecting CLI vs GUI
/// profile via `/usr/bin/rxnu_gui_mode`), provisions Darwin `/private/var/folders`, and
/// demand-mounts SATA Port 5 `RXNUDEV1` macOS `x86_64` DevTools at `/usr/local`.
pub(crate) fn bootstrap_external_disks_and_launchd(
    vfs: &RamFs,
    root_disk: Option<Arc<dyn BlockDevice>>,
    ahci_uc: Option<Arc<dyn rio_kit::UserClient>>,
) -> bool {
    if let Some(ref uc) = ahci_uc {
        let test_disk = crate::production_boot::ProdSataBlockDevice {
            uc: Arc::clone(uc),
            port_idx: rxnu_bsd::test_tools_disk_consts::RXTD_SATA_PORT_IDX,
            total_sectors: 65_536,
            dma_reads: core::sync::atomic::AtomicU64::new(0),
        };
        let _ = crate::staged_tools_boot::mount_external_test_tools_disk(vfs, &test_disk);
    }
    let no_cs_verify_sentinel = vfs.lookup_ex("/usr/bin/rxnu_no_cs_verify", false).is_ok();
    if no_cs_verify_sentinel && !rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
        rxnu_bsd::codesign::set_cs_crypto_verify_disabled(true);
        kprintln!(
            "[pid 0: kernel_task] Fast-dev switch active (/usr/bin/rxnu_no_cs_verify): cryptographic code-signature SHA-256 verification disabled"
        );
    }
    let gui_mode = vfs.lookup_ex("/usr/bin/rxnu_gui_mode", false).is_ok();
    if gui_mode {
        kprintln!("[pid 0: kernel_task] RXNU Graphical RecoveryOS mode active (/usr/bin/rxnu_gui_mode)");
    }

    if let Some(ref disk) = root_disk {
        match rxnu_bsd::rootfs_overlay::mount_gpt_rootfs_overlay(vfs, disk, gui_mode) {
            Ok(stats) => {
                kprintln!(
                    "[pid 0: kernel_task] Mounted RXNUOVL1 rootfs overlay (profile={}, eager={} files, lazy={} files / {} MiB demand-paged, dirs={}, whiteouts={}, pruned={}, stubs={})",
                    if gui_mode { "gui" } else { "cli" },
                    stats.eager_files,
                    stats.lazy_files,
                    stats.lazy_logical_bytes / (1024 * 1024),
                    stats.dirs,
                    stats.whiteouts,
                    stats.pruned_entries,
                    stats.exit0_stubs
                );
            }
            Err(reason) => {
                kprintln!(
                    "[pid 0: kernel_task] WARNING: RXNUOVL1 rootfs overlay not mounted ({}) — rebuild root image with `python3 scripts/build_rxnu_rootfs_img.py`!",
                    reason
                );
            }
        }
    }

    provision_darwin_var_folders_for_uids(vfs, DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS);
    crate::staged_tools_boot::provision_staged_rxnu_tools(vfs);
    vfs.enable_oslog_device();
    if gui_mode && !rxnu_bsd::codesign::is_cs_crypto_verify_disabled() {
        prewarm_gui_recovery_cdhashes(vfs);
    }

    if let Some(uc) = ahci_uc {
        let devtools_disk: Arc<dyn BlockDevice> = Arc::new(crate::production_boot::ProdSataBlockDevice {
            uc,
            port_idx: RXNUDEV1_DEFAULT_SATA_PORT_IDX,
            total_sectors: RXNUDEV1_MIN_WINDOW_SECTORS,
            dma_reads: core::sync::atomic::AtomicU64::new(0),
        });
        let _ = mount_external_macos_devtools_disk(vfs, devtools_disk);
    }
    gui_mode
}

static HAS_PROD_TAHOE_HOOK_CTX: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static PROD_TAHOE_HOOK_CTX: rxnu_hal::sync::IrqRwLock<
    Option<(Arc<rio_kit::IoRegistry>, Arc<RamFs>)>,
> = rxnu_hal::sync::IrqRwLock::new(None);

#[inline]
fn get_prod_tahoe_hook_ctx() -> Option<(Arc<rio_kit::IoRegistry>, Arc<RamFs>)> {
    if !HAS_PROD_TAHOE_HOOK_CTX.load(core::sync::atomic::Ordering::Acquire) {
        return None;
    }
    PROD_TAHOE_HOOK_CTX.read().clone()
}

fn prod_hdix_attach_hook(req: rio_kit::HdixRamDiskRequest) -> Result<u32, rxnu_mach::KernReturn> {
    let ctx_opt = get_prod_tahoe_hook_ctx();
    let Some((reg, vfs)) = ctx_opt else {
        return Err(rxnu_mach::KernReturn::Failure);
    };
    let (bsd_unit, _bsd_name, _blk_dev) =
        rxnu_bsd::vfs::hdix_ramdisk::provision_dynamic_ramdisk_in_vfs(
            &vfs,
            req.sectors_512,
            req.block_size,
        )
        .map_err(|_| rxnu_mach::KernReturn::NoSpace)?;
    rio_kit::attach_hdix_iomedia_subtree(
        &req.hdix_entry,
        &reg,
        bsd_unit,
        bsd_unit,
        req.sectors_512.saturating_mul(512),
        req.block_size,
        &req.unique_id,
        &req.image_path_bytes,
        req.autodiskmount,
        req.system_image,
    );
    Ok(bsd_unit)
}

fn prod_dirhelper_mkdir_hook(uid: u32, subdir: &str) {
    let ctx_opt = get_prod_tahoe_hook_ctx();
    let Some((_reg, vfs)) = ctx_opt else {
        return;
    };
    let spec = DEFAULT_DARWIN_SYSTEM_VAR_FOLDERS
        .iter()
        .find(|&&(u, s)| u == uid && !s.is_empty())
        .map(|&(_, s)| s)
        .unwrap_or("");
    provision_darwin_var_folders_for_uids(&vfs, &[(uid, spec)]);
    let clean = subdir.trim_matches('/');
    if !clean.is_empty() && !clean.contains("..") {
        let base = if spec.is_empty() {
            darwin_var_folder_for_uid(uid)
        } else {
            String::from(spec)
        };
        for bucket in ["0", "T", "C"] {
            mkdir_with_mode(&vfs, &format!("{}/{}/{}", base, bucket, clean), 0o0700);
        }
    }
}

fn prod_di2_connect_hook(
    req: rio_kit::DiskImages2ConnectRequest,
) -> Result<rio_kit::DiskImages2AttachResult, rxnu_mach::KernReturn> {
    let ctx_opt = get_prod_tahoe_hook_ctx();
    let Some((_reg, vfs)) = ctx_opt else {
        return Err(rxnu_mach::KernReturn::Failure);
    };
    rxnu_bsd::vfs::diskimages2_bridge::connect_diskimages2_device(&vfs, req)
}

fn prod_di2_probe_hook(
    reg: &Arc<rio_kit::IoRegistry>,
    dev_entry: &Arc<rio_kit::RegistryEntry>,
    unit: u32,
    session: &Arc<rio_kit::DiskImages2Session>,
) -> Result<(), rxnu_mach::KernReturn> {
    let ctx_opt = get_prod_tahoe_hook_ctx();
    let Some((_r, vfs)) = ctx_opt else {
        return Err(rxnu_mach::KernReturn::Failure);
    };
    rxnu_bsd::vfs::diskimages2_bridge::probe_diskimages2_partitions(
        &vfs, reg, dev_entry, unit, session,
    )
}

fn prod_di2_close_hook(
    reg: &Arc<rio_kit::IoRegistry>,
    dev_entry: &Arc<rio_kit::RegistryEntry>,
    unit: u32,
) {
    let ctx_opt = get_prod_tahoe_hook_ctx();
    let Some((_r, vfs)) = ctx_opt else {
        return;
    };
    rxnu_bsd::vfs::diskimages2_bridge::close_diskimages2_device(&vfs, reg, dev_entry, unit);
}

pub(crate) fn register_tahoe_hdix_and_dirhelper_hooks(
    registry: &Arc<rio_kit::IoRegistry>,
    vfs: &Arc<RamFs>,
) {
    {
        let mut g = PROD_TAHOE_HOOK_CTX.write();
        *g = Some((Arc::clone(registry), Arc::clone(vfs)));
        HAS_PROD_TAHOE_HOOK_CTX.store(true, core::sync::atomic::Ordering::Release);
    }
    rio_kit::register_mach_port_wake_hook(rxnu_bsd::sched::ap_preempt::wake_hid_mach_port);
    let _ = rio_kit::publish_io_hdix_controller(registry);
    rio_kit::register_hdix_attach_hook(prod_hdix_attach_hook);
    let _ = rio_kit::publish_apple_disk_images_controller(registry);
    rio_kit::register_diskimages2_hooks(rio_kit::DiskImages2Hooks {
        on_connect: prod_di2_connect_hook,
        on_probe: prod_di2_probe_hook,
        on_close: prod_di2_close_hook,
    });
    rxnu_mig_iokit::IokitMigServer::register_dirhelper_mkdir_hook(prod_dirhelper_mkdir_hook);
}
