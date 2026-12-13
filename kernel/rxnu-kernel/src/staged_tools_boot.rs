#![forbid(unsafe_code)]

//! Layered Darwin Core Utility Provisioner & External `RXNUTD01` Test-Tools Disk Loader (`v38.0.0`).
//!
//! Architectural Slimming Contract:
//! - `KERNEL.ELF` embeds **0** `*ctl.macho` test utilities by default!
//! - Layer 0 (`embedded-core-tools`, default): embeds only the 4 core Darwin system utilities
//!   (`codesign_allocate`, `vm_stat`, `xattr`, `sandbox-exec`, ~68 KiB total).
//! - Layer 1 (External Test-Tools Disk on Q35 AHCI SATA Port 4 `ide.4`, or optional off-by-default
//!   `embedded-test-tools` feature): dynamically mounts and AMFI-verifies `*ctl.macho` verification
//!   binaries from an `RXNUTD01` block image without bloating `KERNEL.ELF` or `staged_tools_boot.rs`.

use rxnu_bsd::test_tools_disk_consts::{unpack_rxtd_from_block_device, RXTD_SATA_PORT_IDX};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::kprintln;
use rxnu_storage::BlockDevice;

#[cfg(feature = "embedded-core-tools")]
const STAGED_CODESIGN_ALLOCATE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/codesign_allocate.macho"));
#[cfg(feature = "embedded-core-tools")]
const STAGED_VM_STAT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vm_stat.macho"));
#[cfg(feature = "embedded-core-tools")]
const STAGED_XATTR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xattr.macho"));
#[cfg(feature = "embedded-core-tools")]
const STAGED_SANDBOX_EXEC: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sandbox_exec.macho"));

#[cfg(feature = "embedded-test-tools")]
const OPTIONAL_EMBEDDED_TEST_TOOLS_IMG: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu_test_tools.img"));

pub(crate) fn provision_staged_rxnu_tools(vfs: &RamFs) {
    let _ = vfs;
    #[cfg(feature = "embedded-core-tools")]
    {
        if !STAGED_CODESIGN_ALLOCATE.is_empty() {
            let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_bytes(
                vfs,
                "/usr/bin/codesign_allocate",
                STAGED_CODESIGN_ALLOCATE,
                "com.apple.codesign_allocate",
            );
        }
        if !STAGED_VM_STAT.is_empty() && vfs.lookup("/usr/bin/vm_stat").is_err() {
            let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_bytes(
                vfs,
                "/usr/bin/vm_stat",
                STAGED_VM_STAT,
                "com.apple.vm_stat",
            );
        }
        for &(path, bytes, ident) in &[
            ("/usr/bin/xattr", STAGED_XATTR, "com.apple.xattr"),
            (
                "/usr/bin/sandbox-exec",
                STAGED_SANDBOX_EXEC,
                "com.apple.sandbox-exec",
            ),
        ] {
            if !bytes.is_empty() {
                let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_bytes(vfs, path, bytes, ident);
            }
        }
    }

    #[cfg(feature = "embedded-test-tools")]
    {
        if !OPTIONAL_EMBEDDED_TEST_TOOLS_IMG.is_empty() {
            if let Ok((count, bytes)) = rxnu_bsd::test_tools_disk_consts::unpack_rxtd_from_slice(
                vfs,
                OPTIONAL_EMBEDDED_TEST_TOOLS_IMG,
            ) {
                if count > 0 {
                    kprintln!(
                        "[pid 0: kernel_task] Embedded RXNU Test-Tools Feature Archive (RXNUTD01): hydrated {} tools ({} KiB)",
                        count,
                        bytes / 1024
                    );
                }
            }
        }
    }
}

pub(crate) fn mount_external_test_tools_disk(vfs: &RamFs, dev: &dyn BlockDevice) -> usize {
    match unpack_rxtd_from_block_device(vfs, dev) {
        Ok((count, total_bytes)) if count > 0 => {
            kprintln!(
                "[pid 0: kernel_task] External RXNU Test-Tools Disk (SATA port {}, RXNUTD01): mounted {} tools ({} KiB, 0 *ctl embedded in KERNEL.ELF)",
                RXTD_SATA_PORT_IDX,
                count,
                total_bytes.div_ceil(1024)
            );
            count
        }
        Ok(_) => 0,
        Err(reason) => {
            kprintln!(
                "[pid 0: kernel_task] External RXNU Test-Tools Disk (SATA port {}) skipped: {}",
                RXTD_SATA_PORT_IDX,
                reason
            );
            0
        }
    }
}

pub(crate) fn prewarm_amfi_core_and_staged_binaries(vfs: &RamFs) {
    for seed_bin in [
        "/sbin/launchd",
        "/bin/ls",
        "/usr/libexec/amfid",
        "/usr/libexec/diskarbitrationd",
        "/usr/libexec/diskmanagementd",
        "/usr/sbin/diskutil",
        "/usr/libexec/logd",
        "/usr/bin/log",
        "/usr/bin/codesign",
        "/usr/bin/codesign_allocate",
        "/usr/sbin/nvram",
        "/usr/bin/vm_stat",
        "/usr/bin/xattr",
        "/usr/bin/sandbox-exec",
    ] {
        let _ = rxnu_bsd::amfi::verify_and_cache_macho_path(vfs, seed_bin);
    }
}
