#![forbid(unsafe_code)]

//! Unit tests for the Boot-to-Desktop Program, File & `dyld_shared_cache` 4 KiB Audit Tracer.

use rxnu_bsd::sched::boot_audit::{
    self, DscTrackedPageSource, ACC_EXEC, ACC_OPEN, ACC_STAT, VOL_BIT_DATA, VOL_BIT_SYS,
};
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;
use std::sync::Arc;

struct MemPageSource {
    cid: u64,
    data: Vec<u8>,
}

impl FilePageSource for MemPageSource {
    fn cache_id(&self) -> u64 {
        self.cid
    }
    fn file_len(&self) -> u64 {
        self.data.len() as u64
    }
    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let off = file_offset as usize;
        if off >= self.data.len() || dst.is_empty() {
            return Ok(0);
        }
        let n = (self.data.len() - off).min(dst.len());
        dst[..n].copy_from_slice(&self.data[off..off + n]);
        Ok(n)
    }
}

#[test]
fn test_boot_audit_records_execs_files_and_dsc_4k_bitmap() {
    boot_audit::reset_for_test();
    assert!(!boot_audit::is_enabled());

    // When disabled, nothing is recorded.
    boot_audit::record_exec(1, 0, "/sbin/launchd", "/sbin/launchd");
    boot_audit::record_file_access("/System/Library/CoreServices/Finder.app", VOL_BIT_SYS, ACC_OPEN, 4096);
    assert!(boot_audit::format_summary().contains("unique_execs=0"));
    assert!(boot_audit::format_summary().contains("unique_files=0"));

    // Arm audit and verify exec + file + /dev filter + volume flags.
    boot_audit::control_from_sysctl(2);
    assert!(boot_audit::is_enabled());
    boot_audit::record_exec(1, 0, "/sbin/launchd", "/sbin/launchd");
    boot_audit::record_exec(10, 1, "/usr/bin/env", "/usr/bin/env");
    boot_audit::record_file_access("/dev/null", 0, ACC_OPEN, 0);
    boot_audit::record_file_access(
        "/System/Library/Fonts/SFNS.ttf",
        VOL_BIT_SYS,
        ACC_OPEN | ACC_STAT,
        123_456,
    );
    boot_audit::record_file_access("/usr/local/bin/git", VOL_BIT_DATA, ACC_EXEC, 999_000);

    let files_dump = boot_audit::format_files();
    assert!(!files_dump.contains("/dev/null"), "pseudo /dev paths must be excluded");
    assert!(files_dump.contains("sys\tOS\t123456\t1\t") && files_dump.contains("/System/Library/Fonts/SFNS.ttf"));
    assert!(files_dump.contains("data\tX\t999000\t1\t") && files_dump.contains("/usr/local/bin/git"));

    let execs_dump = boot_audit::format_execs();
    assert!(execs_dump.contains("/sbin/launchd"));
    assert!(execs_dump.contains("/usr/bin/env"));

    // Dedicated dyld_shared_cache 4 KiB page tracking + RLE dump.
    let dsc_path = "/System/Library/dyld/dyld_shared_cache_x86_64h";
    assert!(boot_audit::is_dyld_cache_path(dsc_path));
    let raw: Arc<dyn FilePageSource> = Arc::new(MemPageSource {
        cid: 0xDEAD_BEEF,
        data: vec![0x5Au8; 64 * 4096],
    });
    let tracker = boot_audit::register_dsc_subcache(dsc_path, raw.file_len()).unwrap();
    // Direct header read (page 0)
    tracker.mark_direct_read_range(0, 512);
    // Register segment covering pages 0..32
    boot_audit::record_dsc_segment(
        tracker.index,
        0x7FF8_0000_0000,
        0x7FF8_0020_0000,
        0x0020_0000,
        32 * 4096,
        0,
        5,
        5,
        false,
    );
    // Fault pages 2..5 and page 10 via DscTrackedPageSource
    let tracked = DscTrackedPageSource::new(Arc::clone(&raw), Arc::clone(&tracker));
    assert_eq!(tracked.cache_id(), 0xDEAD_BEEF);
    let mut buf3 = vec![0u8; 3 * 4096];
    assert_eq!(tracked.read_at(2 * 4096, &mut buf3).unwrap(), 3 * 4096);
    let mut buf1 = vec![0u8; 4096];
    assert_eq!(tracked.read_at(10 * 4096, &mut buf1).unwrap(), 4096);

    let dsc_map = boot_audit::format_dsc_map();
    assert!(dsc_map.contains("F\t0\t262144\t64\t4\t1\t5\t/System/Library/dyld/dyld_shared_cache_x86_64h"));
    assert!(dsc_map.contains("S\t0\t0x7ff800000000\t0x7ff800200000\t0x200000\t0x20000\t0x0\t5\t5\t0\t5\t32"));

    let dsc_ranges = boot_audit::format_dsc_ranges();
    assert!(dsc_ranges.contains("0\tfault\t2\t3\t0x2000\t0x3000\n"));
    assert!(dsc_ranges.contains("0\tfault\t10\t1\t0xa000\t0x1000\n"));
    assert!(dsc_ranges.contains("0\tread\t0\t1\t0x0\t0x1000\n"));

    // Reset clears everything and stays enabled.
    boot_audit::control_from_sysctl(2);
    assert!(boot_audit::is_enabled());
    assert!(boot_audit::format_summary().contains("unique_execs=0"));
    assert!(boot_audit::format_summary().contains("dsc_subcaches=0"));

    boot_audit::reset_for_test();
}
