use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn stage_optional_blob(out_dir: &Path, env_key: &str, out_name: &str, enabled: bool) {
    println!("cargo:rerun-if-env-changed={}", env_key);
    let dst = out_dir.join(out_name);
    if enabled {
        if let Ok(src_path) = env::var(env_key) {
            if !src_path.is_empty() {
                if let Ok(bytes) = fs::read(&src_path) {
                    println!("cargo:rerun-if-changed={}", src_path);
                    fs::write(&dst, &bytes).expect("write staged blob");
                    return;
                }
            }
        }
    }
    fs::write(&dst, b"").expect("write empty fallback blob");
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let core_enabled = env::var_os("CARGO_FEATURE_EMBEDDED_CORE_TOOLS").is_some();
    let test_enabled = env::var_os("CARGO_FEATURE_EMBEDDED_TEST_TOOLS").is_some();

    // Layer 0: Core Darwin userland compatibility utilities ONLY (4 binaries, ~68 KiB total).
    // All 144+ `*ctl.macho` test binaries are decoupled onto the external `RXNUTD01` SATA Port 4 test disk!
    stage_optional_blob(&out_dir, "RXNU_CODESIGN_ALLOCATE_MACHO", "codesign_allocate.macho", core_enabled);
    stage_optional_blob(&out_dir, "RXNU_VM_STAT_MACHO", "vm_stat.macho", core_enabled);
    stage_optional_blob(&out_dir, "RXNU_XATTR_MACHO", "xattr.macho", core_enabled);
    stage_optional_blob(&out_dir, "RXNU_SANDBOX_EXEC_MACHO", "sandbox_exec.macho", core_enabled);

    // Layer 1 (Optional off-by-default Cargo feature `--features embedded-test-tools`):
    stage_optional_blob(&out_dir, "RXNU_TEST_TOOLS_IMG", "rxnu_test_tools.img", test_enabled);
}
