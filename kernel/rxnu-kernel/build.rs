use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=RXNU_CODESIGN_ALLOCATE_MACHO");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let dst = out_dir.join("codesign_allocate.macho");
    if let Ok(src_path) = env::var("RXNU_CODESIGN_ALLOCATE_MACHO") {
        if !src_path.is_empty() {
            if let Ok(bytes) = fs::read(&src_path) {
                println!("cargo:rerun-if-changed={}", src_path);
                fs::write(&dst, &bytes).expect("write staged codesign_allocate.macho");
                return;
            }
        }
    }
    fs::write(&dst, b"").expect("write empty fallback codesign_allocate.macho");
}
