#![forbid(unsafe_code)]

//! `elf2macho` — 100% `#![forbid(unsafe_code)]` Darwin `x86_64` `Mach-O` (`0xFEEDFACF`) linker/converter
//! and APFS+GPT disk image packager for RXNU Stage M9..M26:
//! - `--mode dylib`: Converts a `rustc` + `ld.lld` PIC ELF64 library into a native `MH_DYLIB` image
//!   carrying `LC_ID_DYLIB`, `LC_SEGMENT_64` (`__TEXT`, `__DATA`, `__LINKEDIT`), and a ULEB128
//!   Radix-Trie `LC_DYLD_EXPORTS_TRIE` (`0x80000033`) exporting all global `_`-prefixed symbols.
//! - `--mode pie-exe`: Converts a `rustc` + `ld.lld` PIC ELF64 executable (`base = 0x1_0000_0000`)
//!   into a native `MH_EXECUTE | MH_PIE` image carrying `LC_LOAD_DYLINKER` (`/usr/lib/dyld`),
//!   `LC_LOAD_DYLIB` (`/usr/lib/libSystem.B.dylib`), `LC_MAIN`, and `LC_DYLD_CHAINED_FIXUPS`
//!   (`0x80000034`, `DYLD_CHAINED_PTR_64 = 2`) chaining both `__imp_<sym>` Binds and `__rebase_<sym>` Rebases!
//! - `--mode pack-gpt-apfs`: Packs compiled Mach-O files into a CRC32-verified UEFI GPT + 2-level
//!   Fletcher-64 APFS disk image for live QEMU Q35 SATA AHCI DMA mounting.
//! - `--mode pack-macos-rootfs --dir <extracted_rootfs> --out <disk.img>`: Packs an extracted macOS
//!   Base System directory tree (preserving all regular files, permissions, directories, and symbolic links)
//!   into a `512 MiB` CRC32-verified UEFI GPT + multi-leaf Fletcher-64 APFS rootfs disk image.

mod disk_pack;
mod elf64;
mod macho_convert;

use elf64::parse_elf64;
use macho_convert::{convert_to_mh_dylib, convert_to_pie_exe};
use std::env;
use std::fs;
use std::process;

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        return Err(String::from(
            "Usage:\n  elf2macho --mode dylib --install-name <path> --in <in.elf> --out <out.dylib>\n  elf2macho --mode pie-exe --dylib <path> --entry <sym> --in <in.elf> --out <out.macho>\n  elf2macho --mode pack-gpt-apfs --out <disk.img> <vfs_path=host_path>...\n  elf2macho --mode pack-macos-rootfs --dir <rootfs_dir> --out <disk.img>\n  elf2macho --mode pack-gpt-fat32 --label <LABEL> --sectors <N> --out <disk.img> <vfs_path=host_path>...\n  elf2macho --mode pack-bootable-usb --esp <esp_dir> [--dir <rootfs_dir>] --sectors <N> --out <usb.img>",
        ));
    }

    let mut mode = String::new();
    let mut in_path = String::new();
    let mut out_path = String::new();
    let mut rootfs_dir = String::new();
    let mut esp_dir = String::new();
    let mut vol_label = String::from("RXNU_DATA");
    let mut sectors: u64 = 16_384;
    let mut install_name = String::from("/usr/lib/libSystem.B.dylib");
    let mut dylib_dep = String::from("/usr/lib/libSystem.B.dylib");
    let mut entry_sym = String::from("main");
    let mut pack_specs: Vec<(String, String)> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                mode = args.get(i).ok_or("Missing --mode val")?.clone();
            }
            "--in" => {
                i += 1;
                in_path = args.get(i).ok_or("Missing --in val")?.clone();
            }
            "--out" => {
                i += 1;
                out_path = args.get(i).ok_or("Missing --out val")?.clone();
            }
            "--dir" => {
                i += 1;
                rootfs_dir = args.get(i).ok_or("Missing --dir val")?.clone();
            }
            "--esp" => {
                i += 1;
                esp_dir = args.get(i).ok_or("Missing --esp val")?.clone();
            }
            "--label" => {
                i += 1;
                vol_label = args.get(i).ok_or("Missing --label val")?.clone();
            }
            "--sectors" => {
                i += 1;
                sectors = args
                    .get(i)
                    .ok_or("Missing --sectors val")?
                    .parse::<u64>()
                    .map_err(|_| "Invalid --sectors")?;
            }
            "--install-name" => {
                i += 1;
                install_name = args.get(i).ok_or("Missing --install-name val")?.clone();
            }
            "--dylib" => {
                i += 1;
                dylib_dep = args.get(i).ok_or("Missing --dylib val")?.clone();
            }
            "--entry" => {
                i += 1;
                entry_sym = args.get(i).ok_or("Missing --entry val")?.clone();
            }
            spec if spec.contains('=') => {
                let (vp, hp) = spec.split_once('=').unwrap();
                pack_specs.push((String::from(vp), String::from(hp)));
            }
            other => return Err(format!("Unknown argument: {}", other)),
        }
        i += 1;
    }

    match mode.as_str() {
        "dylib" => {
            let raw =
                fs::read(&in_path).map_err(|e| format!("Failed to read {}: {}", in_path, e))?;
            let elf = parse_elf64(&raw)?;
            let macho = convert_to_mh_dylib(&elf, &install_name)?;
            fs::write(&out_path, &macho)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
        }
        "pie-exe" => {
            let raw =
                fs::read(&in_path).map_err(|e| format!("Failed to read {}: {}", in_path, e))?;
            let elf = parse_elf64(&raw)?;
            let macho = convert_to_pie_exe(&elf, &entry_sym, Some(&dylib_dep))?;
            fs::write(&out_path, &macho)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
        }
        "static-pie-exe" => {
            let raw =
                fs::read(&in_path).map_err(|e| format!("Failed to read {}: {}", in_path, e))?;
            let elf = parse_elf64(&raw)?;
            let macho = convert_to_pie_exe(&elf, &entry_sym, None)?;
            fs::write(&out_path, &macho)
                .map_err(|e| format!("Failed to write {}: {}", out_path, e))?;
        }
        "pack-gpt-apfs" => disk_pack::run_pack_gpt_apfs(&out_path, &pack_specs)?,
        "pack-macos-rootfs" => disk_pack::run_pack_macos_rootfs(&rootfs_dir, &out_path)?,
        "pack-gpt-fat32" => {
            disk_pack::run_pack_gpt_fat32(&vol_label, sectors, &out_path, &pack_specs)?
        }
        "pack-bootable-usb" => disk_pack::run_pack_bootable_usb(
            &esp_dir,
            &rootfs_dir,
            sectors,
            &out_path,
            &pack_specs,
        )?,
        _ => return Err(format!("Unsupported --mode '{}'", mode)),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("elf2macho error: {}", e);
        process::exit(1);
    }
}
