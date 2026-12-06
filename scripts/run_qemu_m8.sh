#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

if [ -d "/tmp/cargo/bin" ]; then
    export RUSTUP_HOME="/tmp/rustup"
    export CARGO_HOME="/tmp/cargo"
    export PATH="/tmp/cargo/bin:${PATH}"
fi

mkdir -p "${ROOT_DIR}/target"
DISK_IMG="${ROOT_DIR}/target/apfs_sata_m8.img"

echo "=== [1/5] Running Host Unit Tests Across All 11 Testable Crates (Stage M8 v0.8.0) ==="
RXNU_WRITE_M7_DISK="${DISK_IMG}" cargo test \
    -p rxnu-boot-proto \
    -p rxnu-boot-oc-shim \
    -p rxnu-hal \
    -p rxnu-osserialize \
    -p rxnu-mach \
    -p rio-kit \
    -p rxnu-mig-iokit \
    -p rxnu-rkext-loader \
    -p rxnu-storage \
    -p rxnu-apfs \
    -p rxnu-bsd

echo "=== [2/5] Building Pure-Rust UEFI Bootloader (x86_64-unknown-uefi) ==="
cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi

echo "=== [3/5] Building Standalone Dynamic .rkext AHCI DMA Driver (ET_REL ELF64, Stage M8 ABI) ==="
CARGO_TARGET_DIR="${ROOT_DIR}/target/rkext_build" \
RUSTFLAGS="-C relocation-model=pic" \
    cargo build --release -p drv-q35-ahci-rkext --target x86_64-unknown-none

RKEXT_A="${ROOT_DIR}/target/rkext_build/x86_64-unknown-none/release/libdrv_q35_ahci_rkext.a"
RKEXT_ELF="${ROOT_DIR}/target/rkext_build/q35_ahci.rkext"

ld.lld -m elf_x86_64 -r -S -T "${ROOT_DIR}/drivers/rkext.ld" \
    -u __rkext_module_init \
    -u __rkext_meta_header \
    "${RKEXT_A}" \
    -o "${RKEXT_ELF}"

echo "=== [4/5] Building High-Half #![forbid(unsafe_code)] RXNU Kernel v0.8.0 (x86_64-unknown-none) ==="
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
    cargo build --release -p rxnu-kernel --target x86_64-unknown-none

EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/x86_64-unknown-none/release/rxnu-kernel"
ESP_DIR="${ROOT_DIR}/target/esp_root_m8"

echo "=== [5/5] Staging UEFI ESP + SATA Disk & Booting Dual-Core QEMU Q35 + OVMF + GOP ==="
rm -rf "${ESP_DIR}"
mkdir -p "${ESP_DIR}/EFI/BOOT" "${ESP_DIR}/EFI/RXNU"
cp "${EFI_BIN}" "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI"
cp "${KERNEL_ELF}" "${ESP_DIR}/EFI/RXNU/KERNEL.ELF"
cp "${RKEXT_ELF}" "${ESP_DIR}/EFI/RXNU/INITRD.RKX"

OVMF_CODE="/usr/share/OVMF/OVMF_CODE.fd"
if [ ! -f "${OVMF_CODE}" ]; then
    OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
fi

set +e
timeout 30s qemu-system-x86_64 \
    -machine q35 \
    -smp 2 \
    -cpu qemu64,+rdtscp \
    -m 256M \
    -vga std \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_DIR}" \
    -drive id=sata_apfs,if=none,format=raw,file="${DISK_IMG}" \
    -device ide-hd,drive=sata_apfs,bus=ide.1 \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial stdio \
    -display none \
    -no-reboot
QEMU_RC=$?
set -e

if [ "${QEMU_RC}" -eq 33 ]; then
    echo "=== QEMU Dual-Core Q35 + Stage M1..M8 Full Suite SUCCEEDED (exit code 33) ==="
    exit 0
else
    echo "=== QEMU exited with unexpected status: ${QEMU_RC} ==="
    exit 1
fi
