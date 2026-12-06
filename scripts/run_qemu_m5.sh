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

echo "=== [1/5] Running Host Unit Tests Across All 10 Testable Crates (incl. rxnu-apfs & rxnu-bsd) ==="
cargo test \
    -p rxnu-boot-proto \
    -p rxnu-boot-oc-shim \
    -p rxnu-hal \
    -p rxnu-osserialize \
    -p rxnu-mach \
    -p rio-kit \
    -p rxnu-mig-iokit \
    -p rxnu-rkext-loader \
    -p rxnu-apfs \
    -p rxnu-bsd

echo "=== [2/5] Building Pure-Rust UEFI Bootloader (x86_64-unknown-uefi) ==="
cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi

echo "=== [3/5] Building Standalone Dynamic .rkext Driver Module (ET_REL ELF64, Stage M5 ABI) ==="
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

echo "Built q35_ahci.rkext ($(stat -c%s "${RKEXT_ELF}") bytes):"
readelf -h "${RKEXT_ELF}" | grep -E "Type:|Machine:"

echo "=== [4/5] Building High-Half #![forbid(unsafe_code)] RXNU Kernel v0.5.0 (x86_64-unknown-none) ==="
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
    cargo build --release -p rxnu-kernel --target x86_64-unknown-none

EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/x86_64-unknown-none/release/rxnu-kernel"
ESP_DIR="${ROOT_DIR}/target/esp_root_m5"

echo "=== [5/5] Staging UEFI ESP (KERNEL.ELF + INITRD.RKX) & Booting QEMU Q35 + OVMF + GOP ==="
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
    -cpu qemu64,+rdtscp \
    -m 256M \
    -vga std \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_DIR}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial stdio \
    -display none \
    -no-reboot
QEMU_RC=$?
set -e

if [ "${QEMU_RC}" -eq 33 ]; then
    echo "=== QEMU Q35 + OVMF Boot & Stage M1..M5 Full Capstone Suite SUCCEEDED (exit code 33) ==="
    exit 0
else
    echo "=== QEMU exited with unexpected status: ${QEMU_RC} ==="
    exit 1
fi
