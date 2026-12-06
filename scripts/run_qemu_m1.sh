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

echo "=== [1/4] Running Host Unit Tests (Proto, OpenCore Shim, HAL Primitives) ==="
cargo test -p rxnu-boot-proto -p rxnu-boot-oc-shim -p rxnu-hal

echo "=== [2/4] Building Pure-Rust UEFI Bootloader (x86_64-unknown-uefi) ==="
cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi

echo "=== [3/4] Building High-Half #![forbid(unsafe_code)] RXNU Kernel (x86_64-unknown-none) ==="
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
    cargo build --release -p rxnu-kernel --target x86_64-unknown-none

EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/x86_64-unknown-none/release/rxnu-kernel"
ESP_DIR="${ROOT_DIR}/target/esp_root"

echo "=== [4/4] Staging UEFI ESP Directory & Booting QEMU Q35 + OVMF ==="
rm -rf "${ESP_DIR}"
mkdir -p "${ESP_DIR}/EFI/BOOT" "${ESP_DIR}/EFI/RXNU"
cp "${EFI_BIN}" "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI"
cp "${KERNEL_ELF}" "${ESP_DIR}/EFI/RXNU/KERNEL.ELF"

OVMF_CODE="/usr/share/OVMF/OVMF_CODE.fd"
if [ ! -f "${OVMF_CODE}" ]; then
    OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"
fi

set +e
timeout 30s qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+rdtscp \
    -m 256M \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_DIR}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial stdio \
    -display none \
    -no-reboot
QEMU_RC=$?
set -e

# isa-debug-exit exits with (0x10 << 1) | 1 == 33 on Success
if [ "${QEMU_RC}" -eq 33 ]; then
    echo "=== QEMU Q35 + OVMF Boot & M1 Self-Tests SUCCEEDED (exit code 33) ==="
    exit 0
else
    echo "=== QEMU exited with unexpected status: ${QEMU_RC} ==="
    exit 1
fi
