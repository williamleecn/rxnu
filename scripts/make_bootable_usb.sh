#!/usr/bin/env bash
set -euo pipefail

# `make_bootable_usb.sh` — Stage M30 (`v5.0.0` GA) One-Click Physical `x86_64` UEFI Bootable USB Builder.
# Synthesizes a standards-compliant 3-Partition CRC32-signed UEFI GPT disk image:
#   Partition 1: EFI System Partition (`ESP`, FAT32: `/EFI/BOOT/BOOTX64.EFI`, `/EFI/RXNU/KERNEL.ELF`, `/EFI/RXNU/INITRD.RKX`)
#   Partition 2: Apple APFS System Root Volume (`APPLE_APFS_PART_TYPE_GUID`)
#   Partition 3: RXNU Writable User & Toolchain Data Volume (`MSFT_BASIC_DATA_PART_TYPE_GUID`, FAT32 VFAT)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

if [ -d "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin" ]; then
    export RUSTUP_HOME="/usr/local/rustup"
    export PATH="/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:${PATH}"
fi

OUT_USB_IMG="${OUT_USB_IMG:-${ROOT_DIR}/target/rxnu_bootable_usb_v5.img}"
ESP_STAGE="${ROOT_DIR}/target/esp_usb_stage_v5"
ROOTFS_DIR="${MACOS15_ROOTFS_DIR:-}"

ELF2MACHO="${ROOT_DIR}/target/release/elf2macho"
EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/x86_64-unknown-none/release/rxnu-kernel"
RKEXT_ELF="${ROOT_DIR}/target/rkext_build/q35_ahci.rkext"

if [ ! -x "${ELF2MACHO}" ]; then
    cargo build --release -p elf2macho
fi
if [ ! -f "${EFI_BIN}" ]; then
    cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi
fi
if [ ! -f "${RKEXT_ELF}" ]; then
    CARGO_TARGET_DIR="${ROOT_DIR}/target/rkext_build" RUSTFLAGS="-C relocation-model=pic" \
        cargo build --release -p drv-q35-ahci-rkext --target x86_64-unknown-none
    ld.lld -m elf_x86_64 -r -S -T "${ROOT_DIR}/drivers/rkext.ld" \
        -u __rkext_module_init -u __rkext_meta_header \
        "${ROOT_DIR}/target/rkext_build/x86_64-unknown-none/release/libdrv_q35_ahci_rkext.a" \
        -o "${RKEXT_ELF}"
fi
if [ ! -f "${KERNEL_ELF}" ]; then
    RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
        cargo build --release -p rxnu-kernel --target x86_64-unknown-none
fi

rm -rf "${ESP_STAGE}"
mkdir -p "${ESP_STAGE}/EFI/BOOT" "${ESP_STAGE}/EFI/RXNU"
cp "${EFI_BIN}" "${ESP_STAGE}/EFI/BOOT/BOOTX64.EFI"
cp "${KERNEL_ELF}" "${ESP_STAGE}/EFI/RXNU/KERNEL.ELF"
cp "${RKEXT_ELF}" "${ESP_STAGE}/EFI/RXNU/INITRD.RKX"

if [ -n "${ROOTFS_DIR}" ] && [ -d "${ROOTFS_DIR}" ]; then
    "${ELF2MACHO}" --mode pack-bootable-usb \
        --esp "${ESP_STAGE}" \
        --dir "${ROOTFS_DIR}" \
        --sectors 16384 \
        --out "${OUT_USB_IMG}"
else
    echo "RXNU v5.0.0 GA Pure-Rust Bootable USB System Volume" > "${ROOT_DIR}/target/usb_sys_banner.txt"
    "${ELF2MACHO}" --mode pack-bootable-usb \
        --esp "${ESP_STAGE}" \
        --sectors 16384 \
        --out "${OUT_USB_IMG}" \
        "/etc/rxnu-release=${ROOT_DIR}/target/usb_sys_banner.txt"
fi

echo "=== [make_bootable_usb.sh] Ready to flash to physical x86_64 USB drive: ${OUT_USB_IMG} ==="
