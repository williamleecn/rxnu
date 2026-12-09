#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

USE_MACOS_BASH=0
for arg in "$@"; do
    case "${arg}" in
        --macos-bash)
            USE_MACOS_BASH=1
            ;;
    esac
done

if [ -d "/tmp/cargo/bin" ]; then
    export RUSTUP_HOME="/tmp/rustup"
    export CARGO_HOME="/tmp/cargo"
    export PATH="/tmp/cargo/bin:${PATH}"
elif [ -d "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin" ]; then
    export RUSTUP_HOME="/usr/local/rustup"
    export PATH="/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:${PATH}"
fi

# Auto-discover standard Cargo and Homebrew LLD/LLVM/QEMU paths (macOS & Linux)
for extra_bin in \
    "${HOME}/.cargo/bin" \
    "/opt/homebrew/opt/lld/bin" \
    "/opt/homebrew/opt/lld@20/bin" \
    "/opt/homebrew/opt/llvm/bin" \
    "/opt/homebrew/bin" \
    "/usr/local/opt/lld/bin" \
    "/usr/local/opt/lld@20/bin" \
    "/usr/local/opt/llvm/bin" \
    "/usr/local/bin"; do
    if [ -d "${extra_bin}" ] && [[ ":${PATH}:" != *":${extra_bin}:"* ]]; then
        export PATH="${extra_bin}:${PATH}"
    fi
done

mkdir -p "${ROOT_DIR}/target" "${ROOT_DIR}/target/m20_macho"
DISK_IMG="${ROOT_DIR}/target/apfs_sata_m20.img"
USR_DISK_IMG="${ROOT_DIR}/target/userland_sata_m20.img"
NVME_DISK_IMG="${ROOT_DIR}/target/nvme_apfs_m20.img"
MACOS15_DISK_IMG="${MACOS15_DISK_IMG:-${ROOT_DIR}/target/macos15_rootfs.img}"
MACOS15_ROOTFS_DIR="${MACOS15_ROOTFS_DIR:-$(cd "${ROOT_DIR}/.." && pwd)/macos15_base/extracted}"

# Generate SATA DataHD / NVMe APFS images if not yet created
if [ ! -f "${DISK_IMG}" ] || [ ! -f "${NVME_DISK_IMG}" ]; then
    echo "=== [1/5] Generating APFS Disk Images via rxnu-apfs Tests ==="
    RXNU_WRITE_M7_DISK="${DISK_IMG}" RXNU_WRITE_M12_NVME_DISK="${NVME_DISK_IMG}" \
        cargo test -p rxnu-apfs --quiet
fi

echo "=== [2/5] Building Userland Darwin Mach-O Binaries ==="
cargo build --release -p elf2macho
ELF2MACHO="${ROOT_DIR}/target/release/elf2macho"

(
    cd "${ROOT_DIR}/userspace"
    RUSTFLAGS="-C relocation-model=pic" cargo build --release -p libsystem-darwin --target x86_64-unknown-none
    ld.lld -m elf_x86_64 -static --gc-sections --no-rosegment \
        -T dylib.ld \
        -u _malloc -u _calloc -u _realloc -u _free \
        -u _exit -u _fork -u _write -u _read -u _open -u _close -u _lseek -u _dup2 \
        -u _fcntl -u _poll -u _mkdir -u _rmdir -u _unlink -u _access -u _chmod -u _rename -u _chdir -u _getcwd \
        -u _stat64 -u _fstat64 -u _getdirentries64 \
        -u _execve -u _mmap -u _munmap -u _mprotect -u _ftruncate -u _pread -u _pwrite -u _nanosleep -u _gettimeofday -u _getentropy \
        -u _getpid -u _getpgrp -u _setpgid -u _setsid -u _kill -u _sigaction -u _sigreturn \
        -u _ioctl -u _isatty -u _tcgetattr -u _tcsetattr -u _tcgetpgrp -u _tcsetpgrp \
        -u _pipe2 -u _sysctl -u _posix_spawn_stdout -u _wait4 -u _puts \
        -u _socket -u _bind -u _listen -u _connect -u _accept -u _sendto -u _recvfrom \
        -u _shutdown -u _kqueue -u _kevent64 \
        target/x86_64-unknown-none/release/liblibsystem_darwin.a \
        -o target/libSystem.B.elf

    for pkg in bin-uname bin-rxsh bin-corebox bin-rxvi bin-netbox bin-net-hid bin-rxsshd; do
        cargo rustc --release -p "${pkg}" --target x86_64-unknown-none -- \
            -C relocation-model=pic \
            -C link-arg=-Tuser_pie.ld \
            -C link-arg=--no-rosegment
    done
)

"${ELF2MACHO}" --mode dylib --install-name /usr/lib/libSystem.B.dylib \
    --in "${ROOT_DIR}/userspace/target/libSystem.B.elf" \
    --out "${ROOT_DIR}/target/m20_macho/libSystem.B.dylib"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-uname" \
    --out "${ROOT_DIR}/target/m20_macho/uname"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxsh" \
    --out "${ROOT_DIR}/target/m20_macho/rxsh"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-corebox" \
    --out "${ROOT_DIR}/target/m20_macho/corebox"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxvi" \
    --out "${ROOT_DIR}/target/m20_macho/rxvi"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-netbox" \
    --out "${ROOT_DIR}/target/m20_macho/netbox"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-net-hid" \
    --out "${ROOT_DIR}/target/m20_macho/net_hid_diag"
"${ELF2MACHO}" --mode pie-exe --dylib /usr/lib/libSystem.B.dylib --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxsshd" \
    --out "${ROOT_DIR}/target/m20_macho/rxsshd"

"${ELF2MACHO}" --mode pack-gpt-apfs --out "${USR_DISK_IMG}" \
    "/usr/lib/libSystem.B.dylib=${ROOT_DIR}/target/m20_macho/libSystem.B.dylib" \
    "/bin/uname=${ROOT_DIR}/target/m20_macho/uname" \
    "/bin/rxsh=${ROOT_DIR}/target/m20_macho/rxsh" \
    "/bin/corebox=${ROOT_DIR}/target/m20_macho/corebox" \
    "/bin/rxvi=${ROOT_DIR}/target/m20_macho/rxvi" \
    "/bin/netbox=${ROOT_DIR}/target/m20_macho/netbox" \
    "/bin/net_hid_diag=${ROOT_DIR}/target/m20_macho/net_hid_diag" \
    "/sbin/rxsshd=${ROOT_DIR}/target/m20_macho/rxsshd"

EXTRA_DRIVE_ARGS=()
if [ "${USE_MACOS_BASH}" -eq 1 ]; then
    if [ ! -f "${MACOS15_DISK_IMG}" ]; then
        echo "=== Packing 512 MiB GPT+APFS macOS 15.2 Base System Rootfs (${MACOS15_DISK_IMG}) ==="
        "${ELF2MACHO}" --mode pack-macos-rootfs \
            --dir "${MACOS15_ROOTFS_DIR}" \
            --out "${MACOS15_DISK_IMG}"
    fi
    EXTRA_DRIVE_ARGS+=(
        -drive "id=sata_macos15,if=none,format=raw,snapshot=on,file=${MACOS15_DISK_IMG}"
        -device "ide-hd,drive=sata_macos15,bus=ide.3"
    )
fi

echo "=== [3/5] Building UEFI Bootloader & Dynamic .rkext AHCI Driver ==="
cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi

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

echo "=== [4/5] Building RXNU Kernel v4.0.0 (--features interactive-shell) ==="
CARGO_TARGET_DIR="${ROOT_DIR}/target/shell_build" \
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
    cargo build --release -p rxnu-kernel --features interactive-shell --target x86_64-unknown-none

EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/shell_build/x86_64-unknown-none/release/rxnu-kernel"
ESP_DIR="${ROOT_DIR}/target/esp_root_shell"

rm -rf "${ESP_DIR}"
mkdir -p "${ESP_DIR}/EFI/BOOT" "${ESP_DIR}/EFI/RXNU"
cp "${EFI_BIN}" "${ESP_DIR}/EFI/BOOT/BOOTX64.EFI"
cp "${KERNEL_ELF}" "${ESP_DIR}/EFI/RXNU/KERNEL.ELF"
cp "${RKEXT_ELF}" "${ESP_DIR}/EFI/RXNU/INITRD.RKX"

OVMF_CODE="${OVMF_CODE:-}"
if [ -z "${OVMF_CODE}" ]; then
    for cand in \
        "/usr/share/OVMF/OVMF_CODE.fd" \
        "/usr/share/OVMF/OVMF_CODE_4M.fd" \
        "/opt/homebrew/share/qemu/edk2-x86_64-code.fd" \
        "/usr/local/share/qemu/edk2-x86_64-code.fd"; do
        if [ -f "${cand}" ]; then
            OVMF_CODE="${cand}"
            break
        fi
    done
fi
if [ -z "${OVMF_CODE}" ] || [ ! -f "${OVMF_CODE}" ]; then
    echo "ERROR: Could not locate OVMF/EDK2 firmware (set OVMF_CODE=/path/to/edk2-x86_64-code.fd)." >&2
    exit 1
fi

SERIAL_OPT="stdio"
if [ -t 0 ]; then
    SERIAL_OPT="mon:stdio"
fi

echo "=== [5/5] Booting RXNU v4.0.0 GA Interactive Shell on COM1 Serial (Ctrl-A x to force quit) ==="
set +e
qemu-system-x86_64 \
    -machine q35 \
    -device intel-iommu,intremap=off \
    -smp 2 \
    -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+rdtscp \
    -m 1024M \
    -vga std \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_DIR}" \
    -drive id=sata_apfs,if=none,format=raw,file="${DISK_IMG}" \
    -device ide-hd,drive=sata_apfs,bus=ide.1 \
    -drive id=sata_usr,if=none,format=raw,file="${USR_DISK_IMG}" \
    -device ide-hd,drive=sata_usr,bus=ide.2 \
    "${EXTRA_DRIVE_ARGS[@]}" \
    -drive id=nvme_disk,if=none,format=raw,file="${NVME_DISK_IMG}" \
    -device nvme,drive=nvme_disk,serial=RXNU-NVME-12 \
    -device qemu-xhci,id=xhci0 \
    -device usb-kbd,bus=xhci0.0 \
    -netdev user,id=net0 \
    -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on \
    -netdev user,id=net1,net=10.0.3.0/24 \
    -device e1000e,netdev=net1,mac=52:54:00:e1:00:0e \
    -device virtio-keyboard-pci,disable-legacy=on,iommu_platform=on \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial "${SERIAL_OPT}" \
    -display none \
    -no-reboot
QEMU_RC=$?
set -e

if [ "${QEMU_RC}" -eq 0 ] || [ "${QEMU_RC}" -eq 33 ]; then
    exit 0
fi
exit "${QEMU_RC}"
