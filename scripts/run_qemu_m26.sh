#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

if [ -d "/tmp/cargo/bin" ]; then
    export RUSTUP_HOME="/tmp/rustup"
    export CARGO_HOME="/tmp/cargo"
    export PATH="/tmp/cargo/bin:${PATH}"
elif [ -d "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin" ]; then
    export RUSTUP_HOME="/usr/local/rustup"
    export PATH="/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:${PATH}"
fi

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

run_with_timeout() {
    local secs="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "${secs}s" "$@"
        return $?
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "${secs}s" "$@"
        return $?
    fi
    "$@" &
    local pid=$!
    (
        sleep "${secs}"
        kill -TERM "${pid}" 2>/dev/null || true
        sleep 2
        kill -KILL "${pid}" 2>/dev/null || true
    ) &
    local watcher=$!
    local rc=0
    wait "${pid}" || rc=$?
    kill "${watcher}" 2>/dev/null || true
    wait "${watcher}" 2>/dev/null || true
    return "${rc}"
}

mkdir -p "${ROOT_DIR}/target" "${ROOT_DIR}/target/m20_macho"
DISK_IMG="${ROOT_DIR}/target/apfs_sata_m20.img"
USR_DISK_IMG="${ROOT_DIR}/target/userland_sata_m20.img"
NVME_DISK_IMG="${ROOT_DIR}/target/nvme_apfs_m20.img"
MACOS15_DISK_IMG="${MACOS15_DISK_IMG:-${ROOT_DIR}/target/macos15_rootfs.img}"
MACOS15_ROOTFS_DIR="${MACOS15_ROOTFS_DIR:-$(cd "${ROOT_DIR}/.." && pwd)/macos15_base/extracted}"

echo "=== [1/8] Running Host Unit Tests Across All 13 Testable Crates (Stage M26 v4.0.0 GA) ==="
RXNU_WRITE_M7_DISK="${DISK_IMG}" RXNU_WRITE_M12_NVME_DISK="${NVME_DISK_IMG}" cargo test \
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
    -p rxnu-net \
    -p rxnu-crypto \
    -p rxnu-bsd

echo "=== [2/8] Building Pure-Rust Darwin Userland & Packaging APFS Disks ==="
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

echo "=== [3/8] Ensuring 512 MiB GPT+APFS macOS 15.2 Base System Rootfs Image (${MACOS15_DISK_IMG}) ==="
if [ ! -f "${MACOS15_DISK_IMG}" ]; then
    "${ELF2MACHO}" --mode pack-macos-rootfs \
        --dir "${MACOS15_ROOTFS_DIR}" \
        --out "${MACOS15_DISK_IMG}"
fi

echo "=== [4/8] Building Pure-Rust UEFI Bootloader (x86_64-unknown-uefi) ==="
cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi

echo "=== [5/8] Building Standalone Dynamic .rkext AHCI DMA Driver (ET_REL ELF64, Stage M26 v4.0.0 GA ABI) ==="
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

echo "=== [6/8] Building High-Half #![forbid(unsafe_code)] RXNU Kernel v4.0.0 GA (x86_64-unknown-none) ==="
RUSTFLAGS="-C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
    cargo build --release -p rxnu-kernel --features ktest --target x86_64-unknown-none

echo "=== [7/8] Starting Ephemeral ECDSA P-256 Root CA + Local UDP DNS (:15353), HTTP (:18080) & TLS HTTPS (:18443) Endpoint ==="
TLS_DIR="$(mktemp -d)"
SRV_PID=""
cleanup() {
    if [ -n "${SRV_PID}" ]; then
        kill "${SRV_PID}" 2>/dev/null || true
        wait "${SRV_PID}" 2>/dev/null || true
    fi
    rm -rf "${TLS_DIR}"
}
trap cleanup EXIT

openssl ecparam -name prime256v1 -genkey -noout -out "${TLS_DIR}/ca.key"
openssl req -new -x509 -sha256 -key "${TLS_DIR}/ca.key" -out "${TLS_DIR}/ca.pem" -days 2 \
    -subj "/CN=RXNU Ephemeral M26 Root CA" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "${TLS_DIR}/server.key"
openssl req -new -key "${TLS_DIR}/server.key" -out "${TLS_DIR}/server.csr" \
    -subj "/CN=rxnu-host.test" 2>/dev/null
cat > "${TLS_DIR}/server.ext" << 'EXT'
basicConstraints=CA:FALSE
subjectAltName=DNS:rxnu-host.test,IP:10.0.3.2
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EXT
openssl x509 -req -in "${TLS_DIR}/server.csr" -CA "${TLS_DIR}/ca.pem" -CAkey "${TLS_DIR}/ca.key" \
    -CAcreateserial -out "${TLS_DIR}/server.pem" -days 2 -sha256 -extfile "${TLS_DIR}/server.ext" 2>/dev/null

python3 - "${TLS_DIR}" << 'PYEOF' &
import http.server, socket, ssl, struct, sys, threading

tls_dir = sys.argv[1]
with open(f"{tls_dir}/ca.pem", "rb") as f:
    CA_PEM = f.read()

def run_udp_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 15353))
    while True:
        data, addr = s.recvfrom(512)
        if len(data) < 12:
            continue
        txid = data[:2]
        idx = 12
        while idx < len(data) and data[idx] != 0:
            idx += 1 + data[idx]
        q_end = min(len(data), idx + 5)
        q_sec = data[12:q_end]
        hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("10.0.3.2")
        s.sendto(hdr + q_sec + ans, addr)

class PlainHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path.startswith("/ca.pem"):
            body = CA_PEM
            ctype = "application/x-pem-file"
        else:
            body = b"RXNU_V4_MACOS15_CURL_HTTP_OK\n"
            ctype = "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

class TlsHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_GET(self):
        body = b"RXNU_V4_MACOS15_CURL_HTTPS_TLS_OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

threading.Thread(target=run_udp_dns, daemon=True).start()
httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 18080), PlainHandler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=f"{tls_dir}/server.pem", keyfile=f"{tls_dir}/server.key")
httpsd = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), TlsHandler)
httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
httpsd.serve_forever()
PYEOF
SRV_PID=$!
sleep 0.4

EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/x86_64-unknown-none/release/rxnu-kernel"
ESP_DIR="${ROOT_DIR}/target/esp_root_m26"

echo "=== [8/8] Booting Dual-Core QEMU Q35 (1 GiB RAM + macOS 15.2 dyld/bash/ps/curl) Stage M1..M26 v4.0.0 GA ==="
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

QEMU_TIMEOUT="${QEMU_TIMEOUT:-120}"
set +e
run_with_timeout "${QEMU_TIMEOUT}" qemu-system-x86_64 \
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
    -drive id=sata_macos15,if=none,format=raw,snapshot=on,file="${MACOS15_DISK_IMG}" \
    -device ide-hd,drive=sata_macos15,bus=ide.3 \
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
    -serial stdio \
    -display none \
    -no-reboot
QEMU_RC=$?
set -e

if [ "${QEMU_RC}" -eq 33 ]; then
    echo "=== QEMU Dual-Core Q35 (1 GiB RAM + Native macOS 15.2 dyld/bash/ps/curl) Stage M1..M26 v4.0.0 GA SUCCEEDED (exit code 33) ==="
    exit 0
else
    echo "=== QEMU exited with unexpected status: ${QEMU_RC} ==="
    exit 1
fi
