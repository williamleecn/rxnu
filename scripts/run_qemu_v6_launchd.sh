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

MODE="${1:---interactive}"
BASESYSTEM_HFS_IMG="${BASESYSTEM_HFS_IMG:-$(cd "${ROOT_DIR}/.." && pwd)/macos15_base/BaseSystem_15.2_hfsplus.img}"

if [ ! -f "${BASESYSTEM_HFS_IMG}" ]; then
    echo "ERROR: HFS+ BaseSystem image not found at ${BASESYSTEM_HFS_IMG}" >&2
    echo "Set BASESYSTEM_HFS_IMG=/path/to/BaseSystem_15.2_hfsplus.img (extracted from BaseSystem_15.2_24C101.dmg)." >&2
    exit 1
fi

# Auto-detect QEMU hardware acceleration (`hvf` on macOS, `kvm` on Linux, multi-threaded 256 MiB TB `tcg` fallback)
ACCEL_MODE="${RXNU_ACCEL:-auto}"
if [ "${ACCEL_MODE}" = "auto" ]; then
    HOST_OS="$(uname -s)"
    if [ "${HOST_OS}" = "Darwin" ] && [ "$(sysctl -n kern.hv_support 2>/dev/null || echo 0)" = "1" ] \
        && qemu-system-x86_64 -accel help 2>/dev/null | grep -q "^hvf$"; then
        ACCEL_MODE="hvf"
    elif [ "${HOST_OS}" = "Linux" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] \
        && qemu-system-x86_64 -accel help 2>/dev/null | grep -q "^kvm$"; then
        ACCEL_MODE="kvm"
    else
        ACCEL_MODE="tcg"
    fi
fi

QEMU_ACCEL_ARGS=()
QEMU_IOMMU_ARGS=()
VIRTIO_GPU_IOMMU="on"
QEMU_CPU_MODEL="Haswell-noTSX,+rdtscp,+rdrand,+aes,+pclmulqdq"

case "${ACCEL_MODE}" in
    hvf)
        QEMU_ACCEL_ARGS=(-accel hvf)
        VIRTIO_GPU_IOMMU="off"
        QEMU_CPU_MODEL="host"
        ;;
    kvm)
        QEMU_ACCEL_ARGS=(-accel kvm,kernel-irqchip=split)
        QEMU_IOMMU_ARGS=(-device intel-iommu,intremap=off)
        VIRTIO_GPU_IOMMU="on"
        QEMU_CPU_MODEL="host"
        ;;
    *)
        QEMU_ACCEL_ARGS=(-accel tcg,thread=multi,tb-size=256)
        QEMU_IOMMU_ARGS=(-device intel-iommu,intremap=off)
        VIRTIO_GPU_IOMMU="on"
        ;;
esac

if [ "${RXNU_SKIP_BUILD:-0}" != "1" ]; then
echo "=== [1/3] Building UEFI Bootloader, Dynamic .rkext AHCI, Pure-Rust User Tools & RXNU v37.0.0 190-Milestone Major GA (M190) [accel=${ACCEL_MODE}] ==="
RUSTFLAGS="-D warnings" cargo build --release -p rxnu-boot-uefi --target x86_64-unknown-uefi
RUSTFLAGS="-D warnings" cargo build --release -p elf2macho

mkdir -p "${ROOT_DIR}/target/rkext_build"
(
    cd "${ROOT_DIR}/userspace"
    for upkg in bin-codesign-allocate bin-vm-stat bin-xattr bin-sandbox-exec bin-fswatch bin-audioctl bin-displayctl bin-rlimitctl bin-vblkctl bin-ptractl bin-pfctl-lite bin-ktrace-lite bin-shmregionctl bin-nvramctl bin-lockstatctl bin-ulockctl bin-schedqosctl bin-psynchctl bin-psemctl bin-workintctl bin-coalitionctl bin-vnetctl bin-auditctl-lite bin-necpctl-lite bin-skywalkctl bin-voucherctl bin-vsockctl bin-guardfdctl bin-uuidpolctl bin-sfictl bin-connectxctl bin-vconctl bin-reasonctl bin-fdinfoctl bin-sysrejctl bin-netqosctl bin-vballoonctl bin-esctl-lite bin-eventlinkctl bin-msgxctl bin-stackshotctl bin-vscsictl bin-csrlinkctl bin-machbridgectl bin-maclabelctl bin-overridectl bin-vcryptoctl bin-graftpgoctl bin-aioctl bin-sendfilectl bin-clonectl bin-wdogctl bin-rxnu100ctl bin-sysvsemctl bin-aclextctl bin-vmpressctl bin-pvpanicctl bin-pidfreezectl bin-acctcoprocctl bin-fssnapctl bin-vmadvctl bin-ivshmemctl bin-fhmacctl bin-adjtimectl bin-quotactl-lite bin-iopolctl bin-sdhcictl bin-mountprivctl bin-fileportctl bin-tcredctl bin-pthcwdctl bin-eductl bin-macexecctl bin-machvmctl bin-migpolctl bin-utunctl bin-ohcictl bin-rxnu24ctl bin-iosurfctl bin-bpfctl bin-thpolctl bin-ehcictl bin-rxnu25ctl bin-corpsectl bin-bridgectl bin-bankatmctl bin-vmxnetctl bin-rxnu26ctl bin-mksemtimerctl bin-nstatmptcpctl bin-dyldsharedctl bin-rtl8139ctl bin-rxnu27ctl bin-machclockctl bin-bondipsecctl bin-pmsetsmcctl bin-tulipctl bin-rxnu28ctl bin-iohidctl bin-pfroutectl bin-kperfctl bin-ehci2ctl bin-rxnu29ctl bin-machauditctl bin-fqcodelctl bin-ioaccelctl bin-megasasctl bin-rxnu30ctl bin-machreplyctl bin-pktapctl bin-vmcompctl bin-lsi53cctl bin-rxnu31ctl bin-machlabelctl bin-l4skevctl bin-vmreclaimctl bin-rockerctl bin-rxnu32ctl bin-machnotifyctl bin-clat46nat64ctl bin-iokitrepctl bin-pvscsictl bin-rxnu33ctl bin-machpsetctl bin-netagentctl bin-vmledgerctl bin-cxl3ctl bin-rxnu34ctl bin-machwgctl bin-quicpacectl bin-darkwakectl bin-vmemctl bin-rxnu35ctl bin-machattrctl bin-mptcpschedctl bin-clpcctl bin-vpmemctl bin-rxnu36ctl bin-machsyncctl bin-tcprackctl bin-iomempoolctl bin-fxpctl bin-rxnu37ctl; do
        RUSTFLAGS="-D warnings" cargo rustc --release -p "${upkg}" --target x86_64-unknown-none -- \
            -C relocation-model=pic \
            -C link-arg=-Tuser_pie.ld \
            -C link-arg=--no-rosegment
    done
)
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-codesign-allocate" \
    --out "${ROOT_DIR}/target/rkext_build/codesign_allocate.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vm-stat" \
    --out "${ROOT_DIR}/target/rkext_build/vm_stat.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-xattr" \
    --out "${ROOT_DIR}/target/rkext_build/xattr.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-sandbox-exec" \
    --out "${ROOT_DIR}/target/rkext_build/sandbox_exec.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fswatch" \
    --out "${ROOT_DIR}/target/rkext_build/fswatch.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-audioctl" \
    --out "${ROOT_DIR}/target/rkext_build/audioctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-displayctl" \
    --out "${ROOT_DIR}/target/rkext_build/displayctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rlimitctl" \
    --out "${ROOT_DIR}/target/rkext_build/rlimitctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vblkctl" \
    --out "${ROOT_DIR}/target/rkext_build/vblkctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ptractl" \
    --out "${ROOT_DIR}/target/rkext_build/ptractl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pfctl-lite" \
    --out "${ROOT_DIR}/target/rkext_build/pfctl_lite.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ktrace-lite" \
    --out "${ROOT_DIR}/target/rkext_build/ktrace_lite.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-shmregionctl" \
    --out "${ROOT_DIR}/target/rkext_build/shmregionctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-nvramctl" \
    --out "${ROOT_DIR}/target/rkext_build/nvramctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-lockstatctl" \
    --out "${ROOT_DIR}/target/rkext_build/lockstatctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ulockctl" \
    --out "${ROOT_DIR}/target/rkext_build/ulockctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-schedqosctl" \
    --out "${ROOT_DIR}/target/rkext_build/schedqosctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-psynchctl" \
    --out "${ROOT_DIR}/target/rkext_build/psynchctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-psemctl" \
    --out "${ROOT_DIR}/target/rkext_build/psemctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-workintctl" \
    --out "${ROOT_DIR}/target/rkext_build/workintctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-coalitionctl" \
    --out "${ROOT_DIR}/target/rkext_build/coalitionctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vnetctl" \
    --out "${ROOT_DIR}/target/rkext_build/vnetctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-auditctl-lite" \
    --out "${ROOT_DIR}/target/rkext_build/auditctl_lite.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-necpctl-lite" \
    --out "${ROOT_DIR}/target/rkext_build/necpctl_lite.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-skywalkctl" \
    --out "${ROOT_DIR}/target/rkext_build/skywalkctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-voucherctl" \
    --out "${ROOT_DIR}/target/rkext_build/voucherctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vsockctl" \
    --out "${ROOT_DIR}/target/rkext_build/vsockctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-guardfdctl" \
    --out "${ROOT_DIR}/target/rkext_build/guardfdctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-uuidpolctl" \
    --out "${ROOT_DIR}/target/rkext_build/uuidpolctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-sfictl" \
    --out "${ROOT_DIR}/target/rkext_build/sfictl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-connectxctl" \
    --out "${ROOT_DIR}/target/rkext_build/connectxctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vconctl" \
    --out "${ROOT_DIR}/target/rkext_build/vconctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-reasonctl" \
    --out "${ROOT_DIR}/target/rkext_build/reasonctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fdinfoctl" \
    --out "${ROOT_DIR}/target/rkext_build/fdinfoctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-sysrejctl" \
    --out "${ROOT_DIR}/target/rkext_build/sysrejctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-netqosctl" \
    --out "${ROOT_DIR}/target/rkext_build/netqosctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vballoonctl" \
    --out "${ROOT_DIR}/target/rkext_build/vballoonctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-esctl-lite" \
    --out "${ROOT_DIR}/target/rkext_build/esctl_lite.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-eventlinkctl" \
    --out "${ROOT_DIR}/target/rkext_build/eventlinkctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-msgxctl" \
    --out "${ROOT_DIR}/target/rkext_build/msgxctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-stackshotctl" \
    --out "${ROOT_DIR}/target/rkext_build/stackshotctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vscsictl" \
    --out "${ROOT_DIR}/target/rkext_build/vscsictl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-csrlinkctl" \
    --out "${ROOT_DIR}/target/rkext_build/csrlinkctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machbridgectl" \
    --out "${ROOT_DIR}/target/rkext_build/machbridgectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-maclabelctl" \
    --out "${ROOT_DIR}/target/rkext_build/maclabelctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-overridectl" \
    --out "${ROOT_DIR}/target/rkext_build/overridectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vcryptoctl" \
    --out "${ROOT_DIR}/target/rkext_build/vcryptoctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-graftpgoctl" \
    --out "${ROOT_DIR}/target/rkext_build/graftpgoctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-aioctl" \
    --out "${ROOT_DIR}/target/rkext_build/aioctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-sendfilectl" \
    --out "${ROOT_DIR}/target/rkext_build/sendfilectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-clonectl" \
    --out "${ROOT_DIR}/target/rkext_build/clonectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-wdogctl" \
    --out "${ROOT_DIR}/target/rkext_build/wdogctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu100ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu100ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-sysvsemctl" \
    --out "${ROOT_DIR}/target/rkext_build/sysvsemctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-aclextctl" \
    --out "${ROOT_DIR}/target/rkext_build/aclextctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmpressctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmpressctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pvpanicctl" \
    --out "${ROOT_DIR}/target/rkext_build/pvpanicctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pidfreezectl" \
    --out "${ROOT_DIR}/target/rkext_build/pidfreezectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-acctcoprocctl" \
    --out "${ROOT_DIR}/target/rkext_build/acctcoprocctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fssnapctl" \
    --out "${ROOT_DIR}/target/rkext_build/fssnapctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmadvctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmadvctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ivshmemctl" \
    --out "${ROOT_DIR}/target/rkext_build/ivshmemctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fhmacctl" \
    --out "${ROOT_DIR}/target/rkext_build/fhmacctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-adjtimectl" \
    --out "${ROOT_DIR}/target/rkext_build/adjtimectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-quotactl-lite" \
    --out "${ROOT_DIR}/target/rkext_build/quotactl_lite.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-iopolctl" \
    --out "${ROOT_DIR}/target/rkext_build/iopolctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-sdhcictl" \
    --out "${ROOT_DIR}/target/rkext_build/sdhcictl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-mountprivctl" \
    --out "${ROOT_DIR}/target/rkext_build/mountprivctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fileportctl" \
    --out "${ROOT_DIR}/target/rkext_build/fileportctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-tcredctl" \
    --out "${ROOT_DIR}/target/rkext_build/tcredctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pthcwdctl" \
    --out "${ROOT_DIR}/target/rkext_build/pthcwdctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-eductl" \
    --out "${ROOT_DIR}/target/rkext_build/eductl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-macexecctl" \
    --out "${ROOT_DIR}/target/rkext_build/macexecctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machvmctl" \
    --out "${ROOT_DIR}/target/rkext_build/machvmctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-migpolctl" \
    --out "${ROOT_DIR}/target/rkext_build/migpolctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-utunctl" \
    --out "${ROOT_DIR}/target/rkext_build/utunctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ohcictl" \
    --out "${ROOT_DIR}/target/rkext_build/ohcictl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu24ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu24ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-iosurfctl" \
    --out "${ROOT_DIR}/target/rkext_build/iosurfctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-bpfctl" \
    --out "${ROOT_DIR}/target/rkext_build/bpfctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-thpolctl" \
    --out "${ROOT_DIR}/target/rkext_build/thpolctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ehcictl" \
    --out "${ROOT_DIR}/target/rkext_build/ehcictl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu25ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu25ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-corpsectl" \
    --out "${ROOT_DIR}/target/rkext_build/corpsectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-bridgectl" \
    --out "${ROOT_DIR}/target/rkext_build/bridgectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-bankatmctl" \
    --out "${ROOT_DIR}/target/rkext_build/bankatmctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmxnetctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmxnetctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu26ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu26ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-mksemtimerctl" \
    --out "${ROOT_DIR}/target/rkext_build/mksemtimerctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-nstatmptcpctl" \
    --out "${ROOT_DIR}/target/rkext_build/nstatmptcpctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-dyldsharedctl" \
    --out "${ROOT_DIR}/target/rkext_build/dyldsharedctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rtl8139ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rtl8139ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu27ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu27ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machclockctl" \
    --out "${ROOT_DIR}/target/rkext_build/machclockctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-bondipsecctl" \
    --out "${ROOT_DIR}/target/rkext_build/bondipsecctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pmsetsmcctl" \
    --out "${ROOT_DIR}/target/rkext_build/pmsetsmcctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-tulipctl" \
    --out "${ROOT_DIR}/target/rkext_build/tulipctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu28ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu28ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-iohidctl" \
    --out "${ROOT_DIR}/target/rkext_build/iohidctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pfroutectl" \
    --out "${ROOT_DIR}/target/rkext_build/pfroutectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-kperfctl" \
    --out "${ROOT_DIR}/target/rkext_build/kperfctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ehci2ctl" \
    --out "${ROOT_DIR}/target/rkext_build/ehci2ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu29ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu29ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machauditctl" \
    --out "${ROOT_DIR}/target/rkext_build/machauditctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fqcodelctl" \
    --out "${ROOT_DIR}/target/rkext_build/fqcodelctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-ioaccelctl" \
    --out "${ROOT_DIR}/target/rkext_build/ioaccelctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-megasasctl" \
    --out "${ROOT_DIR}/target/rkext_build/megasasctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu30ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu30ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machreplyctl" \
    --out "${ROOT_DIR}/target/rkext_build/machreplyctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pktapctl" \
    --out "${ROOT_DIR}/target/rkext_build/pktapctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmcompctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmcompctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-lsi53cctl" \
    --out "${ROOT_DIR}/target/rkext_build/lsi53cctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu31ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu31ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machlabelctl" \
    --out "${ROOT_DIR}/target/rkext_build/machlabelctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-l4skevctl" \
    --out "${ROOT_DIR}/target/rkext_build/l4skevctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmreclaimctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmreclaimctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rockerctl" \
    --out "${ROOT_DIR}/target/rkext_build/rockerctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu32ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu32ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machnotifyctl" \
    --out "${ROOT_DIR}/target/rkext_build/machnotifyctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-clat46nat64ctl" \
    --out "${ROOT_DIR}/target/rkext_build/clat46nat64ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-iokitrepctl" \
    --out "${ROOT_DIR}/target/rkext_build/iokitrepctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-pvscsictl" \
    --out "${ROOT_DIR}/target/rkext_build/pvscsictl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu33ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu33ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machpsetctl" \
    --out "${ROOT_DIR}/target/rkext_build/machpsetctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-netagentctl" \
    --out "${ROOT_DIR}/target/rkext_build/netagentctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmledgerctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmledgerctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-cxl3ctl" \
    --out "${ROOT_DIR}/target/rkext_build/cxl3ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu34ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu34ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machwgctl" \
    --out "${ROOT_DIR}/target/rkext_build/machwgctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-quicpacectl" \
    --out "${ROOT_DIR}/target/rkext_build/quicpacectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-darkwakectl" \
    --out "${ROOT_DIR}/target/rkext_build/darkwakectl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vmemctl" \
    --out "${ROOT_DIR}/target/rkext_build/vmemctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu35ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu35ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machattrctl" \
    --out "${ROOT_DIR}/target/rkext_build/machattrctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-mptcpschedctl" \
    --out "${ROOT_DIR}/target/rkext_build/mptcpschedctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-clpcctl" \
    --out "${ROOT_DIR}/target/rkext_build/clpcctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-vpmemctl" \
    --out "${ROOT_DIR}/target/rkext_build/vpmemctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu36ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu36ctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-machsyncctl" \
    --out "${ROOT_DIR}/target/rkext_build/machsyncctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-tcprackctl" \
    --out "${ROOT_DIR}/target/rkext_build/tcprackctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-iomempoolctl" \
    --out "${ROOT_DIR}/target/rkext_build/iomempoolctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-fxpctl" \
    --out "${ROOT_DIR}/target/rkext_build/fxpctl.macho"
"${ROOT_DIR}/target/release/elf2macho" --mode static-pie-exe --entry main \
    --in "${ROOT_DIR}/userspace/target/x86_64-unknown-none/release/bin-rxnu37ctl" \
    --out "${ROOT_DIR}/target/rkext_build/rxnu37ctl.macho"

CARGO_TARGET_DIR="${ROOT_DIR}/target/rkext_build" \
RUSTFLAGS="-D warnings -C relocation-model=pic" \
    cargo build --release -p drv-q35-ahci-rkext --target x86_64-unknown-none
ld.lld -m elf_x86_64 -r -S -T "${ROOT_DIR}/drivers/rkext.ld" \
    -u __rkext_module_init -u __rkext_meta_header \
    "${ROOT_DIR}/target/rkext_build/x86_64-unknown-none/release/libdrv_q35_ahci_rkext.a" \
    -o "${ROOT_DIR}/target/rkext_build/q35_ahci.rkext"

RXNU_CODESIGN_ALLOCATE_MACHO="${ROOT_DIR}/target/rkext_build/codesign_allocate.macho" \
RXNU_VM_STAT_MACHO="${ROOT_DIR}/target/rkext_build/vm_stat.macho" \
RXNU_XATTR_MACHO="${ROOT_DIR}/target/rkext_build/xattr.macho" \
RXNU_SANDBOX_EXEC_MACHO="${ROOT_DIR}/target/rkext_build/sandbox_exec.macho" \
RXNU_FSWATCH_MACHO="${ROOT_DIR}/target/rkext_build/fswatch.macho" \
RXNU_AUDIOCTL_MACHO="${ROOT_DIR}/target/rkext_build/audioctl.macho" \
RXNU_DISPLAYCTL_MACHO="${ROOT_DIR}/target/rkext_build/displayctl.macho" \
RXNU_RLIMITCTL_MACHO="${ROOT_DIR}/target/rkext_build/rlimitctl.macho" \
RXNU_VBLKCTL_MACHO="${ROOT_DIR}/target/rkext_build/vblkctl.macho" \
RXNU_PTRACTL_MACHO="${ROOT_DIR}/target/rkext_build/ptractl.macho" \
RXNU_PFCTL_LITE_MACHO="${ROOT_DIR}/target/rkext_build/pfctl_lite.macho" \
RXNU_KTRACE_LITE_MACHO="${ROOT_DIR}/target/rkext_build/ktrace_lite.macho" \
RXNU_SHMREGIONCTL_MACHO="${ROOT_DIR}/target/rkext_build/shmregionctl.macho" \
RXNU_NVRAMCTL_MACHO="${ROOT_DIR}/target/rkext_build/nvramctl.macho" \
RXNU_LOCKSTATCTL_MACHO="${ROOT_DIR}/target/rkext_build/lockstatctl.macho" \
RXNU_ULOCKCTL_MACHO="${ROOT_DIR}/target/rkext_build/ulockctl.macho" \
RXNU_SCHEDQOSCTL_MACHO="${ROOT_DIR}/target/rkext_build/schedqosctl.macho" \
RXNU_PSYNCHCTL_MACHO="${ROOT_DIR}/target/rkext_build/psynchctl.macho" \
RXNU_PSEMCTL_MACHO="${ROOT_DIR}/target/rkext_build/psemctl.macho" \
RXNU_WORKINTCTL_MACHO="${ROOT_DIR}/target/rkext_build/workintctl.macho" \
RXNU_COALITIONCTL_MACHO="${ROOT_DIR}/target/rkext_build/coalitionctl.macho" \
RXNU_VNETCTL_MACHO="${ROOT_DIR}/target/rkext_build/vnetctl.macho" \
RXNU_AUDITCTL_LITE_MACHO="${ROOT_DIR}/target/rkext_build/auditctl_lite.macho" \
RXNU_NECPCTL_LITE_MACHO="${ROOT_DIR}/target/rkext_build/necpctl_lite.macho" \
RXNU_SKYWALKCTL_MACHO="${ROOT_DIR}/target/rkext_build/skywalkctl.macho" \
RXNU_VOUCHERCTL_MACHO="${ROOT_DIR}/target/rkext_build/voucherctl.macho" \
RXNU_VSOCKCTL_MACHO="${ROOT_DIR}/target/rkext_build/vsockctl.macho" \
RXNU_GUARDFDCTL_MACHO="${ROOT_DIR}/target/rkext_build/guardfdctl.macho" \
RXNU_UUIDPOLCTL_MACHO="${ROOT_DIR}/target/rkext_build/uuidpolctl.macho" \
RXNU_SFICTL_MACHO="${ROOT_DIR}/target/rkext_build/sfictl.macho" \
RXNU_CONNECTXCTL_MACHO="${ROOT_DIR}/target/rkext_build/connectxctl.macho" \
RXNU_VCONCTL_MACHO="${ROOT_DIR}/target/rkext_build/vconctl.macho" \
RXNU_REASONCTL_MACHO="${ROOT_DIR}/target/rkext_build/reasonctl.macho" \
RXNU_FDINFOCTL_MACHO="${ROOT_DIR}/target/rkext_build/fdinfoctl.macho" \
RXNU_SYSREJCTL_MACHO="${ROOT_DIR}/target/rkext_build/sysrejctl.macho" \
RXNU_NETQOSCTL_MACHO="${ROOT_DIR}/target/rkext_build/netqosctl.macho" \
RXNU_VBALLOONCTL_MACHO="${ROOT_DIR}/target/rkext_build/vballoonctl.macho" \
RXNU_ESCTL_LITE_MACHO="${ROOT_DIR}/target/rkext_build/esctl_lite.macho" \
RXNU_EVENTLINKCTL_MACHO="${ROOT_DIR}/target/rkext_build/eventlinkctl.macho" \
RXNU_MSGXCTL_MACHO="${ROOT_DIR}/target/rkext_build/msgxctl.macho" \
RXNU_STACKSHOTCTL_MACHO="${ROOT_DIR}/target/rkext_build/stackshotctl.macho" \
RXNU_VSCSICTL_MACHO="${ROOT_DIR}/target/rkext_build/vscsictl.macho" \
RXNU_CSRLINKCTL_MACHO="${ROOT_DIR}/target/rkext_build/csrlinkctl.macho" \
RXNU_MACHBRIDGECTL_MACHO="${ROOT_DIR}/target/rkext_build/machbridgectl.macho" \
RXNU_MACLABELCTL_MACHO="${ROOT_DIR}/target/rkext_build/maclabelctl.macho" \
RXNU_OVERRIDECTL_MACHO="${ROOT_DIR}/target/rkext_build/overridectl.macho" \
RXNU_VCRYPTOCTL_MACHO="${ROOT_DIR}/target/rkext_build/vcryptoctl.macho" \
RXNU_GRAFTPGOCTL_MACHO="${ROOT_DIR}/target/rkext_build/graftpgoctl.macho" \
RXNU_AIOCTL_MACHO="${ROOT_DIR}/target/rkext_build/aioctl.macho" \
RXNU_SENDFILECTL_MACHO="${ROOT_DIR}/target/rkext_build/sendfilectl.macho" \
RXNU_CLONECTL_MACHO="${ROOT_DIR}/target/rkext_build/clonectl.macho" \
RXNU_WDOGCTL_MACHO="${ROOT_DIR}/target/rkext_build/wdogctl.macho" \
RXNU_RXNU100CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu100ctl.macho" \
RXNU_SYSVSEMCTL_MACHO="${ROOT_DIR}/target/rkext_build/sysvsemctl.macho" \
RXNU_ACLEXTCTL_MACHO="${ROOT_DIR}/target/rkext_build/aclextctl.macho" \
RXNU_VMPRESSCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmpressctl.macho" \
RXNU_PVPANICCTL_MACHO="${ROOT_DIR}/target/rkext_build/pvpanicctl.macho" \
RXNU_PIDFREEZECTL_MACHO="${ROOT_DIR}/target/rkext_build/pidfreezectl.macho" \
RXNU_ACCTCOPROCCTL_MACHO="${ROOT_DIR}/target/rkext_build/acctcoprocctl.macho" \
RXNU_FSSNAPCTL_MACHO="${ROOT_DIR}/target/rkext_build/fssnapctl.macho" \
RXNU_VMADVCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmadvctl.macho" \
RXNU_IVSHMEMCTL_MACHO="${ROOT_DIR}/target/rkext_build/ivshmemctl.macho" \
RXNU_FHMACCTL_MACHO="${ROOT_DIR}/target/rkext_build/fhmacctl.macho" \
RXNU_ADJTIMECTL_MACHO="${ROOT_DIR}/target/rkext_build/adjtimectl.macho" \
RXNU_QUOTACTL_LITE_MACHO="${ROOT_DIR}/target/rkext_build/quotactl_lite.macho" \
RXNU_IOPOLCTL_MACHO="${ROOT_DIR}/target/rkext_build/iopolctl.macho" \
RXNU_SDHCICTL_MACHO="${ROOT_DIR}/target/rkext_build/sdhcictl.macho" \
RXNU_MOUNTPRIVCTL_MACHO="${ROOT_DIR}/target/rkext_build/mountprivctl.macho" \
RXNU_FILEPORTCTL_MACHO="${ROOT_DIR}/target/rkext_build/fileportctl.macho" \
RXNU_TCREDCTL_MACHO="${ROOT_DIR}/target/rkext_build/tcredctl.macho" \
RXNU_PTHCWDCTL_MACHO="${ROOT_DIR}/target/rkext_build/pthcwdctl.macho" \
RXNU_EDUCTL_MACHO="${ROOT_DIR}/target/rkext_build/eductl.macho" \
RXNU_MACEXECCTL_MACHO="${ROOT_DIR}/target/rkext_build/macexecctl.macho" \
RXNU_MACHVMCTL_MACHO="${ROOT_DIR}/target/rkext_build/machvmctl.macho" \
RXNU_MIGPOLCTL_MACHO="${ROOT_DIR}/target/rkext_build/migpolctl.macho" \
RXNU_UTUNCTL_MACHO="${ROOT_DIR}/target/rkext_build/utunctl.macho" \
RXNU_OHCICTL_MACHO="${ROOT_DIR}/target/rkext_build/ohcictl.macho" \
RXNU_RXNU24CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu24ctl.macho" \
RXNU_IOSURFCTL_MACHO="${ROOT_DIR}/target/rkext_build/iosurfctl.macho" \
RXNU_BPFCTL_MACHO="${ROOT_DIR}/target/rkext_build/bpfctl.macho" \
RXNU_THPOLCTL_MACHO="${ROOT_DIR}/target/rkext_build/thpolctl.macho" \
RXNU_EHCICTL_MACHO="${ROOT_DIR}/target/rkext_build/ehcictl.macho" \
RXNU_RXNU25CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu25ctl.macho" \
RXNU_CORPSECTL_MACHO="${ROOT_DIR}/target/rkext_build/corpsectl.macho" \
RXNU_BRIDGECTL_MACHO="${ROOT_DIR}/target/rkext_build/bridgectl.macho" \
RXNU_BANKATMCTL_MACHO="${ROOT_DIR}/target/rkext_build/bankatmctl.macho" \
RXNU_VMXNETCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmxnetctl.macho" \
RXNU_RXNU26CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu26ctl.macho" \
RXNU_MKSEMTIMERCTL_MACHO="${ROOT_DIR}/target/rkext_build/mksemtimerctl.macho" \
RXNU_NSTATMPTCPCTL_MACHO="${ROOT_DIR}/target/rkext_build/nstatmptcpctl.macho" \
RXNU_DYLDSHAREDCTL_MACHO="${ROOT_DIR}/target/rkext_build/dyldsharedctl.macho" \
RXNU_RTL8139CTL_MACHO="${ROOT_DIR}/target/rkext_build/rtl8139ctl.macho" \
RXNU_RXNU27CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu27ctl.macho" \
RXNU_MACHCLOCKCTL_MACHO="${ROOT_DIR}/target/rkext_build/machclockctl.macho" \
RXNU_BONDIPSECCTL_MACHO="${ROOT_DIR}/target/rkext_build/bondipsecctl.macho" \
RXNU_PMSETSMCCTL_MACHO="${ROOT_DIR}/target/rkext_build/pmsetsmcctl.macho" \
RXNU_TULIPCTL_MACHO="${ROOT_DIR}/target/rkext_build/tulipctl.macho" \
RXNU_RXNU28CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu28ctl.macho" \
RXNU_IOHIDCTL_MACHO="${ROOT_DIR}/target/rkext_build/iohidctl.macho" \
RXNU_PFROUTECTL_MACHO="${ROOT_DIR}/target/rkext_build/pfroutectl.macho" \
RXNU_KPERFCTL_MACHO="${ROOT_DIR}/target/rkext_build/kperfctl.macho" \
RXNU_EHCI2CTL_MACHO="${ROOT_DIR}/target/rkext_build/ehci2ctl.macho" \
RXNU_RXNU29CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu29ctl.macho" \
RXNU_MACHAUDITCTL_MACHO="${ROOT_DIR}/target/rkext_build/machauditctl.macho" \
RXNU_FQCODELCTL_MACHO="${ROOT_DIR}/target/rkext_build/fqcodelctl.macho" \
RXNU_IOACCELCTL_MACHO="${ROOT_DIR}/target/rkext_build/ioaccelctl.macho" \
RXNU_MEGASASCTL_MACHO="${ROOT_DIR}/target/rkext_build/megasasctl.macho" \
RXNU_RXNU30CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu30ctl.macho" \
RXNU_MACHREPLYCTL_MACHO="${ROOT_DIR}/target/rkext_build/machreplyctl.macho" \
RXNU_PKTAPCTL_MACHO="${ROOT_DIR}/target/rkext_build/pktapctl.macho" \
RXNU_VMCOMPCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmcompctl.macho" \
RXNU_LSI53CCTL_MACHO="${ROOT_DIR}/target/rkext_build/lsi53cctl.macho" \
RXNU_RXNU31CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu31ctl.macho" \
RXNU_MACHLABELCTL_MACHO="${ROOT_DIR}/target/rkext_build/machlabelctl.macho" \
RXNU_L4SKEVCTL_MACHO="${ROOT_DIR}/target/rkext_build/l4skevctl.macho" \
RXNU_VMRECLAIMCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmreclaimctl.macho" \
RXNU_ROCKERCTL_MACHO="${ROOT_DIR}/target/rkext_build/rockerctl.macho" \
RXNU_RXNU32CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu32ctl.macho" \
RXNU_MACHNOTIFYCTL_MACHO="${ROOT_DIR}/target/rkext_build/machnotifyctl.macho" \
RXNU_CLAT46NAT64CTL_MACHO="${ROOT_DIR}/target/rkext_build/clat46nat64ctl.macho" \
RXNU_IOKITREPCTL_MACHO="${ROOT_DIR}/target/rkext_build/iokitrepctl.macho" \
RXNU_PVSCSICTL_MACHO="${ROOT_DIR}/target/rkext_build/pvscsictl.macho" \
RXNU_RXNU33CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu33ctl.macho" \
RXNU_MACHPSETCTL_MACHO="${ROOT_DIR}/target/rkext_build/machpsetctl.macho" \
RXNU_NETAGENTCTL_MACHO="${ROOT_DIR}/target/rkext_build/netagentctl.macho" \
RXNU_VMLEDGERCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmledgerctl.macho" \
RXNU_CXL3CTL_MACHO="${ROOT_DIR}/target/rkext_build/cxl3ctl.macho" \
RXNU_RXNU34CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu34ctl.macho" \
RXNU_MACHWGCTL_MACHO="${ROOT_DIR}/target/rkext_build/machwgctl.macho" \
RXNU_QUICPACECTL_MACHO="${ROOT_DIR}/target/rkext_build/quicpacectl.macho" \
RXNU_DARKWAKECTL_MACHO="${ROOT_DIR}/target/rkext_build/darkwakectl.macho" \
RXNU_VMEMCTL_MACHO="${ROOT_DIR}/target/rkext_build/vmemctl.macho" \
RXNU_RXNU35CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu35ctl.macho" \
RXNU_MACHATTRCTL_MACHO="${ROOT_DIR}/target/rkext_build/machattrctl.macho" \
RXNU_MPTCPSCHEDCTL_MACHO="${ROOT_DIR}/target/rkext_build/mptcpschedctl.macho" \
RXNU_CLPCCTL_MACHO="${ROOT_DIR}/target/rkext_build/clpcctl.macho" \
RXNU_VPMEMCTL_MACHO="${ROOT_DIR}/target/rkext_build/vpmemctl.macho" \
RXNU_RXNU36CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu36ctl.macho" \
RXNU_MACHSYNCCTL_MACHO="${ROOT_DIR}/target/rkext_build/machsyncctl.macho" \
RXNU_TCPRACKCTL_MACHO="${ROOT_DIR}/target/rkext_build/tcprackctl.macho" \
RXNU_IOMEMPOOLCTL_MACHO="${ROOT_DIR}/target/rkext_build/iomempoolctl.macho" \
RXNU_FXPCTL_MACHO="${ROOT_DIR}/target/rkext_build/fxpctl.macho" \
RXNU_RXNU37CTL_MACHO="${ROOT_DIR}/target/rkext_build/rxnu37ctl.macho" \
CARGO_TARGET_DIR="${ROOT_DIR}/target/prod_build" \
RUSTFLAGS="-D warnings -C relocation-model=static -C code-model=large -C link-arg=-T${ROOT_DIR}/kernel/rxnu-kernel/linker.ld -C link-arg=--no-rosegment" \
    cargo build --release -p rxnu-kernel --target x86_64-unknown-none
fi

EFI_BIN="${ROOT_DIR}/target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
KERNEL_ELF="${ROOT_DIR}/target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
RKEXT_ELF="${ROOT_DIR}/target/rkext_build/q35_ahci.rkext"
ESP_DIR="${ROOT_DIR}/target/esp_root_v6"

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

create_gpt_apfs_data_disk() {
    local img_path="$1"
    python3 - "${img_path}" << 'GPT_PY'
import struct, sys, zlib

out_path = sys.argv[1]
total_lbas = 131072 # 64 MiB sparse SATA Data SSD
first_lba = 64
last_lba = total_lbas - 34
apfs_guid = bytes([0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC])
uniq_guid = bytes([0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02])
disk_guid = bytes([0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00])

mbr = bytearray(512)
mbr[446 + 4] = 0xEE
mbr[446 + 8:446 + 12] = struct.pack("<I", 1)
mbr[446 + 12:446 + 16] = struct.pack("<I", total_lbas - 1)
mbr[510] = 0x55
mbr[511] = 0xAA

entries = bytearray(128 * 128)
label = "Macintosh HD - Data".encode("utf-16le")
entries[0:16] = apfs_guid
entries[16:32] = uniq_guid
entries[32:48] = struct.pack("<QQ", first_lba, last_lba)
entries[56:56 + len(label)] = label
entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

def make_gpt_hdr(my_lba, alt_lba, ent_lba):
    h = bytearray(512)
    h[0:8] = b"EFI PART"
    struct.pack_into("<III", h, 8, 0x00010000, 92, 0)
    struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, 34, total_lbas - 34)
    h[56:72] = disk_guid
    struct.pack_into("<QIII", h, 72, ent_lba, 128, 128, entries_crc)
    crc = zlib.crc32(h[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", h, 16, crc)
    return h

with open(out_path, "wb") as f:
    f.truncate(total_lbas * 512)
    f.seek(0)
    f.write(mbr)
    f.write(make_gpt_hdr(1, total_lbas - 1, 2))
    f.write(entries)
    f.seek((total_lbas - 33) * 512)
    f.write(entries)
    f.write(make_gpt_hdr(total_lbas - 1, 1, total_lbas - 33))
GPT_PY
}

if [ "${MODE}" = "--verify-fast" ]; then
    echo "=== [2/3] Fast Phase XXXVIII (M186..M190, v37.0.0 190-Milestone Major GA, 38 VT-d Domains, Secondary PCIe Bus 1..5) 4-Core QEMU Q35 Live Verification ==="
    FAST_DIR="$(mktemp -d)"
    FAST_VBLK_IMG="${FAST_DIR}/virtio_blk_fast.img"
    FAST_SD_IMG="${FAST_DIR}/sd_mmc0_fast.img"
    FAST_PVSCSI_IMG="${FAST_DIR}/pvscsi0_fast.img"
    truncate -s 16M "${FAST_VBLK_IMG}"
    truncate -s 16M "${FAST_SD_IMG}"
    truncate -s 16M "${FAST_PVSCSI_IMG}"
    cleanup_fast() {
        rm -f "${FAST_VBLK_IMG}" "${FAST_SD_IMG}" "${FAST_PVSCSI_IMG}"
        rmdir "${FAST_DIR}" 2>/dev/null || true
    }
    trap cleanup_fast EXIT

    OUT_LOG="${ROOT_DIR}/target/v6_launchd_fast_serial.log"
    rm -f "${OUT_LOG}"
    QEMU_TIMEOUT="${QEMU_TIMEOUT:-300}"
    BOOT_START_EPOCH="$(date +%s)"
    FEEDER_DEADLINE="$((BOOT_START_EPOCH + QEMU_TIMEOUT - 2))"

    set +e
    (
        for _w in $(seq 1 560); do
            [ "$(date +%s)" -ge "${FEEDER_DEADLINE}" ] && exit 0
            if [ -f "${OUT_LOG}" ] && grep -q "bash-3\.2#" "${OUT_LOG}" 2>/dev/null; then
                break
            fi
            sleep 0.25
        done
        sleep 0.2
        while IFS= read -r line; do
            [ "$(date +%s)" -ge "${FEEDER_DEADLINE}" ] && exit 0
            if [[ "${line}" == __WAIT_FOR__\ * ]]; then
                wait_tok="${line#__WAIT_FOR__ }"
                for _rw in $(seq 1 150); do
                    [ "$(date +%s)" -ge "${FEEDER_DEADLINE}" ] && exit 0
                    if [ -f "${OUT_LOG}" ] && grep -q "${wait_tok}" "${OUT_LOG}" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
                sleep 0.8
                continue
            fi
            if [ "${line}" = "__SEND_LIVE_CTRL_C__" ]; then
                for _pw in $(seq 1 600); do
                    [ "$(date +%s)" -ge "${FEEDER_DEADLINE}" ] && exit 0
                    if [ -f "${OUT_LOG}" ] && grep -q "icmp_seq=1" "${OUT_LOG}" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
                sleep 0.2
                printf '\003'
                for _cw in $(seq 1 100); do
                    if [ -f "${OUT_LOG}" ] && grep -q "127\.0\.0\.1 ping statistics" "${OUT_LOG}" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
                sleep 0.2
                continue
            fi
            printf '%s\n' "${line}"
            sleep 0.05
        done << 'FAST_GUEST_CMDS'
/usr/bin/rxnu36ctl && echo "M185_RXNU36CTL_""RUN_EXIT=$?"
__WAIT_FOR__ M185_RXNU36CTL_RUN_EXIT=0
/usr/bin/machsyncctl && echo "M186_MACHSYNCCTL_""RUN_EXIT=$?"
__WAIT_FOR__ M186_MACHSYNCCTL_RUN_EXIT=0
/usr/bin/tcprackctl && echo "M187_TCPRACKCTL_""RUN_EXIT=$?"
__WAIT_FOR__ M187_TCPRACKCTL_RUN_EXIT=0
/usr/bin/iomempoolctl && echo "M188_IOMEMPOOLCTL_""RUN_EXIT=$?"
__WAIT_FOR__ M188_IOMEMPOOLCTL_RUN_EXIT=0
/usr/bin/fxpctl && echo "M189_FXPCTL_""RUN_EXIT=$?"
__WAIT_FOR__ M189_FXPCTL_RUN_EXIT=0
/usr/bin/rxnu37ctl && echo "M190_RXNU37CTL_""RUN_EXIT=$?"
__WAIT_FOR__ M190_RXNU37CTL_RUN_EXIT=0
/usr/sbin/sysctl kern.version hw.activecpu kern.dyld_flags kern.mach_sync_ipc_link_summary kern.net_tcp_rack_tlp_summary kern.iokit_iomem_pool_summary kern.pci_i82559c_summary kern.pac_thread_state_v37_summary && echo "PHASE38_M186_M190_""DONE=1"
__WAIT_FOR__ PHASE38_M186_M190_DONE=1
/sbin/ping 127.0.0.1
__SEND_LIVE_CTRL_C__
echo "FAST_PING_CTRL_C_""RECOVERED_OK=1"
__WAIT_FOR__ FAST_PING_CTRL_C_RECOVERED_OK=1
/sbin/reboot -q
FAST_GUEST_CMDS
        sleep 4
    ) | timeout "${QEMU_TIMEOUT}s" qemu-system-x86_64 \
        -machine q35 \
        "${QEMU_ACCEL_ARGS[@]}" \
        "${QEMU_IOMMU_ARGS[@]}" \
        -smp 4 \
        -cpu "${QEMU_CPU_MODEL}" \
        -m 2048M,maxmem=2560M \
        -vga std \
        -device "virtio-gpu-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-rng-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-balloon-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-scsi-pci,id=vscsi0,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -object "cryptodev-backend-builtin,id=cryptodev0" \
        -device "virtio-crypto-pci,id=vcrypto0,cryptodev=cryptodev0,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "i6300esb,id=wdog0" \
        -device "pvpanic-pci,id=pvpanic0" \
        -object "memory-backend-ram,size=1M,id=ivshm0" \
        -device "ivshmem-plain,id=ivshmem0,memdev=ivshm0" \
        -chardev ringbuf,id=vcon0,size=65536 \
        -device "virtio-serial-pci,id=vser0,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device virtconsole,chardev=vcon0,bus=vser0.0 \
        -drive id=sd_mmc0,if=none,format=raw,file="${FAST_SD_IMG}" \
        -device "sdhci-pci,id=sdhci0" \
        -device "sd-card,drive=sd_mmc0" \
        -device "edu,id=edu0,dma_mask=0xffffffffffffffff" \
        -device "pci-ohci,id=ohci0" \
        -device "usb-kbd,bus=ohci0.0,id=ohcikbd0" \
        -device "ich9-usb-ehci1,id=ehci0" \
        -device "usb-tablet,bus=ehci0.0,id=ehcitab0" \
        -drive id=vblk_ssd,if=none,format=raw,file="${FAST_VBLK_IMG}" \
        -device "virtio-blk-pci,drive=vblk_ssd,serial=RXNU-VBLK-1300,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_DIR}" \
        -drive id=sata_basesystem,if=none,format=raw,snapshot=on,file="${BASESYSTEM_HFS_IMG}" \
        -device ide-hd,drive=sata_basesystem,bus=ide.3 \
        -netdev user,id=net1,net=10.0.3.0/24 \
        -device e1000e,netdev=net1,mac=52:54:00:e1:00:0e \
        -netdev user,id=net2,net=10.0.4.0/24 \
        -device "virtio-net-pci,netdev=net2,mac=52:54:00:1a:f4:01,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -netdev user,id=net3,net=10.0.5.0/24 \
        -device "vmxnet3,id=vmxnet0,netdev=net3,mac=52:54:00:15:ad:07" \
        -netdev user,id=rtl0,net=10.0.6.0/24 \
        -device "rtl8139,id=rtl8139_0,netdev=rtl0,mac=52:54:00:10:ec:39" \
        -netdev user,id=tulip_net0,net=10.0.7.0/24 \
        -device "tulip,id=tulip0,netdev=tulip_net0,mac=52:54:00:10:11:19" \
        -device "ich9-usb-ehci2,id=ehci1" \
        -device "usb-mouse,bus=ehci1.0,port=1,id=ehcimouse1" \
        -device "usb-kbd,bus=ehci1.0,port=2,id=ehcikbd1" \
        -device "megasas-gen2,id=megasas0" \
        -device "lsi53c895a,id=lsi0" \
        -device "rocker,id=rocker0,name=sw0,switch_id=0x52584e5500000033,fp_start_macaddr=52:54:00:1b:36:06" \
        -device "pcie-root-port,id=rp1,port=1,chassis=1,slot=1,bus=pcie.0,addr=0x1e.0,multifunction=on" \
        -device "pcie-root-port,id=rp2,port=2,chassis=2,slot=2,bus=pcie.0,addr=0x1e.1" \
        -device "pcie-root-port,id=rp3,port=3,chassis=3,slot=3,bus=pcie.0,addr=0x1e.2" \
        -device "pcie-root-port,id=rp4,port=4,chassis=4,slot=4,bus=pcie.0,addr=0x1e.3" \
        -device "pcie-root-port,id=rp5,port=5,chassis=5,slot=5,bus=pcie.0,addr=0x1e.4" \
        -drive id=pvscsi_disk0,if=none,format=raw,file="${FAST_PVSCSI_IMG}" \
        -device "pvscsi,id=pvscsi0,bus=rp1,romfile=" \
        -device "scsi-hd,bus=pvscsi0.0,scsi-id=0,drive=pvscsi_disk0,vendor=RXNU,product=VMWARE-PVSCSI,serial=RXNU-PVSCSI-3300" \
        -object memory-backend-ram,id=cxl_mem0,size=256M \
        -object memory-backend-ram,id=cxl_lsa0,size=256K \
        -device "cxl-type3,id=cxl0,memdev=cxl_mem0,lsa=cxl_lsa0,sn=0x52584e5500000035,bus=rp2,romfile=" \
        -object memory-backend-ram,id=vmem0,size=64M \
        -device "virtio-mem-pci,id=vmem0_pci,memdev=vmem0,node=0,block-size=2M,requested-size=16M,aer=on,ats=on,disable-legacy=on,iommu_platform=on,bus=rp3,romfile=" \
        -object memory-backend-ram,id=vpmem0,size=64M \
        -device "virtio-pmem-pci,id=vpmem0_pci,memdev=vpmem0,aer=on,ats=on,disable-legacy=on,iommu_platform=on,bus=rp4,romfile=" \
        -netdev user,id=fxp_net0,net=10.0.8.0/24 \
        -device "i82559c,id=fxp0,netdev=fxp_net0,mac=52:54:00:80:86:29,bus=rp5,romfile=" \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial stdio \
        -display none \
        -no-reboot | tee "${OUT_LOG}"
    QEMU_RC="${PIPESTATUS[1]}"
    set -e
    BOOT_END_EPOCH="$(date +%s)"
    echo "=== Fast Phase XXXVIII QEMU Exit Code: ${QEMU_RC} (Elapsed: $((BOOT_END_EPOCH - BOOT_START_EPOCH))s) ==="
    if [ "${QEMU_RC}" -ne 33 ]; then
        echo "ERROR: Expected QEMU exit code 33, got ${QEMU_RC}" >&2
        exit 1
    fi
    for marker in \
        "RXNU v37.0.0 Pure-Rust x86_64 Framekernel" \
        "hw.activecpu: 4" \
        "15ad:07c0 online: DID=34" \
        "8086:0d93 online: DID=35" \
        "1af4:1058 online: DID=36" \
        "1af4:105b online: DID=37" \
        "8086:1229 online: DID=38" \
        "M185_RXNU36CTL_RUN_EXIT=0" \
        "M186_MACHSYNCCTL_RUN_EXIT=0" \
        "M187_TCPRACKCTL_RUN_EXIT=0" \
        "M188_IOMEMPOOLCTL_RUN_EXIT=0" \
        "M189_FXPCTL_RUN_EXIT=0" \
        "M190_RXNU37CTL_RUN_EXIT=0" \
        "kern.mach_sync_ipc_link_summary:" \
        "kern.net_tcp_rack_tlp_summary:" \
        "kern.iokit_iomem_pool_summary:" \
        "kern.pci_i82559c_summary:" \
        "kern.pac_thread_state_v37_summary:" \
        "PHASE38_M186_M190_DONE=1" \
        "127.0.0.1 ping statistics" \
        "FAST_PING_CTRL_C_RECOVERED_OK=1"; do
        if ! grep -q "${marker}" "${OUT_LOG}"; then
            echo "ERROR: Missing mandatory Phase XXXVIII marker: ${marker}" >&2
            exit 1
        fi
    done
    echo "=== PHASE XXXVIII (M186..M190, v37.0.0 190-MILESTONE MAJOR GA, 38 VT-d DOMAINS, SECONDARY PCIE BUS 1..5) FAST 4-CORE LIVE VERIFICATION PASSED! ==="
    exit 0
fi

if [ "${MODE}" = "--verify" ]; then
    echo "=== [2/3] Starting Ephemeral HTTP/1.1 + ECDSA TLS 1.3 Responder & Provisioning GPT APFS Data SSD ==="
    TLS_DIR="$(mktemp -d)"
    DATA_APFS_IMG="${TLS_DIR}/data_apfs_v92.img"
    VIRTIO_BLK_IMG="${TLS_DIR}/virtio_blk_v101.img"
    SD_MMC_IMG="${TLS_DIR}/sd_mmc0_v22.img"
    PVSCSI_IMG="${TLS_DIR}/pvscsi0_v33.img"
    truncate -s 16M "${SD_MMC_IMG}"
    truncate -s 16M "${PVSCSI_IMG}"
    create_gpt_apfs_data_disk "${DATA_APFS_IMG}"
    python3 - "${VIRTIO_BLK_IMG}" << 'VBLK_GPT_PY'
import struct, sys, zlib
out_path = sys.argv[1]
total_lbas = 32768 # 16 MiB VirtIO-Blk GPT SSD
first_lba = 64
last_lba = total_lbas - 65 # 32640 sectors (64 footer LBAs)
msft_guid = bytes([0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7])
uniq_guid = bytes([0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02])
disk_guid = bytes([0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00])
mbr = bytearray(512)
mbr[446 + 4] = 0xEE
mbr[446 + 8:446 + 12] = struct.pack("<I", 1)
mbr[446 + 12:446 + 16] = struct.pack("<I", total_lbas - 1)
mbr[510] = 0x55
mbr[511] = 0xAA
entries = bytearray(128 * 128)
label = "VirtIO Block Data".encode("utf-16le")
entries[0:16] = msft_guid
entries[16:32] = uniq_guid
entries[32:48] = struct.pack("<QQ", first_lba, last_lba)
entries[56:56 + len(label)] = label
entries_crc = zlib.crc32(entries) & 0xFFFFFFFF
def make_hdr(my_lba, alt_lba, ent_lba):
    h = bytearray(512)
    h[0:8] = b"EFI PART"
    struct.pack_into("<III", h, 8, 0x00010000, 92, 0)
    struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, 34, total_lbas - 34)
    h[56:72] = disk_guid
    struct.pack_into("<QIII", h, 72, ent_lba, 128, 128, entries_crc)
    struct.pack_into("<I", h, 16, zlib.crc32(h[:92]) & 0xFFFFFFFF)
    return h
with open(out_path, "wb") as f:
    f.truncate(total_lbas * 512)
    f.seek(0)
    f.write(mbr)
    f.write(make_hdr(1, total_lbas - 1, 2))
    f.write(entries)
    f.seek((total_lbas - 33) * 512)
    f.write(entries)
    f.write(make_hdr(total_lbas - 1, 1, total_lbas - 33))
VBLK_GPT_PY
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
        -subj "/CN=RXNU Ephemeral v6 Root CA" 2>/dev/null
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
import http.server, socket, ssl, sys, threading

def serve_udp_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 15353))
    while True:
        data, addr = s.recvfrom(512)
        if len(data) < 12:
            continue
        qend = 12
        while qend < len(data) and data[qend] != 0:
            qend += 1 + data[qend]
        qend = min(len(data), qend + 5)
        hdr = data[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x00\x03\x2c"
        s.sendto(hdr + data[12:qend] + ans, addr)

threading.Thread(target=serve_udp_dns, daemon=True).start()

tls_dir = sys.argv[1]
with open(f"{tls_dir}/ca.pem", "rb") as f:
    CA_PEM = f.read()

class PlainHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path.startswith("/ca.pem"):
            body = CA_PEM
            ctype = "application/x-pem-file"
        else:
            body = b"RXNU_V6_LAUNCHD_CURL_HTTP_OK\n"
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
        body = b"RXNU_V6_LAUNCHD_CURL_HTTPS_TLS_OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 18080), PlainHandler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=f"{tls_dir}/server.pem", keyfile=f"{tls_dir}/server.key")
httpsd = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), TlsHandler)
httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
httpsd.serve_forever()
PYEOF
    SRV_PID=$!
    sleep 0.3

    echo "=== [3/3] Booting 4-Core QEMU Q35 [accel=${ACCEL_MODE}] RXNU v12.0.0 GA (M65) Full 13-Phase Production Suite ==="
    QEMU_TIMEOUT="${QEMU_TIMEOUT:-620}"
    OUT_LOG="${ROOT_DIR}/target/v6_launchd_serial.log"
    rm -f "${OUT_LOG}"
    BOOT_START_EPOCH="$(date +%s)"

    set +e
    (
        for _w in $(seq 1 240); do
            if [ -f "${OUT_LOG}" ] && grep -q "bash-3\.2#" "${OUT_LOG}" 2>/dev/null; then
                break
            fi
            sleep 0.3
        done
        sleep 0.2
        while IFS= read -r line; do
            if [[ "${line}" == __WAIT_FOR__\ * ]]; then
                wait_tok="${line#__WAIT_FOR__ }"
                for _rw in $(seq 1 2800); do
                    if [ -f "${OUT_LOG}" ] && grep -q "${wait_tok}" "${OUT_LOG}" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
                sleep 0.8
                continue
            fi
            if [ "${line}" = "__SEND_LIVE_CTRL_C__" ]; then
                for _pw in $(seq 1 150); do
                    if [ -f "${OUT_LOG}" ] && grep -q "icmp_seq=1" "${OUT_LOG}" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
                sleep 0.2
                printf '\003'
                for _cw in $(seq 1 100); do
                    if [ -f "${OUT_LOG}" ] && grep -q "127\.0\.0\.1 ping statistics" "${OUT_LOG}" 2>/dev/null; then
                        break
                    fi
                    sleep 0.2
                done
                sleep 0.2
                continue
            fi
            printf '%s\n' "${line}"
            sleep 0.05
        done << 'GUEST_CMDS'
echo "=== [V6-CHECK 1] Bash Managed by PID 1 /sbin/launchd ==="
echo "SHELL_PID=$$ SHELL_PPID=$PPID"
/bin/ps -ax
/bin/launchctl managerpid
/bin/launchctl managername
echo "=== [V6-CHECK 2] Common Shells (/bin/bash, /bin/sh, /bin/dash) ==="
/bin/bash --version | /usr/bin/head -n 1
/bin/sh -c 'echo SH_SUBSHELL_OK_PPID=$PPID'
/bin/dash -c 'echo DASH_SUBSHELL_OK=$((19 + 23))'
echo "=== [V6-CHECK 3] macOS 15.2 (24C101) BaseSystem Identity & Core Utilities ==="
/usr/bin/uname -a
/usr/bin/sw_vers
/bin/ls -la /sbin/launchd /bin/launchctl /bin/bash /bin/dash /bin/sh
printf 'alpha:10\nbeta:25\ngamma:7\n' | /usr/bin/grep -E "alpha|beta" | /usr/bin/sed 's/beta/BETA/' | /usr/bin/awk -F: '{sum+=$2; print $1"="$2} END {print "AWK_SUM="sum}'
/bin/mkdir -p /tmp/v6_test
echo "TAR_AND_VI_PAYLOAD" > /tmp/v6_test/note.txt
/usr/bin/vi -e -s -c '%s/PAYLOAD/VERIFIED/g' -c 'wq' /tmp/v6_test/note.txt
/usr/bin/tar -cf /tmp/v6_test.tar -C /tmp/v6_test note.txt
/bin/mkdir -p /tmp/v6_untar
/usr/bin/tar -xf /tmp/v6_test.tar -C /tmp/v6_untar
/usr/bin/find /tmp/v6_untar -name "note.txt" -exec /bin/cat {} \;
echo "=== [V6-CHECK 4] Live e1000e HTTP & HTTPS TLS 1.3 via /usr/bin/curl ==="
/usr/bin/curl -sS http://10.0.3.2:18080/
/usr/bin/curl -sS http://10.0.3.2:18080/ca.pem -o /tmp/ca.pem
/usr/bin/curl -sS --cacert /tmp/ca.pem https://rxnu-host.test:18443/
echo "=== [M37-CHECK 5] Core XPC Daemons & Native /usr/sbin/sysctl, /sbin/ifconfig, /sbin/route, /sbin/ping, /usr/sbin/scutil ==="
/bin/launchctl list
/usr/sbin/sysctl kern.ostype kern.osrelease hw.ncpu kern.bootargs
printf 'open\nd.init\nd.add ServerAddresses * 10.0.3.3\nset State:/Network/Global/DNS\nd.init\nd.add PrimaryInterface en0\nd.add Router 10.0.3.2\nset State:/Network/Global/IPv4\nd.init\nd.add Addresses * 10.0.3.15\nd.add SubnetMasks * 255.255.255.0\nset State:/Network/Interface/en0/IPv4\nshow State:/Network/Global/IPv4\nquit\n' | /usr/sbin/scutil
/usr/sbin/scutil --dns | /usr/bin/head -n 8
/usr/bin/id
/usr/bin/dscl . -read /Users/root UniqueID PrimaryGroupID UserShell
/usr/bin/logger -t rxnu_m42 "RXNU_M42_LOGGER_OK" && echo "M42_LOGGER_EXIT=$?"
/usr/sbin/sysctl kern.msgbuf kern.bootsessionuuid
/usr/sbin/sysctl kern.oslog_ring | /usr/bin/tail -n 10
/usr/bin/log help | /usr/bin/head -n 2
/sbin/ifconfig lo0
/sbin/ifconfig en0
/sbin/route -n get default
/sbin/ping -c 1 -W 1000 127.0.0.1
/sbin/ping -c 1 -W 1000 10.0.3.2
echo "=== [M38-CHECK 6] Firmlinks (/System/Volumes/Data), /sbin/mount, /bin/df -h & /usr/sbin/ioreg ==="
echo "FIRMLINK_DATA_OK" > /Users/m38_firmlink.txt
/bin/cat /System/Volumes/Data/Users/m38_firmlink.txt
/sbin/mount
/bin/df -h
/usr/sbin/ioreg -r -b -n "macOS Base System@2"
echo "=== [M39-CHECK 7] POSIX TTY (/bin/stty -a), GOP /dev/ttyv0 & Native Apple /usr/sbin/sshd ==="
/bin/stty -a
echo "RXNU_TTYV0_GOP_VT100_OK" > /dev/ttyv0 && echo "TTYV0_WRITE_EXIT=$?"
__WAIT_FOR__ TTYV0_WRITE_EXIT=0
/usr/sbin/sshd -t -f /private/etc/ssh/sshd_config_rxnu && echo "APPLE_SSHD_CONFIG_HOSTKEY_OK=1"
/usr/sbin/sshd -f /private/etc/ssh/sshd_config_rxnu && /bin/ps -ax | /usr/bin/grep sshd
echo "=== [M40-CHECK 8] Mach-O LC_CODE_SIGNATURE (/usr/bin/codesign) & IOSurfaceRoot IORegistry ==="
/usr/bin/codesign -dv /bin/ls 2>&1
/usr/sbin/ioreg -r -b -n "IOSurfaceRoot"
echo "=== [M43-CHECK 9] IOStorageFamily, diskarbitrationd, diskutil, gpt, lsof & hostinfo ==="
/usr/bin/hostinfo && echo "M43_HOSTINFO_EXIT=$?"
/usr/sbin/gpt -r show /dev/disk0 && echo "M43_GPT_EXIT=$?"
/usr/sbin/lsof -p 1 | /usr/bin/head -n 10
/usr/sbin/ioreg -b -c IOMedia | /usr/bin/grep "BSD Name"
echo "DA_PID=$(/bin/cat /private/var/run/diskarbitrationd.pid)"
/usr/sbin/diskutil info / && echo "M43_DISKUTIL_INFO_EXIT=$?"
/usr/sbin/diskutil list && echo "M43_DISKUTIL_LIST_EXIT=$?"
echo "=== [M44-CHECK 10] Dual-Stack IPv6 (ping6 ::1), netstat PCB/Routes, UDP DNS (dig) & Live SSH Port 22 ==="
/sbin/ping6 -c 1 ::1 && echo "M44_PING6_EXIT=$?"
/usr/sbin/netstat -rn | /usr/bin/head -n 18
/usr/sbin/netstat -an -p tcp
/usr/bin/dig @10.0.3.2 -p 15353 rxnu-m44.test +short && echo "M44_DIG_EXIT=$?"
/usr/bin/ssh -n -T -p 22 -i /private/var/root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/tmp/known_hosts -o BatchMode=yes root@127.0.0.1 'echo RXNU_M44_LIVE_SSH_PORT22_OK' && echo "M44_SSH_EXIT=$?"
echo "=== [M45-CHECK 11] PCIe VirtIO-GPU 2D VT-d Zero-Copy IOSurface Scanout & AMFI / codesign -v / spctl ==="
/usr/sbin/ioreg -r -b -n "AppleVirtIOGPUDriver"
/usr/sbin/ioreg -r -b -n "AppleMobileFileIntegrity"
/usr/local/bin/ls_amfi_signed -1 /sbin/launchd && echo "M45_SIGNED_EXEC_EXIT=$?"
/usr/bin/codesign -v -v /usr/local/bin/ls_amfi_signed /usr/bin/codesign_allocate 2>&1 && echo "M45_CODESIGN_VERIFY_EXIT=0 M46_CSALLOC_VERIFY_EXIT=$?"
/usr/bin/codesign -dv /usr/libexec/amfid 2>&1 | /usr/bin/head -n 6
/usr/sbin/spctl --status 2>&1 && echo "M45_SPCTL_EXIT=$?"
__WAIT_FOR__ M45_SPCTL_EXIT=0
echo "=== [M46-CHECK 12] Native Apple logd (/usr/bin/log show), codesign_allocate + codesign -f -s -, nanosleep & Live Ctrl+C SIGINT on ping ==="
/bin/sleep 0.1 && echo "M46_SLEEP_EXIT=$?"
/bin/launchctl load /Library/RXNU/com.apple.logd.plist && /bin/launchctl list | /usr/bin/grep com.apple.logd
/usr/bin/log config --status 2>&1 && echo "M46_LOG_CONFIG_EXIT=$?"
/usr/bin/log show --last 2m --style compact 2>&1 | /usr/bin/tail -n 10
/bin/ls -la /private/var/db/diagnostics/version.plist && echo "M46_LOGD_DIAG_EXIT=$?"
/bin/cp /bin/echo /tmp/echo_m46 && /usr/bin/codesign_allocate -i /tmp/echo_m46 -a x86_64 1024 -o /tmp/echo_m46_alloc && echo "M46_CSALLOC_RUN_EXIT=$?"
/usr/bin/codesign --remove-signature /tmp/echo_m46 && /usr/bin/codesign -f -s - /tmp/echo_m46 && /usr/bin/codesign -v -v /tmp/echo_m46 2>&1 && echo "M46_RESIGN_EXIT=$?"
/tmp/echo_m46 RXNU_M46_RESIGNED_BIN_OK && echo "M46_RESIGN_EXEC_EXIT=$?"
__WAIT_FOR__ M46_RESIGN_EXEC_EXIT=0
echo "=== [M47-CHECK 13] True 4-Core Hardware AP Ring 3 Concurrent User Execution & Native Apple /usr/bin/vm_stat ==="
/usr/bin/vm_stat && echo "M47_VM_STAT_EXIT=$?"
(/usr/bin/uname -m >/tmp/m47_0) & (/usr/bin/uname -s >/tmp/m47_1) & (/usr/bin/sw_vers -productVersion >/tmp/m47_2) & (/usr/bin/hostinfo >/tmp/m47_3) & wait
/usr/sbin/sysctl hw.activecpu kern.smp_per_cpu_dispatches kern.smp_per_cpu_syscalls kern.smp_per_cpu_ticks
echo "M47_SMP_4CORE_DONE=1"
__WAIT_FOR__ M47_SMP_4CORE_DONE=1
echo "=== [M48-CHECK 14] Persistent Read-Write APFS /System/Volumes/Data (/dev/disk1s1) CoW B-Tree Commit & APFSIOC_GET_DEV_BY_ROLE ==="
/usr/sbin/gpt -r show /dev/disk1 && echo "M48_GPT_DISK1_EXIT=$?"
/usr/sbin/ioreg -w 0 -b -c IOMedia | /usr/bin/grep -E "Macintosh HD - Data|Role|VolGroupUUID"
/bin/mkdir -p /Users/m48_persist
echo "RXNU_M48_APFS_COW_PERSIST_OK" > /Users/m48_persist/hello.txt
/bin/ln -s hello.txt /Users/m48_persist/hello.lnk
echo "RXNU_M48_APFS_RENAME_OK" > /System/Volumes/Data/m48_stage.txt
/bin/mv /System/Volumes/Data/m48_stage.txt /System/Volumes/Data/m48_final.txt
/bin/cat /System/Volumes/Data/m48_final.txt
/usr/bin/xattr -w com.rxnu.m48 APFS_COW_XATTR_OK /Users/m48_persist/hello.txt && echo "M48_XATTR_WRITE_EXIT=$?"
/usr/bin/xattr -p com.rxnu.m48 /Users/m48_persist/hello.txt
/bin/ls -l@ /Users/m48_persist/hello.txt /Users/m48_persist/hello.lnk
/usr/bin/xattr --apfs-role-dev 64 / && /usr/bin/xattr --apfs-role-dev 1 / && echo "M48_FSCTL_ROLE_EXIT=$?"
/bin/sync
/usr/sbin/sysctl kern.apfs_data_xid
echo "M48_APFS_RW_DATA_DONE=1"
__WAIT_FOR__ M48_APFS_RW_DATA_DONE=1
echo "=== [M49-CHECK 15] VirtIO-GPU cursorq Hardware Cursor, Double-Buffered Damage-Rect Compositor & VirtIO-Keyboard/Tablet (IOHIDSystem) ==="
/usr/sbin/ioreg -w 0 -b -c IOHIDSystem | /usr/bin/grep -E "AppleVirtIOHIDDriver|Product|HIDKind|SupportsEvAbs|AbsMaxX|VtdDomainId"
/usr/sbin/sysctl kern.hid_input_summary kern.virtio_gpu_summary
echo "M49_GPU_CURSOR_HID_DONE=1"
__WAIT_FOR__ M49_GPU_CURSOR_HID_DONE=1
echo "=== [M50-CHECK 16] Darwin Seatbelt Sandbox MAC (__mac_syscall), sandbox-exec, Firmlink Guard & AppleSystemPolicy ==="
/usr/sbin/ioreg -r -b -n "AppleSystemPolicy"
/usr/bin/sandbox-exec -n no-network /usr/bin/curl -sS http://10.0.3.2:18080/ 2>&1 || echo "M50_SBX_NONET_BLOCKED=1"
/usr/bin/sandbox-exec -n no-write-except-temporary /bin/sh -c 'echo SBX_TMP_WRITE_OK > /tmp/m50_ok.txt && /bin/cat /tmp/m50_ok.txt && (echo BLOCK > /Users/m50_deny.txt 2>/dev/null || echo M50_SBX_NOWRITE_USERS_BLOCKED=1)'
/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny file-write* (subpath "/Users"))' /bin/sh -c 'echo BLOCK > /System/Volumes/Data/Users/m50_firmlink_escape.txt 2>/dev/null || echo M50_SBX_FIRMLINK_ESCAPE_BLOCKED=1'
/usr/bin/sandbox-exec -p '(version 1)(allow default)(deny mach-lookup (global-name "com.apple.SystemConfiguration.configd"))' --check mach-lookup com.apple.SystemConfiguration.configd || echo "M50_SBX_MACH_CHECK_BLOCKED=1"
/usr/sbin/sysctl kern.version kern.sandbox_summary
echo "M50_SEATBELT_SANDBOX_DONE=1"
__WAIT_FOR__ M50_SEATBELT_SANDBOX_DONE=1
echo "=== [M51-CHECK 17] SharedDylibAccelerator (Zero-#PF Eager mmap + Pre-Warmed Core Dylibs) & PCIe VirtIO-RNG Hardware TRNG ==="
/usr/sbin/ioreg -r -b -n "AppleVirtIORNGDriver"
/usr/bin/head -c 16 /dev/random | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n' && echo " M51_RANDOM_READ_EXIT=$?"
/usr/sbin/sysctl kern.dylib_cache_summary kern.virtio_rng_summary
echo "M51_DYLIB_RNG_DONE=1"
__WAIT_FOR__ M51_DYLIB_RNG_DONE=1
echo "=== [M52-CHECK 18] VFS kqueue EVFILT_VNODE & /dev/fsevents Real-Time Stream + Pure-Rust /usr/bin/fswatch (v9.2.0) ==="
/bin/ls -la /dev/fsevents
/usr/bin/fswatch --selftest /Users/m52_fsevents_target && echo "M52_FSWATCH_SELFTEST_EXIT=$?"
echo "SEED" > /tmp/m52_live.txt && (/usr/bin/fswatch -1 /tmp/m52_live.txt > /tmp/m52_live.out &) && /bin/sleep 0.15 && echo "LIVE_CROSS_PROC_VNODE" >> /tmp/m52_live.txt && /bin/sleep 0.15 && /bin/cat /tmp/m52_live.out
/usr/sbin/sysctl kern.fsevents_summary
echo "M52_FSEVENTS_VNODE_DONE=1"
__WAIT_FOR__ M52_FSEVENTS_VNODE_DONE=1
echo "=== [M53-CHECK 19] PCIe Intel ICH9 HD Audio (8086:293e + hda-duplex) VT-d Domain 13, IOAudioFamily & /dev/dsp (v9.3.0) ==="
/bin/ls -la /dev/dsp
/usr/sbin/ioreg -r -b -n "AppleHDAController"
/usr/sbin/ioreg -r -b -n "AppleHDAAudioEngine"
/usr/bin/audioctl && echo "M53_AUDIOCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.hda_audio_summary
echo "M53_HDA_AUDIO_DONE=1"
__WAIT_FOR__ M53_HDA_AUDIO_DONE=1
echo "=== [M54-CHECK 20] VirtIO-GPU VESA EDID 1.4 (VIRTIO_GPU_CMD_GET_EDID) & Dynamic Multi-Resolution Mode Switching + /usr/bin/displayctl (v9.4.0) ==="
/bin/ls -la /dev/display0
/usr/bin/head -c 8 /dev/display0 | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n' && echo " M54_EDID_MAGIC_OK"
/usr/bin/displayctl && echo "M54_DISPLAYCTL_RUN_EXIT=$?"
/usr/sbin/ioreg -r -b -n "AppleVirtIOGPUDriver"
/usr/sbin/sysctl kern.display_edid_summary kern.virtio_gpu_summary
echo "M54_EDID_MODESWITCH_DONE=1"
__WAIT_FOR__ M54_EDID_MODESWITCH_DONE=1
echo "=== [M55-CHECK 21] Darwin Process Resource Limits (rlimit), proc_pid_rusage (V6), Mach Task ledger (#373) & Jetsam memorystatus (#440) (v10.0.0 GA) ==="
/usr/bin/rlimitctl && echo "M55_RLIMITCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.rlimit_ledger_summary
echo "M55_RLIMIT_LEDGER_GA_DONE=1"
__WAIT_FOR__ M55_RLIMIT_LEDGER_GA_DONE=1
echo "=== [M56-CHECK 22] PCIe Modern VirtIO-Blk (virtio-blk-pci 1af4:1042) VT-d Domain 14, AppleVirtIOBlockStorage (disk2/disk2s1) & /usr/bin/vblkctl (v10.1.0) ==="
/bin/ls -la /dev/disk2 /dev/rdisk2s1
/usr/sbin/ioreg -r -b -n "AppleVirtIOBlockDriver"
/usr/sbin/gpt -r show /dev/disk2 && echo "M56_GPT_DISK2_EXIT=$?"
/usr/bin/vblkctl && echo "M56_VBLKCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.virtio_blk_summary
echo "M56_VIRTIO_BLK_DONE=1"
__WAIT_FOR__ M56_VIRTIO_BLK_DONE=1
echo "=== [M57-CHECK 23] Mach Task Exception Ports (MIG 3413..3415 & mach_exception_raise 2405) & Darwin #26 ptrace + /usr/bin/ptractl (v10.2.0) ==="
/usr/bin/ptractl && echo "M57_PTRACTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.mach_exc_summary
echo "M57_MACH_EXC_PTRACE_DONE=1"
__WAIT_FOR__ M57_MACH_EXC_PTRACE_DONE=1
echo "=== [M58-CHECK 24] Darwin Packet Filter Firewall (/dev/pf Character Device, DIOC* & Live IPv4/IPv6 Stateful Filtering) + /usr/bin/pfctl_lite (v10.3.0) ==="
/bin/ls -la /dev/pf
/usr/bin/codesign -v -v /usr/bin/sandbox-exec /usr/bin/fswatch /usr/bin/audioctl /usr/bin/displayctl /usr/bin/rlimitctl /usr/bin/vblkctl /usr/bin/ptractl /usr/bin/pfctl_lite /usr/bin/ktrace_lite /usr/bin/shmregionctl /usr/bin/nvramctl 2>&1 && echo "M50_SBX_CODESIGN_EXIT=0 M52_FSWATCH_CODESIGN_EXIT=0 M53_AUDIOCTL_CODESIGN_EXIT=0 M54_DISPLAYCTL_CODESIGN_EXIT=0 M55_RLIMITCTL_CODESIGN_EXIT=0 M56_VBLKCTL_CODESIGN_EXIT=0 M57_PTRACTL_CODESIGN_EXIT=0 M58_PFCTL_CODESIGN_EXIT=0 M59_KTRACE_CODESIGN_EXIT=0 M60_SHMREGION_CODESIGN_EXIT=0 M61_NVRAMCTL_CODESIGN_EXIT=$?"
/usr/bin/pfctl_lite && echo "M58_PFCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.pf_firewall_summary
echo "M58_PF_FIREWALL_DONE=1"
__WAIT_FOR__ M58_PF_FIREWALL_DONE=1
echo "=== [M59-CHECK 25] Darwin kdebug Kernel Trace & Signpost Engine (#177..#180 & KERN_KDEBUG [1, 24] 64B kd_buf Ring) + /usr/bin/ktrace_lite (v10.4.0) ==="
/usr/bin/ktrace_lite && echo "M59_KTRACE_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.kdebug_summary
echo "M59_KDEBUG_DONE=1"
__WAIT_FOR__ M59_KDEBUG_DONE=1
echo "=== [M60-CHECK 26] Darwin dyld Shared Region Slide v2/v3 (#294/#536) & SysV Shared Memory (#262..#265) + /usr/bin/shmregionctl (v11.0.0 GA) ==="
/usr/bin/shmregionctl && echo "M60_SHMREGIONCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.shared_region_shm_summary
echo "M60_SHARED_REGION_SHM_GA_DONE=1"
__WAIT_FOR__ M60_SHARED_REGION_SHM_GA_DONE=1
echo "=== [M61-CHECK 27] Apple IODTNVRAM (IODeviceTree:/options), Official /usr/sbin/nvram, /usr/bin/nvramctl & Persistent RXNV LBA 32704 (v11.1.0) ==="
/usr/sbin/nvram -p && echo "M61_APPLE_NVRAM_PRINT_EXIT=$?"
/usr/sbin/nvram rxnu_apple_nvram=official_m61_ok rxnu_apple_tmp=to_delete && echo "M61_APPLE_NVRAM_SET_EXIT=$?"
/usr/sbin/nvram rxnu_apple_nvram && echo "M61_APPLE_NVRAM_GET_EXIT=$?"
/usr/sbin/nvram -d rxnu_apple_tmp && echo "M61_APPLE_NVRAM_DEL_EXIT=$?"
/usr/bin/nvramctl && echo "M61_NVRAMCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.nvram_summary
echo "M61_IODTNVRAM_PERSIST_DONE=1"
__WAIT_FOR__ M61_IODTNVRAM_PERSIST_DONE=1
echo "=== [M62-CHECK 28] TCB Fair FIFO Ticket IrqSpinLock, Writer-Preferring IrqRwLock, Lock-Free SeqLock & /usr/bin/lockstatctl (v11.2.0) ==="
/usr/bin/lockstatctl && echo "M62_LOCKSTATCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.lock_stat_summary
echo "M62_TCB_LOCK_TELEMETRY_DONE=1"
__WAIT_FOR__ M62_TCB_LOCK_TELEMETRY_DONE=1
echo "=== [M63-CHECK 29] Darwin Turnstile Transitive Priority-Inheritance Engine & Full ulock (#515/#544/#516) + /usr/bin/ulockctl (v11.3.0) ==="
/usr/bin/ulockctl && echo "M63_ULOCKCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.ulock_turnstile_summary
echo "M63_TURNSTILE_ULOCK_DONE=1"
__WAIT_FOR__ M63_TURNSTILE_ULOCK_DONE=1
echo "=== [M64-CHECK 30] Darwin Clutch / QoS 6-Band Multi-Core Preemptive Scheduler & MIG thread_policy_set/get + /usr/bin/schedqosctl (v11.4.0) ==="
/usr/bin/schedqosctl && echo "M64_SCHEDQOSCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.sched_qos_summary
echo "M64_CLUTCH_QOS_SCHED_DONE=1"
__WAIT_FOR__ M64_CLUTCH_QOS_SCHED_DONE=1
echo "=== [M65-CHECK 31] Darwin psynch Contended Multi-Core RWLock/Mutex/CV Writer-Preference & Turnstile QoS Handoff + /usr/bin/psynchctl (v12.0.0 GA) ==="
/usr/bin/psynchctl && echo "M65_PSYNCHCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.version kern.psynch_summary
echo "M65_PSYNCH_QOS_GA_DONE=1"
__WAIT_FOR__ M65_PSYNCH_QOS_GA_DONE=1
echo "=== [M66..M70-CHECK 32..36] Phase XIV POSIX Sem/SHM, work_interval/workloop, Coalition/Persona, VirtIO-Net en1 & BSM Audit/Kauth (v13.0.0 GA) ==="
/usr/bin/psemctl && echo "M66_PSEMCTL_RUN_EXIT=$?"
/usr/bin/workintctl && echo "M67_WORKINTCTL_RUN_EXIT=$?"
/usr/bin/coalitionctl && echo "M68_COALITIONCTL_RUN_EXIT=$?"
/usr/bin/vnetctl && echo "M69_VNETCTL_RUN_EXIT=$?"
/usr/bin/auditctl_lite && echo "M70_AUDITCTL_RUN_EXIT=$?"
/usr/sbin/sysctl kern.posix_sem_shm_summary kern.work_interval_summary kern.coalition_persona_summary kern.virtio_net_summary kern.bsm_audit_summary
echo "M70_PHASE14_GA_DONE=1"
__WAIT_FOR__ M70_PHASE14_GA_DONE=1
/sbin/ping 127.0.0.1
__SEND_LIVE_CTRL_C__
echo "M46_PING_CTRL_C_RECOVERED_OK=1"
echo "=== [V6-ALL-CHECKS-PASSED] Halting System via /sbin/reboot -q ==="
/sbin/reboot -q
GUEST_CMDS
        sleep 5
    ) | timeout "${QEMU_TIMEOUT}s" qemu-system-x86_64 \
        -machine q35 \
        "${QEMU_ACCEL_ARGS[@]}" \
        "${QEMU_IOMMU_ARGS[@]}" \
        -smp 4 \
        -cpu "${QEMU_CPU_MODEL}" \
        -m 2048M,maxmem=2560M \
        -vga std \
        -device "virtio-gpu-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-keyboard-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-tablet-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-rng-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-balloon-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "virtio-scsi-pci,id=vscsi0,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -object "cryptodev-backend-builtin,id=cryptodev0" \
        -device "virtio-crypto-pci,id=vcrypto0,cryptodev=cryptodev0,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -device "i6300esb,id=wdog0" \
        -device "pvpanic-pci,id=pvpanic0" \
        -object "memory-backend-ram,size=1M,id=ivshm0" \
        -device "ivshmem-plain,id=ivshmem0,memdev=ivshm0" \
        -drive id=sd_mmc0,if=none,format=raw,file="${SD_MMC_IMG}" \
        -device "sdhci-pci,id=sdhci0" \
        -device "sd-card,drive=sd_mmc0" \
        -device "edu,id=edu0,dma_mask=0xffffffffffffffff" \
        -device "pci-ohci,id=ohci0" \
        -device "usb-kbd,bus=ohci0.0,id=ohcikbd0" \
        -device "ich9-usb-ehci1,id=ehci0" \
        -device "usb-tablet,bus=ehci0.0,id=ehcitab0" \
        -drive id=vblk_ssd,if=none,format=raw,file="${VIRTIO_BLK_IMG}" \
        -device "virtio-blk-pci,drive=vblk_ssd,serial=RXNU-VBLK-1010,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -audiodev none,id=snd0 \
        -device ich9-intel-hda \
        -device hda-duplex,audiodev=snd0 \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_DIR}" \
        -drive id=sata_basesystem,if=none,format=raw,snapshot=on,file="${BASESYSTEM_HFS_IMG}" \
        -device ide-hd,drive=sata_basesystem,bus=ide.3 \
        -drive id=sata_apfs_data,if=none,format=raw,file="${DATA_APFS_IMG}" \
        -device ide-hd,drive=sata_apfs_data,bus=ide.1 \
        -netdev user,id=net1,net=10.0.3.0/24 \
        -device e1000e,netdev=net1,mac=52:54:00:e1:00:0e \
        -netdev user,id=net2,net=10.0.4.0/24 \
        -device "virtio-net-pci,netdev=net2,mac=52:54:00:1a:f4:01,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
        -netdev user,id=net3,net=10.0.5.0/24 \
        -device "vmxnet3,id=vmxnet0,netdev=net3,mac=52:54:00:15:ad:07" \
        -netdev user,id=rtl0,net=10.0.6.0/24 \
        -device "rtl8139,id=rtl8139_0,netdev=rtl0,mac=52:54:00:10:ec:39" \
        -netdev user,id=tulip_net0,net=10.0.7.0/24 \
        -device "tulip,id=tulip0,netdev=tulip_net0,mac=52:54:00:10:11:19" \
        -device "ich9-usb-ehci2,id=ehci1" \
        -device "usb-mouse,bus=ehci1.0,port=1,id=ehcimouse1" \
        -device "usb-kbd,bus=ehci1.0,port=2,id=ehcikbd1" \
        -device "megasas-gen2,id=megasas0" \
        -device "lsi53c895a,id=lsi0" \
        -device "rocker,id=rocker0,name=sw0,switch_id=0x52584e5500000033,fp_start_macaddr=52:54:00:1b:36:06" \
        -device "pcie-root-port,id=rp1,port=1,chassis=1,slot=1,bus=pcie.0,addr=0x1e.0,multifunction=on" \
        -device "pcie-root-port,id=rp2,port=2,chassis=2,slot=2,bus=pcie.0,addr=0x1e.1" \
        -device "pcie-root-port,id=rp3,port=3,chassis=3,slot=3,bus=pcie.0,addr=0x1e.2" \
        -device "pcie-root-port,id=rp4,port=4,chassis=4,slot=4,bus=pcie.0,addr=0x1e.3" \
        -device "pcie-root-port,id=rp5,port=5,chassis=5,slot=5,bus=pcie.0,addr=0x1e.4" \
        -drive id=pvscsi_disk0,if=none,format=raw,file="${PVSCSI_IMG}" \
        -device "pvscsi,id=pvscsi0,bus=rp1,romfile=" \
        -device "scsi-hd,bus=pvscsi0.0,scsi-id=0,drive=pvscsi_disk0,vendor=RXNU,product=VMWARE-PVSCSI,serial=RXNU-PVSCSI-3300" \
        -object memory-backend-ram,id=cxl_mem0,size=256M \
        -object memory-backend-ram,id=cxl_lsa0,size=256K \
        -device "cxl-type3,id=cxl0,memdev=cxl_mem0,lsa=cxl_lsa0,sn=0x52584e5500000035,bus=rp2,romfile=" \
        -object memory-backend-ram,id=vmem0,size=64M \
        -device "virtio-mem-pci,id=vmem0_pci,memdev=vmem0,node=0,block-size=2M,requested-size=16M,aer=on,ats=on,disable-legacy=on,iommu_platform=on,bus=rp3,romfile=" \
        -object memory-backend-ram,id=vpmem0,size=64M \
        -device "virtio-pmem-pci,id=vpmem0_pci,memdev=vpmem0,aer=on,ats=on,disable-legacy=on,iommu_platform=on,bus=rp4,romfile=" \
        -netdev user,id=fxp_net0,net=10.0.8.0/24 \
        -device "i82559c,id=fxp0,netdev=fxp_net0,mac=52:54:00:80:86:29,bus=rp5,romfile=" \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial stdio \
        -display none \
        -no-reboot | tee "${OUT_LOG}"
    QEMU_RC="${PIPESTATUS[1]}"
    set -e
    BOOT_END_EPOCH="$(date +%s)"

    echo "=== QEMU Exit Code: ${QEMU_RC} (Total Elapsed: $((BOOT_END_EPOCH - BOOT_START_EPOCH))s) ==="
    if [ "${QEMU_RC}" -ne 33 ]; then
        echo "ERROR: Expected QEMU exit code 33 (QemuExitCode::Success), got ${QEMU_RC}" >&2
        exit 1
    fi
    for marker in \
        "\[org\.rxnu\.console\] /bin/bash console ready" \
        "=== \[V6-CHECK 1\]" \
        "/sbin/launchd" \
        "SH_SUBSHELL_OK_PPID=" \
        "DASH_SUBSHELL_OK=42" \
        "24C101" \
        "AWK_SUM=35" \
        "TAR_AND_VI_VERIFIED" \
        "RXNU_V6_LAUNCHD_CURL_HTTP_OK" \
        "RXNU_V6_LAUNCHD_CURL_HTTPS_TLS_OK" \
        "kern.ostype: Darwin" \
        "inet 10.0.3.15" \
        "gateway: 10.0.3.2" \
        "bytes from 10.0.3.2" \
        "FIRMLINK_DATA_OK" \
        "/System/Volumes/Data" \
        "disk0s2" \
        "speed 115200 baud" \
        "TTYV0_WRITE_EXIT=0" \
        "APPLE_SSHD_CONFIG_HOSTKEY_OK=1" \
        "Identifier=com.apple.ls" \
        "IOSurfaceRoot" \
        "registered, matched, active" \
        "PrimaryInterface : en0" \
        "uid=0(root) gid=0(wheel)" \
        "UniqueID: 0" \
        "M42_LOGGER_EXIT=0" \
        "M43_HOSTINFO_EXIT=0" \
        "Default processor set:" \
        "M43_GPT_EXIT=0" \
        "48465300-0000-11AA-AA11-00306543ECAC" \
        "launchd   1 root  txt" \
        "DA_PID=" \
        "Device Node:               /dev/disk0s2" \
        "M43_DISKUTIL_INFO_EXIT=0" \
        "M43_DISKUTIL_LIST_EXIT=0" \
        "inet6 ::1 prefixlen 128" \
        "M44_PING6_EXIT=0" \
        "10.0.3.44" \
        "M44_DIG_EXIT=0" \
        "RXNU_M44_LIVE_SSH_PORT22_OK" \
        "M44_SSH_EXIT=0" \
        "VirtIO-GPU 2D 1af4:1050 online:" \
        "double_buf=true flips=1 dmg_flushes=1 flushes=2" \
        "cursorq_cmds=2 cursor=(720,460) VT-d FSTS=0x0" \
        "\"IOClass\" = \"AppleVirtIOGPU\"" \
        "\"CursorqEnabled\" = Yes" \
        "\"CursorqCommands\" = 2" \
        "\"DoubleBuffered\" = Yes" \
        "\"PageFlips\" = 1" \
        "\"DamageRectFlushes\" = 1" \
        "\"VirtioGpuScanoutBound\" = Yes" \
        "\"VirtioGpuFlushes\" = 2" \
        "\"IOClass\" = \"AppleMobileFileIntegrity\"" \
        "\"HostSpecialPort\" = 18" \
        "M45_SIGNED_EXEC_EXIT=0" \
        "valid on disk" \
        "satisfies its Designated Requirement" \
        "M45_CODESIGN_VERIFY_EXIT=0" \
        "Identifier=com.apple.amfid" \
        "assessments enabled" \
        "M45_SPCTL_EXIT=0" \
        "com.apple.logd" \
        "M46_SLEEP_EXIT=0" \
        "System mode = DEFAULT" \
        "M46_LOG_CONFIG_EXIT=0" \
        "=== log class: in-memory begins" \
        "M46_LOGD_DIAG_EXIT=0" \
        "M46_CSALLOC_VERIFY_EXIT=0" \
        "M46_CSALLOC_RUN_EXIT=0" \
        "M46_RESIGN_EXIT=0" \
        "RXNU_M46_RESIGNED_BIN_OK" \
        "M46_RESIGN_EXEC_EXIT=0" \
        "127.0.0.1 ping statistics" \
        "M46_PING_CTRL_C_RECOVERED_OK=1" \
        "Mach Virtual Memory Statistics: (page size of 4096 bytes)" \
        "Pages free:" \
        "Pages copy-on-write:" \
        "File-backed pages:" \
        "M47_VM_STAT_EXIT=0" \
        "hw.activecpu: 4" \
        "kern.smp_per_cpu_dispatches: cpu0=[1-9].*cpu1=[1-9].*cpu2=[1-9].*cpu3=[1-9]" \
        "kern.smp_per_cpu_syscalls: cpu0=[1-9].*cpu1=[1-9].*cpu2=[1-9].*cpu3=[1-9]" \
        "M47_SMP_4CORE_DONE=1" \
        "7C3457EF-0000-11AA-AA11-00306543ECAC" \
        "M48_GPT_DISK1_EXIT=0" \
        "\"Role\" = (\"Data\")" \
        "\"VolGroupUUID\" = \"52584E55-1502-6000-8000-001122334455\"" \
        "RXNU_M48_APFS_RENAME_OK" \
        "M48_XATTR_WRITE_EXIT=0" \
        "APFS_COW_XATTR_OK" \
        "com.rxnu.m48" \
        "APFS_ROLE_DEV=/dev/disk1s1 XID=[1-9]" \
        "APFS_ROLE_DEV=/dev/disk0s2" \
        "M48_FSCTL_ROLE_EXIT=0" \
        "kern.apfs_data_xid: [6-9]\|kern.apfs_data_xid: [1-9][0-9]" \
        "M48_APFS_RW_DATA_DONE=1" \
        "\"HIDKind\" = \"Keyboard\"" \
        "\"HIDKind\" = \"Tablet\"" \
        "\"AbsMaxX\" = 32767" \
        "kern.hid_input_summary: devices=2 keyboards=1 tablets=1" \
        "kern.virtio_gpu_summary: 1280x800 scanouts=1 double_buffered=1 flips=1 damage_flushes=1" \
        "M49_GPU_CURSOR_HID_DONE=1" \
        "RXNU v12.0.0" \
        "\"IOClass\" = \"AppleSystemPolicy\"" \
        "\"HostSpecialPort\" = 29" \
        "\"SeatbeltSpecialPort\" = 14" \
        "\"GatekeeperEnabled\" = Yes" \
        "M50_SBX_CODESIGN_EXIT=0" \
        "M50_SBX_NONET_BLOCKED=1" \
        "SBX_TMP_WRITE_OK" \
        "M50_SBX_NOWRITE_USERS_BLOCKED=1" \
        "M50_SBX_FIRMLINK_ESCAPE_BLOCKED=1" \
        "SANDBOX_CHECK=DENY" \
        "M50_SBX_MACH_CHECK_BLOCKED=1" \
        "kern.sandbox_summary: profiles=[1-9].*checks=[1-9].*denials=[1-9].*syspolicyd_port=29" \
        "M50_SEATBELT_SANDBOX_DONE=1" \
        "VirtIO-RNG 1af4:1044 online: DID=12" \
        "\"IOClass\" = \"AppleVirtIORNG\"" \
        "\"IORandomGenerator\" = Yes" \
        "\"VtdDomainId\" = 12" \
        "M51_RANDOM_READ_EXIT=0" \
        "kern.dylib_cache_summary: prewarmed=[1-9].*source_hits=[1-9].*pread_hits=[1-9].*eager_mmaps=[1-9].*eager_ptes=[1-9]" \
        "kern.virtio_rng_summary: online=1 vtd_domain=12.*requests=[1-9].*entropy_bytes=[1-9]" \
        "M51_DYLIB_RNG_DONE=1" \
        "/dev/fsevents" \
        "M52_FSWATCH_CODESIGN_EXIT=0" \
        "fswatch: vnode_fflags=0x13f dir_fflags=0x2 fsevents_packets=[6-9]\|fswatch: vnode_fflags=0x13f dir_fflags=0x2 fsevents_packets=[1-9][0-9]" \
        "status=OK" \
        "M52_FSWATCH_SELFTEST_EXIT=0" \
        "fswatch: event path=/tmp/m52_live.txt fflags=0x6" \
        "kern.fsevents_summary: current_id=[1-9].*vnode_events=[1-9].*fsevents_generated=[1-9].*fsevents_delivered=[1-9].*clones_created=[1-9]" \
        "M52_FSEVENTS_VNODE_DONE=1" \
        "Intel HDA 8086:293e online: DID=13" \
        "\"IOClass\" = \"AppleHDAController\"" \
        "\"IOClass\" = \"IOAudioEngine\"" \
        "\"VtdDomainId\" = 13" \
        "/dev/dsp" \
        "M53_AUDIOCTL_CODESIGN_EXIT=0" \
        "audioctl: rate=48000 ch=2 fmt=0x10 frag=4x4096 written=8192" \
        "M53_AUDIOCTL_RUN_EXIT=0" \
        "kern.hda_audio_summary: online=1 vtd_domain=13.*verbs=[1-9].*pcm_writes=[1-9].*dma_bytes=[1-9].*dsp_bytes=8192" \
        "M53_HDA_AUDIO_DONE=1" \
        "VirtIO-GPU EDID 1\.[34] online:" \
        "00ffffffffffff00 M54_EDID_MAGIC_OK" \
        "M54_DISPLAYCTL_CODESIGN_EXIT=0" \
        "displayctl: edid=1\.[34] mfg=RHT.*checksum=OK.*switched=1024x768->1440x900->1280x800 switches=3.*status=OK" \
        "M54_DISPLAYCTL_RUN_EXIT=0" \
        "\"EdidNegotiated\" = Yes" \
        "\"ModeSwitches\" = 3" \
        "kern.display_edid_summary: edid_ok=1.*mfg=RHT.*active=1280x800.*mode_switches=3" \
        "M54_EDID_MODESWITCH_DONE=1" \
        "RXNU v12\.0\.0 (M65)" \
        "kern.version: Darwin Kernel Version 24\.2\.0: RXNU v12\.0\.0 Pure-Rust x86_64 Framekernel" \
        "M55_RLIMITCTL_CODESIGN_EXIT=0" \
        "rlimitctl: nofile_emfile=24 fsize_efbig=27 sigxfsz=1 as_enomem=12 rusage_v6_res=[1-9].*footprint=[1-9].*ledger_entries=5 jetsam_prio=100 avail_mb=[1-9].*status=OK" \
        "M55_RLIMITCTL_RUN_EXIT=0" \
        "kern.rlimit_ledger_summary: getrlimit=[1-9].*setrlimit=[1-9].*denials=[1-9].*rusage_queries=[1-9].*ledger_ops=[1-9].*jetsam_ops=[1-9].*avail_mem_mb=[1-9]" \
        "M55_RLIMIT_LEDGER_GA_DONE=1" \
        "VirtIO-Blk 1af4:1042 online: DID=14.*serial=RXNU-VBLK-1010.*sectors=32768.*disk2/disk2s1.*VT-d FSTS=0x0" \
        "\"IOClass\" = \"AppleVirtIOBlockStorage\"" \
        "\"VtdDomainId\" = 14" \
        "\"SerialNumber\" = \"RXNU-VBLK-1010\"" \
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" \
        "disk2s1" \
        "M56_GPT_DISK2_EXIT=0" \
        "M56_VBLKCTL_CODESIGN_EXIT=0" \
        "vblkctl: dev=/dev/rdisk2s1 unit=2 blk_size=512 blocks=32640 written=16384 crc32=0x[0-9a-f].*unaligned_rmw=OK flush=OK status=OK" \
        "M56_VBLKCTL_RUN_EXIT=0" \
        "kern.virtio_blk_summary: online=1 vtd_domain=14.*serial=RXNU-VBLK-1010 sectors=32768 blk_size=512 flush_ok=1 reads=[1-9].*writes=[1-9].*flushes=[1-9].*sectors_read=[1-9].*sectors_written=[1-9]" \
        "M56_VIRTIO_BLK_DONE=1" \
        "M57_PTRACTL_CODESIGN_EXIT=0" \
        "ptractl: mig_3413_3415=OK deny_ebusy=16 p_traced=0x800 stop_wstatus=0x117f exc_msgh_id=2405 exc_code=0x10003 poke_word=0x4f4b3537 pt_kill_sig=9 status=OK" \
        "M57_PTRACTL_RUN_EXIT=0" \
        "kern.mach_exc_summary: exc_port_ops=[1-9].*exc_upcalls=[1-9].*ptrace_ops=[1-9].*deny_attach=[1-9].*attach_blocked=[1-9].*attaches=[1-9].*detaches=[1-9].*kills=[1-9].*mem_ops=[1-9]" \
        "M57_MACH_EXC_PTRACE_DONE=1" \
        "/dev/pf" \
        "M58_PFCTL_CODESIGN_EXIT=0" \
        "pfctl_lite: running_eexist=17 rules=4 v4_block_eperm=1 v6_block_eperm=1 stateful_echo=OK states=1 killed=1 matches=[1-9].*status=OK" \
        "M58_PFCTL_RUN_EXIT=0" \
        "kern.pf_firewall_summary: running=0 rules=0 states=0 matches=[1-9].*state_searches=[1-9].*state_inserts=1 state_removals=1 v4_pass=[1-9].*v4_drop=1.*v6_drop=1.*ioctl_ops=[1-9]" \
        "M58_PF_FIREWALL_DONE=1" \
        "M59_KTRACE_CODESIGN_EXIT=0" \
        "ktrace_lite: typefilter_sz=8192 nkdbufs=2048 str_id=1 events=[1-9].*signpost=OK bsd_sc=OK mach_sc=OK thrmap=[1-9].*status=OK" \
        "M59_KTRACE_RUN_EXIT=0" \
        "kern.kdebug_summary: enabled=0.*recorded=[1-9].*read=[1-9].*strings=[1-9].*typefilter_maps=[1-9].*sysctl_ops=[1-9]" \
        "M59_KDEBUG_DONE=1" \
        "M60_SHMREGION_CODESIGN_EXIT=0" \
        "shmregionctl: shmid=[1-9].*nattch_fork=2 shm_sync=OK rmid_reclaim=OK sr_base=0x7ff800400000 slide=0x400000 v2_v3_exec=0x300000000000003f fork_cow_sr=OK status=OK" \
        "M60_SHMREGIONCTL_RUN_EXIT=0" \
        "kern.shared_region_shm_summary: sr_checks=[1-9].*sr_maps=[1-9].*sr_hdrs=[1-9].*sr_segs=4 sr_v2=1 sr_v3=1 sr_zf=1 sr_rebased=4 shm_active=0 shm_attaches=0 shm_created=1 shm_reclaimed=1 shmget=[1-9].*shmat=1 shmdt=1 shmctl=[1-9]" \
        "M60_SHARED_REGION_SHM_GA_DONE=1" \
        "M61_NVRAMCTL_CODESIGN_EXIT=0" \
        "M61_APPLE_NVRAM_PRINT_EXIT=0" \
        "M61_APPLE_NVRAM_SET_EXIT=0" \
        "rxnu_apple_nvram.*official_m61_ok" \
        "M61_APPLE_NVRAM_GET_EXIT=0" \
        "M61_APPLE_NVRAM_DEL_EXIT=0" \
        "nvramctl: class=IODTNVRAM uefi_bootcurrent=OK guid_alias=OK b64_bytes=10 krn_guard=0xe00002c1 uid501_guard=0xe00002c1 delwret_miss=0xe00002f0 sync=OK status=OK" \
        "M61_NVRAMCTL_RUN_EXIT=0" \
        "kern.nvram_summary: vars=[1-9].*uefi_imported=[1-9].*reads=[1-9].*writes=[1-9].*deletes=[1-9].*syncs=[1-9].*denials=[1-9].*flushes=[1-9].*crc32=0x[0-9a-f]" \
        "M61_IODTNVRAM_PERSIST_DONE=1" \
        "lockstatctl: ticket_fifo_wrap=OK rw_writer_pref=OK seqlock_snap=OK workers=4 spin_fast=[1-9].*rw_reads=[1-9].*seq_reads=[1-9].*lock_cpus=[1-9].*status=OK" \
        "M62_LOCKSTATCTL_RUN_EXIT=0" \
        "kern.lock_stat_summary: spin_fast=[1-9].*rw_rfast=[1-9].*rw_wfast=[1-9].*seq_reads=[1-9].*seq_writes=[1-9].*active_lock_cpus=[1-9].*selftest_ok=1" \
        "M62_TCB_LOCK_TELEMETRY_DONE=1" \
        "ulockctl: unfair_pi=15->63->15 shared64=OK no_errno_tmo=-60 bad_op=-22 status=OK" \
        "M63_ULOCKCTL_RUN_EXIT=0" \
        "kern.ulock_turnstile_summary: waits=[1-9].*wakes=[1-9].*timeouts=[1-9].*turnstiles_created=[1-9].*pi_promotions=[1-9].*pi_demotions=[1-9].*max_boosted_prio=63" \
        "M63_TURNSTILE_ULOCK_DONE=1" \
        "schedqosctl: mig_qos=6/-2 affinity_tag=7 bands_active=OK affinity_hits=[1-9].*wakeup_boosts=[1-9].*mig_ops=[1-9].*status=OK" \
        "M64_SCHEDQOSCTL_RUN_EXIT=0" \
        "kern.sched_qos_summary: dispatches=[1-9].*ui_disp=[1-9].*bg_disp=[1-9].*affinity_hits=[1-9].*wakeup_boosts=[1-9].*mig_policy_ops=[1-9]" \
        "M64_CLUTCH_QOS_SCHED_DONE=1" \
        "psynchctl: rw_writer_pref=OK([1-9].*) downgrade_upgrade=OK mtx_pi=15->63->15 prio_wakes=[1-9].*cv_prio=OK pshared_ops=[1-9].*status=OK" \
        "M65_PSYNCHCTL_RUN_EXIT=0" \
        "kern.psynch_summary: mtx_waits=[1-9].*mtx_drops=[1-9].*mtx_pi_boosts=[1-9].*rw_writer_pref_blocks=[1-9].*rw_downgrades=[1-9].*rw_upgrades=[1-9].*prio_wakes=[1-9].*pshared_ops=[1-9]" \
        "M65_PSYNCH_QOS_GA_DONE=1" \
        "=== \[V6-ALL-CHECKS-PASSED\]"; do
        if ! grep -q "${marker}" "${OUT_LOG}"; then
            echo "ERROR: Missing mandatory live verification marker in serial output: ${marker}" >&2
            exit 1
        fi
    done

    # Verify cold on-disk SATA APFS NXSB superblock, o_xid >= 6, and persisted CoW data + B-Tree xattr on raw image!
    python3 - "${DATA_APFS_IMG}" << 'VERIFY_APFS_PY'
import struct, sys

img_path = sys.argv[1]
with open(img_path, "rb") as f:
    raw = f.read()

nxsb = raw[64 * 512 : 64 * 512 + 4096]
magic = nxsb[32:36]
o_xid = struct.unpack_from("<Q", nxsb, 16)[0]
if magic != b"NXSB":
    raise SystemExit(f"ERROR: Expected on-disk NXSB magic at LBA 64, got {magic!r}")
if o_xid < 6:
    raise SystemExit(f"ERROR: Expected on-disk CoW o_xid >= 6, got {o_xid}")
for needle in (b"RXNU_M48_APFS_COW_PERSIST_OK", b"RXNU_M48_APFS_RENAME_OK", b"APFS_COW_XATTR_OK", b"hello.txt"):
    if needle not in raw:
        raise SystemExit(f"ERROR: Missing persisted CoW payload on physical SATA disk image: {needle!r}")
print(f"=== ON-DISK SATA APFS NXSB VERIFIED: magic=NXSB o_xid={o_xid} CoW data+symlink+rename+xattr persisted! ===")
VERIFY_APFS_PY

    # Verify cold on-disk PCIe VirtIO-Blk (virtio-blk-pci) LBA 64 16 KiB CRC-32 payload + unaligned RMW marker!
    python3 - "${VIRTIO_BLK_IMG}" << 'VERIFY_VBLK_PY'
import struct, sys, zlib
img_path = sys.argv[1]
with open(img_path, "rb") as f:
    f.seek(64 * 512)
    payload = f.read(16384)
    f.seek(64 * 512 + 16384 + 137)
    rmw = f.read(21)
if not payload.startswith(b"RXNU_M56_VIRTIO_BLK_PERSIST_OK\n"):
    raise SystemExit(f"ERROR: Missing VirtIO-Blk header magic at LBA 64: {payload[:32]!r}")
stored_body_crc = struct.unpack_from("<I", payload, 16380)[0]
calc_body_crc = zlib.crc32(payload[:16380]) & 0xFFFFFFFF
if stored_body_crc != calc_body_crc:
    raise SystemExit(f"ERROR: VirtIO-Blk 16KiB body CRC32 mismatch: stored=0x{stored_body_crc:08x} calc=0x{calc_body_crc:08x}")
if rmw != b"VBLK_UNALIGNED_RMW_OK":
    raise SystemExit(f"ERROR: Missing VirtIO-Blk unaligned RMW marker on cold image: {rmw!r}")
print(f"=== ON-DISK PCIE VIRTIO-BLK VERIFIED: LBA 64 16KiB crc32=0x{calc_body_crc:08x} + unaligned RMW persisted! ===")
VERIFY_VBLK_PY

    # Verify cold on-disk IODTNVRAM RXNV image at VirtIO-Blk LBA 32704 (8 KiB, IEEE CRC-32 + persisted Apple & Rust variables)!
    python3 - "${VIRTIO_BLK_IMG}" << 'VERIFY_RXNV_PY'
import struct, sys, zlib
img_path = sys.argv[1]
with open(img_path, "rb") as f:
    f.seek(32704 * 512)
    rxnv = f.read(8192)
magic, ver, count, plen, stored_crc = struct.unpack_from("<4sIIII", rxnv, 0)
if magic != b"RXNV" or ver != 1:
    raise SystemExit(f"ERROR: Expected RXNV v1 at VirtIO-Blk LBA 32704, got magic={magic!r} ver={ver}")
calc_crc = zlib.crc32(rxnv[20 : 20 + plen]) & 0xFFFFFFFF
if calc_crc != stored_crc:
    raise SystemExit(f"ERROR: RXNV CRC32 mismatch at LBA 32704: stored=0x{stored_crc:08x} calc=0x{calc_crc:08x}")
body = rxnv[20 : 20 + plen]
for needle in (b"rxnu_apple_nvram", b"official_m61_ok", b"rxnu_nvram_ctl", b"persist_v11_1", b"RXNU_NVRAM"):
    if needle not in body:
        raise SystemExit(f"ERROR: Missing persisted NVRAM variable/value in cold RXNV image: {needle!r}")
if b"rxnu_apple_tmp" in body or b"rxnu_temp_del" in body:
    raise SystemExit("ERROR: Deleted NVRAM variable still present in cold RXNV image!")
print(f"=== ON-DISK IODTNVRAM RXNV VERIFIED: LBA 32704 count={count} payload={plen}B crc32=0x{calc_crc:08x} persisted! ===")
VERIFY_RXNV_PY

    if grep -q "uncorking exec source upfront" "${OUT_LOG}"; then
        echo "ERROR: Unexpected launchd -v verbose console spam detected!" >&2
        exit 1
    fi
    if grep -q "nanosleep: Undefined error" "${OUT_LOG}"; then
        echo "ERROR: Unexpected nanosleep / __semwait_signal error in sleep output!" >&2
        exit 1
    fi
    if grep -q "getattrlist failed" "${OUT_LOG}"; then
        echo "ERROR: Unexpected getattrlist failure in df output!" >&2
        exit 1
    fi
    if grep -q "can't obtain state" "${OUT_LOG}"; then
        echo "ERROR: Unexpected ioreg MIG 2856 state failure!" >&2
        exit 1
    fi
    if grep -qE "SIOCGIFCLAT46ADDR|SIOCGIFINFO_IN6|SIOCGIFNAT64PREFIX" "${OUT_LOG}"; then
        echo "ERROR: Unexpected IPv6 ioctl warning in ifconfig output!" >&2
        exit 1
    fi
    echo "=== ALL V6..M60 (v11.0.0 GA) FULL 12-PHASE LIVE DYLD SHARED REGION SLIDE V2/V3 + SYSV SHM + KDEBUG + PF FIREWALL + MACH EXCEPTION PORTS + PTRACE + PCIE VIRTIO-BLK + RLIMIT + VESA EDID 1.4 + INTEL HDA + /dev/fsevents + DYLIB CACHE + VIRTIO-RNG + SEATBELT + RW APFS + 4-CORE SMP VERIFIED! ==="
    exit 0
fi

SERIAL_OPT="stdio"
if [ -t 0 ]; then
    SERIAL_OPT="mon:stdio"
fi
exec qemu-system-x86_64 \
    -machine q35 \
    "${QEMU_ACCEL_ARGS[@]}" \
    "${QEMU_IOMMU_ARGS[@]}" \
    -smp 4 \
    -cpu "${QEMU_CPU_MODEL}" \
    -m 2048M,maxmem=2560M \
    -vga std \
    -device "virtio-gpu-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
    -device "virtio-keyboard-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
    -device "virtio-tablet-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
    -device "virtio-rng-pci,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
    -audiodev none,id=snd0 \
    -device ich9-intel-hda \
    -device hda-duplex,audiodev=snd0 \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_DIR}" \
    -drive id=sata_basesystem,if=none,format=raw,snapshot=on,file="${BASESYSTEM_HFS_IMG}" \
    -device ide-hd,drive=sata_basesystem,bus=ide.3 \
    -netdev user,id=net1,net=10.0.3.0/24 \
    -device e1000e,netdev=net1,mac=52:54:00:e1:00:0e \
    -netdev user,id=net2,net=10.0.4.0/24 \
    -device "virtio-net-pci,netdev=net2,mac=52:54:00:1a:f4:01,disable-legacy=on,iommu_platform=${VIRTIO_GPU_IOMMU}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial "${SERIAL_OPT}" \
    -display none \
    -no-reboot
