#!/usr/bin/env python3
"""Host Environment, QEMU Accel/OVMF & Kernel/ESP Helpers for `macos26_harness_core.py` (`Phase LXV` / `M325`)."""

from __future__ import annotations
import sys
sys.dont_write_bytecode = True
import contextlib, os, platform, re, shutil, subprocess
from pathlib import Path

class HarnessRuntimeError(RuntimeError): pass  # noqa: E701

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

def build_toolchain_env() -> dict[str, str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if "RUSTUP_HOME" not in env and Path("/usr/local/rustup").is_dir():
        env["RUSTUP_HOME"] = "/usr/local/rustup"
    cur_parts = env.get("PATH", "").split(os.pathsep)
    for b in reversed((
        str(Path.home() / ".cargo" / "bin"), "/usr/local/cargo/bin",
        "/usr/local/rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin",
        "/opt/homebrew/opt/lld/bin", "/opt/homebrew/opt/lld@20/bin", "/opt/homebrew/opt/llvm/bin",
        "/opt/homebrew/bin", "/usr/local/opt/lld/bin", "/usr/local/opt/lld@20/bin",
        "/usr/local/opt/llvm/bin", "/usr/local/bin",
    )):
        if os.path.isdir(b) and b not in cur_parts:
            cur_parts.insert(0, b)
    env["PATH"] = os.pathsep.join(p for p in cur_parts if p)
    return env


def resolve_accel(requested: str, qemu_bin: str) -> tuple[str, list[str], str]:
    mode = requested.lower()
    if mode == "auto":
        sys_name, accels = platform.system(), set()
        with contextlib.suppress(OSError):
            accels = {ln.strip() for ln in (subprocess.run([qemu_bin, "-accel", "help"], capture_output=True, text=True, timeout=10).stdout or "").splitlines()}
        if sys_name == "Darwin" and "hvf" in accels and subprocess.run(["sysctl", "-n", "kern.hv_support"], capture_output=True, text=True, timeout=5).stdout.strip() == "1":
            mode = "hvf"
        elif sys_name == "Linux" and "kvm" in accels and os.access("/dev/kvm", os.R_OK | os.W_OK):
            mode = "kvm"
        else:
            mode = "tcg"
    if mode == "hvf":
        return "hvf", ["-accel", "hvf", "-cpu", "host"], "off"
    if mode == "kvm":
        return "kvm", ["-accel", "kvm,kernel-irqchip=split", "-device", "intel-iommu,intremap=off", "-cpu", "host"], "on"
    return "tcg", ["-accel", "tcg,thread=multi,tb-size=512", "-device", "intel-iommu,intremap=off", "-cpu", "Haswell-noTSX,+rdtscp,+rdrand,+aes,+pclmulqdq"], "on"


def resolve_ovmf(explicit_path: Path | None) -> Path:
    if explicit_path is not None:
        if not explicit_path.is_file():
            raise HarnessRuntimeError(f"OVMF firmware not found at {explicit_path}")
        return explicit_path.resolve()
    for cand in (
        Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        Path("/opt/homebrew/share/qemu/edk2-x86_64-code.fd"), Path("/usr/local/share/qemu/edk2-x86_64-code.fd"),
    ):
        if cand.is_file():
            return cand
    raise HarnessRuntimeError("Unable to locate OVMF_CODE.fd / edk2-x86_64-code.fd; pass --ovmf-code")


def ensure_kernel_and_esp(
    env: dict[str, str], skip_build: bool, basesystem_img: Path, workdir: Path, logger: Logger, no_cs_verify: bool = False,
) -> tuple[Path, Path]:
    if not basesystem_img.is_file():
        raise HarnessRuntimeError(f"BaseSystem image not found at {basesystem_img}; pass --basesystem-img or BASESYSTEM_APFS_IMG")
    verify_res = subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "scripts/build_rxnu_rootfs_img.py"), "--verify-only", str(basesystem_img)],
        cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=30,
    )
    if verify_res.returncode != 0:
        raise HarnessRuntimeError(f"RootFS {basesystem_img.name} failed RXNUOVL1 check:\n{verify_res.stderr.strip()}")
    efi_bin = REPO_ROOT / "target/x86_64-unknown-uefi/release/rxnu-boot-uefi.efi"
    kernel_elf = REPO_ROOT / "target/prod_build/x86_64-unknown-none/release/rxnu-kernel"
    rkext_dir, rkext_elf = REPO_ROOT / "target/rkext_build", REPO_ROOT / "target/rkext_build/q35_ahci.rkext"
    if not skip_build:
        logger.info("Building UEFI bootloader, q35_ahci.rkext, 4 core Darwin tools & 0-ctl rxnu-kernel...")
        rkext_dir.mkdir(parents=True, exist_ok=True)
        ahci_t = REPO_ROOT / "target/rkext_ahci_build"
        k_env = {
            "RXNU_CODESIGN_ALLOCATE_MACHO": str(rkext_dir / "codesign_allocate.macho"),
            "RXNU_VM_STAT_MACHO": str(rkext_dir / "vm_stat.macho"),
            "RXNU_XATTR_MACHO": str(rkext_dir / "xattr.macho"),
            "RXNU_SANDBOX_EXEC_MACHO": str(rkext_dir / "sandbox_exec.macho"),
            "CARGO_TARGET_DIR": str(REPO_ROOT / "target/prod_build"),
            "RUSTFLAGS": f"-D warnings -C relocation-model=static -C code-model=large -C link-arg=-T{REPO_ROOT / 'kernel/rxnu-kernel/linker.ld'} -C link-arg=--no-rosegment",
        }
        for cmd, extra in (
            (["cargo", "build", "--release", "-p", "rxnu-boot-uefi", "--target", "x86_64-unknown-uefi"], {"RUSTFLAGS": "-D warnings"}),
            (["cargo", "build", "--release", "-p", "elf2macho"], {"RUSTFLAGS": "-D warnings"}),
            (["cargo", "build", "--release", "-p", "drv-q35-ahci-rkext", "--target", "x86_64-unknown-none"], {"CARGO_TARGET_DIR": str(ahci_t), "RUSTFLAGS": "-D warnings -C relocation-model=pic"}),
            (["ld.lld", "-m", "elf_x86_64", "-r", "-S", "-T", str(REPO_ROOT / "drivers/rkext.ld"), "-u", "__rkext_module_init", "-u", "__rkext_meta_header", str(ahci_t / "x86_64-unknown-none/release/libdrv_q35_ahci_rkext.a"), "-o", str(rkext_elf)], {}),
            ([sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--ensure-core", "--profile", "none"], {}),
            (["cargo", "build", "--release", "-p", "rxnu-kernel", "--target", "x86_64-unknown-none"], k_env),
        ):
            subprocess.run(cmd, cwd=str(REPO_ROOT), env={**env, **extra}, check=True)
    for artifact in (efi_bin, kernel_elf, rkext_elf):
        if not artifact.is_file():
            raise HarnessRuntimeError(f"Missing required boot artifact: {artifact} (omit --skip-build to compile)")
    tools_img, esp_dir = workdir / "rxnu_gui_tools.img", workdir / "esp_root"
    subprocess.run(
        [sys.executable, "-B", str(REPO_ROOT / "scripts/pack_test_tools_disk.py"), "--profile", "fast", "--enable-gui", *(("--no-cs-verify",) if no_cs_verify else ()), "--out", str(tools_img)],
        cwd=str(REPO_ROOT), env=env, check=True, timeout=90,
    )
    for sub in ("EFI/BOOT", "EFI/RXNU"):
        (esp_dir / sub).mkdir(parents=True, exist_ok=True)
    shutil.copy2(efi_bin, esp_dir / "EFI/BOOT/BOOTX64.EFI")
    shutil.copy2(kernel_elf, esp_dir / "EFI/RXNU/KERNEL.ELF")
    shutil.copy2(rkext_elf, esp_dir / "EFI/RXNU/INITRD.RKX")
    return esp_dir, tools_img


def parse_memory_mib(raw_spec: str | int) -> int:
    m = re.fullmatch(r"(\d+)\s*([MG]?B?)?", str(raw_spec).strip().upper())
    if not m:
        raise ValueError(f"Invalid --memory specification: {raw_spec!r} (expected e.g. 3072M or 4096M)")
    val = int(m.group(1)) * (1024 if (m.group(2) or "M").startswith("G") else 1)
    if val < 1024:
        raise ValueError(f"--memory must be >= 1024M for macOS 26.7.3 Tahoe GUI (got {val}M)")
    return val

__all__ = ["HarnessRuntimeError", "build_toolchain_env", "ensure_kernel_and_esp", "parse_memory_mib", "resolve_accel", "resolve_ovmf"]
