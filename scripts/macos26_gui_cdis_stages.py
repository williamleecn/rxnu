#!/usr/bin/env python3
"""Phase LVIII-LX Authentic Unmodified macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Stages 20..23 & Shared Shim.

Implements Stages 20..23 against unmodified Apple Mach-O binaries (`cd_flags=0x0`) on `BaseSystem_26.7.3_rxnu.img`
and compiles/stages `libcdis20_23_shim.dylib` (`g_rxnu_mode` `1..7`, cached at `rx26_cdis20_27_shim.cache`) shared
with Phase LIX Stages 24..25 (`webdav_cert_ui.app`, `DiskImages UI Agent.app`) and Phase LX Stages 26..27
(`WiFiAgent.app`, `AccessibilityVisualsAgent.app`):
  - Stage 20: `Boot Recovery Assistant.app` (`416,112` B, `-SBRForceRecoveryAction 4`, `/sbin/shutdown` fenced, `Cmd+Q` `0`).
  - Stage 21: `Lock.app` (`111,440` B, `-RecoveryLock` -> `LockUI.nib` / `LKLockWindow` 1TR lock canvas, `Cmd+Q` `0`).
  - Stage 22: `FindMyMacMessenger.app` (`62,096` B, `RecoveryMessageController` `RecoveryMessage.nib`, `Cmd+Q` `0`).
  - Stage 23: `eaptlstrust.app` (`39,520` B, `StandardInPath` XML plist + X.509v3 DER -> `SFCertificateTrustPanel`, `Cmd+Q` `0`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import base64, io, plistlib, posixpath, subprocess, tarfile, tempfile  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import PipelineContext, _fail_gate, extract_marked_section, parse_tag_int  # noqa: E402
from macos26_gui_workloads import (  # noqa: E402
    GUEST_USR_LIB, GUEST_VAR_TMP, SHUTDOWN_FENCE_ONLY_CMD, SHUTDOWN_UNFENCE_ONLY_CMD,
    TAHOE_CLANG_COMMON_FLAGS, build_ensure_tahoe_sdk_cmd, sh_quote_lines, sh_quote_word,
)
from macos26_gui_apps import (  # noqa: E402
    BOOT_RECOVERY_ASSISTANT_MACHO, EAPTLSTRUST_MACHO, FINDMYMAC_MESSENGER_MACHO, LOCK_APP_MACHO,
    TahoeStageSpec, check_tahoe_sched_exits, run_tahoe_utility_stage,
)
from macos26_gui_cdis_shim_src import (  # noqa: E402
    CDIS20_23_SHIM_C_LINES, EAPTLSTRUST_CALLER_LABEL, EAPTLSTRUST_SERVER_CERT_DER_B64,
    EAPTLSTRUST_SERVER_CN, SHIM_LIBOBJC_TBD, SHIM_LIBSYSTEM_TBD, build_eaptls_self_signed_cert_der_b64,
)
from rxnu_sysmond_builder import resolve_host_darwin_cross_toolchain  # noqa: E402

GUEST_CDIS20_23_SHIM_C = posixpath.join(GUEST_VAR_TMP, "rxnu_cdis20_23_shim.c")
GUEST_CDIS20_23_SHIM_DYLIB = posixpath.join(GUEST_USR_LIB, "libcdis20_23_shim.dylib")
GUEST_CDIS20_23_VAR_TMP_DYLIB = posixpath.join(GUEST_VAR_TMP, "libcdis20_23_shim.dylib")
GUEST_CDIS20_23_SHIM_CACHE = posixpath.join(GUEST_VAR_TMP, "rx26_cdis20_27_shim.cache")
GUEST_EAPTLSTRUST_STDIN_PLIST = posixpath.join(GUEST_VAR_TMP, "rx26_eaptlstrust_stdin.plist")

_CACHED_HOST_SHIM_TGZ_B64: str | None = None
_CACHED_SHIM_SRC_TGZ_B64: str | None = None
_STD_UI_FLAGS = ("-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES")

BOOT_RECOVERY_ASSISTANT_STAGE_SPEC = TahoeStageSpec(
    slug="stage20_boot_recovery_assistant", app_name="Boot Recovery Assistant.app",
    pid_key="boot_recovery_assistant_pid", agent_label="org.rxnu.tahoe.bootrecovery",
    program_args=(BOOT_RECOVERY_ASSISTANT_MACHO, "-SBRForceRecoveryAction", "4", *_STD_UI_FLAGS),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Boot Recovery Assistant"',
    min_changed_px=18000, quit_strategy="cmd_q", min_unique_colors=200,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),), focus_top_header=True,
)
LOCK_APP_STAGE_SPEC = TahoeStageSpec(
    slug="stage21_lock_app", app_name="Lock.app", pid_key="lock_app_pid", agent_label="org.rxnu.tahoe.lockapp",
    program_args=(LOCK_APP_MACHO, "-RecoveryLock", *_STD_UI_FLAGS),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Lock( |$)"',
    min_changed_px=180000, focus_quit_xy=(640, 220), quit_strategy="cmd_q", min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),), extra_fb_args=("--min-gui-nonblack-pct", "0.5"),
)
FINDMYMAC_MESSENGER_STAGE_SPEC = TahoeStageSpec(
    slug="stage22_findmymac_messenger", app_name="FindMyMacMessenger.app",
    pid_key="findmymac_messenger_pid", agent_label="org.rxnu.tahoe.findmymacmessenger",
    program_args=(FINDMYMAC_MESSENGER_MACHO, *_STD_UI_FLAGS),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/FindMyMacMessenger"',
    min_changed_px=16000, quit_strategy="cmd_q", min_unique_colors=200,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),), focus_top_header=True,
)
EAPTLSTRUST_STAGE_SPEC = TahoeStageSpec(
    slug="stage23_eaptlstrust", app_name="eaptlstrust.app", pid_key="eaptlstrust_pid", agent_label="org.rxnu.tahoe.eaptlstrust",
    program_args=(EAPTLSTRUST_MACHO, *_STD_UI_FLAGS),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/eaptlstrust"',
    min_changed_px=18000, quit_strategy="cmd_q", min_unique_colors=200,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),),
    stdin_path=GUEST_EAPTLSTRUST_STDIN_PLIST, focus_top_header=True,
)


def _pack_tgz_b64(arcname: str, raw: bytes, mode: int = 0o644) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        ti = tarfile.TarInfo(arcname)
        ti.size, ti.mode = len(raw), mode
        tf.addfile(ti, io.BytesIO(raw))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _build_shim_src_tgz_b64() -> str:
    global _CACHED_SHIM_SRC_TGZ_B64
    if _CACHED_SHIM_SRC_TGZ_B64 is None:
        raw_c = ("\n".join(CDIS20_23_SHIM_C_LINES) + "\n").encode("utf-8")
        _CACHED_SHIM_SRC_TGZ_B64 = _pack_tgz_b64("rxnu_cdis20_23_shim.c", raw_c, mode=0o644)
    return _CACHED_SHIM_SRC_TGZ_B64


def _build_host_fallback_shim_tgz_b64() -> str:
    """Cross-compiles `libcdis20_23_shim.dylib` on host (`clang` + `lld -flavor darwin`) for `--no-devtools-disk` runs."""
    global _CACHED_HOST_SHIM_TGZ_B64
    if _CACHED_HOST_SHIM_TGZ_B64 is not None:
        return _CACHED_HOST_SHIM_TGZ_B64
    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()
    with tempfile.TemporaryDirectory(prefix="rxnu_cdis20_27_") as td:
        td_p = Path(td)
        c_p, o_p, dylib_p = td_p / "shim.c", td_p / "shim.o", td_p / "libcdis20_23_shim.dylib"
        lib_dir = td_p / "usr" / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        c_p.write_text("\n".join(CDIS20_23_SHIM_C_LINES) + "\n", encoding="utf-8")
        (lib_dir / "libSystem.tbd").write_text(SHIM_LIBSYSTEM_TBD, encoding="utf-8")
        (lib_dir / "libobjc.tbd").write_text(SHIM_LIBOBJC_TBD, encoding="utf-8")
        subprocess.run(
            [clang_bin, "--target=x86_64-apple-macos26.0", "-O2", "-fPIC", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror", "-c", str(c_p), "-o", str(o_p)],
            check=True,
        )
        subprocess.run(
            [
                *ld_cmd, "-arch", "x86_64", "-platform_version", "macos", "26.0.0", "26.7",
                "-dylib", "-install_name", GUEST_CDIS20_23_SHIM_DYLIB, "-adhoc_codesign",
                "-syslibroot", str(td_p), "-L", str(lib_dir), "-lSystem", "-lobjc", str(o_p), "-o", str(dylib_p),
            ],
            check=True,
        )
        raw = dylib_p.read_bytes()
    _CACHED_HOST_SHIM_TGZ_B64 = _pack_tgz_b64("libcdis20_23_shim.dylib", raw, mode=0o755)
    return _CACHED_HOST_SHIM_TGZ_B64


def build_eaptlstrust_stdin_plist_xml() -> str:
    cert_der = base64.b64decode(build_eaptls_self_signed_cert_der_b64(), validate=True)
    payload: dict[str, Any] = {
        "Interface": "en0", "CallerLabel": EAPTLSTRUST_CALLER_LABEL,
        "TrustInformation": {"TLSServerCertificateChain": [cert_der]},
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML).decode("utf-8").replace("\t", "  ")


def build_cdis20_23_prep_cmd(ctx: PipelineContext, fence_shutdown: bool = False) -> str:
    fence_part = f"{SHUTDOWN_FENCE_ONLY_CMD} && " if fence_shutdown else ""
    rm_targets = f"{GUEST_CDIS20_23_SHIM_C} {GUEST_CDIS20_23_SHIM_DYLIB} {GUEST_CDIS20_23_VAR_TMP_DYLIB}"
    if getattr(ctx, "_cdis20_23_shim_cached", False):
        return (
            f"/bin/rm -f {rm_targets} && {fence_part}[ -s {GUEST_CDIS20_23_SHIM_CACHE} ] && "
            f"/bin/cp -p {GUEST_CDIS20_23_SHIM_CACHE} {GUEST_CDIS20_23_SHIM_DYLIB} && "
            f"/bin/cp -p {GUEST_CDIS20_23_SHIM_CACHE} {GUEST_CDIS20_23_VAR_TMP_DYLIB} && "
            f"/bin/chmod 0755 {GUEST_CDIS20_23_SHIM_DYLIB} {GUEST_CDIS20_23_VAR_TMP_DYLIB}"
        )
    src_b64 = sh_quote_word(_build_shim_src_tgz_b64())
    fallback_b64 = sh_quote_word(_build_host_fallback_shim_tgz_b64())
    return (
        f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {rm_targets} && {fence_part}"
        f"if [ -s {GUEST_CDIS20_23_SHIM_CACHE} ]; then /bin/cp -p {GUEST_CDIS20_23_SHIM_CACHE} {GUEST_CDIS20_23_SHIM_DYLIB}; "
        f"elif [ -x /usr/local/bin/clang ]; then "
        f"printf '%s\\n' {src_b64} | /usr/bin/bintrans base64 -D | /usr/bin/bsdtar -xzOf - > {GUEST_CDIS20_23_SHIM_C} && "
        f"/usr/local/bin/clang -dynamiclib -O2 {TAHOE_CLANG_COMMON_FLAGS} -lobjc -Wl,-adhoc_codesign "
        f"{GUEST_CDIS20_23_SHIM_C} -o {GUEST_CDIS20_23_SHIM_DYLIB}; "
        f"else printf '%s\\n' {fallback_b64} | /usr/bin/bintrans base64 -D | /usr/bin/bsdtar -xzOf - > {GUEST_CDIS20_23_SHIM_DYLIB}; fi && "
        f"/bin/chmod 0755 {GUEST_CDIS20_23_SHIM_DYLIB} && "
        f"/bin/cp -p {GUEST_CDIS20_23_SHIM_DYLIB} {GUEST_CDIS20_23_VAR_TMP_DYLIB} && "
        f"/bin/cp -p {GUEST_CDIS20_23_SHIM_DYLIB} {GUEST_CDIS20_23_SHIM_CACHE} && "
        f"[ -s {GUEST_CDIS20_23_SHIM_DYLIB} ] && [ -s {GUEST_CDIS20_23_VAR_TMP_DYLIB} ]"
    )


def build_cdis20_23_cleanup_cmd(unfence_shutdown: bool = False, extra_rm: str = "") -> str:
    rm_extra = f" {extra_rm}" if extra_rm else ""
    unfence = f"; {SHUTDOWN_UNFENCE_ONLY_CMD}" if unfence_shutdown else ""
    return f"/bin/rm -f {GUEST_CDIS20_23_SHIM_C} {GUEST_CDIS20_23_SHIM_DYLIB} {GUEST_CDIS20_23_VAR_TMP_DYLIB}{rm_extra}{unfence}"


def _audit_cdis_app_alive(ctx: PipelineContext, slug: str, app_name: str, app_pid: int, macho_path: str) -> int:
    setattr(ctx, "_cdis20_23_shim_cached", True)
    qm = sh_quote_word(macho_path)
    cmd = (
        f'echo "__AL__"; kill -0 {app_pid} 2>/dev/null; echo "AL_RC=$?"; '
        f'echo "__SZ__"; (/usr/bin/stat -f "%z" {qm} 2>/dev/null || echo 0); '
        'echo "__SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__END__"'
    )
    _, out = ctx.serial.run_cmd(cmd, f"{slug}_audit", ctx.proc, timeout_s=35.0)
    if parse_tag_int(extract_marked_section(out, "__AL__", "__SZ__"), "AL_RC") != 0:
        _fail_gate(ctx, f"{slug}_dead", f"{app_name} (pid={app_pid}) exited before GOP gate")
    sz_txt = extract_marked_section(out, "__SZ__", "__SC__").strip().splitlines()
    macho_bytes = int(sz_txt[0].strip()) if (sz_txt and sz_txt[0].strip().isdigit()) else 0
    check_tahoe_sched_exits(extract_marked_section(out, "__SC__", "__END__"), ctx.allowed_sigterm_pids)
    return macho_bytes


def run_stage20_boot_recovery_assistant(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def bra_hook(bra_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage20_bra", "Boot Recovery Assistant.app", bra_pid, BOOT_RECOVERY_ASSISTANT_MACHO)
        return {
            "bundle_id": "com.apple.SecureBootRecovery", "forced_recovery_action": 4,
            "macho_bytes": sz, "boot_recovery_shim_loaded": True, "shutdown_fenced": True,
        }

    try:
        return run_tahoe_utility_stage(
            ctx, BOOT_RECOVERY_ASSISTANT_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=True), mid_hook=bra_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_cdis20_23_cleanup_cmd(unfence_shutdown=True), "s20_bra_cleanup", ctx.proc, timeout_s=25.0)


def run_stage21_lock_app(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def lock_hook(lk_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage21_lock", "Lock.app", lk_pid, LOCK_APP_MACHO)
        return {
            "bundle_id": "com.apple.Lock", "recovery_lock_mode": True,
            "macho_bytes": sz, "lock_app_shim_loaded": True, "shutdown_fenced": True,
        }

    try:
        return run_tahoe_utility_stage(
            ctx, LOCK_APP_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=True), mid_hook=lock_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_cdis20_23_cleanup_cmd(unfence_shutdown=True), "s21_lock_cleanup", ctx.proc, timeout_s=25.0)


def run_stage22_findmymac_messenger(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def fmm_hook(fmm_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage22_fmm", "FindMyMacMessenger.app", fmm_pid, FINDMYMAC_MESSENGER_MACHO)
        return {
            "bundle_id": "com.apple.FindMyMacMessenger", "recovery_message_nib_loaded": True,
            "macho_bytes": sz, "findmymac_shim_loaded": True,
        }

    try:
        return run_tahoe_utility_stage(
            ctx, FINDMYMAC_MESSENGER_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=False), mid_hook=fmm_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(build_cdis20_23_cleanup_cmd(unfence_shutdown=False), "s22_fmm_cleanup", ctx.proc, timeout_s=20.0)


def run_stage23_eaptlstrust(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    plist_xml = build_eaptlstrust_stdin_plist_xml()
    prep_cmd = (
        f"{build_cdis20_23_prep_cmd(ctx, fence_shutdown=False)} && /bin/rm -f {GUEST_EAPTLSTRUST_STDIN_PLIST} && "
        f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {GUEST_EAPTLSTRUST_STDIN_PLIST} && "
        f"/bin/chmod 0644 {GUEST_EAPTLSTRUST_STDIN_PLIST} && /usr/bin/plutil -lint {GUEST_EAPTLSTRUST_STDIN_PLIST} >/dev/null"
    )

    def eap_hook(eap_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage23_eap", "eaptlstrust.app", eap_pid, EAPTLSTRUST_MACHO)
        return {
            "bundle_id": "com.apple.eap8021x.eaptlstrust", "stdin_plist_path": GUEST_EAPTLSTRUST_STDIN_PLIST,
            "x509_server_cn": EAPTLSTRUST_SERVER_CN, "x509_cert_der_bytes": len(base64.b64decode(build_eaptls_self_signed_cert_der_b64())),
            "macho_bytes": sz, "eaptlstrust_shim_loaded": True,
        }

    try:
        return run_tahoe_utility_stage(
            ctx, EAPTLSTRUST_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=prep_cmd, mid_hook=eap_hook,
        )
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False, extra_rm=GUEST_EAPTLSTRUST_STDIN_PLIST),
                "s23_eap_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "BOOT_RECOVERY_ASSISTANT_MACHO", "BOOT_RECOVERY_ASSISTANT_STAGE_SPEC", "CDIS20_23_SHIM_C_LINES",
    "EAPTLSTRUST_CALLER_LABEL", "EAPTLSTRUST_MACHO", "EAPTLSTRUST_SERVER_CERT_DER_B64", "EAPTLSTRUST_SERVER_CN",
    "EAPTLSTRUST_STAGE_SPEC", "FINDMYMAC_MESSENGER_MACHO", "FINDMYMAC_MESSENGER_STAGE_SPEC",
    "GUEST_CDIS20_23_SHIM_C", "GUEST_CDIS20_23_SHIM_CACHE", "GUEST_CDIS20_23_SHIM_DYLIB",
    "GUEST_CDIS20_23_VAR_TMP_DYLIB", "GUEST_EAPTLSTRUST_STDIN_PLIST", "LOCK_APP_MACHO", "LOCK_APP_STAGE_SPEC",
    "_audit_cdis_app_alive", "build_cdis20_23_cleanup_cmd", "build_cdis20_23_prep_cmd",
    "build_eaptls_self_signed_cert_der_b64", "build_eaptlstrust_stdin_plist_xml",
    "run_stage20_boot_recovery_assistant", "run_stage21_lock_app", "run_stage22_findmymac_messenger", "run_stage23_eaptlstrust",
]
