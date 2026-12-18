#!/usr/bin/env python3
"""Phase LIX (`M293`) Authentic Unmodified macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Stages 24..25 Runners.

Implements Stages 24 and 25 against unmodified Apple Mach-O binaries (`cd_flags=0x0`) on `BaseSystem_26.7.3_rxnu.img`
prior to Stage 26 (`Terminal.app` `/bin/zsh` `5.9` + `48/48` Darwin 25 CLIs):
  - Stage 24 (`stage24_webdav_cert_ui`): `/System/Library/Filesystems/webdav.fs/Contents/Resources/webdav_cert_ui.app`
    (`38,048` B `x86_64`, `cd_flags=0x0`, `com.rxnu.stage24.webdav_cert_ui`) fed via `StandardInPath` XML plist
    (`TLSServerHostName="rxnu-tahoe-webdav.local"`, `TLSTrustClientStatus=-9813`, `TLSServerCertificateChain=[<DER>]`)
    + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib` (`g_rxnu_mode=4`) -> modal Aqua `SFCertificateTrustPanel`,
    cursor diff gate, `Cmd+Q` `exit_code == 0`, and `Recovery Springboard` restoration.
  - Stage 25 (`stage25_diskimages_ui_agent`): `/System/Library/PrivateFrameworks/DiskImages.framework/Versions/A/`
    `Resources/DiskImages UI Agent.app` (`96,624` B `x86_64`, `cd_flags=0x0`, `com.rxnu.stage25.diskimages_ui_agent`)
    with `ProgramArguments=[exe, "rxnu-tahoe-sla-session"]` + `DYLD_INSERT_LIBRARIES` `libcdis20_23_shim.dylib`
    (`g_rxnu_mode=5`, `-[DIUIAgent doServerInit]` -> `YES` + `SLAController` / `SLAPane.nib` `652x430` Aqua Software
    License Agreement window), cursor diff gate, `Cmd+Q` `exit_code == 0`, and `Recovery Springboard` restoration.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import base64, plistlib, posixpath, re  # noqa: E401,E402
from pathlib import Path  # noqa: E402
from typing import Any  # noqa: E402

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from macos26_harness_core import GateAssertionError, PipelineContext, extract_marked_section  # noqa: E402
from macos26_gui_workloads import GUEST_VAR_TMP, sh_quote_lines  # noqa: E402
from macos26_gui_apps import TahoeStageSpec, run_tahoe_utility_stage  # noqa: E402
from macos26_gui_cdis_stages import (  # noqa: E402
    GUEST_CDIS20_23_VAR_TMP_DYLIB,
    _audit_cdis_app_alive,
    build_cdis20_23_cleanup_cmd,
    build_cdis20_23_prep_cmd,
    build_eaptls_self_signed_cert_der_b64,
)

WEBDAV_CERT_UI_BUNDLE = "/System/Library/Filesystems/webdav.fs/Contents/Resources/webdav_cert_ui.app"
WEBDAV_CERT_UI_MACHO = f"{WEBDAV_CERT_UI_BUNDLE}/Contents/MacOS/webdav_cert_ui"
WEBDAV_CERT_UI_BUNDLE_ID = "com.apple.WebDAVFS.webdav-cert-ui"
WEBDAV_CERT_UI_LABEL = "com.rxnu.stage24.webdav_cert_ui"
WEBDAV_CERT_HOST_NAME = "rxnu-tahoe-webdav.local"
WEBDAV_CERT_TRUST_STATUS = -9813
GUEST_WEBDAV_CERT_STDIN_PLIST = posixpath.join(GUEST_VAR_TMP, "rxnu_webdav_cert_stdin.plist")

DISKIMAGES_UI_AGENT_BUNDLE = (
    "/System/Library/PrivateFrameworks/DiskImages.framework/Versions/A/Resources/DiskImages UI Agent.app"
)
DISKIMAGES_UI_AGENT_MACHO = f"{DISKIMAGES_UI_AGENT_BUNDLE}/Contents/MacOS/DiskImages UI Agent"
DISKIMAGES_UI_AGENT_BUNDLE_ID = "com.apple.frameworks.diskimages.diuiagent"
DISKIMAGES_UI_AGENT_LABEL = "com.rxnu.stage25.diskimages_ui_agent"
DISKIMAGES_SLA_SESSION_ARG = "rxnu-tahoe-sla-session"
DISKIMAGES_SLA_IMAGE_TITLE = "macOS Tahoe 26.7.3 BaseSystem.dmg"

_P59_CRITICAL_COMMS: tuple[str, ...] = ("webdav_cert_ui", "DiskImages UI Agent")

WEBDAV_CERT_UI_STAGE_SPEC = TahoeStageSpec(
    slug="stage24_webdav_cert_ui",
    app_name="webdav_cert_ui.app",
    pid_key="webdav_cert_ui_pid",
    agent_label=WEBDAV_CERT_UI_LABEL,
    program_args=(WEBDAV_CERT_UI_MACHO,),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/webdav_cert_ui"',
    min_changed_px=12000,
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    stdin_path=GUEST_WEBDAV_CERT_STDIN_PLIST,
    focus_top_header=True,
)

DISKIMAGES_UI_AGENT_STAGE_SPEC = TahoeStageSpec(
    slug="stage25_diskimages_ui_agent",
    app_name="DiskImages UI Agent.app",
    pid_key="diskimages_ui_agent_pid",
    agent_label=DISKIMAGES_UI_AGENT_LABEL,
    program_args=(DISKIMAGES_UI_AGENT_MACHO, DISKIMAGES_SLA_SESSION_ARG),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/DiskImages UI Agent"',
    min_changed_px=25000,
    quit_strategy="cmd_q",
    min_unique_colors=55,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_VAR_TMP_DYLIB),),
    focus_top_header=True,
)


def build_webdav_cert_stdin_plist_xml() -> str:
    """Constructs the `StandardInPath` XML plist consumed by `webdav_cert_ui` (`CFPropertyListCreateFromXMLData`)."""
    cert_der = base64.b64decode(build_eaptls_self_signed_cert_der_b64(), validate=True)
    payload: dict[str, Any] = {
        "TLSServerHostName": WEBDAV_CERT_HOST_NAME,
        "TLSTrustClientStatus": WEBDAV_CERT_TRUST_STATUS,
        "TLSServerCertificateChain": [cert_der],
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML).decode("utf-8").replace("\t", "  ")


def _check_p59_sched_exits(ctx: PipelineContext, label: str) -> None:
    _, out = ctx.serial.run_cmd(
        'echo "__P59SC__"; /usr/sbin/sysctl kern.rxnu_sched_dump; echo "__P59END__"',
        label, ctx.proc, timeout_s=30.0,
    )
    sec = extract_marked_section(out, "__P59SC__", "__P59END__")
    for raw_ln in sec.splitlines():
        ln = raw_ln.strip()
        if not ln.startswith("EXIT "):
            continue
        m = re.search(r"pid=(\d+)\b.*\bcode=(-?\d+)\b.*\bcomm=([^\s]+(?:\s+[^\s=]+)*?)\s+stderr=", ln)
        if m and int(m.group(2)) < 0:
            pid_v, comm = int(m.group(1)), m.group(3)
            if pid_v in ctx.allowed_sigterm_pids:
                continue
            if any(tok in comm or comm.endswith(tok[:12]) for tok in _P59_CRITICAL_COMMS):
                raise GateAssertionError(f"Phase LIX GUI process fatal signal exit: {ln}")


def run_stage24_webdav_cert_ui(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    plist_xml = build_webdav_cert_stdin_plist_xml()
    prep_cmd = (
        f"{build_cdis20_23_prep_cmd(ctx, fence_shutdown=False)} && "
        f"/bin/rm -f {GUEST_WEBDAV_CERT_STDIN_PLIST} && "
        f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {GUEST_WEBDAV_CERT_STDIN_PLIST} && "
        f"/bin/chmod 0644 {GUEST_WEBDAV_CERT_STDIN_PLIST} && "
        f"/usr/bin/plutil -lint {GUEST_WEBDAV_CERT_STDIN_PLIST} >/dev/null"
    )

    def webdav_hook(w_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage24_webdav", "webdav_cert_ui.app", w_pid, WEBDAV_CERT_UI_MACHO)
        return {
            "bundle_id": WEBDAV_CERT_UI_BUNDLE_ID,
            "stdin_plist_path": GUEST_WEBDAV_CERT_STDIN_PLIST,
            "tls_server_hostname": WEBDAV_CERT_HOST_NAME,
            "tls_trust_client_status": WEBDAV_CERT_TRUST_STATUS,
            "x509_cert_der_bytes": len(base64.b64decode(build_eaptls_self_signed_cert_der_b64())),
            "macho_bytes": sz,
            "webdav_cert_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx, WEBDAV_CERT_UI_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=prep_cmd, mid_hook=webdav_hook,
        )
        _check_p59_sched_exits(ctx, "s24_webdav_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False, extra_rm=GUEST_WEBDAV_CERT_STDIN_PLIST),
                "s24_webdav_cleanup", ctx.proc, timeout_s=20.0,
            )


def run_stage25_diskimages_ui_agent(
    ctx: PipelineContext, sb_pid: int, s2_png: Path, base_png: Path, base_sha: str, launch_mode: str = "auto",
) -> tuple[dict[str, Any], Path, str]:
    def diui_hook(d_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage25_diui", "DiskImages UI Agent.app", d_pid, DISKIMAGES_UI_AGENT_MACHO)
        return {
            "bundle_id": DISKIMAGES_UI_AGENT_BUNDLE_ID,
            "sla_session_arg": DISKIMAGES_SLA_SESSION_ARG,
            "sla_image_title": DISKIMAGES_SLA_IMAGE_TITLE,
            "sla_default_lang": "en_US",
            "macho_bytes": sz,
            "diskimages_ui_shim_loaded": True,
        }

    try:
        rec, post_png, post_sha = run_tahoe_utility_stage(
            ctx, DISKIMAGES_UI_AGENT_STAGE_SPEC, sb_pid, s2_png, base_png, base_sha,
            launch_mode=launch_mode, pre_cmd=build_cdis20_23_prep_cmd(ctx, fence_shutdown=False), mid_hook=diui_hook,
        )
        _check_p59_sched_exits(ctx, "s25_diui_sched")
        return rec, post_png, post_sha
    finally:
        if ctx.proc.poll() is None:
            ctx.serial.run_cmd(
                build_cdis20_23_cleanup_cmd(unfence_shutdown=False),
                "s25_diui_cleanup", ctx.proc, timeout_s=20.0,
            )


__all__ = [
    "DISKIMAGES_SLA_IMAGE_TITLE",
    "DISKIMAGES_SLA_SESSION_ARG",
    "DISKIMAGES_UI_AGENT_BUNDLE",
    "DISKIMAGES_UI_AGENT_BUNDLE_ID",
    "DISKIMAGES_UI_AGENT_LABEL",
    "DISKIMAGES_UI_AGENT_MACHO",
    "DISKIMAGES_UI_AGENT_STAGE_SPEC",
    "GUEST_WEBDAV_CERT_STDIN_PLIST",
    "WEBDAV_CERT_HOST_NAME",
    "WEBDAV_CERT_TRUST_STATUS",
    "WEBDAV_CERT_UI_BUNDLE",
    "WEBDAV_CERT_UI_BUNDLE_ID",
    "WEBDAV_CERT_UI_LABEL",
    "WEBDAV_CERT_UI_MACHO",
    "WEBDAV_CERT_UI_STAGE_SPEC",
    "build_webdav_cert_stdin_plist_xml",
    "run_stage24_webdav_cert_ui",
    "run_stage25_diskimages_ui_agent",
]
