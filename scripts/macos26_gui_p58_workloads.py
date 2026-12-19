#!/usr/bin/env python3
"""Phase LVIII Darwin 25 Built-In CLI Workload Constants (`#36..#42`).

Extracted from `macos26_gui_workloads.py` for `< 400`-line modularity (`Phase LXV` / `M325`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import posixpath  # noqa: E402
from macos26_msl_bridge import GUEST_PRIV_TMP  # noqa: E402
from macos26_gui_shims import GUEST_VAR_TMP  # noqa: E402

GUEST_AA_DIR, GUEST_DITTO_DIR, GUEST_XB_DIR = (
    posixpath.join(GUEST_VAR_TMP, "rx26_aa"),
    posixpath.join(GUEST_VAR_TMP, "rx26_dt"),
    posixpath.join(GUEST_VAR_TMP, "rx26_xb"),
)
GUEST_MH_OUT = posixpath.join(GUEST_VAR_TMP, "rx26_mhist.txt")
GUEST_PB_PLIST = posixpath.join(GUEST_VAR_TMP, "rx26_pb.plist")

AA_ARCHIVE_CMD = (
    f"/bin/rm -rf {GUEST_AA_DIR} && /bin/mkdir -p {GUEST_AA_DIR}/src {GUEST_AA_DIR}/out && "
    f"printf 'TAHOE_AA_58_OK\\n' > {GUEST_AA_DIR}/src/msg.txt && "
    f"/usr/bin/aa archive -d {GUEST_AA_DIR}/src -o {GUEST_AA_DIR}/p58.aar && "
    f"/usr/bin/aa list -i {GUEST_AA_DIR}/p58.aar && /usr/bin/aa extract -i {GUEST_AA_DIR}/p58.aar -d {GUEST_AA_DIR}/out && "
    f'[ "$(/bin/cat {GUEST_AA_DIR}/out/msg.txt)" = "TAHOE_AA_58_OK" ] && /bin/rm -rf {GUEST_AA_DIR} && echo RXNU_TAHOE_AA_OK'
)
DITTO_BOM_PKZIP_CMD = (
    f"/bin/rm -rf {GUEST_DITTO_DIR} && /bin/mkdir -p {GUEST_DITTO_DIR}/src {GUEST_DITTO_DIR}/out && "
    f"printf 'RXNU_TAHOE_DITTO_PKZIP_OK\\n' > {GUEST_DITTO_DIR}/src/payload.txt && "
    f"/usr/bin/ditto -c -k --norsrc {GUEST_DITTO_DIR}/src {GUEST_DITTO_DIR}/arc.zip && "
    f"/usr/bin/ditto -x -k {GUEST_DITTO_DIR}/arc.zip {GUEST_DITTO_DIR}/out && "
    f'[ "$(/bin/cat {GUEST_DITTO_DIR}/out/payload.txt)" = "RXNU_TAHOE_DITTO_PKZIP_OK" ] && '
    f"/bin/cat {GUEST_DITTO_DIR}/out/payload.txt && /bin/rm -rf {GUEST_DITTO_DIR}"
)
MALLOC_HISTORY_CMD = (
    f"/bin/rm -f {GUEST_MH_OUT} {GUEST_PRIV_TMP}/stack-logs.* {GUEST_VAR_TMP}/stack-logs.* 2>/dev/null; "
    f"MallocStackLogging=lite MallocStackLoggingDirectory={GUEST_VAR_TMP} /bin/sleep 4 & SPID=$!; /bin/sleep 0.5 && "
    f"/usr/bin/malloc_history $SPID -allBySize > {GUEST_MH_OUT} 2>&1; MRC=$?; "
    "kill $SPID 2>/dev/null || true; wait $SPID 2>/dev/null || true; "
    f"/usr/bin/head -n 16 {GUEST_MH_OUT}; [ \"$MRC\" -eq 0 ] && [ -s {GUEST_MH_OUT} ] && "
    f'! /usr/bin/grep -qi "no stack logs found" {GUEST_MH_OUT} && echo RXNU_TAHOE_MALLOC_HISTORY_OK'
)
DF_MOUNT_PS_CMD = (
    '/bin/df -h / && /sbin/mount | /usr/bin/head -n 8 && PS_OUT=$(/bin/ps -ax -o pid=,comm=) && [ -n "$PS_OUT" ] && '
    'printf "%s\\n" "$PS_OUT" | /usr/bin/head -n 16 && printf "%s\\n" "$PS_OUT" | /usr/bin/grep -Eq "launchd|WindowServer" && echo RXNU_TAHOE_DF_MOUNT_PS_OK'
)
XAR_BSDTAR_CMD = (
    f"/bin/rm -rf {GUEST_XB_DIR} && /bin/mkdir -p {GUEST_XB_DIR}/src {GUEST_XB_DIR}/xo {GUEST_XB_DIR}/to && "
    f"printf 'XAR_BSDTAR_58_OK\\n' > {GUEST_XB_DIR}/src/item.txt && "
    f"(cd {GUEST_XB_DIR}/src && /usr/bin/xar -cf {GUEST_XB_DIR}/p58.xar item.txt && /usr/bin/bsdtar -czf {GUEST_XB_DIR}/p58.tgz item.txt) && "
    f"(cd {GUEST_XB_DIR}/xo && /usr/bin/xar -xf {GUEST_XB_DIR}/p58.xar) && /usr/bin/bsdtar -xzf {GUEST_XB_DIR}/p58.tgz -C {GUEST_XB_DIR}/to && "
    f'[ "$(/bin/cat {GUEST_XB_DIR}/xo/item.txt)" = "XAR_BSDTAR_58_OK" ] && '
    f'[ "$(/bin/cat {GUEST_XB_DIR}/to/item.txt)" = "XAR_BSDTAR_58_OK" ] && /bin/rm -rf {GUEST_XB_DIR} && echo RXNU_TAHOE_XAR_BSDTAR_OK'
)
SECURITY_HDIUTIL_PLIST_CMD = (
    f"/bin/rm -f {GUEST_PB_PLIST} && SEC_OUT=$(/usr/bin/security error -25300 2>&1 || true) && "
    'printf "%s\\n" "$SEC_OUT" | /usr/bin/grep -q -- "-25300" && printf "%s\\n" "$SEC_OUT" && '
    'HP_OUT=$(/usr/bin/hdiutil plugins 2>&1 | /usr/bin/head -n 10) && [ -n "$HP_OUT" ] && printf "%s\\n" "$HP_OUT" && '
    f"printf '<?xml version=\"1.0\" encoding=\"UTF-8\"?>\\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\\n<plist version=\"1.0\"><dict/></plist>\\n' > {GUEST_PB_PLIST} && "
    f'/usr/libexec/PlistBuddy -c "Add :Phase string LVIII" -c "Add :Tools integer 42" {GUEST_PB_PLIST} && '
    f'/usr/libexec/PlistBuddy -x -c "Print" {GUEST_PB_PLIST} && /usr/bin/plutil -lint {GUEST_PB_PLIST} >/dev/null && '
    f'PH=$(/usr/libexec/PlistBuddy -c "Print :Phase" {GUEST_PB_PLIST}) && TL=$(/usr/libexec/PlistBuddy -c "Print :Tools" {GUEST_PB_PLIST}) && '
    f'[ "$PH" = "LVIII" ] && [ "$TL" = "42" ] && /bin/rm -f {GUEST_PB_PLIST} && printf "RXNU_TAHOE_SEC_HDI_PB_OK:%s:%s\\n" "$PH" "$TL"'
)
SANDBOX_EXEC_UPTIME_CMD = (
    '/usr/bin/sandbox-exec -p "(version 1)(allow default)" /bin/echo RXNU_TAHOE_SBX_OK && '
    '(/usr/bin/uptime 2>/dev/null || /usr/sbin/sysctl vm.loadavg) && echo RXNU_TAHOE_SBX_UPTIME_OK'
)

__all__ = [
    "AA_ARCHIVE_CMD",
    "DF_MOUNT_PS_CMD",
    "DITTO_BOM_PKZIP_CMD",
    "GUEST_AA_DIR",
    "GUEST_DITTO_DIR",
    "GUEST_MH_OUT",
    "GUEST_PB_PLIST",
    "GUEST_XB_DIR",
    "MALLOC_HISTORY_CMD",
    "SANDBOX_EXEC_UPTIME_CMD",
    "SECURITY_HDIUTIL_PLIST_CMD",
    "XAR_BSDTAR_CMD",
]
