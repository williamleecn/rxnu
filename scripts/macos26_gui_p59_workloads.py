#!/usr/bin/env python3
"""Phase LIX (`v58.0.0` GA / `M294`) Darwin 25 + Tahoe SDK CLI Workloads `#43..#48`.

Defines the 6 audited macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders,
command constants, and verification sentinels expanding the matrix from `42/42` to `48/48`:
  - `#43 clonefile_evfilt_proc` (`RXNU_TAHOE_CLONEFILE_EVPROC_OK` -> `clonefile_evfilt_proc_verified`)
  - `#44 notifyutil_state_ipc` (`RXNU_TAHOE_NOTIFYUTIL_OK` -> `notifyutil_state_ipc_verified`)
  - `#45 defaults_cfprefs` (`RXNU_TAHOE_DEFAULTS_CFPREFS_OK` -> `defaults_cfprefs_verified`)
  - `#46 bintrans_md5_sha512_cksum` (`RXNU_TAHOE_BINTRANS_DIGEST_OK` -> `bintrans_md5_sha512_cksum_verified`)
  - `#47 chflags_truncate_lockf_stat` (`RXNU_TAHOE_CHFLAGS_LOCKF_STAT_OK` -> `chflags_truncate_lockf_stat_verified`)
  - `#48 cpio_pax_derq_arch` (`RXNU_TAHOE_CPIO_PAX_DERQ_ARCH_OK` -> `cpio_pax_derq_arch_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import json, posixpath  # noqa: E401,E402

P59_CLANG_TARGET, P59_SDK_PATH = "x86_64-apple-macos26.0", "/usr/local/sdk/MacOSX26.7.sdk"
P59_CLANG_COMMON_FLAGS = f"-target {P59_CLANG_TARGET} -isysroot {P59_SDK_PATH} -B/usr/local/bin"

GUEST_VAR_TMP = posixpath.join("/private", "var", "tmp")
GUEST_P59_CF_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p59_cf")
GUEST_CLONE_EVPROC_C = posixpath.join(GUEST_VAR_TMP, "rx26_clone_evproc.c")
GUEST_CLONE_EVPROC_BIN = posixpath.join(GUEST_VAR_TMP, "rx26_clone_evproc")
GUEST_P59_BT_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p59_bt")
GUEST_P59_FL_TEMPLATE = posixpath.join(GUEST_VAR_TMP, "rx26_p59_fl.XXXXXX")
GUEST_P59_CP_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p59_cp")

_GUEST_PY_RMTREE = (
    "/usr/local/bin/python3 -B -c "
    "'import shutil,sys; [shutil.rmtree(p,ignore_errors=True) for p in sys.argv[1:]]'"
)

CLONEFILE_EVFILT_PROC_SENTINEL = "RXNU_TAHOE_CLONEFILE_EVPROC_OK"
NOTIFYUTIL_STATE_IPC_SENTINEL = "RXNU_TAHOE_NOTIFYUTIL_OK"
DEFAULTS_CFPREFS_SENTINEL = "RXNU_TAHOE_DEFAULTS_CFPREFS_OK"
BINTRANS_MD5_SHA512_CKSUM_SENTINEL = "RXNU_TAHOE_BINTRANS_DIGEST_OK"
CHFLAGS_TRUNCATE_LOCKF_STAT_SENTINEL = "RXNU_TAHOE_CHFLAGS_LOCKF_STAT_OK"
CPIO_PAX_DERQ_ARCH_SENTINEL = "RXNU_TAHOE_CPIO_PAX_DERQ_ARCH_OK"

P59_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("clonefile_evfilt_proc_verified", CLONEFILE_EVFILT_PROC_SENTINEL),
    ("notifyutil_state_ipc_verified", NOTIFYUTIL_STATE_IPC_SENTINEL),
    ("defaults_cfprefs_verified", DEFAULTS_CFPREFS_SENTINEL),
    ("bintrans_md5_sha512_cksum_verified", BINTRANS_MD5_SHA512_CKSUM_SENTINEL),
    ("chflags_truncate_lockf_stat_verified", CHFLAGS_TRUNCATE_LOCKF_STAT_SENTINEL),
    ("cpio_pax_derq_arch_verified", CPIO_PAX_DERQ_ARCH_SENTINEL),
)
P59_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P59_DARWIN25_CLI_SENTINELS)

_P59_SDK_SETTINGS_JSON = json.dumps({
    "Version": "26.7", "CanonicalName": "macosx26.7", "DisplayName": "macOS 26.7",
    "MinimalDisplayName": "26.7", "MaximumDeploymentTarget": "26.7.99", "DefaultDeploymentTarget": "26.0",
    "DefaultProperties": {"PLATFORM_NAME": "macosx", "MACOSX_DEPLOYMENT_TARGET": "26.0"},
    "SupportedTargets": {"macosx": {
        "Archs": ["x86_64", "x86_64h", "arm64", "arm64e"], "LLVMTargetTripleVendor": "apple",
        "LLVMTargetTripleSys": "macos", "LLVMTargetTripleEnvironment": "",
        "MinimumDeploymentTarget": "10.13", "DefaultDeploymentTarget": "26.0", "MaximumDeploymentTarget": "26.7.99",
    }},
}, separators=(",", ":"))


def _sh_quote_word(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _sh_quote_lines(lines: tuple[str, ...] | list[str]) -> str:
    return " ".join(_sh_quote_word(ln) for ln in lines)


def _build_ensure_p59_sdk_cmd() -> str:
    sq = _sh_quote_word(_P59_SDK_SETTINGS_JSON)
    return (
        f"if [ -d /usr/local/sdk ] && [ ! -d {P59_SDK_PATH} ]; then "
        f'for _s in /usr/local/sdk/*.sdk; do if [ -d "$_s/usr" ]; then '
        f'/bin/mkdir -p {P59_SDK_PATH} && /bin/ln -sf "$_s/usr" {P59_SDK_PATH}/usr && '
        f"printf '%s\\n' {sq} > {P59_SDK_PATH}/SDKSettings.json; break; fi; done; "
        f"elif [ -d /usr/local/sdk/usr ] && [ ! -d {P59_SDK_PATH} ]; then "
        f"/bin/mkdir -p {P59_SDK_PATH} && /bin/ln -sf /usr/local/sdk/usr {P59_SDK_PATH}/usr && "
        f"printf '%s\\n' {sq} > {P59_SDK_PATH}/SDKSettings.json; fi"
    )


CLONEFILE_EVFILT_PROC_C_LINES: tuple[str, ...] = (
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <poll.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/clonefile.h>",
    "#include <sys/event.h>",
    "#include <sys/stat.h>",
    "#include <sys/sysctl.h>",
    "#include <sys/time.h>",
    "#include <sys/wait.h>",
    "#include <sys/xattr.h>",
    "#include <unistd.h>",
    "int main(void) {",
    '  const char *dir = "/private/var/tmp/rx26_p59_cf";',
    '  const char *src = "/private/var/tmp/rx26_p59_cf/src.txt";',
    '  const char *d1  = "/private/var/tmp/rx26_p59_cf/d1.txt";',
    '  const char *d2  = "/private/var/tmp/rx26_p59_cf/d2.txt";',
    '  const char *d3  = "/private/var/tmp/rx26_p59_cf/d3.txt";',
    "  unlink(d1); unlink(d2); unlink(d3); unlink(src); rmdir(dir);",
    "  if (mkdir(dir, 0755) != 0) return 10;",
    "  int sfd = open(src, O_CREAT | O_TRUNC | O_RDWR, 0644);",
    "  if (sfd < 0) return 11;",
    '  if (write(sfd, "TAHOE_COW_59\\n", 13) != 13) return 12;',
    '  if (setxattr(src, "com.rxnu.p59", "cow_ok", 6, 0, 0) != 0) return 13;',
    "  int dfd = open(dir, O_RDONLY | O_DIRECTORY);",
    "  if (dfd < 0) return 14;",
    "  if (clonefile(src, d1, 0) != 0) return 15;",
    "  errno = 0;",
    "  if (clonefile(src, d1, 0) == 0 || errno != EEXIST) return 16;",
    '  if (clonefileat(dfd, "src.txt", dfd, "d2.txt", CLONE_NOOWNERCOPY) != 0) return 17;',
    '  if (fclonefileat(sfd, dfd, "d3.txt", 0) != 0) return 18;',
    "  close(dfd); close(sfd);",
    "  const char *outs[3] = {d1, d2, d3};",
    "  for (int i = 0; i < 3; ++i) {",
    "    char buf[32] = {0}, xb[16] = {0};",
    "    int fd = open(outs[i], O_RDONLY);",
    "    if (fd < 0 || read(fd, buf, 13) != 13) return 20 + i;",
    "    close(fd);",
    '    if (memcmp(buf, "TAHOE_COW_59\\n", 13) != 0) return 23 + i;',
    '    if (getxattr(outs[i], "com.rxnu.p59", xb, sizeof(xb) - 1, 0, 0) != 6 || strcmp(xb, "cow_ok") != 0) return 26 + i;',
    "  }",
    "  int kq = kqueue();",
    "  if (kq < 0) return 30;",
    "  int pfd[2];",
    "  if (pipe(pfd) != 0) return 31;",
    "  pid_t cpid = fork();",
    "  if (cpid < 0) return 32;",
    "  if (cpid == 0) {",
    "    char ch = 0; struct pollfd pf = {pfd[0], POLLIN, 0};",
    "    close(pfd[1]); (void)poll(&pf, 1, 80); (void)read(pfd[0], &ch, 1); close(pfd[0]);",
    "    _exit(42);",
    "  }",
    "  close(pfd[0]);",
    "  struct kevent kev, out_ev;",
    "  EV_SET(&kev, (uintptr_t)cpid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT | NOTE_EXITSTATUS, 0, (void *)0x2673);",
    "  if (kevent(kq, &kev, 1, NULL, 0, NULL) < 0) return 33;",
    '  (void)write(pfd[1], "G", 1); close(pfd[1]);',
    "  struct timespec ts = {5, 0};",
    "  int nev = kevent(kq, NULL, 0, &out_ev, 1, &ts);",
    "  if (nev != 1 || out_ev.filter != EVFILT_PROC || (pid_t)out_ev.ident != cpid) return 34;",
    "  if ((out_ev.fflags & NOTE_EXIT) == 0) return 35;",
    "  int ev_st = (int)out_ev.data, wst = 0;",
    "  (void)waitpid(cpid, &wst, 0);",
    "  int ec = ((out_ev.fflags & NOTE_EXITSTATUS) != 0 && WIFEXITED(ev_st)) ? WEXITSTATUS(ev_st) : (WIFEXITED(wst) ? WEXITSTATUS(wst) : -1);",
    "  if (ec != 42) return 36;",
    "  close(kq);",
    "  char sum[256] = {0}; size_t slen = sizeof(sum) - 1;",
    '  (void)sysctlbyname("kern.vfs_clone_usrctl_summary", sum, &slen, NULL, 0);',
    "  unlink(d1); unlink(d2); unlink(d3); unlink(src); rmdir(dir);",
    '  printf("RXNU_TAHOE_CLONEFILE_EVPROC_OK clones=3 xattr=cow_ok pid=%d exit=%d %s\\n", (int)cpid, ec, sum);',
    "  return 0;",
    "}",
)


def build_clonefile_evfilt_proc_cmd() -> str:
    """CLI #43: Apple Clang 21 + native `ld` + `codesign` Mach-O exercising `clonefile*`, xattr CoW & `EVFILT_PROC`."""
    return (
        f"{_build_ensure_p59_sdk_cmd()}; "
        f"{_GUEST_PY_RMTREE} {GUEST_P59_CF_DIR} && /bin/rm -f {GUEST_CLONE_EVPROC_C} {GUEST_CLONE_EVPROC_BIN} && "
        f"printf '%s\\n' {_sh_quote_lines(CLONEFILE_EVFILT_PROC_C_LINES)} > {GUEST_CLONE_EVPROC_C} && "
        f"/usr/local/bin/clang -O1 {P59_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign {GUEST_CLONE_EVPROC_C} -o {GUEST_CLONE_EVPROC_BIN} && "
        f"/usr/bin/codesign -v -v {GUEST_CLONE_EVPROC_BIN} && "
        f"/usr/bin/otool -L {GUEST_CLONE_EVPROC_BIN} | /usr/bin/grep -q 'libSystem.B.dylib' && "
        f"{GUEST_CLONE_EVPROC_BIN} && "
        f"{_GUEST_PY_RMTREE} {GUEST_P59_CF_DIR} && /bin/rm -f {GUEST_CLONE_EVPROC_C} {GUEST_CLONE_EVPROC_BIN}"
    )


def build_notifyutil_state_ipc_cmd() -> str:
    """CLI #44: `/usr/bin/notifyutil -s/-p/-g com.rxnu.tahoe.p59 267359` IPC against `notifyd`."""
    py_ipc = (
        'import ctypes,subprocess; lib=ctypes.CDLL("/usr/lib/libSystem.B.dylib"); '
        'tok=ctypes.c_int(0); assert lib.notify_register_check(b"com.rxnu.tahoe.p59", ctypes.byref(tok)) == 0; '
        'subprocess.check_call(["/usr/bin/notifyutil","-s","com.rxnu.tahoe.p59","267359"]); '
        'subprocess.check_call(["/usr/bin/notifyutil","-p","com.rxnu.tahoe.p59"]); '
        'out=subprocess.check_output(["/usr/bin/notifyutil","-g","com.rxnu.tahoe.p59"],text=True).strip(); '
        'lib.notify_cancel(tok.value); print(out); assert out == "com.rxnu.tahoe.p59 267359"'
    )
    return (
        f"if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B -c {_sh_quote_word(py_ipc)}; "
        "else /usr/bin/notifyutil -s com.apple.system.timezone 267359 && "
        "/usr/bin/notifyutil -p com.apple.system.timezone && "
        "NV_OUT=$(/usr/bin/notifyutil -g com.apple.system.timezone) && "
        'printf "%s\\n" "$NV_OUT" && [ "$NV_OUT" = "com.apple.system.timezone 267359" ] && '
        "/usr/bin/notifyutil -s com.apple.system.timezone 0; fi && "
        f"echo {NOTIFYUTIL_STATE_IPC_SENTINEL}"
    )


def build_defaults_cfprefs_cmd() -> str:
    """CLI #45: `/usr/bin/defaults write/read/read-type/export/delete` + `/usr/bin/plutil -lint -`."""
    return (
        "(/usr/bin/defaults delete com.rxnu.tahoe.p59 >/dev/null 2>&1 || true) && "
        "/usr/bin/defaults write com.rxnu.tahoe.p59 Phase -string LIX && "
        "/usr/bin/defaults write com.rxnu.tahoe.p59 Milestone -int 294 && "
        "/usr/bin/defaults write com.rxnu.tahoe.p59 Verified -bool YES && "
        "DF_PH=$(/usr/bin/defaults read com.rxnu.tahoe.p59 Phase) && "
        "DF_MS=$(/usr/bin/defaults read com.rxnu.tahoe.p59 Milestone) && "
        "DF_TY=$(/usr/bin/defaults read-type com.rxnu.tahoe.p59 Milestone) && "
        '[ "$DF_PH" = "LIX" ] && [ "$DF_MS" = "294" ] && '
        "/usr/bin/defaults export com.rxnu.tahoe.p59 - | /usr/bin/plutil -lint - && "
        "/usr/bin/defaults delete com.rxnu.tahoe.p59 && "
        f'printf "{DEFAULTS_CFPREFS_SENTINEL}:%s:%s (%s)\\n" "$DF_PH" "$DF_MS" "$DF_TY"'
    )


def build_bintrans_md5_sha512_cksum_cmd() -> str:
    """CLI #46: `/usr/bin/bintrans base64`, `b64encode`/`b64decode`, `/sbin/md5`, `/sbin/sha512`, `/usr/bin/cksum`."""
    exp_b64 = "cnhudS10YWhvZS0yNi43LjMtcDU5Cg=="
    exp_md5 = "d6a7d5de73e39e38af3adbded9903a10"
    exp_s5 = "32528a016fb744fece7f34f07e4604a3eaea98eab327746a1ab1192026f0c572e5ba7b41a9b5b41605a674e96b270452d00650195b717d023232f3cbbc8e2788"
    return (
        f'BTD={GUEST_P59_BT_DIR} && (/bin/rm -f "$BTD"/* 2>/dev/null || true) && /bin/mkdir -p "$BTD" && '
        "printf 'rxnu-tahoe-26.7.3-p59\\n' > \"$BTD/in.txt\" && "
        '/usr/bin/bintrans base64 -i "$BTD/in.txt" -o "$BTD/b64.txt" && '
        '/usr/bin/bintrans base64 -D -i "$BTD/b64.txt" -o "$BTD/out.txt" && '
        '/usr/bin/b64encode "$BTD/in.txt" rx26.bin | /usr/bin/b64decode -o "$BTD/u64.txt" && '
        f'[ "$(/bin/cat "$BTD/b64.txt")" = "{exp_b64}" ] && '
        '[ "$(/bin/cat "$BTD/out.txt")" = "rxnu-tahoe-26.7.3-p59" ] && '
        '[ "$(/bin/cat "$BTD/u64.txt")" = "rxnu-tahoe-26.7.3-p59" ] && '
        'M5=$(/sbin/md5 -q "$BTD/in.txt") && S5=$(/sbin/sha512 -q "$BTD/in.txt") && CK=$(/usr/bin/cksum < "$BTD/in.txt") && '
        f'[ "$M5" = "{exp_md5}" ] && [ "$S5" = "{exp_s5}" ] && [ "$CK" = "1388639377 22" ] && '
        f'(/bin/rm -f "$BTD"/* 2>/dev/null || true) && (/bin/rmdir "$BTD" 2>/dev/null || true) && printf "{BINTRANS_MD5_SHA512_CKSUM_SENTINEL} md5=%s cksum=%s\\n" "$M5" "$CK"'
    )


def build_chflags_truncate_lockf_stat_cmd() -> str:
    """CLI #47: `mktemp`, `realpath`, `truncate -s 4K`, `chflags nodump,hidden`, `stat -f '%z:%Xf'`, `lockf`."""
    return (
        f'TF=$(/usr/bin/mktemp {GUEST_P59_FL_TEMPLATE}) && [ -f "$TF" ] && '
        'RP=$(/bin/realpath "$TF") && /usr/bin/truncate -s 4K "$RP" && '
        '/usr/bin/chflags nodump,hidden "$RP" && '
        'ST1=$(/usr/bin/stat -f \'%z:%Xf\' "$RP") && [ "$ST1" = "4096:8001" ] && '
        '/usr/bin/chflags dump,nohidden "$RP" && '
        'ST2=$(/usr/bin/stat -f \'%z:%Xf\' "$RP") && [ "$ST2" = "4096:0" ] && '
        'LK_OUT=$(/usr/bin/lockf -k -t 2 "$RP.lck" /bin/echo LOCKF_HELD) && [ "$LK_OUT" = "LOCKF_HELD" ] && '
        '/bin/rm -f "$RP" "$RP.lck" && '
        f'printf "{CHFLAGS_TRUNCATE_LOCKF_STAT_SENTINEL} stat=%s->%s lock=%s\\n" "$ST1" "$ST2" "$LK_OUT"'
    )


def build_cpio_pax_derq_arch_cmd() -> str:
    """CLI #48: `/usr/bin/cpio`, `/bin/pax`, `/usr/bin/derq macho`, `/usr/bin/arch`, `/usr/bin/machine`, `taskpolicy`."""
    return (
        f'CPD={GUEST_P59_CP_DIR} && (/bin/rm -f "$CPD"/* "$CPD"/*/* 2>/dev/null || true) && /bin/mkdir -p "$CPD/src" "$CPD/co" "$CPD/po" && '
        "printf 'TAHOE_P59_ARCHIVE\\n' > \"$CPD/src/f.txt\" && "
        '(cd "$CPD/src" && printf \'f.txt\\n\' | /usr/bin/cpio -o --format=newc --quiet > "$CPD/a.cpio" && '
        '/bin/pax -w -x ustar -f "$CPD/a.pax" f.txt) && '
        '(cd "$CPD/co" && /usr/bin/cpio -id --quiet < "$CPD/a.cpio") && '
        '(cd "$CPD/po" && /bin/pax -r -f "$CPD/a.pax") && '
        '[ "$(/bin/cat "$CPD/co/f.txt")" = "TAHOE_P59_ARCHIVE" ] && '
        '[ "$(/bin/cat "$CPD/po/f.txt")" = "TAHOE_P59_ARCHIVE" ] && '
        "DQ=$(/usr/bin/derq macho -i /usr/bin/notifyutil -x) && "
        'printf "%s\\n" "$DQ" | /usr/bin/grep -q "com.apple.private.libnotify.statecapture" && '
        "AR=$(/usr/bin/arch) && MC=$(/usr/bin/machine) && IDU=$(/usr/sbin/taskpolicy -b /usr/bin/id -un) && "
        '[ -n "$AR" ] && [ -n "$MC" ] && [ "$IDU" = "root" ] && (/bin/rm -f "$CPD"/* "$CPD"/*/* 2>/dev/null || true) && (/bin/rmdir "$CPD/src" "$CPD/co" "$CPD/po" "$CPD" 2>/dev/null || true) && '
        f'printf "{CPIO_PAX_DERQ_ARCH_SENTINEL} arch=%s/%s user=%s\\n" "$AR" "$MC" "$IDU"'
    )


CLONEFILE_EVFILT_PROC_CMD = build_clonefile_evfilt_proc_cmd()
NOTIFYUTIL_STATE_IPC_CMD = build_notifyutil_state_ipc_cmd()
DEFAULTS_CFPREFS_CMD = build_defaults_cfprefs_cmd()
BINTRANS_MD5_SHA512_CKSUM_CMD = build_bintrans_md5_sha512_cksum_cmd()
CHFLAGS_TRUNCATE_LOCKF_STAT_CMD = build_chflags_truncate_lockf_stat_cmd()
CPIO_PAX_DERQ_ARCH_CMD = build_cpio_pax_derq_arch_cmd()


def build_p59_cli_specs() -> tuple[tuple[str, str], ...]:
    return (
        ("clonefile_evfilt_proc", CLONEFILE_EVFILT_PROC_CMD),
        ("notifyutil_state_ipc", NOTIFYUTIL_STATE_IPC_CMD),
        ("defaults_cfprefs", DEFAULTS_CFPREFS_CMD),
        ("bintrans_md5_sha512_cksum", BINTRANS_MD5_SHA512_CKSUM_CMD),
        ("chflags_truncate_lockf_stat", CHFLAGS_TRUNCATE_LOCKF_STAT_CMD),
        ("cpio_pax_derq_arch", CPIO_PAX_DERQ_ARCH_CMD),
    )


PROFILING_P59_6_SPECS: tuple[tuple[str, str], ...] = build_p59_cli_specs()

__all__ = [
    "BINTRANS_MD5_SHA512_CKSUM_CMD",
    "BINTRANS_MD5_SHA512_CKSUM_SENTINEL",
    "CHFLAGS_TRUNCATE_LOCKF_STAT_CMD",
    "CHFLAGS_TRUNCATE_LOCKF_STAT_SENTINEL",
    "CLONEFILE_EVFILT_PROC_CMD",
    "CLONEFILE_EVFILT_PROC_C_LINES",
    "CLONEFILE_EVFILT_PROC_SENTINEL",
    "CPIO_PAX_DERQ_ARCH_CMD",
    "CPIO_PAX_DERQ_ARCH_SENTINEL",
    "DEFAULTS_CFPREFS_CMD",
    "DEFAULTS_CFPREFS_SENTINEL",
    "GUEST_CLONE_EVPROC_BIN",
    "GUEST_CLONE_EVPROC_C",
    "GUEST_P59_BT_DIR",
    "GUEST_P59_CF_DIR",
    "GUEST_P59_CP_DIR",
    "GUEST_P59_FL_TEMPLATE",
    "NOTIFYUTIL_STATE_IPC_CMD",
    "NOTIFYUTIL_STATE_IPC_SENTINEL",
    "P59_CLANG_COMMON_FLAGS",
    "P59_DARWIN25_CLI_SENTINELS",
    "P59_VERIFIED_KEYS",
    "PROFILING_P59_6_SPECS",
    "build_bintrans_md5_sha512_cksum_cmd",
    "build_chflags_truncate_lockf_stat_cmd",
    "build_clonefile_evfilt_proc_cmd",
    "build_cpio_pax_derq_arch_cmd",
    "build_defaults_cfprefs_cmd",
    "build_notifyutil_state_ipc_cmd",
    "build_p59_cli_specs",
]
