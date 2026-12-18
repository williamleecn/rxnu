#!/usr/bin/env python3
"""Phase LXI (`v60.0.0` GA / `M304`) Darwin 25 + Built-In `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#55..#60`.

Defines the 6 audited macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders,
command constants, and verification sentinels expanding the matrix from `54/54` to `60/60`:
  - `#55 fts_rm_rf_proc_ipv6_coalition` (`P61_FTS_RM_RF_IPV6_PROC_OK` -> `fts_rm_rf_proc_ipv6_verified`)
  - `#56 gnu_make_ar_ranlib_strip_nm` (`P61_MAKE_AR_RANLIB_STRIP_OK` -> `gnu_make_ar_ranlib_strip_verified`)
  - `#57 tmux_headless_pty_session` (`P61_TMUX_PTY_MUX_OK` -> `tmux_headless_pty_verified`)
  - `#58 python315_archive_digest_stdlib` (`P61_PY315_ARCHIVE_HASH_OK` -> `python315_archive_digest_verified`)
  - `#59 radiff2_rafind2_shasum_bzip2` (`P61_R2_DIFF_FIND_SHASUM_OK` -> `radiff2_rafind2_shasum_verified`)
  - `#60 diamond_jubilee_tahoe_audit` (`P61_DIAMOND_JUBILEE_60_OK` -> `diamond_jubilee_tahoe_audit_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import json, posixpath  # noqa: E401,E402

P61_CLANG_TARGET, P61_SDK_PATH = "x86_64-apple-macos26.0", "/usr/local/sdk/MacOSX26.7.sdk"
P61_CLANG_COMMON_FLAGS = f"-target {P61_CLANG_TARGET} -isysroot {P61_SDK_PATH} -B/usr/local/bin"

GUEST_PRIV_TMP = posixpath.join("/private", "tmp")
GUEST_P61_FTS_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_fts")
GUEST_P61_FTS_C = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_fts_probe.c")
GUEST_P61_FTS_BIN = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_fts_probe")
GUEST_P61_MAKE_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_make")
GUEST_P61_TMUX_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_tmux")
GUEST_P61_PY315_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_py315")
GUEST_P61_R2D_DIR = posixpath.join(GUEST_PRIV_TMP, "rxnu_p61_r2d")
_P61_PY_RMTREE = "/usr/local/bin/python3 -B -c 'import shutil,sys; [shutil.rmtree(p,ignore_errors=True) for p in sys.argv[1:]]'"

FTS_RM_RF_IPV6_PROC_SENTINEL = "P61_FTS_RM_RF_IPV6_PROC_OK"
MAKE_AR_RANLIB_STRIP_SENTINEL = "P61_MAKE_AR_RANLIB_STRIP_OK"
TMUX_PTY_MUX_SENTINEL = "P61_TMUX_PTY_MUX_OK"
PY315_ARCHIVE_HASH_SENTINEL = "P61_PY315_ARCHIVE_HASH_OK"
R2_DIFF_FIND_SHASUM_SENTINEL = "P61_R2_DIFF_FIND_SHASUM_OK"
DIAMOND_JUBILEE_60_SENTINEL = "P61_DIAMOND_JUBILEE_60_OK"

P61_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("fts_rm_rf_proc_ipv6_verified", FTS_RM_RF_IPV6_PROC_SENTINEL),
    ("gnu_make_ar_ranlib_strip_verified", MAKE_AR_RANLIB_STRIP_SENTINEL),
    ("tmux_headless_pty_verified", TMUX_PTY_MUX_SENTINEL),
    ("python315_archive_digest_verified", PY315_ARCHIVE_HASH_SENTINEL),
    ("radiff2_rafind2_shasum_verified", R2_DIFF_FIND_SHASUM_SENTINEL),
    ("diamond_jubilee_tahoe_audit_verified", DIAMOND_JUBILEE_60_SENTINEL),
)
P61_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P61_DARWIN25_CLI_SENTINELS)

_P61_SDK_SETTINGS_JSON = json.dumps({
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


def _build_ensure_p61_sdk_cmd() -> str:
    sq = _sh_quote_word(_P61_SDK_SETTINGS_JSON)
    return (
        f"if [ -d /usr/local/sdk ] && [ ! -d {P61_SDK_PATH} ]; then "
        f'for _s in /usr/local/sdk/*.sdk; do if [ -d "$_s/usr" ]; then '
        f'/bin/mkdir -p {P61_SDK_PATH} && /bin/ln -sf "$_s/usr" {P61_SDK_PATH}/usr && '
        f"printf '%s\\n' {sq} > {P61_SDK_PATH}/SDKSettings.json; break; fi; done; "
        f"elif [ -d /usr/local/sdk/usr ] && [ ! -d {P61_SDK_PATH} ]; then "
        f"/bin/mkdir -p {P61_SDK_PATH} && /bin/ln -sf /usr/local/sdk/usr {P61_SDK_PATH}/usr && "
        f"printf '%s\\n' {sq} > {P61_SDK_PATH}/SDKSettings.json; fi"
    )


FTS_PROC_IPV6_COALITION_C_LINES: tuple[str, ...] = (
    "#include <arpa/inet.h>",
    "#include <dirent.h>",
    "#include <errno.h>",
    "#include <fcntl.h>",
    "#include <fts.h>",
    "#include <libproc.h>",
    "#include <netinet/in.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/proc_info.h>",
    "#include <sys/socket.h>",
    "#include <sys/stat.h>",
    "#include <unistd.h>",
    "#ifndef INI_IPV6",
    "#define INI_IPV6 2",
    "#endif",
    "#ifndef ENOTEMPTY",
    "#define ENOTEMPTY 66",
    "#endif",
    "struct rxnu_p61_uniqid {",
    "  uint8_t p_uuid[16];",
    "  uint64_t p_uniqueid;",
    "  uint64_t p_puniqueid;",
    "  int32_t p_idversion;",
    "  uint32_t p_reserve2;",
    "  uint64_t p_reserve3;",
    "  uint64_t p_reserve4;",
    "};",
    "struct rxnu_p61_coal { uint64_t coalition_id[3]; };",
    "static int rxnu_fts_walk(const char *root, int do_rm) {",
    "  char *paths[2] = { (char *)root, NULL };",
    "  FTS *ftsp = fts_open(paths, FTS_PHYSICAL, NULL);",
    "  if (!ftsp) return 28;",
    "  int seen_d = 0, seen_dp = 0, seen_f = 0;",
    "  FTSENT *ent;",
    "  while ((ent = fts_read(ftsp)) != NULL) {",
    "    if (ent->fts_info == FTS_D) seen_d++;",
    "    else if (ent->fts_info == FTS_F) {",
    "      seen_f++;",
    "      if (do_rm && unlink(ent->fts_accpath) != 0) { fts_close(ftsp); return 29; }",
    "    } else if (ent->fts_info == FTS_DP) {",
    "      seen_dp++;",
    "      if (do_rm && rmdir(ent->fts_accpath) != 0) { fts_close(ftsp); return 30; }",
    "    } else if (ent->fts_info == FTS_ERR || ent->fts_info == FTS_DC || ent->fts_info == FTS_NS) {",
    "      fts_close(ftsp); return 31;",
    "    }",
    "  }",
    "  fts_close(ftsp);",
    "  if (seen_d < 3 || seen_dp < 3 || (!do_rm && seen_f < 2)) return 32;",
    "  return 0;",
    "}",
    "int main(int argc, char **argv) {",
    f'  const char *root = "{GUEST_P61_FTS_DIR}";',
    '  if (argc > 1 && strcmp(argv[1], "--rmtree") == 0) return rxnu_fts_walk(root, 1);',
    f'  const char *da   = "{GUEST_P61_FTS_DIR}/a";',
    f'  const char *db   = "{GUEST_P61_FTS_DIR}/a/b";',
    f'  const char *f1   = "{GUEST_P61_FTS_DIR}/a/orig.txt";',
    f'  const char *f2   = "{GUEST_P61_FTS_DIR}/a/b/hard.txt";',
    "  if (mkdir(root, 0755) != 0 || mkdir(da, 0755) != 0 || mkdir(db, 0755) != 0) return 10;",
    "  int fd = open(f1, O_CREAT | O_TRUNC | O_RDWR, 0644);",
    "  if (fd < 0) return 11;",
    '  if (write(fd, "TAHOE_P61_HARDLINK\\n", 19) != 19) return 12;',
    "  close(fd);",
    "  if (link(f1, f2) != 0) return 13;",
    "  struct stat sta, stf1, stf2;",
    "  if (stat(da, &sta) != 0 || sta.st_nlink < 3) return 14;",
    "  if (stat(f1, &stf1) != 0 || stat(f2, &stf2) != 0) return 15;",
    "  if (stf1.st_nlink != 2 || stf2.st_nlink != 2 || stf1.st_size != 19 || stf2.st_size != 19) return 16;",
    "  DIR *dirp = opendir(da);",
    "  if (!dirp) return 17;",
    "  int seen_dot = 0, seen_dotdot = 0, seen_orig = 0;",
    "  struct dirent *dp;",
    "  while ((dp = readdir(dirp)) != NULL) {",
    '    if (strcmp(dp->d_name, ".") == 0 && dp->d_ino == sta.st_ino) seen_dot = 1;',
    '    else if (strcmp(dp->d_name, "..") == 0) seen_dotdot = 1;',
    '    else if (strcmp(dp->d_name, "orig.txt") == 0 && dp->d_ino == stf1.st_ino) seen_orig = 1;',
    "  }",
    "  closedir(dirp);",
    "  if (!seen_dot || !seen_dotdot || !seen_orig) return 18;",
    "  errno = 0;",
    "  if (rmdir(da) == 0 || errno != ENOTEMPTY) return 19;",
    "  int fw = rxnu_fts_walk(root, 0);",
    "  if (fw != 0) return fw;",
    "  int lfd = socket(AF_INET6, SOCK_STREAM, 0);",
    "  if (lfd < 0) return 20;",
    "  struct sockaddr_in6 sin6; memset(&sin6, 0, sizeof(sin6));",
    "  sin6.sin6_len = (uint8_t)sizeof(sin6); sin6.sin6_family = AF_INET6;",
    "  sin6.sin6_addr = in6addr_loopback; sin6.sin6_port = 0;",
    "  socklen_t slen = (socklen_t)sizeof(sin6);",
    "  if (bind(lfd, (struct sockaddr *)&sin6, slen) != 0 || getsockname(lfd, (struct sockaddr *)&sin6, &slen) != 0) return 21;",
    "  if (listen(lfd, 4) != 0) return 22;",
    "  int sfd = socket(AF_INET6, SOCK_STREAM, 0);",
    "  if (sfd < 0 || connect(sfd, (struct sockaddr *)&sin6, sizeof(sin6)) != 0) return 23;",
    "  int afd = accept(lfd, NULL, NULL);",
    "  if (afd < 0) return 24;",
    "  struct socket_fdinfo si; memset(&si, 0, sizeof(si));",
    "  int sret = proc_pidfdinfo(getpid(), sfd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si));",
    "  close(afd); close(sfd); close(lfd);",
    "  if (sret < (int)sizeof(si) || si.psi.soi_kind != SOCKINFO_TCP) return 25;",
    "  if ((si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag & INI_IPV6) == 0) return 26;",
    "  struct rxnu_p61_uniqid uid_info; memset(&uid_info, 0, sizeof(uid_info));",
    "  struct rxnu_p61_coal coal_info; memset(&coal_info, 0, sizeof(coal_info));",
    "  int uret = proc_pidinfo(getpid(), 17, 0, &uid_info, 56);",
    "  int cret = proc_pidinfo(getpid(), 20, 0, &coal_info, 24);",
    "  if (uret < 56 || uid_info.p_uniqueid == 0 || cret < 24) return 27;",
    '  printf("FTS_PROBE_OK nlink_a=%u f_nlink=%u vflag=0x%x uid=%llu coal=%llu\\n",',
    "    (unsigned)sta.st_nlink, (unsigned)stf1.st_nlink,",
    "    (unsigned)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag,",
    "    (unsigned long long)uid_info.p_uniqueid, (unsigned long long)coal_info.coalition_id[0]);",
    "  return 0;",
    "}",
)


def build_fts_rm_rf_proc_ipv6_coalition_cmd() -> str:
    """CLI #55: Hard-link `st_nlink`/`readdir`/`ENOTEMPTY`, `fts_open` walk, IPv6 `PROC_PIDFDSOCKETINFO`, `PROC_PIDUNIQIDENTIFIERINFO`/`PROC_PIDCOALITIONINFO`, and `/bin/rm -rf` + `fts` recursive teardown."""
    return (
        f"{_build_ensure_p61_sdk_cmd()}; "
        f"{_P61_PY_RMTREE} {GUEST_P61_FTS_DIR} && /bin/rm -f {GUEST_P61_FTS_C} {GUEST_P61_FTS_BIN} && "
        f"printf '%s\\n' {_sh_quote_lines(FTS_PROC_IPV6_COALITION_C_LINES)} > {GUEST_P61_FTS_C} && "
        f"/usr/local/bin/clang -O1 {P61_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign {GUEST_P61_FTS_C} -o {GUEST_P61_FTS_BIN} && "
        f"/usr/bin/codesign -v -v {GUEST_P61_FTS_BIN} && "
        f"{GUEST_P61_FTS_BIN} && "
        f"[ -d {GUEST_P61_FTS_DIR}/a/b ] && "
        f"/bin/rm -rf {GUEST_P61_FTS_DIR} && "
        f"[ ! -e {GUEST_P61_FTS_DIR} ] && "
        f"/bin/rm -f {GUEST_P61_FTS_C} {GUEST_P61_FTS_BIN} && "
        f"echo {FTS_RM_RF_IPV6_PROC_SENTINEL}"
    )


_P61_MUL1_C_LINES: tuple[str, ...] = (
    "static int rxnu_local_bias(void) { return 0; }",
    "int tahoe_mul_a(int x) { return x * 6 + rxnu_local_bias(); }",
)
_P61_MUL2_C_LINES: tuple[str, ...] = (
    "extern int tahoe_mul_a(int);",
    "int tahoe_mul60(int x) { return tahoe_mul_a(x) * 10; }",
)
_P61_MAKE_MAIN_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "extern int tahoe_mul60(int);",
    "int main(void) {",
    "  int r = tahoe_mul60(42);",
    '  printf("%d\\n", r);',
    "  return (r == 2520) ? 0 : 1;",
    "}",
)
_P61_MAKEFILE_ESCAPED_LINES: tuple[str, ...] = (
    "CC := /usr/local/bin/clang",
    "AR ?= /usr/local/bin/ar",
    "RANLIB ?= /usr/local/bin/ranlib",
    f"CFLAGS := -O1 {P61_CLANG_COMMON_FLAGS}",
    f"LDFLAGS := {P61_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign",
    "all: make_app",
    "mul1.o: mul1.c",
    r"\t$(CC) $(CFLAGS) -c mul1.c -o mul1.o",
    "mul2.o: mul2.c",
    r"\t$(CC) $(CFLAGS) -c mul2.c -o mul2.o",
    "libtahoe61.a: mul1.o mul2.o",
    r"\t$(AR) cr libtahoe61.a mul1.o mul2.o",
    r"\t$(RANLIB) libtahoe61.a",
    "make_app: main.c libtahoe61.a",
    r"\t$(CC) $(CFLAGS) main.c libtahoe61.a $(LDFLAGS) -o make_app",
)


def build_gnu_make_ar_ranlib_strip_nm_cmd() -> str:
    """CLI #56: GNU Make 3.81 + Apple Clang 21 + `ar` + `ranlib` `libtahoe61.a` + `nm` + `strip -x` (`42 * 60 = 2520`)."""
    return (
        f"( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; {_build_ensure_p61_sdk_cmd()}; "
        'MK=/usr/local/bin/make; [ -x "$MK" ] || MK=/usr/bin/make; '
        'AR_B=/usr/local/bin/ar; [ -x "$AR_B" ] || AR_B=/usr/bin/ar; '
        'RL_B=/usr/local/bin/ranlib; [ -x "$RL_B" ] || RL_B=/usr/bin/ranlib; '
        'NM_B=/usr/local/bin/nm; [ -x "$NM_B" ] || NM_B=/usr/bin/nm; '
        'ST_B=/usr/local/bin/strip; [ -x "$ST_B" ] || ST_B=/usr/bin/strip; '
        f'MD={GUEST_P61_MAKE_DIR} && {_P61_PY_RMTREE} "$MD" && /bin/mkdir -p "$MD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P61_MUL1_C_LINES)} > \"$MD/mul1.c\" && "
        f"printf '%s\\n' {_sh_quote_lines(_P61_MUL2_C_LINES)} > \"$MD/mul2.c\" && "
        f"printf '%s\\n' {_sh_quote_lines(_P61_MAKE_MAIN_C_LINES)} > \"$MD/main.c\" && "
        f"printf '%b\\n' {_sh_quote_lines(_P61_MAKEFILE_ESCAPED_LINES)} > \"$MD/Makefile\" && "
        '"$MK" -C "$MD" AR="$AR_B" RANLIB="$RL_B" && '
        '[ -s "$MD/libtahoe61.a" ] && [ -x "$MD/make_app" ] && '
        'OUT1=$("$MD/make_app") && [ "$OUT1" = "2520" ] && '
        'NMA=$("$NM_B" "$MD/libtahoe61.a") && '
        'printf "%s\\n" "$NMA" | /usr/bin/grep -q "_tahoe_mul60" && '
        '"$ST_B" -x "$MD/make_app" && '
        '(/usr/bin/codesign -f -s - "$MD/make_app" >/dev/null 2>&1 || true) && '
        'OUT2=$("$MD/make_app") && [ "$OUT2" = "2520" ] && '
        f'{_P61_PY_RMTREE} "$MD" && '
        f'printf "{MAKE_AR_RANLIB_STRIP_SENTINEL} out1=%s out2=%s\\n" "$OUT1" "$OUT2" )'
    )


def build_tmux_headless_pty_session_cmd() -> str:
    """CLI #57: `tmux` 3.7 headless PTY multiplexer (`new-session -d`, `capture-pane -p`, `list-sessions`, `kill-server`)."""
    rdy = f"{GUEST_P61_TMUX_DIR}/rdy"
    wait_sh = f"for _i in $(/usr/bin/seq 1 24); do [ -f {rdy} ] && break; /bin/sleep 0.25; done; /bin/sleep 0.30"
    return (
        "( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; "
        'TMX=/usr/local/bin/tmux; [ -x "$TMX" ] || TMX=/usr/local/homebrew/bin/tmux; '
        'TV=$("$TMX" -V) && '
        f'TD={GUEST_P61_TMUX_DIR} && {_P61_PY_RMTREE} "$TD" && /bin/mkdir -p -m 0700 "$TD" && '
        'TOUT=$(TERMINFO=/usr/share/terminfo TERM=xterm-256color TMUX_TMPDIR="$TD" '
        '"$TMX" -L rxnu_p61 -f /dev/null '
        f'\'new-session\' -d -s tahoe61 "/bin/sh -c \'echo TMUX_TAHOE_26_7_3_DIAMOND; : > {rdy}; /bin/sleep 12\'" \\; '
        f'run-shell {_sh_quote_word(wait_sh)} \\; '
        'capture-pane -p -t tahoe61 \\; '
        'list-sessions \\; '
        'kill-server) && '
        'printf "%s\\n" "$TOUT" | /usr/bin/grep -q "TMUX_TAHOE_26_7_3_DIAMOND" && '
        'printf "%s\\n" "$TOUT" | /usr/bin/grep -q "tahoe61:" && '
        f'{_P61_PY_RMTREE} "$TD" && '
        f'printf "{TMUX_PTY_MUX_SENTINEL} ver=%s session=tahoe61\\n" "$TV" )'
    )


_P61_PY315_STDLIB_LINES: tuple[str, ...] = (
    "import bz2, gzip, hashlib, io, json, lzma, os, plistlib, sqlite3, sys, tarfile",
    "wd = sys.argv[1]",
    'rec = {"os": "macOS 26.7.3", "build": "25G342", "phase": 61, "clis": 60}',
    "raw = json.dumps(rec, sort_keys=True).encode('utf-8')",
    "assert plistlib.loads(plistlib.dumps(rec, fmt=plistlib.FMT_BINARY)) == rec",
    "assert gzip.decompress(gzip.compress(raw, compresslevel=6)) == raw",
    "assert bz2.decompress(bz2.compress(raw, compresslevel=6)) == raw",
    "assert lzma.decompress(lzma.compress(raw)) == raw",
    'tgz = os.path.join(wd, "bundle.tar.gz")',
    'with tarfile.open(tgz, "w:gz") as tf:',
    '    ti = tarfile.TarInfo("meta.json"); ti.size = len(raw); tf.addfile(ti, io.BytesIO(raw))',
    'with tarfile.open(tgz, "r:gz") as tf:',
    '    ext = tf.extractfile("meta.json").read()',
    "assert ext == raw",
    "h256 = hashlib.sha256(raw).hexdigest()",
    "hb2 = hashlib.blake2b(raw, digest_size=32).hexdigest()",
    "h512 = hashlib.sha512(raw).hexdigest()",
    "assert len(h256) == 64 and len(hb2) == 64 and len(h512) == 128",
    'con = sqlite3.connect(os.path.join(wd, "p61.db"))',
    'con.execute("CREATE TABLE t (k TEXT, v INT)"); con.execute("INSERT INTO t VALUES (?, ?)", (h256[:16], 60)); con.commit()',
    'assert con.execute("SELECT v FROM t").fetchone()[0] == 60; con.close()',
    f'print(f"{PY315_ARCHIVE_HASH_SENTINEL} py={{sys.version.split()[0]}} sha256={{h256[:16]}} blake2b={{hb2[:16]}}")',
)


def build_python315_archive_digest_stdlib_cmd() -> str:
    """CLI #58: Python 3.15.3 `tarfile` + `gzip` + `bz2` + `lzma` + `hashlib` (`sha256`, `blake2b`, `sha512`) + `plistlib` + `sqlite3`."""
    return (
        f'PD={GUEST_P61_PY315_DIR} && {_P61_PY_RMTREE} "$PD" && /bin/mkdir -p "$PD" && '
        f"printf '%s\\n' {_sh_quote_lines(_P61_PY315_STDLIB_LINES)} > \"$PD/p61_stdlib.py\" && "
        '/usr/local/bin/python3 -B "$PD/p61_stdlib.py" "$PD" && '
        f'{_P61_PY_RMTREE} "$PD"'
    )


def build_radiff2_rafind2_shasum_bzip2_cmd() -> str:
    """CLI #59: `rafind2`, `radiff2`, `bzip2`, and `shasum -a 256` on binary/Mach-O payloads."""
    py_gen = _sh_quote_word(
        "import sys; d=sys.argv[1]; hdr=open('/usr/bin/true','rb').read(16); "
        "a=hdr+b'RXNU_DIAMOND_61!'+b'A'*32; b=hdr+b'RXNU_DIAMOND_61!'+b'B'+b'A'*31; "
        "open(f'{d}/a.bin','wb').write(a); open(f'{d}/b.bin','wb').write(b)"
    )
    return (
        "( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; "
        f'RD={GUEST_P61_R2D_DIR} && {_P61_PY_RMTREE} "$RD" && /bin/mkdir -p "$RD" && '
        "RF=/usr/local/homebrew/bin/rafind2; [ -x \"$RF\" ] || RF=/usr/local/bin/rafind2; "
        "RD2=/usr/local/homebrew/bin/radiff2; [ -x \"$RD2\" ] || RD2=/usr/local/bin/radiff2; "
        "BZ=/usr/local/bin/bzip2; [ -x \"$BZ\" ] || BZ=/usr/bin/bzip2; "
        "SHS=/usr/local/bin/shasum; [ -x \"$SHS\" ] || SHS=/usr/bin/shasum; "
        f'/usr/local/bin/python3 -B -c {py_gen} "$RD" && '
        'F_OUT=$("$RF" -s "RXNU_DIAMOND_61" "$RD/a.bin") && printf "%s\\n" "$F_OUT" | /usr/bin/grep -qi "0x10" && '
        'D_OUT=$("$RD2" "$RD/a.bin" "$RD/b.bin" || true) && printf "%s\\n" "$D_OUT" | /usr/bin/grep -qi "0x00000020" && '
        '"$BZ" -c "$RD/a.bin" > "$RD/a.bin.bz2" && "$BZ" -dc "$RD/a.bin.bz2" > "$RD/a.out" && '
        "S1=$(\"$SHS\" -a 256 \"$RD/a.bin\" | /usr/bin/awk '{print $1}') && "
        "S2=$(\"$SHS\" -a 256 \"$RD/a.out\" | /usr/bin/awk '{print $1}') && "
        '[ -n "$S1" ] && [ "$S1" = "$S2" ] && '
        f'{_P61_PY_RMTREE} "$RD" && '
        f'printf "{R2_DIFF_FIND_SHASUM_SENTINEL} sha256=%s\\n" "$S1" )'
    )


def build_diamond_jubilee_tahoe_audit_cmd() -> str:
    """CLI #60: Diamond Jubilee `v60.0.0` Darwin 25 audit (`sw_vers`, `uname -mrsv`, `sysctl`, `ioreg`, `scutil`)."""
    return (
        'PV=$(/usr/bin/sw_vers -productVersion) && [ "$PV" = "26.7.3" ] && '
        'BV=$(/usr/bin/sw_vers -buildVersion) && [ "$BV" = "25G342" ] && '
        'UN=$(/usr/bin/uname -mrsv) && printf "%s\\n" "$UN" | /usr/bin/grep -q "x86_64" && '
        'OSR=$(/usr/sbin/sysctl -n kern.osrelease) && [ "$OSR" = "25.6.0" ] && '
        'OSV=$(/usr/sbin/sysctl -n kern.osversion) && [ -n "$OSV" ] && '
        'HWM=$(/usr/sbin/sysctl -n hw.machine) && [ "$HWM" = "x86_64" ] && '
        'IOR=$(/usr/sbin/ioreg -l -w0 -d2) && printf "%s\\n" "$IOR" | /usr/bin/grep -q "IOPlatformExpertDevice" && '
        'LHN=$(/usr/sbin/scutil --get LocalHostName 2>/dev/null || true) && '
        f'printf "{DIAMOND_JUBILEE_60_SENTINEL} os=%s/%s darwin=%s hw=%s host=%s\\n" '
        '"$PV" "$BV" "$OSR" "$HWM" "${LHN:-rxnu-tahoe}"'
    )


FTS_RM_RF_PROC_IPV6_COALITION_CMD = build_fts_rm_rf_proc_ipv6_coalition_cmd()
GNU_MAKE_AR_RANLIB_STRIP_NM_CMD = build_gnu_make_ar_ranlib_strip_nm_cmd()
TMUX_HEADLESS_PTY_SESSION_CMD = build_tmux_headless_pty_session_cmd()
PYTHON315_ARCHIVE_DIGEST_STDLIB_CMD = build_python315_archive_digest_stdlib_cmd()
RADIFF2_RAFIND2_SHASUM_BZIP2_CMD = build_radiff2_rafind2_shasum_bzip2_cmd()
DIAMOND_JUBILEE_TAHOE_AUDIT_CMD = build_diamond_jubilee_tahoe_audit_cmd()

PHASE61_CLI_SPECS: tuple[tuple[str, str, str, str], ...] = (
    ("fts_rm_rf_proc_ipv6_coalition", FTS_RM_RF_PROC_IPV6_COALITION_CMD, FTS_RM_RF_IPV6_PROC_SENTINEL, "fts_rm_rf_proc_ipv6_verified"),
    ("gnu_make_ar_ranlib_strip_nm", GNU_MAKE_AR_RANLIB_STRIP_NM_CMD, MAKE_AR_RANLIB_STRIP_SENTINEL, "gnu_make_ar_ranlib_strip_verified"),
    ("tmux_headless_pty_session", TMUX_HEADLESS_PTY_SESSION_CMD, TMUX_PTY_MUX_SENTINEL, "tmux_headless_pty_verified"),
    ("python315_archive_digest_stdlib", PYTHON315_ARCHIVE_DIGEST_STDLIB_CMD, PY315_ARCHIVE_HASH_SENTINEL, "python315_archive_digest_verified"),
    ("radiff2_rafind2_shasum_bzip2", RADIFF2_RAFIND2_SHASUM_BZIP2_CMD, R2_DIFF_FIND_SHASUM_SENTINEL, "radiff2_rafind2_shasum_verified"),
    ("diamond_jubilee_tahoe_audit", DIAMOND_JUBILEE_TAHOE_AUDIT_CMD, DIAMOND_JUBILEE_60_SENTINEL, "diamond_jubilee_tahoe_audit_verified"),
)


def build_p61_cli_specs() -> tuple[tuple[str, str], ...]:
    return tuple((slug, cmd) for slug, cmd, _, _ in PHASE61_CLI_SPECS)


PROFILING_P61_6_SPECS: tuple[tuple[str, str], ...] = build_p61_cli_specs()

__all__ = [
    "DIAMOND_JUBILEE_60_SENTINEL",
    "DIAMOND_JUBILEE_TAHOE_AUDIT_CMD",
    "FTS_PROC_IPV6_COALITION_C_LINES",
    "FTS_RM_RF_IPV6_PROC_SENTINEL",
    "FTS_RM_RF_PROC_IPV6_COALITION_CMD",
    "GNU_MAKE_AR_RANLIB_STRIP_NM_CMD",
    "GUEST_P61_FTS_BIN",
    "GUEST_P61_FTS_C",
    "GUEST_P61_FTS_DIR",
    "GUEST_P61_MAKE_DIR",
    "GUEST_P61_PY315_DIR",
    "GUEST_P61_R2D_DIR",
    "GUEST_P61_TMUX_DIR",
    "GUEST_PRIV_TMP",
    "MAKE_AR_RANLIB_STRIP_SENTINEL",
    "P61_CLANG_COMMON_FLAGS",
    "P61_DARWIN25_CLI_SENTINELS",
    "P61_VERIFIED_KEYS",
    "PHASE61_CLI_SPECS",
    "PROFILING_P61_6_SPECS",
    "PY315_ARCHIVE_HASH_SENTINEL",
    "PYTHON315_ARCHIVE_DIGEST_STDLIB_CMD",
    "R2_DIFF_FIND_SHASUM_SENTINEL",
    "RADIFF2_RAFIND2_SHASUM_BZIP2_CMD",
    "TMUX_HEADLESS_PTY_SESSION_CMD",
    "TMUX_PTY_MUX_SENTINEL",
    "build_diamond_jubilee_tahoe_audit_cmd",
    "build_fts_rm_rf_proc_ipv6_coalition_cmd",
    "build_gnu_make_ar_ranlib_strip_nm_cmd",
    "build_p61_cli_specs",
    "build_python315_archive_digest_stdlib_cmd",
    "build_radiff2_rafind2_shasum_bzip2_cmd",
    "build_tmux_headless_pty_session_cmd",
]
