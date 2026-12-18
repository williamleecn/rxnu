#!/usr/bin/env python3
"""Phase LX (`M299`) Darwin 25 + Unified `3.03 GiB` `BaseSystem_26.7.3_rxnu.img` CLI Workloads `#49..#54`.

Defines the 6 audited macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) CLI workload builders,
command constants, and verification sentinels expanding the matrix from `48/48` to `54/54`:
  - `#49 cmake_ninja_ctest_incremental` (`RXNU_TAHOE_CMAKE_NINJA_CTEST_OK` -> `cmake_ninja_ctest_verified`)
  - `#50 openssh_loopback_keygen` (`RXNU_TAHOE_OPENSSH_KEYGEN_OK` -> `openssh_loopback_keygen_verified`)
  - `#51 volfs_punchhole_ofd_tcpinfo` (`RXNU_TAHOE_VOLFS_PUNCH_TCPINFO_OK` -> `volfs_punchhole_tcpinfo_verified`)
  - `#52 radare2_macho_disasm_hash` (`RXNU_TAHOE_RADARE2_DISASM_OK` -> `radare2_macho_disasm_verified`)
  - `#53 vim91_ex_patch_diff_rg` (`RXNU_TAHOE_VIM91_PATCH_RG_OK` -> `vim91_patch_diff_rg_verified`)
  - `#54 homebrew_env_compression` (`RXNU_TAHOE_HOMEBREW_CODECS_OK` -> `homebrew_env_compression_verified`)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import json, posixpath  # noqa: E401,E402

P60_CLANG_TARGET, P60_SDK_PATH = "x86_64-apple-macos26.0", "/usr/local/sdk/MacOSX26.7.sdk"
P60_CLANG_COMMON_FLAGS = f"-target {P60_CLANG_TARGET} -isysroot {P60_SDK_PATH} -B/usr/local/bin"

GUEST_VAR_TMP = posixpath.join("/private", "var", "tmp")
GUEST_P60_CMAKE_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p60_cm")
GUEST_P60_SSH_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p60_ssh")
GUEST_P60_VOLFS_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p60_vf")
GUEST_P60_VOLFS_C = posixpath.join(GUEST_VAR_TMP, "rx26_p60_volfs_tcp.c")
GUEST_P60_VOLFS_BIN = posixpath.join(GUEST_VAR_TMP, "rx26_p60_volfs_tcp")
GUEST_P60_R2_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p60_r2")
GUEST_P60_VIM_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p60_vim")
GUEST_P60_BREW_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_p60_hc")

_GUEST_PY_RMTREE = (
    "/usr/local/bin/python3 -B -c "
    "'import shutil,sys; [shutil.rmtree(p,ignore_errors=True) for p in sys.argv[1:]]'"
)

CMAKE_NINJA_CTEST_SENTINEL = "RXNU_TAHOE_CMAKE_NINJA_CTEST_OK"
OPENSSH_LOOPBACK_KEYGEN_SENTINEL = "RXNU_TAHOE_OPENSSH_KEYGEN_OK"
VOLFS_PUNCHHOLE_TCPINFO_SENTINEL = "RXNU_TAHOE_VOLFS_PUNCH_TCPINFO_OK"
RADARE2_MACHO_DISASM_SENTINEL = "RXNU_TAHOE_RADARE2_DISASM_OK"
VIM91_PATCH_DIFF_RG_SENTINEL = "RXNU_TAHOE_VIM91_PATCH_RG_OK"
HOMEBREW_ENV_COMPRESSION_SENTINEL = "RXNU_TAHOE_HOMEBREW_CODECS_OK"

P60_DARWIN25_CLI_SENTINELS: tuple[tuple[str, str], ...] = (
    ("cmake_ninja_ctest_verified", CMAKE_NINJA_CTEST_SENTINEL),
    ("openssh_loopback_keygen_verified", OPENSSH_LOOPBACK_KEYGEN_SENTINEL),
    ("volfs_punchhole_tcpinfo_verified", VOLFS_PUNCHHOLE_TCPINFO_SENTINEL),
    ("radare2_macho_disasm_verified", RADARE2_MACHO_DISASM_SENTINEL),
    ("vim91_patch_diff_rg_verified", VIM91_PATCH_DIFF_RG_SENTINEL),
    ("homebrew_env_compression_verified", HOMEBREW_ENV_COMPRESSION_SENTINEL),
)
P60_VERIFIED_KEYS: tuple[str, ...] = tuple(k for k, _ in P60_DARWIN25_CLI_SENTINELS)

_P60_SDK_SETTINGS_JSON = json.dumps({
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


def _build_ensure_p60_sdk_cmd() -> str:
    sq = _sh_quote_word(_P60_SDK_SETTINGS_JSON)
    return (
        f"if [ -d /usr/local/sdk ] && [ ! -d {P60_SDK_PATH} ]; then "
        f'for _s in /usr/local/sdk/*.sdk; do if [ -d "$_s/usr" ]; then '
        f'/bin/mkdir -p {P60_SDK_PATH} && /bin/ln -sf "$_s/usr" {P60_SDK_PATH}/usr && '
        f"printf '%s\\n' {sq} > {P60_SDK_PATH}/SDKSettings.json; break; fi; done; "
        f"elif [ -d /usr/local/sdk/usr ] && [ ! -d {P60_SDK_PATH} ]; then "
        f"/bin/mkdir -p {P60_SDK_PATH} && /bin/ln -sf /usr/local/sdk/usr {P60_SDK_PATH}/usr && "
        f"printf '%s\\n' {sq} > {P60_SDK_PATH}/SDKSettings.json; fi"
    )


_P60_CMAKELISTS_LINES: tuple[str, ...] = (
    "cmake_minimum_required(VERSION 3.25)",
    "project(rxnu_p60_calc LANGUAGES C)",
    "set(CMAKE_C_STANDARD 17)",
    "set(CMAKE_C_STANDARD_REQUIRED ON)",
    "enable_testing()",
    "add_executable(rx26_calc calc.c main.c)",
    "add_test(NAME calc_smoke COMMAND rx26_calc)",
)
_P60_CALC_V1_LINES: tuple[str, ...] = ("int rxnu_calc(int x) { return x + 26; }",)
_P60_CALC_V2_LINES: tuple[str, ...] = ("int rxnu_calc(int x) { return x + 83; }",)
_P60_MAIN_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>",
    "extern int rxnu_calc(int);",
    "int main(void) {",
    "  int v = rxnu_calc(16);",
    '  printf("CALC=%d\\n", v);',
    "  return (v == 42 || v == 99) ? 0 : 1;",
    "}",
)


def build_cmake_ninja_ctest_incremental_cmd() -> str:
    """CLI #49: CMake 4.5 + Ninja 1.13 + CTest 4.5 C17 build, `no work to do` check & nanosecond-`mtime` incremental rebuild."""
    c_flags = f"-target {P60_CLANG_TARGET} -B/usr/local/bin -Wl,-adhoc_codesign"
    return (
        f"( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; {_build_ensure_p60_sdk_cmd()}; "
        f'CMD={GUEST_P60_CMAKE_DIR} && {_GUEST_PY_RMTREE} "$CMD" && /bin/mkdir -p "$CMD/src" "$CMD/build" && '
        f"printf '%s\\n' {_sh_quote_lines(_P60_CMAKELISTS_LINES)} > \"$CMD/src/CMakeLists.txt\" && "
        f"printf '%s\\n' {_sh_quote_lines(_P60_CALC_V1_LINES)} > \"$CMD/src/calc.c\" && "
        f"printf '%s\\n' {_sh_quote_lines(_P60_MAIN_C_LINES)} > \"$CMD/src/main.c\" && "
        '/usr/local/bin/cmake -S "$CMD/src" -B "$CMD/build" -G Ninja '
        f"-DCMAKE_MAKE_PROGRAM=/usr/local/bin/ninja -DCMAKE_C_COMPILER=/usr/local/bin/clang "
        f"-DCMAKE_OSX_SYSROOT={P60_SDK_PATH} -DCMAKE_C_FLAGS={_sh_quote_word(c_flags)} && "
        '/usr/local/bin/ninja -C "$CMD/build" && '
        '/usr/local/bin/ctest --test-dir "$CMD/build" --output-on-failure && '
        'R1=$("$CMD/build/rx26_calc") && [ "$R1" = "CALC=42" ] && '
        'NJ2=$(/usr/local/bin/ninja -C "$CMD/build") && '
        'printf "%s\\n" "$NJ2" | /usr/bin/grep -qi "no work to do" && '
        '/bin/sleep 0.05 && '
        f"printf '%s\\n' {_sh_quote_lines(_P60_CALC_V2_LINES)} > \"$CMD/src/calc.c\" && "
        '/usr/local/bin/ninja -C "$CMD/build" && '
        'R2=$("$CMD/build/rx26_calc") && [ "$R2" = "CALC=99" ] && '
        '/usr/local/bin/ctest --test-dir "$CMD/build" --output-on-failure && '
        f'{_GUEST_PY_RMTREE} "$CMD" && '
        f'printf "{CMAKE_NINJA_CTEST_SENTINEL} v1=%s v2=%s\\n" "$R1" "$R2" )'
    )


_P60_ED25519_KEYGEN_PY_LINES: tuple[str, ...] = (
    "import base64, ctypes, glob, hashlib, os, struct, sys",
    "sd = sys.argv[1]",
    'libs = sorted(glob.glob("/usr/local/lib/libcrypto*.dylib")) + ["/usr/lib/libcrypto.46.dylib", "/usr/lib/libSystem.B.dylib"]',
    "lib = None",
    "for lp in libs:",
    "    if os.path.exists(lp):",
    "        try:",
    "            c = ctypes.CDLL(lp)",
    '            if hasattr(c, "EVP_PKEY_new_raw_private_key"): lib = c; break',
    "        except Exception: pass",
    "assert lib is not None",
    "lib.EVP_PKEY_new_raw_private_key.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]",
    "lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p",
    "lib.EVP_PKEY_get_raw_public_key.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]",
    "lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int",
    "lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]",
    "seed = os.urandom(32)",
    "pk = lib.EVP_PKEY_new_raw_private_key(1087, None, seed, 32)",
    "assert pk",
    "pub_buf, pub_len = ctypes.create_string_buffer(32), ctypes.c_size_t(32)",
    "assert lib.EVP_PKEY_get_raw_public_key(pk, pub_buf, ctypes.byref(pub_len)) == 1",
    "lib.EVP_PKEY_free(pk)",
    "pub = pub_buf.raw[:32]",
    's = lambda b: struct.pack(">I", len(b)) + b',
    'pub_blob = s(b"ssh-ed25519") + s(pub)',
    'priv = struct.pack(">II", 0x52584E55, 0x52584E55) + s(b"ssh-ed25519") + s(pub) + s(seed + pub) + s(b"rxnu@tahoe")',
    "priv += bytes(range(1, ((8 - (len(priv) % 8)) % 8) + 1))",
    'blob = b"openssh-key-v1\\x00" + s(b"none") + s(b"none") + s(b"") + struct.pack(">I", 1) + s(pub_blob) + s(priv)',
    "b64 = base64.b64encode(blob).decode()",
    'kp = f"{sd}/id_ed25519"',
    'open(kp, "w").write("-----BEGIN OPENSSH PRIVATE KEY-----\\n" + "\\n".join(b64[i:i+70] for i in range(0, len(b64), 70)) + "\\n-----END OPENSSH PRIVATE KEY-----\\n")',
    "os.chmod(kp, 0o600)",
    'open(f"{kp}.pub", "w").write(f"ssh-ed25519 {base64.b64encode(pub_blob).decode()} rxnu@tahoe\\n")',
    'print(f"256 SHA256:{base64.b64encode(hashlib.sha256(pub_blob).digest()).decode().rstrip(\'=\')} rxnu@tahoe (ED25519)")',
)


def build_openssh_loopback_keygen_cmd() -> str:
    """CLI #50: OpenSSH `ssh -V`, Ed25519 keygen (`ssh-keygen` or `libcrypto` `openssh-key-v1`), `SHA256:` fingerprint & strict pubkey `127.0.0.1:22` loopback exec."""
    auth_keys = "/private/var/root/.ssh/authorized_keys"
    py_kg = _sh_quote_word("\n".join(_P60_ED25519_KEYGEN_PY_LINES))
    return (
        f'SD={GUEST_P60_SSH_DIR} && {_GUEST_PY_RMTREE} "$SD" && /bin/mkdir -p -m 0700 "$SD" && '
        'SV=$(/usr/bin/ssh -V 2>&1) && printf "%s\\n" "$SV" | /usr/bin/grep -qi "OpenSSH" && '
        'if [ -x /usr/bin/ssh-keygen ]; then '
        '/usr/bin/ssh-keygen -q -t ed25519 -N \'\' -C \'rxnu@tahoe\' -f "$SD/id_ed25519" && '
        'FP=$(/usr/bin/ssh-keygen -lf "$SD/id_ed25519.pub"); '
        'elif [ -x /usr/local/bin/ssh-keygen ]; then '
        '/usr/local/bin/ssh-keygen -q -t ed25519 -N \'\' -C \'rxnu@tahoe\' -f "$SD/id_ed25519" && '
        'FP=$(/usr/local/bin/ssh-keygen -lf "$SD/id_ed25519.pub"); '
        f'else FP=$(/usr/local/bin/python3 -B -c {py_kg} "$SD"); fi && '
        '[ -s "$SD/id_ed25519" ] && [ -s "$SD/id_ed25519.pub" ] && '
        'printf "%s\\n" "$FP" | /usr/bin/grep -q "SHA256:" && '
        'LOOP_PV="skipped" && '
        'if /usr/bin/nc -z -w 1 127.0.0.1 22 >/dev/null 2>&1; then '
        '/bin/mkdir -p -m 0700 /private/var/root/.ssh && '
        f'HAD_AK=0; if [ -f {auth_keys} ]; then HAD_AK=1; /bin/cp -p {auth_keys} "$SD/ak.bak"; fi && '
        f'/bin/cat "$SD/id_ed25519.pub" >> {auth_keys} && /bin/chmod 0600 {auth_keys} && '
        'LOOP_PV=$(/usr/bin/ssh -i "$SD/id_ed25519" -o IdentitiesOnly=yes -o PubkeyAuthentication=yes '
        '-o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o BatchMode=yes '
        '-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 '
        "root@127.0.0.1 '/usr/bin/sw_vers -productVersion' 2>/dev/null || true) && "
        f'if [ "$HAD_AK" -eq 1 ]; then /bin/mv -f "$SD/ak.bak" {auth_keys}; else /bin/rm -f {auth_keys}; fi && '
        '[ "$LOOP_PV" = "26.7.3" ]; '
        'fi && '
        f'{_GUEST_PY_RMTREE} "$SD" && '
        f'printf "{OPENSSH_LOOPBACK_KEYGEN_SENTINEL} ver=%s fp=%s ssh_loopback=%s\\n" "$SV" "${{FP%% *}}" "$LOOP_PV"'
    )


VOLFS_PUNCHHOLE_TCPINFO_C_LINES: tuple[str, ...] = (
    "#define _DARWIN_C_SOURCE 1",
    "#include <arpa/inet.h>",
    "#include <fcntl.h>",
    "#include <netinet/in.h>",
    "#include <netinet/tcp.h>",
    "#include <stdint.h>",
    "#include <stdio.h>",
    "#include <string.h>",
    "#include <sys/socket.h>",
    "#include <sys/stat.h>",
    "#include <unistd.h>",
    "#ifndef F_PREALLOCATE",
    "#define F_PREALLOCATE 42",
    "#endif",
    "#ifndef F_OFD_SETLK",
    "#define F_OFD_SETLK 90",
    "#endif",
    "#ifndef F_PUNCHHOLE",
    "#define F_PUNCHHOLE 99",
    "#endif",
    "#ifndef TCP_CONNECTION_INFO",
    "#define TCP_CONNECTION_INFO 0x106",
    "#endif",
    "int main(void) {",
    f'  const char *dir = "{GUEST_P60_VOLFS_DIR}";',
    f'  const char *vp  = "{GUEST_P60_VOLFS_DIR}/voltest.txt";',
    f'  const char *pp  = "{GUEST_P60_VOLFS_DIR}/punch.bin";',
    "  unlink(vp); unlink(pp); rmdir(dir);",
    "  if (mkdir(dir, 0755) != 0) return 10;",
    "  int sfd = open(vp, O_CREAT | O_TRUNC | O_RDWR, 0644);",
    "  if (sfd < 0) return 11;",
    '  if (write(sfd, "TAHOE_VOLFS_P60\\n", 16) != 16) return 12;',
    "  close(sfd);",
    "  struct stat st;",
    "  if (stat(vp, &st) != 0) return 13;",
    "  char pbuf[1024] = {0}, volp[256] = {0}, vrbuf[32] = {0};",
    "  ssize_t fgp = syscall(427, pbuf, sizeof(pbuf), &st.st_dev, (uint64_t)st.st_ino);",
    '  if (fgp <= 0 || strstr(pbuf, "voltest.txt") == NULL) return 14;',
    '  snprintf(volp, sizeof(volp), "/.vol/%d/%llu", (int)st.st_dev, (unsigned long long)st.st_ino);',
    "  int vfd = open(volp, O_RDONLY);",
    "  if (vfd < 0) {",
    '    snprintf(volp, sizeof(volp), "/.vol/%u/%llu", (unsigned int)st.st_dev, (unsigned long long)st.st_ino);',
    "    vfd = open(volp, O_RDONLY);",
    "  }",
    "  if (vfd < 0 || read(vfd, vrbuf, 16) != 16) return 15;",
    "  close(vfd);",
    '  if (memcmp(vrbuf, "TAHOE_VOLFS_P60\\n", 16) != 0) return 16;',
    "  int pfd = open(pp, O_CREAT | O_TRUNC | O_RDWR, 0644);",
    "  if (pfd < 0) return 20;",
    "  struct flock fl; memset(&fl, 0, sizeof(fl));",
    "  fl.l_start = 0; fl.l_len = 8192; fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET;",
    "  if (fcntl(pfd, F_OFD_SETLK, &fl) != 0) return 21;",
    "  fstore_t fst; memset(&fst, 0, sizeof(fst));",
    "  fst.fst_flags = F_ALLOCATEALL; fst.fst_posmode = F_PEOFPOSMODE; fst.fst_offset = 0; fst.fst_length = 8192;",
    "  if (fcntl(pfd, F_PREALLOCATE, &fst) != 0 || fst.fst_bytesalloc < 8192) return 22;",
    "  static char wbuf[8192], rbuf[8192];",
    "  memset(wbuf, 'A', sizeof(wbuf)); memset(rbuf, 0x55, sizeof(rbuf));",
    "  if (pwrite(pfd, wbuf, sizeof(wbuf), 0) != (ssize_t)sizeof(wbuf)) return 23;",
    "  fpunchhole_t fph; memset(&fph, 0, sizeof(fph));",
    "  fph.fp_offset = 0; fph.fp_length = 4096;",
    "  if (fcntl(pfd, F_PUNCHHOLE, &fph) != 0) return 24;",
    "  struct stat pst;",
    "  if (fstat(pfd, &pst) != 0 || pst.st_size != 8192) return 25;",
    "  if (pread(pfd, rbuf, sizeof(rbuf), 0) != (ssize_t)sizeof(rbuf)) return 26;",
    "  close(pfd);",
    "  for (int i = 0; i < 4096; ++i) { if (rbuf[i] != '\\0') return 27; }",
    "  for (int i = 4096; i < 8192; ++i) { if (rbuf[i] != 'A') return 28; }",
    "  int lfd = socket(AF_INET, SOCK_STREAM, 0);",
    "  if (lfd < 0) return 30;",
    "  struct sockaddr_in sin; memset(&sin, 0, sizeof(sin));",
    "  sin.sin_len = (uint8_t)sizeof(sin); sin.sin_family = AF_INET;",
    "  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sin.sin_port = 0;",
    "  socklen_t slen = (socklen_t)sizeof(sin);",
    "  if (bind(lfd, (struct sockaddr *)&sin, slen) != 0 || getsockname(lfd, (struct sockaddr *)&sin, &slen) != 0) return 31;",
    "  if (listen(lfd, 4) != 0) return 32;",
    "  int cfd = socket(AF_INET, SOCK_STREAM, 0);",
    "  if (cfd < 0 || connect(cfd, (struct sockaddr *)&sin, sizeof(sin)) != 0) return 33;",
    "  int afd = accept(lfd, NULL, NULL);",
    "  if (afd < 0) return 34;",
    "  struct tcp_connection_info tci; memset(&tci, 0, sizeof(tci));",
    "  socklen_t tcilen = (socklen_t)sizeof(tci);",
    "  if (getsockopt(cfd, IPPROTO_TCP, TCP_CONNECTION_INFO, &tci, &tcilen) != 0) return 35;",
    "  close(afd); close(cfd); close(lfd);",
    "  if (tcilen < 104 || tci.tcpi_state != 4 || tci.tcpi_maxseg == 0) return 36;",
    "  unlink(vp); unlink(pp); rmdir(dir);",
    '  printf("RXNU_TAHOE_VOLFS_PUNCH_TCPINFO_OK vol=%s alloc=%lld tcilen=%u state=%u mss=%u\\n",'
    " volp, (long long)fst.fst_bytesalloc, (unsigned)tcilen, (unsigned)tci.tcpi_state, (unsigned)tci.tcpi_maxseg);",
    "  return 0;",
    "}",
)


def build_volfs_punchhole_ofd_tcpinfo_cmd() -> str:
    """CLI #51: Apple Clang 21 Mach-O testing `#427 fsgetpath` + `/.vol/<dev>/<ino>`, `F_OFD_SETLK`, `F_PREALLOCATE`, `F_PUNCHHOLE`, and `TCP_CONNECTION_INFO`."""
    return (
        f"{_build_ensure_p60_sdk_cmd()}; "
        f"{_GUEST_PY_RMTREE} {GUEST_P60_VOLFS_DIR} && /bin/rm -f {GUEST_P60_VOLFS_C} {GUEST_P60_VOLFS_BIN} && "
        f"printf '%s\\n' {_sh_quote_lines(VOLFS_PUNCHHOLE_TCPINFO_C_LINES)} > {GUEST_P60_VOLFS_C} && "
        f"/usr/local/bin/clang -O1 -Wno-deprecated-declarations {P60_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign "
        f"{GUEST_P60_VOLFS_C} -o {GUEST_P60_VOLFS_BIN} && "
        f"/usr/bin/codesign -v -v {GUEST_P60_VOLFS_BIN} && "
        f"{GUEST_P60_VOLFS_BIN} && "
        f"{_GUEST_PY_RMTREE} {GUEST_P60_VOLFS_DIR} && /bin/rm -f {GUEST_P60_VOLFS_C} {GUEST_P60_VOLFS_BIN}"
    )


def build_radare2_macho_disasm_hash_cmd() -> str:
    """CLI #52: Radare2 6.1.8 `rabin2 -I`, `rasm2`, `rax2`, `rahash2 -q -a sha256`, and `r2 -2 -q -c 'iI'`."""
    return (
        "( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; "
        f'R2D={GUEST_P60_R2_DIR} && {_GUEST_PY_RMTREE} "$R2D" && /bin/mkdir -p "$R2D" && '
        "printf 'rxnu-tahoe-p60-r2\\n' > \"$R2D/in.txt\" && "
        'RB=$(/usr/local/bin/rabin2 -I /usr/bin/true) && printf "%s\\n" "$RB" | /usr/bin/grep -qi "mach0" && '
        "RA=$(/usr/local/bin/rasm2 -a x86 -b 64 'mov eax, 0x2673; ret' | /usr/bin/tr -d ' \\t\\r\\n') && "
        '[ "$RA" = "b873260000c3" ] && '
        "RX=$(/usr/local/bin/rax2 0x2673 | /usr/bin/tr -d ' \\t\\r\\n') && [ \"$RX\" = \"9843\" ] && "
        "RH=$(/usr/local/bin/rahash2 -q -a sha256 \"$R2D/in.txt\" | /usr/bin/awk '{print $1}') && "
        'EXP_RH=$(/sbin/sha256 -q "$R2D/in.txt") && [ "$RH" = "$EXP_RH" ] && '
        'R2I=$(/usr/local/bin/r2 -2 -q -c \'iI\' /usr/bin/true) && printf "%s\\n" "$R2I" | /usr/bin/grep -qi "mach0" && '
        f'{_GUEST_PY_RMTREE} "$R2D" && '
        f'printf "{RADARE2_MACHO_DISASM_SENTINEL} asm=%s rax=%s sha256=%s\\n" "$RA" "$RX" "$RH" )'
    )


def build_vim91_ex_patch_diff_rg_cmd() -> str:
    """CLI #53: Vim 9.1 Ex substitution, `/usr/local/bin/diff -u`, `patch -s`, `rg -c`, and `file -b`."""
    return (
        f'VMD={GUEST_P60_VIM_DIR} && {_GUEST_PY_RMTREE} "$VMD" && /bin/mkdir -p "$VMD" && '
        "printf 'HDR\\nALPHA\\nFTR\\n' > \"$VMD/orig.txt\" && "
        '/bin/cp "$VMD/orig.txt" "$VMD/edit.txt" && /bin/cp "$VMD/orig.txt" "$VMD/copy.txt" && '
        "/usr/bin/vim -es -u NONE -c '%s/ALPHA/TAHOE_P60/g' -c 'wq' \"$VMD/edit.txt\" && "
        '(/usr/local/bin/diff -u "$VMD/orig.txt" "$VMD/edit.txt" > "$VMD/u.patch" || [ $? -eq 1 ]) && '
        '[ -s "$VMD/u.patch" ] && '
        '/usr/local/bin/patch -s "$VMD/copy.txt" < "$VMD/u.patch" && '
        "RGC=$(/usr/local/bin/rg -c '^TAHOE_P60$' \"$VMD/copy.txt\") && [ \"$RGC\" = \"1\" ] && "
        'FL=$(MAGIC=/usr/local/share/file/magic.mgc /usr/local/bin/file -b /usr/bin/true) && '
        'printf "%s\\n" "$FL" | /usr/bin/grep -q "Mach-O 64-bit" && '
        f'{_GUEST_PY_RMTREE} "$VMD" && '
        f'printf "{VIM91_PATCH_DIFF_RG_SENTINEL} rg=%s file=%s\\n" "$RGC" "$FL"'
    )


def build_homebrew_env_compression_cmd() -> str:
    """CLI #54: `/private/etc/rxnu_env.sh`, Homebrew 7.0.21 `--version`/`--prefix`, and `xz`/`bzip2`/`gzip`/`zip` round-trips."""
    payload = "RXNU_TAHOE_26_7_3_P60_HOMEBREW_CODECS_OK"
    return (
        "( [ -f /private/etc/rxnu_env.sh ] && . /private/etc/rxnu_env.sh; "
        f'HCD={GUEST_P60_BREW_DIR} && {_GUEST_PY_RMTREE} "$HCD" && /bin/mkdir -p "$HCD" && '
        'BV=$(/usr/local/homebrew/bin/brew --version | /usr/bin/head -n 1) && '
        'printf "%s\\n" "$BV" | /usr/bin/grep -qi "Homebrew" && '
        'BP=$(/usr/local/homebrew/bin/brew --prefix) && [ "$BP" = "/usr/local/homebrew" ] && '
        f'PAY="{payload}" && printf \'%s\\n\' "$PAY" > "$HCD/p.txt" && '
        '[ "$(/usr/local/bin/xz -c "$HCD/p.txt" | /usr/local/bin/xz -dc)" = "$PAY" ] && '
        '[ "$(/usr/local/bin/bzip2 -c "$HCD/p.txt" | /usr/local/bin/bunzip2 -c)" = "$PAY" ] && '
        '[ "$(/usr/local/bin/gzip -c "$HCD/p.txt" | /usr/local/bin/gunzip -c)" = "$PAY" ] && '
        '(cd "$HCD" && /usr/local/bin/zip -q p.zip p.txt) && '
        '[ "$(/usr/bin/unzip -p "$HCD/p.zip" p.txt)" = "$PAY" ] && '
        f'{_GUEST_PY_RMTREE} "$HCD" && '
        f'printf "{HOMEBREW_ENV_COMPRESSION_SENTINEL} brew=%s prefix=%s\\n" "$BV" "$BP" )'
    )


CMAKE_NINJA_CTEST_INCREMENTAL_CMD = build_cmake_ninja_ctest_incremental_cmd()
OPENSSH_LOOPBACK_KEYGEN_CMD = build_openssh_loopback_keygen_cmd()
VOLFS_PUNCHHOLE_OFD_TCPINFO_CMD = build_volfs_punchhole_ofd_tcpinfo_cmd()
RADARE2_MACHO_DISASM_HASH_CMD = build_radare2_macho_disasm_hash_cmd()
VIM91_EX_PATCH_DIFF_RG_CMD = build_vim91_ex_patch_diff_rg_cmd()
HOMEBREW_ENV_COMPRESSION_CMD = build_homebrew_env_compression_cmd()


def build_p60_cli_specs() -> tuple[tuple[str, str], ...]:
    return (
        ("cmake_ninja_ctest_incremental", CMAKE_NINJA_CTEST_INCREMENTAL_CMD),
        ("openssh_loopback_keygen", OPENSSH_LOOPBACK_KEYGEN_CMD),
        ("volfs_punchhole_ofd_tcpinfo", VOLFS_PUNCHHOLE_OFD_TCPINFO_CMD),
        ("radare2_macho_disasm_hash", RADARE2_MACHO_DISASM_HASH_CMD),
        ("vim91_ex_patch_diff_rg", VIM91_EX_PATCH_DIFF_RG_CMD),
        ("homebrew_env_compression", HOMEBREW_ENV_COMPRESSION_CMD),
    )


PROFILING_P60_6_SPECS: tuple[tuple[str, str], ...] = build_p60_cli_specs()

__all__ = [
    "CMAKE_NINJA_CTEST_INCREMENTAL_CMD",
    "CMAKE_NINJA_CTEST_SENTINEL",
    "GUEST_P60_BREW_DIR",
    "GUEST_P60_CMAKE_DIR",
    "GUEST_P60_R2_DIR",
    "GUEST_P60_SSH_DIR",
    "GUEST_P60_VIM_DIR",
    "GUEST_P60_VOLFS_BIN",
    "GUEST_P60_VOLFS_C",
    "GUEST_P60_VOLFS_DIR",
    "HOMEBREW_ENV_COMPRESSION_CMD",
    "HOMEBREW_ENV_COMPRESSION_SENTINEL",
    "OPENSSH_LOOPBACK_KEYGEN_CMD",
    "OPENSSH_LOOPBACK_KEYGEN_SENTINEL",
    "P60_CLANG_COMMON_FLAGS",
    "P60_DARWIN25_CLI_SENTINELS",
    "P60_VERIFIED_KEYS",
    "PROFILING_P60_6_SPECS",
    "RADARE2_MACHO_DISASM_HASH_CMD",
    "RADARE2_MACHO_DISASM_SENTINEL",
    "VIM91_EX_PATCH_DIFF_RG_CMD",
    "VIM91_PATCH_DIFF_RG_SENTINEL",
    "VOLFS_PUNCHHOLE_OFD_TCPINFO_CMD",
    "VOLFS_PUNCHHOLE_TCPINFO_C_LINES",
    "VOLFS_PUNCHHOLE_TCPINFO_SENTINEL",
    "build_cmake_ninja_ctest_incremental_cmd",
    "build_homebrew_env_compression_cmd",
    "build_openssh_loopback_keygen_cmd",
    "build_p60_cli_specs",
    "build_radare2_macho_disasm_hash_cmd",
    "build_vim91_ex_patch_diff_rg_cmd",
    "build_volfs_punchhole_ofd_tcpinfo_cmd",
]
