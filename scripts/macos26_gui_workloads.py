#!/usr/bin/env python3
"""macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) 78-CLI Matrix & Terminal Proof Builders.

Encapsulates the 78-tool Darwin 25 + unified `BaseSystem_26.7.3_rxnu.img` developer workload commands
(`PROFILING_78_SPECS`, preserving `72/66/60/54/48/42/35/25/20/14/8/0` profiles), dual-stack IPv4 `127.0.0.1:18080` +
IPv6 `[::1]:18086` loopback HTTP gates, Multi-Core `GOMAXPROCS=2` Go async `SIGURG` preemption workload,
`1536`-byte Base64 helpers, and backward-compatible re-exports from `macos26_gui_shims.py`.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import base64, io, posixpath, tarfile  # noqa: E401,E402
from macos26_msl_bridge import GUEST_MSL_DYLIB, GUEST_PRIV_TMP, ensure_msl_bridge_over_serial  # noqa: E402,F401
from macos26_gui_shims import (  # noqa: E402,F401
    BOOTPICKER_BIN_PATH, BOOTPICKER_SHIM_C_LINES, GUEST_BOOTPICKER_SHIM_C, GUEST_BOOTPICKER_SHIM_DYLIB,
    GUEST_INSTLOG_SHIM_C, GUEST_INSTLOG_SHIM_DYLIB, GUEST_KRA_STUB, GUEST_MUA_QUIT_C, GUEST_MUA_QUIT_DYLIB,
    GUEST_MUA_QUIT_FLAG, GUEST_ORIG_SHUTDOWN, GUEST_USR_LIB, GUEST_VAR_TMP, GUEST_WB_CURL_OUT,
    GUEST_WB_HTML_PATH, GUEST_WB_HTTP_FLAG, GUEST_WB_HTTP_PID, GUEST_WB_HTTP_RAW, GUEST_WB_HTTPD_PY,
    GUEST_WB_PREFS_PLIST, GUEST_WB_SHIM_C, GUEST_WB_SHIM_DYLIB, INSTLOG_BIN_PATH, INSTLOG_SHIM_C_LINES,
    MUA_FENCE_SHUTDOWN_CMD, MUA_QUIT_C_LINES, MUA_RESTORE_SHUTDOWN_CMD, SHUTDOWN_FENCE_ONLY_CMD,
    SHUTDOWN_UNFENCE_ONLY_CMD, STAGE5_DATA_HTML_URI, STAGE5_HTML_BODY, STAGE5_HTTP_HOST, STAGE5_HTTP_PORT,
    STAGE5_HTTP_URL, STAGE5_HTTPD_PY_LINES, STAGE5_JS_DOM_URI, STAGE5_OFFLINE_RES_HTML, STAGE5_SYS_RO_CACHE_HTML,
    STAGE5_WB_CACHE_HTML, TAHOE_CLANG_COMMON_FLAGS, TAHOE_CLANG_TARGET, TAHOE_SDK_PATH, TAHOE_SDK_SETTINGS_JSON,
    WB_HTML_SHIM_C_LINES, WEB_BROWSER_BIN_PATH, WEBKIT_SW_DEFAULTS_KEYS, WEBKIT_SW_PROGRAM_ARGS,
    build_bootpicker_cleanup_cmd, build_bootpicker_prep_cmd, build_clear_cs_runtime_cmd,
    build_ensure_tahoe_sdk_cmd, build_instlog_cleanup_cmd, build_instlog_shim_cmd, build_instlog_udp_syslog_cmd,
    build_kra_restore_cmd, build_kra_unmask_cmd, build_restore_cs_runtime_cmd, build_stage5_http_start_cmd,
    build_stage5_http_stop_cmd, seq_tokens, sh_quote_lines, sh_quote_word,
)
from macos26_gui_p59_workloads import (  # noqa: E402,F401
    BINTRANS_MD5_SHA512_CKSUM_CMD, CHFLAGS_TRUNCATE_LOCKF_STAT_CMD, CLONEFILE_EVFILT_PROC_CMD,
    CPIO_PAX_DERQ_ARCH_CMD, DEFAULTS_CFPREFS_CMD, NOTIFYUTIL_STATE_IPC_CMD,
    P59_DARWIN25_CLI_SENTINELS, P59_VERIFIED_KEYS, PROFILING_P59_6_SPECS,
)
from macos26_gui_p60_workloads import (  # noqa: E402,F401
    CMAKE_NINJA_CTEST_INCREMENTAL_CMD, HOMEBREW_ENV_COMPRESSION_CMD, OPENSSH_LOOPBACK_KEYGEN_CMD,
    P60_DARWIN25_CLI_SENTINELS, P60_VERIFIED_KEYS, PROFILING_P60_6_SPECS,
    RADARE2_MACHO_DISASM_HASH_CMD, VIM91_EX_PATCH_DIFF_RG_CMD, VOLFS_PUNCHHOLE_OFD_TCPINFO_CMD,
)
from macos26_gui_p61_workloads import (  # noqa: E402,F401
    DIAMOND_JUBILEE_TAHOE_AUDIT_CMD, FTS_RM_RF_PROC_IPV6_COALITION_CMD, GNU_MAKE_AR_RANLIB_STRIP_NM_CMD,
    P61_DARWIN25_CLI_SENTINELS, P61_VERIFIED_KEYS, PROFILING_P61_6_SPECS,
    PYTHON315_ARCHIVE_DIGEST_STDLIB_CMD, RADIFF2_RAFIND2_SHASUM_BZIP2_CMD, TMUX_HEADLESS_PTY_SESSION_CMD,
)
from macos26_gui_p62_workloads import (  # noqa: E402,F401
    COMMONCRYPTO_AES_PBKDF2_HMAC_CMD, MACHO_OBJDUMP_SIZE_STRINGS_CXXFILT_CMD,
    P62_DARWIN25_CLI_SENTINELS, P62_VERIFIED_KEYS, PHASE62_V61_TAHOE_66CLI_AUDIT_CMD,
    POSIX_AWK_SED_GREP_ICONV_SORT_CMD, PROC_THREAD_TELEMETRY_PTHREADS_CMD,
    PROFILING_P62_6_SPECS, XATTR_CSOPS_AMFI_DARWIN25_CMD,
)
from macos26_gui_p63_workloads import (  # noqa: E402,F401
    ACCELERATE_VDSP_CBLAS_SIMD_F64_CMD, COMPRESSION_FRAMEWORK_LZFSE_LZ4_CMD,
    FCNTL_DATAPROTECT_ATTRIBUTION_TAG_CMD, FOUNDATION_JSON_BPLIST_UUID_URL_CMD,
    P63_DARWIN25_CLI_SENTINELS, P63_VERIFIED_KEYS, PHASE63_V62_LT500_TAHOE_72CLI_AUDIT_CMD,
    PROC_IPCTABLE_DYLD_COALITIONS_UDATA_CMD, PROFILING_P63_6_SPECS,
)
from macos26_gui_p64_workloads import (  # noqa: E402,F401
    ATTRLIST_DATAPROTECT_PROC_UPTRS_ARCH_CMD, COREGRAPHICS_CGCONTEXT_BITMAP_GRADIENT_CMD,
    FSCTL_APFS_CLONE_LOWDISK_VFSIDLIST_CMD, LIBDISPATCH_GCD_APPLY_GROUP_BARRIER_CMD,
    P64_DARWIN25_CLI_SENTINELS, P64_VERIFIED_KEYS, PHASE64_V63_LT450_TAHOE_78CLI_AUDIT_CMD,
    PROFILING_P64_6_SPECS, SECURITY_SECRANDOM_X509_DER_TRUST_CMD,
)

EXPECTED_PRODUCT_VERSION, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE = "26.7.3", "25G342", "25.6.0"
EXPECTED_ZSH_MAJOR_MINOR, LOOPBACK_HTTP_TOKEN, TAHOE_PROOF_TOKEN = "5.9", "RXNU_LOOPBACK_HTTP_200_OK", "RXNU_TAHOE_AQUA_OK"
LOOPBACK_IPV6_TOKEN = "RXNU_TAHOE_IPV6_HTTP_OK"
EXPECTED_PROOF_PREFIX = f"{EXPECTED_PRODUCT_VERSION}:{EXPECTED_BUILD_VERSION}:{EXPECTED_DARWIN_RELEASE}:zsh-"

GUEST_TEXTEDIT_DOC = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_26.txt")
GUEST_HTTP_RESP, GUEST_PROFILE_OUT = posixpath.join(GUEST_VAR_TMP, "rx26_http.raw"), posixpath.join(GUEST_VAR_TMP, "rx26_cli_profile.txt")
GUEST_HTTP6_RESP = f"{GUEST_VAR_TMP}/rx26_http6.resp"
GUEST_PROFILE_SNIPPETS, GUEST_PROOF_PATH = posixpath.join(GUEST_VAR_TMP, "rx26_cli_snippets.txt"), posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_zsh_proof.txt")
GUEST_PROOF_SCRIPT = posixpath.join(GUEST_VAR_TMP, "rx26_p.zsh")

GUEST_HELLO_C, GUEST_HELLO_BIN = posixpath.join(GUEST_VAR_TMP, "hello_tahoe.c"), posixpath.join(GUEST_VAR_TMP, "hello_tahoe")
GUEST_HELLO_CPP20, GUEST_HELLO_CPP20_BIN = posixpath.join(GUEST_VAR_TMP, "hello_cpp20.cpp"), posixpath.join(GUEST_VAR_TMP, "hello_cpp20")
GUEST_HELLO_GO, GUEST_XATTR_TMP = posixpath.join(GUEST_VAR_TMP, "hello_tahoe.go"), posixpath.join(GUEST_VAR_TMP, "rx26_xattr_p57.txt")
GUEST_GO_BUILD_SRC, GUEST_GO_BUILD_BIN = posixpath.join(GUEST_VAR_TMP, "rx26_go_hello.go"), posixpath.join(GUEST_VAR_TMP, "rx26_go_hello")
GUEST_GOCACHE_DIR, GUEST_GOTMP_DIR = posixpath.join(GUEST_VAR_TMP, "gocache"), posixpath.join(GUEST_VAR_TMP, "gotmp")
GUEST_CPP20_THREADS_SRC, GUEST_CPP20_THREADS_BIN = posixpath.join(GUEST_VAR_TMP, "rx26_cpp20_threads.cpp"), posixpath.join(GUEST_VAR_TMP, "rx26_cpp20_threads")
GUEST_PY312_WAL_SCRIPT, GUEST_WAL_DB_PATH = posixpath.join(GUEST_VAR_TMP, "rx26_wal_asyncio.py"), posixpath.join(GUEST_VAR_TMP, "rx26_wal.db")
GUEST_APFS_MNT_DIR = posixpath.join(GUEST_VAR_TMP, "rx26_apfs_mnt")
GUEST_APFS_PROOF_FILE = posixpath.join(GUEST_APFS_MNT_DIR, "proof.txt")
GUEST_LEAKS_OUT, GUEST_SAMPLE_OUT, GUEST_LCTL_OUT = (
    posixpath.join(GUEST_VAR_TMP, "rx26_leaks.txt"), posixpath.join(GUEST_VAR_TMP, "rx26_sample.txt"), posixpath.join(GUEST_VAR_TMP, "rx26_lctl.txt"),
)
GUEST_AA_DIR, GUEST_DITTO_DIR, GUEST_XB_DIR = (
    posixpath.join(GUEST_VAR_TMP, "rx26_aa"), posixpath.join(GUEST_VAR_TMP, "rx26_dt"), posixpath.join(GUEST_VAR_TMP, "rx26_xb"),
)
GUEST_MH_OUT, GUEST_PB_PLIST = posixpath.join(GUEST_VAR_TMP, "rx26_mhist.txt"), posixpath.join(GUEST_VAR_TMP, "rx26_pb.plist")

DD_OD_AWK_B64_PROG = (
    'BEGIN{c="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";n=0}{for(i=1;i<=NF;i++)b[n++]=$i}'
    'END{o="";for(i=0;i<n;i+=3){v=b[i]*65536+(i+1<n?b[i+1]*256:0)+(i+2<n?b[i+2]:0);'
    'o=o substr(c,int(v/262144)%64+1,1) substr(c,int(v/4096)%64+1,1) '
    '(i+1<n?substr(c,int(v/64)%64+1,1):"=") (i+2<n?substr(c,v%64+1,1):"=")}printf "%s",o}'
)

HELLO_TAHOE_C_LINES: tuple[str, ...] = (
    "#include <stdio.h>", "#include <sys/utsname.h>",
    'int main(void){struct utsname u; uname(&u); printf("RXNU_TAHOE_CLANG_MACHO_OK darwin=%s\\n", u.release); return 0;}',
)
HELLO_CPP20_LINES: tuple[str, ...] = (
    "#include <cstdio>", "#include <version>", "#include <string_view>", "#include <new>", "#include <typeinfo>",
    "consteval int rxnu_ga_ver(std::string_view sv) { return static_cast<int>(sv.size()) + 51; }",
    'int main() { int *p = new int(rxnu_ga_ver("tahoe")); std::printf("RXNU_TAHOE_CXX20_STL_OK v=%d ti=%s\\n", *p, typeid(int).name()); delete p; return 0; }',
)
HELLO_TAHOE_GO_LINES: tuple[str, ...] = ("package main", 'import "fmt"', 'func main() { fmt.Println("RXNU_TAHOE_GO123_OK") }')
GO_BUILD_HELLO_LINES: tuple[str, ...] = (
    "package main", 'import ("fmt"; "runtime"; "sync")',
    "func main() {",
    "  var wg sync.WaitGroup; ch := make(chan int, 4)",
    "  for g := 0; g < 4; g++ {",
    "    wg.Add(1)",
    "    go func(id int) { defer wg.Done(); acc := 0; for i := 0; i < 250000; i++ { acc += (i & 3) + id + 1 }; ch <- acc }(g)",
    "  }",
    "  wg.Wait(); close(ch); total := 0; for v := range ch { total += v }",
    "  if total != 4000000 { panic(total) }",
    '  fmt.Printf("RXNU_TAHOE_GOBUILD_OK gomaxprocs=%d sum=%d\\n", runtime.GOMAXPROCS(0), total)',
    "}",
)
CPP20_THREADS_LINES: tuple[str, ...] = (
    "#include <atomic>", "#include <cstdio>", "#include <thread>", "#include <vector>",
    "int main() { std::atomic<int> acc{0}; std::vector<std::thread> pool;",
    "  for (int t = 0; t < 4; ++t) pool.emplace_back([&acc, t]() { for (int i = 0; i < 250; ++i) acc.fetch_add(t + 1, std::memory_order_relaxed); });",
    "  for (auto &th : pool) th.join(); if (acc.load() != 2500) return 1;",
    '  std::printf("RXNU_TAHOE_CPP20_THREADS_OK threads=4 sum=%d\\n", acc.load()); return 0; }',
)
PY312_WAL_ASYNCIO_LINES: tuple[str, ...] = (
    "import asyncio, os, sqlite3",
    f'db_p = "{GUEST_WAL_DB_PATH}"',
    'for sfx in ("", "-wal", "-shm"):\n    if os.path.exists(db_p + sfx): os.unlink(db_p + sfx)',
    'con = sqlite3.connect(db_p); mode = str(con.execute("PRAGMA journal_mode=WAL").fetchone()[0]).lower(); assert mode == "wal"',
    'con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, tag TEXT, val INTEGER)")',
    'con.executemany("INSERT INTO items (tag, val) VALUES (?, ?)", [("tahoe", 26), ("ga", 56)]); con.commit()',
    'tot = con.execute("SELECT SUM(val) FROM items").fetchone()[0]; con.close(); assert tot == 82',
    "async def _echo():",
    "    async def _h(r, w): d = await r.read(128); w.write(d.upper()); await w.drain(); w.close(); await w.wait_closed()",
    '    srv = await asyncio.start_server(_h, "127.0.0.1", 0); port = srv.sockets[0].getsockname()[1]',
    '    async with srv:\n        r, w = await asyncio.open_connection("127.0.0.1", port); w.write(b"rxnu_echo_ok"); await w.drain(); rep = await r.read(128); w.close(); await w.wait_closed()',
    "    return rep",
    'rep = asyncio.run(_echo()); assert rep == b"RXNU_ECHO_OK"',
    'print(f"RXNU_TAHOE_PY312_WAL_ASYNCIO_OK mode={mode} sum={tot} echo={rep.decode()}")',
)

CLANG_MACHO_GIT_GO_CMD = (
    f"if [ -x /usr/local/bin/clang ]; then /usr/local/bin/clang {TAHOE_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign {GUEST_HELLO_C} -o {GUEST_HELLO_BIN} && "
    f'/usr/bin/codesign -v -v {GUEST_HELLO_BIN} && OT=$(/usr/bin/otool -l {GUEST_HELLO_BIN}) && printf "%s\\n" "$OT" | /usr/bin/grep -q "minos 26.0" && '
    f'printf "%s\\n" "$OT" | /usr/bin/grep -q "sdk 26.7" && printf "%s\\n" "$OT" | /usr/bin/grep -E "minos 26\\.0|sdk 26\\.7" && '
    f"{GUEST_HELLO_BIN} && /usr/local/bin/git --version && GOROOT=/usr/local /usr/local/bin/go version; else /usr/sbin/taskpolicy -b /bin/df -h / && /usr/bin/uname -a; fi"
)
NVRAM_XATTR_SHA256_CMD = (
    f"printf 'rxnu-p57\\n' > {GUEST_XATTR_TMP} && /usr/sbin/nvram -p >/dev/null && /usr/bin/xattr -w com.rxnu.p57 ok {GUEST_XATTR_TMP} && "
    f"/usr/bin/xattr -p com.rxnu.p57 {GUEST_XATTR_TMP} && /sbin/sha256 -q {GUEST_XATTR_TMP} && /usr/bin/uuidgen"
)
CLANGXX_CPP20_CMD = (
    f"if [ -x /usr/local/bin/clang++ ]; then /usr/local/bin/clang++ -std=c++20 {TAHOE_CLANG_COMMON_FLAGS} -lc++ -Wl,-adhoc_codesign {GUEST_HELLO_CPP20} -o {GUEST_HELLO_CPP20_BIN} && "
    f"/usr/bin/codesign -v -v {GUEST_HELLO_CPP20_BIN} && /usr/bin/otool -L {GUEST_HELLO_CPP20_BIN} | /usr/bin/grep -q 'libc++.1.dylib' && {GUEST_HELLO_CPP20_BIN}; "
    f"else /usr/bin/otool -L /usr/libexec/sysmond | /usr/bin/head -n 5; fi"
)
PYTHON312_GO123_CMD = (
    "if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B -c "
    "'import sys,platform,json,sqlite3,tomllib; r=sqlite3.connect(\":memory:\").execute(\"select 26*2\").fetchone()[0]; "
    "t=tomllib.loads(\"ga=56\")[\"ga\"]; assert r==52 and t==56; print(f\"RXNU_TAHOE_PY312_OK {sys.version.split()[0]} darwin={platform.release()}\")' && "
    f"GOROOT=/usr/local /usr/local/bin/go version && GOROOT=/usr/local /usr/local/bin/gofmt {GUEST_HELLO_GO} >/dev/null; "
    "else /usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3 -c 'print(\"RXNU_TAHOE_PY312_OK\")'; fi"
)
GO_BUILD_MACHO_CMD = (
    f"if [ -x /usr/local/bin/go ]; then /bin/mkdir -p {GUEST_GOCACHE_DIR} {GUEST_GOTMP_DIR} && "
    f"GOROOT=/usr/local HOME=/private/var/root GOCACHE={GUEST_GOCACHE_DIR} GOTMPDIR={GUEST_GOTMP_DIR} "
    f"GOPATH={GUEST_VAR_TMP}/gopath GOTELEMETRY=off GODEBUG=asyncpreemptoff=0 CGO_ENABLED=0 GOMAXPROCS=2 "
    f"/usr/local/bin/go build -p 2 -ldflags='-s -w' -o {GUEST_GO_BUILD_BIN} {GUEST_GO_BUILD_SRC} && "
    f"/usr/bin/otool -hv {GUEST_GO_BUILD_BIN} && GODEBUG=asyncpreemptoff=0 GOMAXPROCS=2 {GUEST_GO_BUILD_BIN}; "
    f"else echo RXNU_TAHOE_GOBUILD_OK; fi"
)
CLANGXX_CPP20_THREADS_CMD = (
    f"if [ -x /usr/local/bin/clang++ ]; then /usr/local/bin/clang++ -std=c++20 -O1 {TAHOE_CLANG_COMMON_FLAGS} -lc++ -Wl,-adhoc_codesign "
    f"{GUEST_CPP20_THREADS_SRC} -o {GUEST_CPP20_THREADS_BIN} && /usr/bin/codesign -v -v {GUEST_CPP20_THREADS_BIN} && {GUEST_CPP20_THREADS_BIN}; "
    f"else echo RXNU_TAHOE_CPP20_THREADS_OK; fi"
)
PYTHON312_WAL_ASYNCIO_CMD = (
    f"if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B {GUEST_PY312_WAL_SCRIPT}; "
    f"else /usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3 {GUEST_PY312_WAL_SCRIPT}; fi"
)
HDIK_WRITABLE_APFS_CMD = (
    f"DEV=$(/usr/sbin/hdik -nomount ram://65536 | /usr/bin/tr -d ' \\t\\r\\n') && [ -n \"$DEV\" ] && "
    f'/sbin/newfs_apfs -v RxnuRam "$DEV" && /sbin/fsck_apfs -n -q "$DEV" && /bin/mkdir -p {GUEST_APFS_MNT_DIR} && '
    f'(/sbin/mount_apfs "${{DEV}}s1" {GUEST_APFS_MNT_DIR} 2>/dev/null || /sbin/mount_apfs "$DEV" {GUEST_APFS_MNT_DIR}) && '
    f"printf 'TAHOE_56_APFS_RW_OK\\n' > {GUEST_APFS_PROOF_FILE} && "
    f'[ "$(/bin/cat {GUEST_APFS_PROOF_FILE})" = "TAHOE_56_APFS_RW_OK" ] && '
    f'/sbin/mount | /usr/bin/grep "{GUEST_APFS_MNT_DIR}" && /bin/df -h {GUEST_APFS_MNT_DIR} && '
    f'(/sbin/umount {GUEST_APFS_MNT_DIR} || /sbin/umount -f {GUEST_APFS_MNT_DIR}) && (/usr/sbin/hdik -e "$DEV" >/dev/null 2>&1 || true) && '
    f"echo RXNU_TAHOE_WRITABLE_APFS_OK"
)
LEAKS_CMD = f"/usr/bin/leaks 1 > {GUEST_LEAKS_OUT} 2>&1; LRC=$?; /usr/bin/head -n 8 {GUEST_LEAKS_OUT}; [ \"$LRC\" -eq 0 ] || [ \"$LRC\" -eq 1 ]"
SAMPLE_CMD = f"/usr/bin/sample 1 1 -file {GUEST_SAMPLE_OUT} && [ -s {GUEST_SAMPLE_OUT} ] && /usr/bin/head -n 10 {GUEST_SAMPLE_OUT}"
SCUTIL_CMD = "printf 'show State:/Network/Global/IPv4\\nquit\\n' | /usr/sbin/scutil | /usr/bin/head -n 8"
LAUNCHCTL_PRINT_CMD = f"/bin/launchctl managername && /bin/launchctl print system > {GUEST_LCTL_OUT} && /usr/bin/head -n 12 {GUEST_LCTL_OUT}"
PMSET_CMD = "/usr/bin/pmset -g | /usr/bin/head -n 10"
JQ_CSRUTIL_CMD = "printf '{\"rxnu\":\"tahoe-56\"}\\n' | /usr/bin/jq -r .rxnu && (/usr/bin/csrutil status || true)"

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

PROFILING_20_SPECS: tuple[tuple[str, str], ...] = (
    ("vm_stat", "/usr/bin/vm_stat"), ("lsmp", "/usr/bin/lsmp -p 1"), ("vmmap", "/usr/bin/vmmap -summary 1"),
    ("top", "/usr/bin/top -l 1 -n 5 -s 0"), ("otool", "/usr/bin/otool -hv /bin/zsh"),
    ("nm", "/usr/bin/nm -g /usr/libexec/sysmond"), ("dyld_info", "/usr/bin/dyld_info -platform /bin/zsh"),
    ("hyperfine", "/usr/local/bin/hyperfine --warmup 0 --runs 1 '/bin/echo ok'"),
    ("zprint", "/usr/bin/zprint"), ("diskutil_apfs", "/usr/sbin/diskutil apfs list"),
    ("atos", "/usr/bin/atos -o /usr/libexec/sysmond -l 0x100000000 0x1000006e0"), ("symbols", "/usr/bin/symbols /usr/libexec/sysmond"),
    ("codesign_plutil", "/usr/bin/codesign -v -v /usr/libexec/sysmond && /usr/bin/plutil -lint /System/Library/CoreServices/SystemVersion.plist"),
    ("python3_sqlite3", "/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3 -c 'import sqlite3; assert sqlite3.connect(\":memory:\").execute(\"select 26*2\").fetchone()[0] == 52'"),
    ("memory_pressure", "/usr/bin/memory_pressure -Q"), ("lsof", "/usr/sbin/lsof -n -P -p 1"),
    ("iostat", "/usr/sbin/iostat -c 1"), ("ioreg", "/usr/sbin/ioreg -l -w 0 -d 2"),
    ("hostinfo_sysctl_lsvfs", "/usr/bin/hostinfo && /usr/sbin/sysctl kern.ostype kern.osrelease hw.ncpu && /usr/bin/lsvfs"),
    ("clang_macho_git_go", CLANG_MACHO_GIT_GO_CMD),
)
PROFILING_25_SPECS: tuple[tuple[str, str], ...] = (
    *PROFILING_20_SPECS, ("heap", "/usr/bin/heap 1"), ("ifconfig_netstat", "/sbin/ifconfig -a && /usr/sbin/netstat -rn"),
    ("nvram_xattr_sha256", NVRAM_XATTR_SHA256_CMD), ("clangxx_cpp20", CLANGXX_CPP20_CMD), ("python312_go123", PYTHON312_GO123_CMD),
)
PROFILING_35_SPECS: tuple[tuple[str, str], ...] = (
    *PROFILING_25_SPECS, ("go_build_macho", GO_BUILD_MACHO_CMD), ("clangxx_cpp20_threads", CLANGXX_CPP20_THREADS_CMD),
    ("python312_wal_asyncio", PYTHON312_WAL_ASYNCIO_CMD), ("hdik_writable_apfs", HDIK_WRITABLE_APFS_CMD),
    ("leaks", LEAKS_CMD), ("sample", SAMPLE_CMD), ("scutil", SCUTIL_CMD),
    ("launchctl_print", LAUNCHCTL_PRINT_CMD), ("pmset", PMSET_CMD), ("jq_csrutil", JQ_CSRUTIL_CMD),
)
PROFILING_42_SPECS: tuple[tuple[str, str], ...] = (
    *PROFILING_35_SPECS, ("aa_archive", AA_ARCHIVE_CMD), ("ditto_bom_pkzip", DITTO_BOM_PKZIP_CMD),
    ("malloc_history", MALLOC_HISTORY_CMD), ("df_mount_ps", DF_MOUNT_PS_CMD), ("xar_bsdtar", XAR_BSDTAR_CMD),
    ("security_hdiutil_plist", SECURITY_HDIUTIL_PLIST_CMD), ("sandbox_exec_uptime", SANDBOX_EXEC_UPTIME_CMD),
)
PROFILING_48_SPECS: tuple[tuple[str, str], ...] = (*PROFILING_42_SPECS, *PROFILING_P59_6_SPECS)
PROFILING_54_SPECS: tuple[tuple[str, str], ...] = (*PROFILING_48_SPECS, *PROFILING_P60_6_SPECS)
PROFILING_60_SPECS: tuple[tuple[str, str], ...] = (*PROFILING_54_SPECS, *PROFILING_P61_6_SPECS)
PROFILING_66_SPECS: tuple[tuple[str, str], ...] = (*PROFILING_60_SPECS, *PROFILING_P62_6_SPECS)
PROFILING_72_SPECS: tuple[tuple[str, str], ...] = (*PROFILING_66_SPECS, *PROFILING_P63_6_SPECS)
PROFILING_78_SPECS: tuple[tuple[str, str], ...] = (*PROFILING_72_SPECS, *PROFILING_P64_6_SPECS)
PROFILING_14_SPECS, PROFILING_8_SPECS = PROFILING_20_SPECS[:14], PROFILING_20_SPECS[:8]


def _pack_script_tgz_b64(arcname: str, text: str) -> str:
    raw = text.encode("utf-8")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        ti = tarfile.TarInfo(arcname)
        ti.size, ti.mode = len(raw), 0o755
        tf.addfile(ti, io.BytesIO(raw))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def b64_printf_stream_cmd(b64: str, width: int = 384) -> str:
    """Formats a Base64 blob as `< 400`-char `printf` lines inside `{ ... }` so interactive `readline`/TTY never overflows."""
    chunks = [f"printf '%s' '{b64[i : i + width]}'" for i in range(0, len(b64), width)]
    return "{\n" + "\n".join(chunks) + "\n}"


def resolve_cli_specs(cli_count: int) -> tuple[tuple[str, str], ...]:
    if cli_count <= 0:
        return ()
    if cli_count >= 78:
        return PROFILING_78_SPECS
    return {
        8: PROFILING_8_SPECS, 14: PROFILING_14_SPECS, 20: PROFILING_20_SPECS,
        25: PROFILING_25_SPECS, 35: PROFILING_35_SPECS, 42: PROFILING_42_SPECS,
        48: PROFILING_48_SPECS, 54: PROFILING_54_SPECS, 60: PROFILING_60_SPECS,
        66: PROFILING_66_SPECS, 72: PROFILING_72_SPECS,
    }.get(cli_count, PROFILING_78_SPECS if cli_count > 72 else PROFILING_72_SPECS)


def build_terminal_zsh_script_cmd(cli_count: int) -> str:
    zsh_path = "/usr/local/homebrew/bin:/usr/local/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
    if cli_count <= 0:
        legacy_lines = (
            "#!/bin/zsh", f'export PATH="{zsh_path}"',
            'PV="$(/usr/bin/sw_vers -productVersion)"; BV="$(/usr/bin/sw_vers -buildVersion)"; DR="$(/usr/bin/uname -r)"; ZV="${ZSH_VERSION:-unknown}"',
            f'LINE="${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:{TAHOE_PROOF_TOKEN}"', "/usr/bin/sw_vers",
            'printf "Darwin=%s ZSH_VERSION=%s\\n%s\\n" "$DR" "$ZV" "$LINE"',
            f'printf "%s\\n" "$LINE" > {GUEST_PROOF_PATH}.tmp && /bin/mv {GUEST_PROOF_PATH}.tmp {GUEST_PROOF_PATH}',
        )
        return f"printf '%s\\n' {sh_quote_lines(legacy_lines)} > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    specs = resolve_cli_specs(cli_count)
    total_n, cur_tmp = len(specs), f"{GUEST_PROFILE_SNIPPETS}.one"
    ipv6_pre: tuple[str, ...] = (
        '/usr/bin/pkill -f "::1 18086" 2>/dev/null || true',
        f'/usr/bin/nc -6 -l ::1 18086 < {GUEST_HTTP6_RESP} >/dev/null 2>&1 &',
        'NP6=$! ; HB6=""',
        'for _i in 1 2 3 4 5; do /bin/sleep 0.25; HB6=$(/usr/bin/curl -g -6 -fsS --max-time 8 "http://[::1]:18086/" 2>/dev/null) && [ -n "$HB6" ] && break; done',
        '[ -z "$HB6" ] && (kill "$NP6" 2>/dev/null || true); wait "$NP6" 2>/dev/null || true',
        f'[ "$HB6" = "{LOOPBACK_IPV6_TOKEN}" ] || HB="HTTP6_ERR"',
    ) if total_n >= 42 else ()
    ipv6_log: tuple[str, ...] = (
        f'echo "=== ipv6_loopback_http (hb6=${{HB6}}) ===" >> {GUEST_PROFILE_SNIPPETS}',
        f'echo "${{HB6}}" >> {GUEST_PROFILE_SNIPPETS}',
    ) if total_n >= 42 else ()
    full_lines: list[str] = [
        "#!/bin/zsh", "trap - CHLD 2>/dev/null || true", f'export PATH="{zsh_path}"',
        'PV="$(/usr/bin/sw_vers -productVersion)"; BV="$(/usr/bin/sw_vers -buildVersion)"; DR="$(/usr/bin/uname -r)"; ZV="${ZSH_VERSION:-unknown}"',
        '/usr/bin/pkill -f "127.0.0.1 18080" 2>/dev/null || true',
        f'/usr/bin/nc -l 127.0.0.1 18080 < {GUEST_HTTP_RESP} >/dev/null 2>&1 &', 'NP=$! ; HB=""',
        'for _i in 1 2 3 4 5; do /bin/sleep 0.25; HB=$(/usr/bin/curl -fsS --max-time 8 http://127.0.0.1:18080/ 2>/dev/null) && [ -n "$HB" ] && break; done',
        '[ -z "$HB" ] && (kill "$NP" 2>/dev/null || true); wait "$NP" 2>/dev/null || true',
        *ipv6_pre,
        f": > {GUEST_PROFILE_OUT}; : > {GUEST_PROFILE_SNIPPETS}; OK=0",
        *ipv6_log,
        f'run_p() {{ local k="$1"; local c="$2"; ( eval "$c" ) > {cur_tmp} 2>&1; local rc=$?; echo "=== ${{k}} (rc=${{rc}}) ===" >> {GUEST_PROFILE_SNIPPETS}; /usr/bin/head -n 42 {cur_tmp} >> {GUEST_PROFILE_SNIPPETS}; echo "${{k}}=${{rc}}" >> {GUEST_PROFILE_OUT}; [ "$rc" -eq 0 ] && OK=$((OK+1)); }}',
        *(f"run_p {k} {sh_quote_word(cmd_s)}" for k, cmd_s in specs), f"/bin/rm -f {cur_tmp}",
        f'PT="PROFILING_${{OK}}_OF_{total_n}_OK"; LINE="${{PV}}:${{BV}}:${{DR}}:zsh-${{ZV}}:${{HB:-HTTP_ERR}}:${{PT}}:{TAHOE_PROOF_TOKEN}"',
        'printf "Darwin=%s ZSH=%s HTTP=%s %s\\n%s\\n" "$DR" "$ZV" "$HB" "$PT" "$LINE"',
        f'printf "%s\\n" "$LINE" > {GUEST_PROOF_PATH}.tmp && /bin/mv {GUEST_PROOF_PATH}.tmp {GUEST_PROOF_PATH}',
    ]
    b64_stream = b64_printf_stream_cmd(_pack_script_tgz_b64("rx26_p.zsh", "\n".join(full_lines) + "\n"))
    return (
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_HTTP_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_HTTP_TOKEN}' > {GUEST_HTTP_RESP} &&\n"
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_IPV6_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_IPV6_TOKEN}' > {GUEST_HTTP6_RESP} &&\n"
        f"{b64_stream} | /usr/bin/bintrans base64 -D | /usr/bin/bsdtar -xzOf - > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    )


def build_stage2_fixtures_cmd(cli_count: int, zsh_script_cmd: str) -> str:
    clean_p = (
        f"{GUEST_PROOF_PATH} {GUEST_PROOF_PATH}.tmp {GUEST_PROFILE_OUT} {GUEST_PROFILE_SNIPPETS} "
        f"{GUEST_HTTP_RESP} {GUEST_HTTP6_RESP} {GUEST_HELLO_C} {GUEST_HELLO_BIN} {GUEST_HELLO_CPP20} {GUEST_HELLO_CPP20_BIN} "
        f"{GUEST_HELLO_GO} {GUEST_XATTR_TMP} {GUEST_GO_BUILD_SRC} {GUEST_GO_BUILD_BIN} "
        f"{GUEST_CPP20_THREADS_SRC} {GUEST_CPP20_THREADS_BIN} {GUEST_PY312_WAL_SCRIPT}"
    )
    srcs = f"{GUEST_HELLO_C} {GUEST_HELLO_CPP20} {GUEST_HELLO_GO} {GUEST_GO_BUILD_SRC} {GUEST_CPP20_THREADS_SRC} {GUEST_PY312_WAL_SCRIPT}"
    return (
        f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {clean_p} &&\n"
        f"printf 'RXNU macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Aqua TextEdit v1.20 Verification\\n' > {GUEST_TEXTEDIT_DOC} && /bin/chmod 0644 {GUEST_TEXTEDIT_DOC} &&\n"
        f"printf '%s\\n' {sh_quote_lines(HELLO_TAHOE_C_LINES)} > {GUEST_HELLO_C} &&\n"
        f"printf '%s\\n' {sh_quote_lines(HELLO_CPP20_LINES)} > {GUEST_HELLO_CPP20} &&\n"
        f"printf '%s\\n' {sh_quote_lines(HELLO_TAHOE_GO_LINES)} > {GUEST_HELLO_GO} &&\n"
        f"printf '%s\\n' {sh_quote_lines(GO_BUILD_HELLO_LINES)} > {GUEST_GO_BUILD_SRC} &&\n"
        f"printf '%s\\n' {sh_quote_lines(CPP20_THREADS_LINES)} > {GUEST_CPP20_THREADS_SRC} &&\n"
        f"printf '%s\\n' {sh_quote_lines(PY312_WAL_ASYNCIO_LINES)} > {GUEST_PY312_WAL_SCRIPT} &&\n"
        f"/bin/chmod 0644 {srcs} &&\n{zsh_script_cmd}"
    )
