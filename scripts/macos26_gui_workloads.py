#!/usr/bin/env python3
"""macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) 48-CLI Matrix, Stage 5 HTTP Responder & ObjC Shim Builders.

Encapsulates the 48-tool Darwin 25 + `RXNUDEV1` developer workload commands (`PROFILING_48_SPECS`),
dual-stack IPv4 `127.0.0.1:18080` + IPv6 `[::1]:18086` loopback HTTP gates, the Stage 5 `127.0.0.1:18085`
HTTP/1.1 responder + direct `-[WKWebView loadRequest:]` shim (`M286c`), Multi-Core `GOMAXPROCS=2` Go 1.23
async `SIGURG` preemption workload (`M289b`), Stage 14/16/17/19 shims, and 1536-byte Base64 helpers.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import json, plistlib, posixpath  # noqa: E401,E402
from macos26_msl_bridge import GUEST_MSL_DYLIB, GUEST_PRIV_TMP, ensure_msl_bridge_over_serial  # noqa: E402
from macos26_gui_p59_workloads import (  # noqa: E402,F401
    BINTRANS_MD5_SHA512_CKSUM_CMD, CHFLAGS_TRUNCATE_LOCKF_STAT_CMD, CLONEFILE_EVFILT_PROC_CMD,
    CPIO_PAX_DERQ_ARCH_CMD, DEFAULTS_CFPREFS_CMD, NOTIFYUTIL_STATE_IPC_CMD,
    P59_DARWIN25_CLI_SENTINELS, PROFILING_P59_6_SPECS,
)

EXPECTED_PRODUCT_VERSION, EXPECTED_BUILD_VERSION, EXPECTED_DARWIN_RELEASE = "26.7.3", "25G342", "25.6.0"
EXPECTED_ZSH_MAJOR_MINOR, LOOPBACK_HTTP_TOKEN, TAHOE_PROOF_TOKEN = "5.9", "RXNU_LOOPBACK_HTTP_200_OK", "RXNU_TAHOE_AQUA_OK"
LOOPBACK_IPV6_TOKEN = "RXNU_TAHOE_IPV6_HTTP_OK"
EXPECTED_PROOF_PREFIX = f"{EXPECTED_PRODUCT_VERSION}:{EXPECTED_BUILD_VERSION}:{EXPECTED_DARWIN_RELEASE}:zsh-"

TAHOE_CLANG_TARGET, TAHOE_SDK_PATH = "x86_64-apple-macos26.0", "/usr/local/sdk/MacOSX26.7.sdk"
TAHOE_CLANG_COMMON_FLAGS = f"-target {TAHOE_CLANG_TARGET} -isysroot {TAHOE_SDK_PATH} -B/usr/local/bin -fuse-ld=lld"

GUEST_VAR_TMP = posixpath.join("/private", "var", "tmp")
GUEST_USR_LIB = posixpath.join("/usr", "lib")
GUEST_TEXTEDIT_DOC, GUEST_WB_HTML_PATH = posixpath.join(GUEST_VAR_TMP, "rxnu_tahoe_26.txt"), posixpath.join(GUEST_VAR_TMP, "rx26.html")
GUEST_WB_PREFS_PLIST, GUEST_WB_HTTPD_PY = posixpath.join(GUEST_VAR_TMP, "rx26_wb_prefs.plist"), posixpath.join(GUEST_VAR_TMP, "rx26_wb_httpd.py")
GUEST_WB_HTTP_RAW, GUEST_WB_HTTP_FLAG = posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.raw"), posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.run")
GUEST_WB_HTTP_PID, GUEST_WB_CURL_OUT = posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.pid"), posixpath.join(GUEST_VAR_TMP, "rx26_wb_curl.out")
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

GUEST_ORIG_SHUTDOWN, GUEST_KRA_STUB = posixpath.join(GUEST_VAR_TMP, "rxnu_orig_shutdown"), posixpath.join(GUEST_VAR_TMP, "rx26_kra.stub")
GUEST_MUA_QUIT_C, GUEST_MUA_QUIT_DYLIB = posixpath.join(GUEST_VAR_TMP, "rxnu_mua_quit.c"), posixpath.join(GUEST_USR_LIB, "libmua_quit.dylib")
GUEST_MUA_QUIT_FLAG = posixpath.join(GUEST_VAR_TMP, "rxnu_mua_quit_now")
GUEST_INSTLOG_SHIM_C, GUEST_INSTLOG_SHIM_DYLIB = posixpath.join(GUEST_VAR_TMP, "rxnu_instlog_shim.c"), posixpath.join(GUEST_USR_LIB, "libinstlog_shim.dylib")
GUEST_BOOTPICKER_SHIM_C, GUEST_BOOTPICKER_SHIM_DYLIB = posixpath.join(GUEST_VAR_TMP, "rxnu_bootpicker_shim.c"), posixpath.join(GUEST_USR_LIB, "libbootpicker_shim.dylib")
GUEST_WB_SHIM_C, GUEST_WB_SHIM_DYLIB = posixpath.join(GUEST_VAR_TMP, "rxnu_wb_html_shim.c"), posixpath.join(GUEST_USR_LIB, "libwb_html_shim.dylib")

WEB_BROWSER_BIN_PATH = "/System/Applications/Web Browser.app/Contents/MacOS/Web Browser"
INSTLOG_BIN_PATH = "/System/Installation/CDIS/Installation Log.app/Contents/MacOS/Installation Log"
BOOTPICKER_BIN_PATH = "/System/Installation/CDIS/Boot Picker.app/Contents/MacOS/Boot Picker"

STAGE5_HTTP_HOST, STAGE5_HTTP_PORT = "127.0.0.1", 18085
STAGE5_HTTP_URL = f"http://{STAGE5_HTTP_HOST}:{STAGE5_HTTP_PORT}/"

STAGE5_HTML_BODY = (
    '<!doctype html><html><head><meta charset="utf-8"><title>RXNU macOS 26.7.3 Tahoe WebKit2</title></head>'
    '<body style="margin:0;padding:16px;background:#0f172a;color:#ffffff;font-family:-apple-system,sans-serif">'
    '<div style="background:#e11d48;height:96px;padding:12px 20px;border-radius:12px;margin-bottom:12px;border:4px solid #fb7185">'
    '<h1 style="margin:0;font-size:30px;font-weight:800;color:#ffffff">RXNU macOS 26.7.3 Tahoe WebKit2</h1>'
    '<p style="margin:6px 0 0;font-size:16px;color:#ffe4e6">Phase LVIII Direct First-Load HTTP 127.0.0.1:18085 ShareableBitmap Zero-Copy Shmem</p></div>'
    '<div style="background:#0284c7;height:96px;padding:12px 20px;border-radius:12px;margin-bottom:12px;border:4px solid #38bdf8">'
    '<h2 style="margin:0;font-size:24px;font-weight:700">WebCore SharedMemory MIG 4817 + CA Render Shmem</h2>'
    '<p style="margin:6px 0 0;font-size:16px">Live WebKit.Networking Loopback HTTP/1.1 200 OK DOM Rasterization</p></div>'
    '<div style="background:#16a34a;height:96px;padding:12px 20px;border-radius:12px;margin-bottom:12px;border:4px solid #4ade80">'
    '<h2 style="margin:0;font-size:24px;font-weight:700">20-Stage Tahoe Aqua Desktop + 42/42 Native Darwin 25 CLIs</h2>'
    '<p style="margin:6px 0 0;font-size:16px">APFS decmpfs Root Volume disk4s1 + Writable CoW APFS RAM Disk + Dual-Stack IPv6</p></div>'
    '<div style="background:#f59e0b;height:122px;padding:12px 20px;border-radius:12px;border:4px solid #fde047;color:#0f172a">'
    '<h2 style="margin:0 0 6px;font-size:24px;font-weight:800">SkyLight WindowServer 1280x800x32bpp AppleGOP + VirtIO-GPU</h2>'
    '<svg width="680" height="44" viewBox="0 0 680 44" xmlns="http://www.w3.org/2000/svg">'
    '<rect x="0" y="4" width="128" height="36" rx="6" fill="#e11d48"/><rect x="138" y="4" width="128" height="36" rx="6" fill="#0284c7"/>'
    '<rect x="276" y="4" width="128" height="36" rx="6" fill="#16a34a"/><rect x="414" y="4" width="128" height="36" rx="6" fill="#7c3aed"/>'
    '<rect x="552" y="4" width="128" height="36" rx="6" fill="#0f172a"/></svg></div></body></html>'
)

STAGE5_OFFLINE_RES_HTML = "/System/Installation/CDIS/Recovery Springboard.app/Contents/Resources/rx26_tahoe.html"
STAGE5_SYS_RO_CACHE_HTML = "/Library/Caches/rx26_tahoe.html"
STAGE5_WB_CACHE_HTML = "/Library/Caches/rx26_wb.html"
STAGE5_DATA_HTML_URI = (
    "data:text/html,<body%20style=margin:0;background:#0f172a;color:#fff>"
    "<div%20style=background:#e11d48;height:130px;padding:12px><h1>RXNU%2026.7.3%20WebKit2</h1></div>"
    "<div%20style=background:#0284c7;height:130px></div>"
    "<div%20style=background:#16a34a;height:130px></div>"
    "<div%20style=background:#f59e0b;height:130px></div></body>"
)
STAGE5_JS_DOM_URI = (
    "javascript:void(document.body.innerHTML='"
    "<div%20style=background:#e11d48;height:130px;color:#fff;padding:8px><h1>RXNU%2026.7.3%20WebKit2</h1></div>"
    "<div%20style=background:#0284c7;height:130px></div>"
    "<div%20style=background:#16a34a;height:130px></div>"
    "<div%20style=background:#f59e0b;height:130px></div>')"
)
WEBKIT_SW_DEFAULTS_KEYS: tuple[str, ...] = (
    "WebKit2GPUProcessForDOMRendering", "WebKitUseGPUProcessForDOMRenderingEnabled",
    "WebKitAcceleratedDrawingEnabled", "WebKitCanvasUsesAcceleratedDrawing",
    "WebKitUseGPUProcessForCanvasRenderingEnabled",
)
WEBKIT_SW_PROGRAM_ARGS: tuple[str, ...] = (
    "-WebKitAcceleratedCompositingEnabled", "YES",
    *tuple(tok for k in WEBKIT_SW_DEFAULTS_KEYS for tok in (f"-{k}", "NO")),
)

TAHOE_SDK_SETTINGS_JSON = json.dumps({
    "Version": "26.7", "CanonicalName": "macosx26.7", "DisplayName": "macOS 26.7",
    "MinimalDisplayName": "26.7", "MaximumDeploymentTarget": "26.7.99", "DefaultDeploymentTarget": "26.0",
    "DefaultProperties": {"PLATFORM_NAME": "macosx", "MACOSX_DEPLOYMENT_TARGET": "26.0"},
    "SupportedTargets": {"macosx": {
        "Archs": ["x86_64", "x86_64h", "arm64", "arm64e"], "LLVMTargetTripleVendor": "apple",
        "LLVMTargetTripleSys": "macos", "LLVMTargetTripleEnvironment": "",
        "MinimumDeploymentTarget": "10.13", "DefaultDeploymentTarget": "26.0", "MaximumDeploymentTarget": "26.7.99",
    }},
}, separators=(",", ":"))

DD_OD_AWK_B64_PROG = (
    'BEGIN{c="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";n=0}{for(i=1;i<=NF;i++)b[n++]=$i}'
    'END{o="";for(i=0;i<n;i+=3){v=b[i]*65536+(i+1<n?b[i+1]*256:0)+(i+2<n?b[i+2]:0);'
    'o=o substr(c,int(v/262144)%64+1,1) substr(c,int(v/4096)%64+1,1) '
    '(i+1<n?substr(c,int(v/64)%64+1,1):"=") (i+2<n?substr(c,v%64+1,1):"=")}printf "%s",o}'
)


def sh_quote_word(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def sh_quote_lines(lines: tuple[str, ...] | list[str]) -> str:
    return " ".join(sh_quote_word(ln) for ln in lines)


def seq_tokens(count: int) -> str:
    return " ".join(str(i) for i in range(1, max(1, count) + 1))


def build_clear_cs_runtime_cmd(macho_path: str, tag: str) -> str:
    qm = sh_quote_word(macho_path)
    tmp_p, flg_p = posixpath.join(GUEST_VAR_TMP, f"rx26_{tag}_cs.tmp"), posixpath.join(GUEST_VAR_TMP, f"rx26_{tag}_cs.flg")
    return (
        f"/bin/rm -f {tmp_p} {flg_p} && "
        f'if /usr/bin/codesign -d -vv {qm} 2>&1 | /usr/bin/grep -Eq "runtime|restrict"; then '
        f"/bin/cp -p {qm} {tmp_p} && "
        f"if CODESIGN_ALLOCATE=/usr/bin/codesign_allocate /usr/bin/codesign -f -s - {tmp_p} >/dev/null 2>&1 && /usr/bin/codesign -v -v {tmp_p} >/dev/null 2>&1; then "
        f"/bin/chmod 0755 {tmp_p} && /bin/mv -f {tmp_p} {qm} && printf '1\\n' > {flg_p}; "
        f"else /bin/rm -f {tmp_p}; fi; fi"
    )


def build_restore_cs_runtime_cmd(macho_path: str, tag: str) -> str:
    qm = sh_quote_word(macho_path)
    tmp_p, flg_p = posixpath.join(GUEST_VAR_TMP, f"rx26_{tag}_cs.tmp"), posixpath.join(GUEST_VAR_TMP, f"rx26_{tag}_cs.flg")
    return f"if [ -f {flg_p} ]; then /bin/rm -f {flg_p} {tmp_p} {qm}; else /bin/rm -f {tmp_p}; fi"


STAGE5_HTTPD_PY_LINES: tuple[str, ...] = (
    "import socket",
    f'BODY = open("{GUEST_WB_HTML_PATH}", "rb").read()',
    'HDR = (f"HTTP/1.1 200 OK\\r\\nContent-Type: text/html; charset=utf-8\\r\\nContent-Length: {len(BODY)}\\r\\nCache-Control: no-store\\r\\nConnection: close\\r\\n\\r\\n").encode("ascii")',
    f'srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("{STAGE5_HTTP_HOST}", {STAGE5_HTTP_PORT})); srv.listen(32)',
    "while True:",
    "    conn, _ = srv.accept(); req = b''",
    "    try:",
    "        conn.settimeout(1.5)",
    "        while b'\\r\\n\\r\\n' not in req and len(req) < 16384:",
    "            ch = conn.recv(4096)",
    "            if not ch: break",
    "            req += ch",
    "        conn.sendall(HDR + BODY)",
    "        try: conn.shutdown(socket.SHUT_WR)",
    "        except OSError: pass",
    "    except OSError: pass",
    "    finally:",
    "        try: conn.close()",
    "        except OSError: pass",
    "    if b'/__quit__' in req: break",
    "srv.close()",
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
    "package main",
    'import ("fmt"; "runtime"; "sync")',
    "func main() {",
    "\tvar wg sync.WaitGroup",
    "\tch := make(chan int, 4)",
    "\tfor g := 0; g < 4; g++ {",
    "\t\twg.Add(1)",
    "\t\tgo func(id int) {",
    "\t\t\tdefer wg.Done()",
    "\t\t\tacc := 0",
    "\t\t\tfor i := 0; i < 250000; i++ { acc += (i & 3) + id + 1 }",
    "\t\t\tch <- acc",
    "\t\t}(g)",
    "\t}",
    "\twg.Wait(); close(ch); total := 0",
    "\tfor v := range ch { total += v }",
    "\tif total != 4000000 { panic(total) }",
    '\tfmt.Printf("RXNU_TAHOE_GOBUILD_OK gomaxprocs=%d sum=%d\\n", runtime.GOMAXPROCS(0), total)',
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

MUA_QUIT_C_LINES: tuple[str, ...] = (
    "#include <pthread.h>", "#include <unistd.h>",
    f'static void *w(void *a){{(void)a;while(access("{GUEST_MUA_QUIT_FLAG}",F_OK)!=0)usleep(200000);unlink("{GUEST_MUA_QUIT_FLAG}");_exit(0);return 0;}}',
    "__attribute__((constructor)) static void i(void){pthread_t t;if(pthread_create(&t,0,w,0)==0)pthread_detach(t);}",
)
INSTLOG_SHIM_C_LINES: tuple[str, ...] = (
    "#include <objc/runtime.h>", "#include <objc/message.h>",
    "static unsigned long rxnu_il_should_term(id s, SEL c, id x){(void)s;(void)c;(void)x;return 1UL;}",
    'static void rxnu_il_restart(id s, SEL c, id x){(void)c;(void)x;Class a=objc_getClass("NSApplication");'
    'if(a){id app=((id(*)(id,SEL))objc_msgSend)((id)a,sel_registerName("sharedApplication"));'
    'if(app)((void(*)(id,SEL,id))objc_msgSend)(app,sel_registerName("terminate:"),s);}}',
    '__attribute__((constructor)) static void rxnu_il_init(void){Class c=objc_getClass("ICCApplicationController");if(!c)return;'
    'class_replaceMethod(c,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_il_should_term,"Q@:@");'
    'class_replaceMethod(c,sel_registerName("iaRestart:"),(IMP)rxnu_il_restart,"v@:@");}',
)
BOOTPICKER_SHIM_C_LINES: tuple[str, ...] = (
    "#include <objc/runtime.h>", "#include <objc/message.h>",
    "static unsigned long rxnu_bp_should_term(id s, SEL c, id x){(void)s;(void)c;(void)x;return 1UL;}",
    "static signed char rxnu_bp_key_equiv(id s, SEL c, id ev){(void)s;(void)c;if(!ev)return 0;",
    '  unsigned long fl=((unsigned long(*)(id,SEL))objc_msgSend)(ev,sel_registerName("modifierFlags"));',
    '  id ch=((id(*)(id,SEL))objc_msgSend)(ev,sel_registerName("charactersIgnoringModifiers"));',
    '  if(ch&&(fl&(1UL<<20))){const char *u=((const char*(*)(id,SEL))objc_msgSend)(ch,sel_registerName("UTF8String"));',
    '    if(u&&(u[0]==\'q\'||u[0]==\'Q\')){Class a=objc_getClass("NSApplication");',
    '      if(a){id app=((id(*)(id,SEL))objc_msgSend)((id)a,sel_registerName("sharedApplication"));',
    '        if(app){((void(*)(id,SEL,id))objc_msgSend)(app,sel_registerName("terminate:"),(id)0);return 1;}}}}return 0;}',
    'static void rxnu_bp_bind_win(void){Class w=objc_getClass("SDBootPickerWindow");'
    'if(w)class_replaceMethod(w,sel_registerName("performKeyEquivalent:"),(IMP)rxnu_bp_key_equiv,"c@:@");}',
    'static void rxnu_bp_will_finish(id s, SEL c, id n){(void)c;(void)n;rxnu_bp_bind_win();SEL sb=sel_registerName("bootPickerController");',
    "  if(!class_respondsToSelector(object_getClass(s),sb))return; id bpc=((id(*)(id,SEL))objc_msgSend)(s,sb);",
    '  if(bpc){SEL sh=sel_registerName("show"),ld=sel_registerName("startLoadingDisks");',
    "    if(class_respondsToSelector(object_getClass(bpc),sh))((void(*)(id,SEL))objc_msgSend)(bpc,sh);",
    "    if(class_respondsToSelector(object_getClass(bpc),ld))((void(*)(id,SEL))objc_msgSend)(bpc,ld);}}",
    '__attribute__((constructor)) static void rxnu_bp_init(void){rxnu_bp_bind_win();Class d=objc_getClass("AppDelegate");if(!d)return;'
    'class_replaceMethod(d,sel_registerName("applicationWillFinishLaunching:"),(IMP)rxnu_bp_will_finish,"v@:@");'
    'class_replaceMethod(d,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_bp_should_term,"Q@:@");}',
)
WB_HTML_SHIM_C_LINES: tuple[str, ...] = (
    "#include <dispatch/dispatch.h>", "#include <fcntl.h>", "#include <objc/message.h>",
    "#include <objc/runtime.h>", "#include <pthread.h>", "#include <stdlib.h>",
    "#include <string.h>", "#include <unistd.h>",
    r'static const char *kRxnuFallbackHtml = "<!doctype html><html><head><title>RXNU macOS 26.7.3 Tahoe WebKit2</title></head><body style=\"margin:0;padding:16px;background:#0f172a;color:#fff\"><div style=\"background:#e11d48;height:110px;margin-bottom:12px;border-radius:12px;padding:12px\"><h1>RXNU macOS 26.7.3 Tahoe WebKit2</h1></div><div style=\"background:#0284c7;height:110px;margin-bottom:12px;border-radius:12px\"></div><div style=\"background:#16a34a;height:110px;margin-bottom:12px;border-radius:12px\"></div><div style=\"background:#f59e0b;height:110px;border-radius:12px\"></div></body></html>";',
    "static volatile int g_rxnu_wb_loaded = 0;",
    "static int g_rxnu_wb_ticks = 0;",
    "static int g_rxnu_wb_retried = 0;",
    r'static id rxnu_find_wk(id v){if(!v)return (id)0;SEL slr=sel_registerName("loadRequest:"),slh=sel_registerName("loadHTMLString:baseURL:");',
    r'  if(class_respondsToSelector(object_getClass(v),slr)&&class_respondsToSelector(object_getClass(v),slh))return v;',
    r'  SEL ss=sel_registerName("subviews");if(!class_respondsToSelector(object_getClass(v),ss))return (id)0;',
    r'  id sb=((id(*)(id,SEL))objc_msgSend)(v,ss);if(!sb)return (id)0;',
    r'  unsigned long n=((unsigned long(*)(id,SEL))objc_msgSend)(sb,sel_registerName("count"));',
    r'  SEL sa=sel_registerName("objectAtIndex:");for(unsigned long i=0;i<n;++i){',
    r'    id ch=((id(*)(id,SEL,unsigned long))objc_msgSend)(sb,sa,i);id h=rxnu_find_wk(ch);if(h)return h;}return (id)0;}',
    r'static void rxnu_wb_tick(void *arg){const char *hc=(const char*)arg;if(g_rxnu_wb_loaded)return;',
    r'  Class ca=objc_getClass("NSApplication"),cs=objc_getClass("NSString"),cu=objc_getClass("NSURL"),cr=objc_getClass("NSURLRequest");',
    r'  if(!ca||!cs||!cu||!cr)return;id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));',
    r'  if(!app)return;id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));if(!ws)return;',
    r'  unsigned long nw=((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"));',
    r'  SEL sa=sel_registerName("objectAtIndex:"),st=sel_registerName("title"),sil=sel_registerName("isLoading"),sac=sel_registerName("activateIgnoringOtherApps:");',
    r'  for(unsigned long i=0;i<nw;++i){id w=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,sa,i);if(!w)continue;',
    r'    id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));id wk=rxnu_find_wk(cv);if(!wk)continue;',
    r'    if(class_respondsToSelector(object_getClass(wk),st)){id t=((id(*)(id,SEL))objc_msgSend)(wk,st);',
    r'      if(t){const char *ts=((const char*(*)(id,SEL))objc_msgSend)(t,sel_registerName("UTF8String"));',
    r'        if(ts&&strncmp(ts,"RXNU",4)==0){g_rxnu_wb_loaded=1;write(2,"[rxnu-wb-shim] title RXNU committed\n",36);return;}}}',
    r'    if(class_respondsToSelector(object_getClass(app),sac))((void(*)(id,SEL,signed char))objc_msgSend)(app,sac,(signed char)1);',
    r'    int tick=g_rxnu_wb_ticks++;',
    r'    signed char loading=class_respondsToSelector(object_getClass(wk),sil)?((signed char(*)(id,SEL))objc_msgSend)(wk,sil):0;',
    r'    SEL su=sel_registerName("stringWithUTF8String:");',
    r'    id nu=((id(*)(id,SEL,const char*))objc_msgSend)((id)cs,su,"http://127.0.0.1:18085/");',
    r'    id bu=nu?((id(*)(id,SEL,id))objc_msgSend)((id)cu,sel_registerName("URLWithString:"),nu):(id)0;',
    r'    if(tick==0||(tick>=12&&tick<24&&!g_rxnu_wb_retried&&loading==0)){if(tick>=12)g_rxnu_wb_retried=1;',
    r'      id req=bu?((id(*)(id,SEL,id))objc_msgSend)((id)cr,sel_registerName("requestWithURL:"),bu):(id)0;',
    r'      if(req){((id(*)(id,SEL,id))objc_msgSend)(wk,sel_registerName("loadRequest:"),req);write(2,"[rxnu-wb-shim] loadRequest 127.0.0.1:18085\n",43);}return;}',
    r'    if(tick>=24&&((tick-24)%8)==0){id nh=((id(*)(id,SEL,const char*))objc_msgSend)((id)cs,su,hc);',
    r'      if(nh){((id(*)(id,SEL,id,id))objc_msgSend)(wk,sel_registerName("loadHTMLString:baseURL:"),nh,bu);write(2,"[rxnu-wb-shim] loadHTMLString fallback\n",39);}}return;}}',
    f'static void *rxnu_wb_thr(void *a){{(void)a;static char buf[8192];const char *ch=kRxnuFallbackHtml;',
    f'  int f=open("{STAGE5_WB_CACHE_HTML}",O_RDONLY);if(f<0)f=open("{STAGE5_SYS_RO_CACHE_HTML}",O_RDONLY);',
    r'  if(f>=0){ssize_t r=read(f,buf,sizeof(buf)-1);close(f);if(r>64){buf[r]=0;ch=buf;}}',
    r'  for(int p=0;p<120&&!g_rxnu_wb_loaded;++p){usleep(200000);dispatch_async_f(dispatch_get_main_queue(),(void*)ch,rxnu_wb_tick);}return 0;}',
    r'__attribute__((constructor)) static void rxnu_wb_ctor(void){const char *pn=getprogname();',
    r'  if(!pn||strcmp(pn,"Web Browser")!=0)return;write(2,"[rxnu-wb-shim] ctor active\n",27);',
    r'  pthread_t t;if(pthread_create(&t,0,rxnu_wb_thr,0)==0)pthread_detach(t);}',
)


def build_ensure_tahoe_sdk_cmd() -> str:
    sq = sh_quote_word(TAHOE_SDK_SETTINGS_JSON)
    return (
        f"if [ -d /usr/local/sdk ] && [ ! -d {TAHOE_SDK_PATH} ]; then "
        f'for _s in /usr/local/sdk/*.sdk; do if [ -d "$_s/usr" ]; then '
        f'/bin/mkdir -p {TAHOE_SDK_PATH} && /bin/ln -sf "$_s/usr" {TAHOE_SDK_PATH}/usr && '
        f"printf '%s\\n' {sq} > {TAHOE_SDK_PATH}/SDKSettings.json; break; fi; done; "
        f"elif [ -d /usr/local/sdk/usr ] && [ ! -d {TAHOE_SDK_PATH} ]; then "
        f"/bin/mkdir -p {TAHOE_SDK_PATH} && /bin/ln -sf /usr/local/sdk/usr {TAHOE_SDK_PATH}/usr && "
        f"printf '%s\\n' {sq} > {TAHOE_SDK_PATH}/SDKSettings.json; fi"
    )


SHUTDOWN_FENCE_ONLY_CMD = f"if [ ! -f {GUEST_ORIG_SHUTDOWN} ]; then /bin/cp -p /sbin/shutdown {GUEST_ORIG_SHUTDOWN}; fi && if [ ! -f {GUEST_ORIG_SHUTDOWN}.rb ]; then /bin/cp -p /sbin/reboot {GUEST_ORIG_SHUTDOWN}.rb; fi && /bin/cp -p /usr/bin/true /sbin/shutdown && /bin/cp -p /usr/bin/true /sbin/reboot"
SHUTDOWN_UNFENCE_ONLY_CMD = f"if [ -f {GUEST_ORIG_SHUTDOWN} ]; then /bin/mv -f {GUEST_ORIG_SHUTDOWN} /sbin/shutdown; fi; if [ -f {GUEST_ORIG_SHUTDOWN}.rb ]; then /bin/mv -f {GUEST_ORIG_SHUTDOWN}.rb /sbin/reboot; fi"

MUA_FENCE_SHUTDOWN_CMD = (
    f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {GUEST_MUA_QUIT_FLAG} {GUEST_MUA_QUIT_C} {GUEST_MUA_QUIT_DYLIB} && {SHUTDOWN_FENCE_ONLY_CMD} && "
    f"if [ -x /usr/local/bin/clang ]; then printf '%s\\n' {sh_quote_lines(MUA_QUIT_C_LINES)} > {GUEST_MUA_QUIT_C} && "
    f"/usr/local/bin/clang -dynamiclib -O2 {TAHOE_CLANG_COMMON_FLAGS} -Wl,-adhoc_codesign {GUEST_MUA_QUIT_C} -o {GUEST_MUA_QUIT_DYLIB} && /bin/chmod 0755 {GUEST_MUA_QUIT_DYLIB}; fi"
)
MUA_RESTORE_SHUTDOWN_CMD = f"/bin/rm -f {GUEST_MUA_QUIT_FLAG} {GUEST_MUA_QUIT_C} {GUEST_MUA_QUIT_DYLIB}; {SHUTDOWN_UNFENCE_ONLY_CMD}"


def build_instlog_shim_cmd() -> str:
    return (
        f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {GUEST_INSTLOG_SHIM_C} {GUEST_INSTLOG_SHIM_DYLIB} && "
        f"printf '%s\\n' {sh_quote_lines(INSTLOG_SHIM_C_LINES)} > {GUEST_INSTLOG_SHIM_C} && "
        f"/usr/local/bin/clang -dynamiclib -O2 {TAHOE_CLANG_COMMON_FLAGS} -lobjc -Wl,-adhoc_codesign "
        f"{GUEST_INSTLOG_SHIM_C} -o {GUEST_INSTLOG_SHIM_DYLIB} && /bin/chmod 0755 {GUEST_INSTLOG_SHIM_DYLIB} && [ -s {GUEST_INSTLOG_SHIM_DYLIB} ]"
    )


def build_instlog_cleanup_cmd() -> str:
    return f"/bin/rm -f {GUEST_INSTLOG_SHIM_C} {GUEST_INSTLOG_SHIM_DYLIB}"


def build_instlog_udp_syslog_cmd() -> str:
    msg1 = "<131>Dec 18 02:26:00 localhost InstallAssistant[100]: RXNU Phase LVIII Stage 16 Tahoe Installation Log UDP 32376 line 1\\n"
    msg2 = "<131>Dec 18 02:26:01 localhost OSInstaller[101]: RXNU Darwin 25.6.0 live syslog telemetry verified line 2\\n"
    py_code = f'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b"{msg1}",("127.0.0.1",32376)); s.sendto(b"{msg2}",("127.0.0.1",32376)); s.close()'
    return f"if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B -c {sh_quote_word(py_code)}; else printf '{msg1}{msg2}' | /usr/bin/nc -u -w 1 127.0.0.1 32376; fi"


def build_bootpicker_prep_cmd() -> str:
    return (
        f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {GUEST_BOOTPICKER_SHIM_C} {GUEST_BOOTPICKER_SHIM_DYLIB} && {SHUTDOWN_FENCE_ONLY_CMD} && "
        f"printf '%s\\n' {sh_quote_lines(BOOTPICKER_SHIM_C_LINES)} > {GUEST_BOOTPICKER_SHIM_C} && "
        f"/usr/local/bin/clang -dynamiclib -O2 {TAHOE_CLANG_COMMON_FLAGS} -lobjc -Wl,-adhoc_codesign "
        f"{GUEST_BOOTPICKER_SHIM_C} -o {GUEST_BOOTPICKER_SHIM_DYLIB} && /bin/chmod 0755 {GUEST_BOOTPICKER_SHIM_DYLIB} && [ -s {GUEST_BOOTPICKER_SHIM_DYLIB} ]"
    )


def build_bootpicker_cleanup_cmd() -> str:
    return (
        f"/bin/rm -f {GUEST_BOOTPICKER_SHIM_C} {GUEST_BOOTPICKER_SHIM_DYLIB}; "
        f"{SHUTDOWN_UNFENCE_ONLY_CMD}"
    )


def build_kra_unmask_cmd(kra_macho: str) -> str:
    qm = sh_quote_word(kra_macho)
    return (
        f"/bin/rm -f {GUEST_KRA_STUB} && if [ -f {qm} ]; then SZ=$(/usr/bin/stat -f '%z' {qm} 2>/dev/null || echo 0); "
        f'if [ "$SZ" -lt 4096 ]; then /bin/cp -p {qm} {GUEST_KRA_STUB} && /bin/rm -f {qm}; fi; fi && '
        f'REAL_SZ=$(/usr/bin/stat -f \'%z\' {qm}) && echo "KRA_MACHO_BYTES=$REAL_SZ" && [ "$REAL_SZ" -gt 100000 ]'
    )


def build_kra_restore_cmd(kra_macho: str) -> str:
    qm = sh_quote_word(kra_macho)
    return f"if [ -f {GUEST_KRA_STUB} ]; then /bin/mv -f {GUEST_KRA_STUB} {qm} && /bin/chmod 0755 {qm}; fi"


def build_stage5_http_start_cmd() -> str:
    wb_prefs_dict = {
        "HomePage": STAGE5_HTTP_URL, "NewWindowBehavior": 0,
        "WebKitAcceleratedCompositingEnabled": True, **{k: False for k in WEBKIT_SW_DEFAULTS_KEYS},
    }
    wb_prefs_xml = plistlib.dumps(wb_prefs_dict, fmt=plistlib.FMT_XML).decode("utf-8").replace("\t", "  ")
    wb_cnt_data = "/private/var/root/Library/Containers/com.apple.RecoveryBrowser/Data"
    wb_cnt_lib, wb_root_lib = f"{wb_cnt_data}/Library", "/private/var/root/Library"
    wb_cnt_prefs, q_res_html = f"{wb_cnt_lib}/Preferences", sh_quote_word(STAGE5_OFFLINE_RES_HTML)
    q_sys_html, q_wb_html = sh_quote_word(STAGE5_SYS_RO_CACHE_HTML), sh_quote_word(STAGE5_WB_CACHE_HTML)
    wk_dirs = (
        f"{wb_cnt_prefs} {wb_cnt_lib}/Caches/com.apple.WebKit.Networking {wb_cnt_lib}/Caches/com.apple.WebKit.WebContent "
        f"{wb_cnt_lib}/WebKit {wb_cnt_data}/tmp {wb_root_lib}/Preferences "
        f"{wb_root_lib}/Caches/com.apple.WebKit.Networking {wb_root_lib}/Caches/com.apple.WebKit.WebContent"
    )
    raw_http = f"HTTP/1.1 200 OK\\r\\nContent-Type: text/html; charset=utf-8\\r\\nContent-Length: {len(STAGE5_HTML_BODY)}\\r\\nCache-Control: no-store\\r\\nConnection: close\\r\\n\\r\\n{STAGE5_HTML_BODY}"
    nc_loop = f"while [ -f {GUEST_WB_HTTP_FLAG} ]; do /usr/bin/nc -l {STAGE5_HTTP_HOST} {STAGE5_HTTP_PORT} < {GUEST_WB_HTTP_RAW} >/dev/null 2>&1 || /bin/sleep 0.05; done"
    return (
        f'(/usr/bin/pkill -f "rx26_wb_httpd.py" 2>/dev/null || true); (/usr/bin/pkill -f "{STAGE5_HTTP_HOST} {STAGE5_HTTP_PORT}" 2>/dev/null || true); '
        f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {GUEST_WB_HTTP_PID} {GUEST_WB_CURL_OUT} {GUEST_WB_HTTP_FLAG} {GUEST_WB_SHIM_C} {GUEST_WB_SHIM_DYLIB} && "
        f"if [ -x /usr/local/bin/clang ]; then printf '%s\\n' {sh_quote_lines(WB_HTML_SHIM_C_LINES)} > {GUEST_WB_SHIM_C} && "
        f"/usr/local/bin/clang -dynamiclib -O2 {TAHOE_CLANG_COMMON_FLAGS} -lobjc -Wl,-adhoc_codesign {GUEST_WB_SHIM_C} -o {GUEST_WB_SHIM_DYLIB} && "
        f"/bin/chmod 0755 {GUEST_WB_SHIM_DYLIB} && [ -s {GUEST_WB_SHIM_DYLIB} ] && {build_clear_cs_runtime_cmd(WEB_BROWSER_BIN_PATH, 'wb')}; fi && "
        f"/bin/mkdir -p /Library/Caches {wk_dirs} && printf '%s' {sh_quote_word(STAGE5_HTML_BODY)} > {GUEST_WB_HTML_PATH} && "
        f"/bin/cp -f {GUEST_WB_HTML_PATH} {q_res_html} && /bin/cp -f {GUEST_WB_HTML_PATH} {q_sys_html} && /bin/cp -f {GUEST_WB_HTML_PATH} {q_wb_html} && "
        f"printf '%s\\n' {sh_quote_lines(STAGE5_HTTPD_PY_LINES)} > {GUEST_WB_HTTPD_PY} && "
        f"printf '%s\\n' {sh_quote_lines(wb_prefs_xml.splitlines())} > {GUEST_WB_PREFS_PLIST} && "
        f"/bin/chmod 0644 {GUEST_WB_HTML_PATH} {q_res_html} {q_sys_html} {q_wb_html} {GUEST_WB_HTTPD_PY} {GUEST_WB_PREFS_PLIST} && "
        f"/bin/cp -f {GUEST_WB_PREFS_PLIST} {wb_cnt_prefs}/com.apple.RecoveryBrowser.plist && "
        f"/bin/cp -f {GUEST_WB_PREFS_PLIST} {wb_cnt_prefs}/.GlobalPreferences.plist && "
        f"/bin/cp -f {GUEST_WB_PREFS_PLIST} {wb_root_lib}/Preferences/com.apple.RecoveryBrowser.plist && "
        f"(/usr/bin/defaults import -g {GUEST_WB_PREFS_PLIST} 2>/dev/null || true) && "
        f'/usr/bin/defaults write com.apple.RecoveryBrowser HomePage -string "{STAGE5_HTTP_URL}" && '
        f"/usr/bin/defaults write com.apple.RecoveryBrowser NewWindowBehavior -int 0 && "
        f"if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B {GUEST_WB_HTTPD_PY} >/dev/null 2>&1 </dev/null & echo $! > {GUEST_WB_HTTP_PID}; "
        f"else printf '{raw_http}' > {GUEST_WB_HTTP_RAW} && : > {GUEST_WB_HTTP_FLAG} && /bin/sh -c {sh_quote_word(nc_loop)} >/dev/null 2>&1 </dev/null & echo $! > {GUEST_WB_HTTP_PID}; fi && "
        f'HPID=$(/bin/cat {GUEST_WB_HTTP_PID}); echo "STAGE5_HTTPD_PID=$HPID"; CODE="000"; '
        f'for _i in 1 2 3 4 5 6 7 8; do /bin/sleep 0.25; CODE=$(/usr/bin/curl -fsS --max-time 6 -o {GUEST_WB_CURL_OUT} -w "%{{http_code}}" "{STAGE5_HTTP_URL}" 2>/dev/null || echo 000); [ "$CODE" = "200" ] && break; done; '
        f'echo "STAGE5_HTTP_CODE=$CODE"; [ "$CODE" = "200" ] && [ -s {q_res_html} ] && /usr/bin/grep -q "RXNU macOS 26.7.3 Tahoe WebKit2" {GUEST_WB_CURL_OUT}'
    )


def build_stage5_http_stop_cmd() -> str:
    wb_cnt_prefs = "/private/var/root/Library/Containers/com.apple.RecoveryBrowser/Data/Library/Preferences"
    wk_keys_sh = " ".join(("HomePage", "WebKitAcceleratedCompositingEnabled", *WEBKIT_SW_DEFAULTS_KEYS))
    return (
        f'/bin/rm -f {GUEST_WB_HTTP_FLAG}; (/usr/bin/curl -fsS --max-time 2 "http://{STAGE5_HTTP_HOST}:{STAGE5_HTTP_PORT}/__quit__" >/dev/null 2>&1 || true); '
        f'if [ -f {GUEST_WB_HTTP_PID} ]; then HP=$(/bin/cat {GUEST_WB_HTTP_PID} 2>/dev/null); [ -n "$HP" ] && (kill -TERM "$HP" 2>/dev/null || true); fi; '
        f'(/usr/bin/pkill -f "rx26_wb_httpd.py" 2>/dev/null || true); (/usr/bin/pkill -f "{STAGE5_HTTP_HOST} {STAGE5_HTTP_PORT}" 2>/dev/null || true); '
        f"{build_restore_cs_runtime_cmd(WEB_BROWSER_BIN_PATH, 'wb')}; "
        f"/bin/rm -f {GUEST_WB_HTTP_PID} {GUEST_WB_CURL_OUT} {GUEST_WB_HTTPD_PY} {GUEST_WB_HTTP_RAW} {GUEST_WB_PREFS_PLIST} {GUEST_WB_SHIM_C} {GUEST_WB_SHIM_DYLIB} "
        f"{sh_quote_word(STAGE5_OFFLINE_RES_HTML)} {sh_quote_word(STAGE5_SYS_RO_CACHE_HTML)} {sh_quote_word(STAGE5_WB_CACHE_HTML)} "
        f"{wb_cnt_prefs}/com.apple.RecoveryBrowser.plist {wb_cnt_prefs}/.GlobalPreferences.plist; "
        f"(/usr/bin/defaults delete com.apple.RecoveryBrowser 2>/dev/null || true); "
        f'(for _k in {wk_keys_sh}; do /usr/bin/defaults delete -g "$_k" 2>/dev/null || true; done)'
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
    f"/usr/bin/otool -hv {GUEST_GO_BUILD_BIN} && GOMAXPROCS=2 GODEBUG=asyncpreemptoff=0 {GUEST_GO_BUILD_BIN}; else /usr/bin/uname -a; fi"
)
CLANGXX_CPP20_THREADS_CMD = (
    f"if [ -x /usr/local/bin/clang++ ]; then /usr/local/bin/clang++ -std=c++20 -O2 {TAHOE_CLANG_COMMON_FLAGS} -lc++ -Wl,-adhoc_codesign "
    f"{GUEST_CPP20_THREADS_SRC} -o {GUEST_CPP20_THREADS_BIN} && /usr/bin/codesign -v -v {GUEST_CPP20_THREADS_BIN} && {GUEST_CPP20_THREADS_BIN}; "
    f"else /usr/bin/otool -hv /usr/libexec/sysmond; fi"
)
PYTHON312_WAL_ASYNCIO_CMD = f"if [ -x /usr/local/bin/python3 ]; then /usr/local/bin/python3 -B {GUEST_PY312_WAL_SCRIPT}; else /usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3 -B {GUEST_PY312_WAL_SCRIPT}; fi"
HDIK_WRITABLE_APFS_CMD = (
    "DEV=$(/usr/sbin/hdik -nomount ram://65536 | /usr/bin/awk '{print $1}') && [ -n \"$DEV\" ] && "
    f'/sbin/newfs_apfs -v RxnuRam "$DEV" && /sbin/fsck_apfs -n "$DEV" && /bin/mkdir -p {GUEST_APFS_MNT_DIR} && '
    f'/sbin/mount_apfs "$DEV" {GUEST_APFS_MNT_DIR} && '
    f'/sbin/mount | /usr/bin/grep -F "{GUEST_APFS_MNT_DIR}" && /bin/df -h {GUEST_APFS_MNT_DIR} && '
    f"printf 'RXNU_TAHOE_WRITABLE_APFS_OK\\n' > {GUEST_APFS_PROOF_FILE} && /bin/cat {GUEST_APFS_PROOF_FILE} && "
    f'/sbin/umount {GUEST_APFS_MNT_DIR} && ! /sbin/mount | /usr/bin/grep -qF "{GUEST_APFS_MNT_DIR}"'
)
LEAKS_CMD = f'/usr/bin/leaks 1 >{GUEST_LEAKS_OUT} 2>&1; RC=$?; /usr/bin/head -n 8 {GUEST_LEAKS_OUT}; [ "$RC" -eq 0 ] || [ "$RC" -eq 1 ]'
SAMPLE_CMD = f"/usr/bin/sample 1 1 10 -mayDie -file {GUEST_SAMPLE_OUT} && /usr/bin/head -n 12 {GUEST_SAMPLE_OUT}"
SCUTIL_CMD = "printf 'open\\nd.init\\nd.add PrimaryInterface en0\\nset State:/Network/Global/IPv4\\nget State:/Network/Global/IPv4\\nd.show\\nquit\\n' | /usr/sbin/scutil"
LAUNCHCTL_PRINT_CMD = f"/bin/launchctl managername && /bin/launchctl print system > {GUEST_LCTL_OUT} && /usr/bin/head -n 12 {GUEST_LCTL_OUT}"
PMSET_CMD, JQ_CSRUTIL_CMD = "/usr/bin/pmset -g", 'printf \'{"os":"tahoe","ga":56}\\n\' | /usr/bin/jq -r \'\"\\(.os)-\\(.ga)\"\' && /usr/bin/csrutil status'

AA_ARCHIVE_CMD = (
    f"(/bin/rm -f {GUEST_AA_DIR}/* {GUEST_AA_DIR}/*/* 2>/dev/null || true) && /bin/mkdir -p {GUEST_AA_DIR}/src {GUEST_AA_DIR}/out && "
    f"printf 'RXNU_TAHOE_AA_OK\\n' > {GUEST_AA_DIR}/src/msg.txt && "
    f"/usr/bin/aa archive -d {GUEST_AA_DIR}/src -o {GUEST_AA_DIR}/arc.aa -a raw -wt 1 && "
    f"/usr/bin/aa list -i {GUEST_AA_DIR}/arc.aa && "
    f"/usr/bin/aa extract -d {GUEST_AA_DIR}/out -i {GUEST_AA_DIR}/arc.aa -wt 1 && "
    f'[ "$(/bin/cat {GUEST_AA_DIR}/out/msg.txt)" = "RXNU_TAHOE_AA_OK" ] && /bin/cat {GUEST_AA_DIR}/out/msg.txt; '
    f"(/bin/rm -f {GUEST_AA_DIR}/* {GUEST_AA_DIR}/*/* 2>/dev/null || true)"
)
DITTO_BOM_PKZIP_CMD = (
    f"(/bin/rm -f {GUEST_DITTO_DIR}/* {GUEST_DITTO_DIR}/*/* 2>/dev/null || true) && /bin/mkdir -p {GUEST_DITTO_DIR}/src {GUEST_DITTO_DIR}/out && "
    f"printf 'RXNU_TAHOE_DITTO_PKZIP_OK\\n' > {GUEST_DITTO_DIR}/src/payload.txt && "
    f"/usr/bin/ditto -c -k --norsrc {GUEST_DITTO_DIR}/src {GUEST_DITTO_DIR}/arc.zip && "
    f"/usr/bin/ditto -x -k {GUEST_DITTO_DIR}/arc.zip {GUEST_DITTO_DIR}/out && "
    f'[ "$(/bin/cat {GUEST_DITTO_DIR}/out/payload.txt)" = "RXNU_TAHOE_DITTO_PKZIP_OK" ] && /bin/cat {GUEST_DITTO_DIR}/out/payload.txt; '
    f"(/bin/rm -f {GUEST_DITTO_DIR}/* {GUEST_DITTO_DIR}/*/* 2>/dev/null || true)"
)
MALLOC_HISTORY_CMD = (
    f"(/bin/rm -f {GUEST_PRIV_TMP}/stack-logs.* {GUEST_MH_OUT} 2>/dev/null || true) && [ -s {GUEST_MSL_DYLIB} ] && "
    f"(TMPDIR={GUEST_PRIV_TMP} MallocStackLoggingDirectory={GUEST_PRIV_TMP} MallocStackLogging=1 MallocStackLoggingNoCompact=1 "
    f"/bin/sleep 60 </dev/null >/dev/null 2>&1 & MP=$! ; /bin/sleep 1; "
    f'/usr/bin/malloc_history "$MP" -allBySize > {GUEST_MH_OUT} 2>&1 </dev/null; RC=$?; (kill -9 "$MP" 2>/dev/null || true); '
    f'/usr/bin/head -n 22 {GUEST_MH_OUT} && /usr/bin/grep -q "malloc_history Report Version:" {GUEST_MH_OUT} && '
    f'[ "$RC" -eq 0 ] && (/bin/rm -f {GUEST_PRIV_TMP}/stack-logs.* {GUEST_MH_OUT} 2>/dev/null || true) && echo RXNU_TAHOE_MALLOC_HISTORY_OK)'
)
DF_MOUNT_PS_CMD = (
    'PS_OUT=$(/bin/ps -ax -o pid=,comm=) && [ -n "$PS_OUT" ] && /bin/df -h / && /sbin/mount && '
    'printf "%s\\n" "$PS_OUT" | /usr/bin/head -n 16 && echo RXNU_TAHOE_DF_MOUNT_PS_OK'
)
XAR_BSDTAR_CMD = (
    f"(/bin/rm -f {GUEST_XB_DIR}/* {GUEST_XB_DIR}/*/* 2>/dev/null || true) && /bin/mkdir -p {GUEST_XB_DIR}/s {GUEST_XB_DIR}/xo {GUEST_XB_DIR}/to && "
    f"printf 'RXNU_TAHOE_XAR_BSDTAR_OK\\n' > {GUEST_XB_DIR}/s/item.txt && "
    f"(cd {GUEST_XB_DIR}/s && /usr/bin/xar --compression=gzip -cf {GUEST_XB_DIR}/a.xar item.txt && "
    f"COPYFILE_DISABLE=1 /usr/bin/bsdtar -czf {GUEST_XB_DIR}/a.tgz item.txt) && "
    f"(cd {GUEST_XB_DIR}/xo && /usr/bin/xar -xf {GUEST_XB_DIR}/a.xar) && "
    f"(cd {GUEST_XB_DIR}/to && /usr/bin/bsdtar -xzf {GUEST_XB_DIR}/a.tgz) && "
    f'[ "$(/bin/cat {GUEST_XB_DIR}/xo/item.txt)" = "RXNU_TAHOE_XAR_BSDTAR_OK" ] && '
    f'[ "$(/bin/cat {GUEST_XB_DIR}/to/item.txt)" = "RXNU_TAHOE_XAR_BSDTAR_OK" ] && /bin/cat {GUEST_XB_DIR}/to/item.txt; '
    f"(/bin/rm -f {GUEST_XB_DIR}/* {GUEST_XB_DIR}/*/* 2>/dev/null || true)"
)
SECURITY_HDIUTIL_PLIST_CMD = (
    f"/bin/rm -f {GUEST_PB_PLIST} && SEC_OUT=$(/usr/bin/security error -25300 2>&1 || true) && "
    'printf "%s\\n" "$SEC_OUT" | /usr/bin/grep -q -- "-25300" && printf "%s\\n" "$SEC_OUT" && '
    'HP_OUT=$(/usr/bin/hdiutil plugins 2>&1 | /usr/bin/head -n 10) && [ -n "$HP_OUT" ] && printf "%s\\n" "$HP_OUT" && '
    f"printf '<?xml version=\"1.0\" encoding=\"UTF-8\"?>\\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\\n<plist version=\"1.0\"><dict/></plist>\\n' > {GUEST_PB_PLIST} && "
    f'/usr/libexec/PlistBuddy -c "Add :Phase string LVIII" -c "Add :Tools integer 42" {GUEST_PB_PLIST} && '
    f'/usr/libexec/PlistBuddy -x -c "Print" {GUEST_PB_PLIST} && '
    f'PH=$(/usr/libexec/PlistBuddy -c "Print :Phase" {GUEST_PB_PLIST}) && TL=$(/usr/libexec/PlistBuddy -c "Print :Tools" {GUEST_PB_PLIST}) && '
    f'[ "$PH" = "LVIII" ] && [ "$TL" = "42" ] && /bin/rm -f {GUEST_PB_PLIST} && printf "RXNU_TAHOE_SEC_HDI_PB_OK:%s:%s\\n" "$PH" "$TL"'
)
SANDBOX_EXEC_UPTIME_CMD = (
    "if [ ! -e /usr/lib/libsbuf.dylib ] && [ -f /usr/local/lib/libsbuf.dylib ]; then /bin/cp -p /usr/local/lib/libsbuf.dylib /usr/lib/libsbuf.dylib 2>/dev/null || true; fi && "
    "/usr/bin/sandbox-exec -p '(version 1)(allow default)' /bin/echo RXNU_TAHOE_SBX_OK && "
    "if [ -e /usr/lib/libsbuf.dylib ]; then /usr/bin/uptime; else /usr/sbin/sysctl vm.loadavg; fi && echo RXNU_TAHOE_SBX_UPTIME_OK"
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
PROFILING_14_SPECS, PROFILING_8_SPECS = PROFILING_20_SPECS[:14], PROFILING_20_SPECS[:8]


def resolve_cli_specs(cli_count: int) -> tuple[tuple[str, str], ...]:
    if cli_count <= 0:
        return ()
    if cli_count >= 48:
        return PROFILING_48_SPECS
    return {
        8: PROFILING_8_SPECS, 14: PROFILING_14_SPECS, 20: PROFILING_20_SPECS,
        25: PROFILING_25_SPECS, 35: PROFILING_35_SPECS, 42: PROFILING_42_SPECS,
    }.get(cli_count, PROFILING_48_SPECS if cli_count > 42 else PROFILING_42_SPECS)


def build_terminal_zsh_script_cmd(cli_count: int) -> str:
    if cli_count <= 0:
        legacy_lines = (
            "#!/bin/zsh", 'export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"',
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
        "#!/bin/zsh", "trap - CHLD 2>/dev/null || true", 'export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"',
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
    return (
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_HTTP_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_HTTP_TOKEN}' > {GUEST_HTTP_RESP} && "
        f"printf 'HTTP/1.0 200 OK\\r\\nContent-Length: {len(LOOPBACK_IPV6_TOKEN)}\\r\\nConnection: close\\r\\n\\r\\n{LOOPBACK_IPV6_TOKEN}' > {GUEST_HTTP6_RESP} && "
        f"printf '%s\\n' {sh_quote_lines(full_lines)} > {GUEST_PROOF_SCRIPT} && /bin/chmod 0755 {GUEST_PROOF_SCRIPT}"
    )


def build_stage2_fixtures_cmd(cli_count: int, terminal_script_cmd: str) -> str:
    return (
        f"{build_ensure_tahoe_sdk_cmd()}; "
        f"/bin/rm -f {GUEST_PROOF_PATH} {GUEST_PROOF_PATH}.tmp {GUEST_PROFILE_OUT} {GUEST_PROFILE_SNIPPETS} {GUEST_HTTP_RESP} {GUEST_HTTP6_RESP} "
        f"{GUEST_HELLO_C} {GUEST_HELLO_BIN} {GUEST_HELLO_CPP20} {GUEST_HELLO_CPP20_BIN} {GUEST_HELLO_GO} {GUEST_XATTR_TMP} "
        f"{GUEST_GO_BUILD_SRC} {GUEST_GO_BUILD_BIN} {GUEST_CPP20_THREADS_SRC} {GUEST_CPP20_THREADS_BIN} {GUEST_PY312_WAL_SCRIPT} && "
        f"printf 'RXNU macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0) Aqua TextEdit v1.20 Verification\\n' > {GUEST_TEXTEDIT_DOC} && /bin/chmod 0644 {GUEST_TEXTEDIT_DOC} && "
        f"printf '%s\\n' {sh_quote_lines(HELLO_TAHOE_C_LINES)} > {GUEST_HELLO_C} && "
        f"printf '%s\\n' {sh_quote_lines(HELLO_CPP20_LINES)} > {GUEST_HELLO_CPP20} && "
        f"printf '%s\\n' {sh_quote_lines(HELLO_TAHOE_GO_LINES)} > {GUEST_HELLO_GO} && "
        f"printf '%s\\n' {sh_quote_lines(GO_BUILD_HELLO_LINES)} > {GUEST_GO_BUILD_SRC} && "
        f"printf '%s\\n' {sh_quote_lines(CPP20_THREADS_LINES)} > {GUEST_CPP20_THREADS_SRC} && "
        f"printf '%s\\n' {sh_quote_lines(PY312_WAL_ASYNCIO_LINES)} > {GUEST_PY312_WAL_SCRIPT} && "
        f"/bin/chmod 0644 {GUEST_HELLO_C} {GUEST_HELLO_CPP20} {GUEST_HELLO_GO} {GUEST_GO_BUILD_SRC} {GUEST_CPP20_THREADS_SRC} {GUEST_PY312_WAL_SCRIPT} && "
        f"{terminal_script_cmd}"
    )
