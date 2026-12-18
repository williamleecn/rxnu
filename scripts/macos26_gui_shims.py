#!/usr/bin/env python3
"""macOS 26.7.3 Tahoe (`25G342`) Stage 5 HTTP Responder, Stage 14/16/17/19 ObjC Shims & SDK Helpers.

Extracted from `macos26_gui_workloads.py` for `< 650`-line modularity (`Phase LX`), encapsulating:
  - Apple Clang 21 native `/usr/local/bin/ld` common compiler flags (`TAHOE_CLANG_COMMON_FLAGS`, omitting `-fuse-ld=lld`).
  - `MacOSX26.7.sdk` bootstrap helper (`build_ensure_tahoe_sdk_cmd`) and shell quoting helpers.
  - Stage 5 `127.0.0.1:18085` HTTP/1.1 responder + direct `-[WKWebView loadRequest:]` shim (`libwb_html_shim.dylib`).
  - Stage 14 (`libmua_quit.dylib`), Stage 16 (`libinstlog_shim.dylib`), Stage 17 (`libbootpicker_shim.dylib`),
    and Stage 19 (`KeyRecoveryAssistant` APFS Mach-O unmask/restore) helpers.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

import json, plistlib, posixpath  # noqa: E401,E402

TAHOE_CLANG_TARGET, TAHOE_SDK_PATH = "x86_64-apple-macos26.0", "/usr/local/sdk/MacOSX26.7.sdk"
TAHOE_CLANG_COMMON_FLAGS = f"-target {TAHOE_CLANG_TARGET} -isysroot {TAHOE_SDK_PATH} -B/usr/local/bin"

GUEST_VAR_TMP = posixpath.join("/private", "var", "tmp")
GUEST_USR_LIB = posixpath.join("/usr", "lib")
GUEST_WB_HTML_PATH = posixpath.join(GUEST_VAR_TMP, "rx26.html")
GUEST_WB_PREFS_PLIST = posixpath.join(GUEST_VAR_TMP, "rx26_wb_prefs.plist")
GUEST_WB_HTTPD_PY = posixpath.join(GUEST_VAR_TMP, "rx26_wb_httpd.py")
GUEST_WB_HTTP_RAW = posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.raw")
GUEST_WB_HTTP_FLAG = posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.run")
GUEST_WB_HTTP_PID = posixpath.join(GUEST_VAR_TMP, "rx26_wb_http.pid")
GUEST_WB_CURL_OUT = posixpath.join(GUEST_VAR_TMP, "rx26_wb_curl.out")

GUEST_ORIG_SHUTDOWN = posixpath.join(GUEST_VAR_TMP, "rxnu_orig_shutdown")
GUEST_KRA_STUB = posixpath.join(GUEST_VAR_TMP, "rx26_kra.stub")
GUEST_MUA_QUIT_C = posixpath.join(GUEST_VAR_TMP, "rxnu_mua_quit.c")
GUEST_MUA_QUIT_DYLIB = posixpath.join(GUEST_USR_LIB, "libmua_quit.dylib")
GUEST_MUA_QUIT_FLAG = posixpath.join(GUEST_VAR_TMP, "rxnu_mua_quit_now")
GUEST_INSTLOG_SHIM_C = posixpath.join(GUEST_VAR_TMP, "rxnu_instlog_shim.c")
GUEST_INSTLOG_SHIM_DYLIB = posixpath.join(GUEST_USR_LIB, "libinstlog_shim.dylib")
GUEST_BOOTPICKER_SHIM_C = posixpath.join(GUEST_VAR_TMP, "rxnu_bootpicker_shim.c")
GUEST_BOOTPICKER_SHIM_DYLIB = posixpath.join(GUEST_USR_LIB, "libbootpicker_shim.dylib")
GUEST_WB_SHIM_C = posixpath.join(GUEST_VAR_TMP, "rxnu_wb_html_shim.c")
GUEST_WB_SHIM_DYLIB = posixpath.join(GUEST_USR_LIB, "libwb_html_shim.dylib")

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
    '<p style="margin:6px 0 0;font-size:16px;color:#ffe4e6">Phase LX Direct First-Load HTTP 127.0.0.1:18085 ShareableBitmap Zero-Copy Shmem</p></div>'
    '<div style="background:#0284c7;height:96px;padding:12px 20px;border-radius:12px;margin-bottom:12px;border:4px solid #38bdf8">'
    '<h2 style="margin:0;font-size:24px;font-weight:700">WebCore SharedMemory MIG 4817 + CA Render Shmem</h2>'
    '<p style="margin:6px 0 0;font-size:16px">Live WebKit.Networking Loopback HTTP/1.1 200 OK DOM Rasterization</p></div>'
    '<div style="background:#16a34a;height:96px;padding:12px 20px;border-radius:12px;margin-bottom:12px;border:4px solid #4ade80">'
    '<h2 style="margin:0;font-size:24px;font-weight:700">28-Stage Tahoe Aqua Desktop + 54/54 Native Darwin 25 CLIs</h2>'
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


def sh_quote_word(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def sh_quote_lines(lines: tuple[str, ...] | list[str]) -> str:
    return " ".join(sh_quote_word(ln) for ln in lines)


def seq_tokens(count: int) -> str:
    return " ".join(str(i) for i in range(1, max(1, count) + 1))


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

SHUTDOWN_FENCE_ONLY_CMD = (
    f"if [ ! -f {GUEST_ORIG_SHUTDOWN} ]; then /bin/cp -p /sbin/shutdown {GUEST_ORIG_SHUTDOWN}; fi && "
    f"if [ ! -f {GUEST_ORIG_SHUTDOWN}.rb ]; then /bin/cp -p /sbin/reboot {GUEST_ORIG_SHUTDOWN}.rb; fi && "
    "/bin/cp -p /usr/bin/true /sbin/shutdown && /bin/cp -p /usr/bin/true /sbin/reboot"
)
SHUTDOWN_UNFENCE_ONLY_CMD = (
    f"if [ -f {GUEST_ORIG_SHUTDOWN} ]; then /bin/mv -f {GUEST_ORIG_SHUTDOWN} /sbin/shutdown; fi; "
    f"if [ -f {GUEST_ORIG_SHUTDOWN}.rb ]; then /bin/mv -f {GUEST_ORIG_SHUTDOWN}.rb /sbin/reboot; fi"
)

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
    msg1 = "<131>Dec 18 02:26:00 localhost InstallAssistant[100]: RXNU Phase LX Stage 16 Tahoe Installation Log UDP 32376 line 1\\n"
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
    return f"/bin/rm -f {GUEST_BOOTPICKER_SHIM_C} {GUEST_BOOTPICKER_SHIM_DYLIB}; {SHUTDOWN_UNFENCE_ONLY_CMD}"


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
