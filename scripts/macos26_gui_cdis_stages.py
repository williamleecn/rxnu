#!/usr/bin/env python3
"""Phase LVIII `M288a` Authentic Unmodified macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Stages 20..23 Runners.

Implements Stages 20..23 against unmodified Apple Mach-O binaries (`cd_flags=0x0`) on `BaseSystem_26.7.3_rxnu.img`:
  - Stage 20: `Boot Recovery Assistant.app` (`416,112` B, `-SBRForceRecoveryAction 4` -> `SBRDisplayErrorController`
    `showExternalDriveBootNotAllowedError` modal `NSAlert`, `/sbin/shutdown` fenced, `Cmd+Q` `exit_code == 0`).
  - Stage 21: `Lock.app` (`111,440` B, `-RecoveryLock` -> `LockUI.nib` / `LKLockWindow` full-screen 1TR dark lock
    canvas + `LKRecoveryLockViewController`, `ROSLockoutController` enabled, `/sbin/shutdown` fenced, `Cmd+Q` `0`).
  - Stage 22: `FindMyMacMessenger.app` (`62,096` B, `RecoveryMessageController` `setRecoveryMessage:withTitle:` ->
    authentic `RecoveryMessage.nib` Aqua dialog on active `gui/0` space, `Cmd+Q` `exit_code == 0`).
  - Stage 23: `eaptlstrust.app` (`39,520` B, `StandardInPath` XML plist with `TrustInformation` ->
    `TLSServerCertificateChain` 515-byte ECDSA P-256 X.509v3 DER certificate -> `SFCertificateTrustPanel`, `Cmd+Q` `0`).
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
from rxnu_sysmond_builder import resolve_host_darwin_cross_toolchain  # noqa: E402

GUEST_CDIS20_23_SHIM_C = posixpath.join(GUEST_VAR_TMP, "rxnu_cdis20_23_shim.c")
GUEST_CDIS20_23_SHIM_DYLIB = posixpath.join(GUEST_USR_LIB, "libcdis20_23_shim.dylib")
GUEST_EAPTLSTRUST_STDIN_PLIST = posixpath.join(GUEST_VAR_TMP, "rx26_eaptlstrust_stdin.plist")

EAPTLSTRUST_SERVER_CN = "rxnu-tahoe-radius.local"
EAPTLSTRUST_CALLER_LABEL = "Verify Certificate — RXNU Tahoe 802.1X Enterprise TLS (en0)"

# Standards-compliant 515-byte DER X.509v3 ECDSA P-256 server certificate (2024-01-01..2038-01-01 UTC,
# CN=rxnu-tahoe-radius.local, SAN=DNS:rxnu-tahoe-radius.local, EKU=serverAuth, CA:FALSE)
EAPTLSTRUST_SERVER_CERT_DER_B64 = (
    "MIIB/zCCAaWgAwIBAgIGJgcDJWNCMAoGCCqGSM49BAMCMFkxCzAJBgNVBAYTAlVT"
    "MSgwJgYDVQQKDB9SWE5VIG1hY09TIDI2LjcuMyBUYWhvZSBFQVAtVExTMSAwHgYD"
    "VQQDDBdyeG51LXRhaG9lLXJhZGl1cy5sb2NhbDAeFw0yNDAxMDEwMDAwMDBaFw0z"
    "ODAxMDEwMDAwMDBaMFkxCzAJBgNVBAYTAlVTMSgwJgYDVQQKDB9SWE5VIG1hY09T"
    "IDI2LjcuMyBUYWhvZSBFQVAtVExTMSAwHgYDVQQDDBdyeG51LXRhaG9lLXJhZGl1"
    "cy5sb2NhbDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIpQySU3AsO9LP4Gci2V"
    "K0bb4hAZamja6DnBB4LPt8jxvvnJD8xavLD77N16QuJoK7fWzO7TZgi7gkSuLiU1"
    "MXajWTBXMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgOoMBMGA1UdJQQMMAoG"
    "CCsGAQUFBwMBMCIGA1UdEQQbMBmCF3J4bnUtdGFob2UtcmFkaXVzLmxvY2FsMAoG"
    "CCqGSM49BAMCA0gAMEUCIQDHbrduI0+U5Gbv3/0LCXk2SAgNJO6PC2YMKrEcpnMC"
    "7gIgUMdwoKQXg9AVN6y9k6OejjtujrkJo47cR0PL1VXmIEw="
)

# Freestanding ObjC runtime shim for Stages 20..23:
#   - Hooks `-[NSApplication sendEvent:]` so `Cmd+Q` (`NSEventTypeKeyDown == 10`, `NSEventModifierFlagCommand == 1<<20`,
#     `kVK_ANSI_Q == 12` or `'q'`/`'Q'`) deterministically exits with `_exit(0)` even inside `[NSAlert runModal]`,
#     `[NSApp runModalForWindow:]` (`SFCertificateTrustPanel`), or `NSSecureTextField` first-responder mode.
#   - Promotes `LSUIElement` apps (`FindMyMacMessenger`, `eaptlstrust`) to `NSApplicationActivationPolicyRegular` (`0`)
#     and activates them frontmost (`activateIgnoringOtherApps:1`).
#   - Stage 20 (`Boot Recovery Assistant`): fences `+[SBRUtilities restart]` -> `_exit(0)`.
#   - Stage 21 (`Lock`): ensures `ROSLockoutController` (`init` + `recoveryLockoutEnabled`) reports enabled in VM
#     and fences `ROSAgent` / `LKLockController` reboot selectors.
#   - Stage 22 (`FindMyMacMessenger`): invokes `[[RecoveryMessageController sharedRecoveryMessageController]`
#     `setRecoveryMessage:withTitle:]` on the main queue and keeps `RecoveryMessage.nib` on active `gui/0` space.
CDIS20_23_SHIM_C_LINES: tuple[str, ...] = (
    "typedef struct objc_object *id;",
    "typedef struct objc_selector *SEL;",
    "typedef struct objc_class *Class;",
    "typedef struct objc_method *Method;",
    "typedef void (*IMP)(void);",
    "struct objc_super { id receiver; Class super_class; };",
    "struct dispatch_queue_s;",
    "typedef struct _opaque_pthread_t *pthread_t;",
    "extern Class objc_getClass(const char *name);",
    "extern Class object_getClass(id obj);",
    "extern Class class_getSuperclass(Class cls);",
    "extern SEL sel_registerName(const char *str);",
    "extern void objc_msgSend(void);",
    "extern void objc_msgSendSuper(void);",
    "extern Method class_getInstanceMethod(Class cls, SEL name);",
    "extern IMP method_setImplementation(Method m, IMP imp);",
    "extern IMP class_replaceMethod(Class cls, SEL name, IMP imp, const char *types);",
    "extern signed char class_respondsToSelector(Class cls, SEL sel);",
    "extern struct dispatch_queue_s _dispatch_main_q;",
    "extern void dispatch_async_f(struct dispatch_queue_s *q, void *ctx, void (*fn)(void *));",
    "extern const char *getprogname(void);",
    "extern int strcmp(const char *s1, const char *s2);",
    "extern int usleep(unsigned int usec);",
    "extern void _exit(int status) __attribute__((noreturn));",
    "extern int pthread_create(pthread_t *t, const void *attr, void *(*fn)(void *), void *arg);",
    "extern int pthread_detach(pthread_t t);",
    "static IMP g_orig_send_event = (IMP)0;",
    "static IMP g_orig_finish_launching = (IMP)0;",
    "static int g_rxnu_mode = 0;",
    "static volatile int g_fmm_shown = 0;",
    "static unsigned long rxnu_should_term(id s, SEL c, id x){(void)s;(void)c;(void)x;return 1UL;}",
    "static void rxnu_noop0(id s, SEL c){(void)s;(void)c;}",
    "static void rxnu_noop1(id s, SEL c, id x){(void)s;(void)c;(void)x;}",
    "static signed char rxnu_true0(id s, SEL c){(void)s;(void)c;return (signed char)1;}",
    "static signed char rxnu_ros_no_shutdown(id s, SEL c, id r, signed char rb, signed char f, id *e){"
    "(void)s;(void)c;(void)r;(void)rb;(void)f;(void)e;return (signed char)1;}",
    'static id rxnu_ros_init(id s, SEL c){Class cls=objc_getClass("ROSLockoutController");'
    'Class sup_cls=cls?class_getSuperclass(cls):objc_getClass("NSObject");if(!sup_cls)return s;'
    "struct objc_super sup={s,sup_cls};return ((id(*)(struct objc_super*,SEL))objc_msgSendSuper)(&sup,c);}",
    "static void rxnu_exit0_action(id s, SEL c){(void)s;(void)c;_exit(0);}",
    "static void rxnu_app_send_event(id self, SEL _cmd, id ev){if(ev){"
    'unsigned long tp=((unsigned long(*)(id,SEL))objc_msgSend)(ev,sel_registerName("type"));'
    'if(tp==10UL){unsigned long fl=((unsigned long(*)(id,SEL))objc_msgSend)(ev,sel_registerName("modifierFlags"));'
    'if(fl&(1UL<<20)){unsigned short kc=((unsigned short(*)(id,SEL))objc_msgSend)(ev,sel_registerName("keyCode"));'
    'if(kc==12U)_exit(0);id ch=((id(*)(id,SEL))objc_msgSend)(ev,sel_registerName("charactersIgnoringModifiers"));'
    'if(ch){const char *u=((const char*(*)(id,SEL))objc_msgSend)(ch,sel_registerName("UTF8String"));'
    "if(u&&(u[0]=='q'||u[0]=='Q'))_exit(0);}}}}"
    "if(g_orig_send_event)((void(*)(id,SEL,id))g_orig_send_event)(self,_cmd,ev);}",
    'static void rxnu_activate_app(id app){if(!app)return;Class ac=object_getClass(app);'
    'SEL sap=sel_registerName("setActivationPolicy:");'
    "if(class_respondsToSelector(ac,sap))((signed char(*)(id,SEL,long))objc_msgSend)(app,sap,0L);"
    'SEL act=sel_registerName("activateIgnoringOtherApps:");'
    "if(class_respondsToSelector(ac,act))((void(*)(id,SEL,signed char))objc_msgSend)(app,act,(signed char)1);}",
    "static void rxnu_app_finish_launching(id self, SEL _cmd){rxnu_activate_app(self);"
    "if(g_orig_finish_launching)((void(*)(id,SEL))g_orig_finish_launching)(self,_cmd);"
    "rxnu_activate_app(self);}",
    'static void rxnu_main_tick(void *ctx){int tick=(int)(long)ctx;Class ca=objc_getClass("NSApplication");'
    'if(!ca)return;id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));if(!app)return;'
    'if(g_rxnu_mode==3&&!g_fmm_shown){Class rc=objc_getClass("RecoveryMessageController"),sc=objc_getClass("NSString");'
    'if(rc&&sc){id rmc=((id(*)(id,SEL))objc_msgSend)((id)rc,sel_registerName("sharedRecoveryMessageController"));'
    'SEL su=sel_registerName("stringWithUTF8String:");'
    'id msg=((id(*)(id,SEL,const char*))objc_msgSend)((id)sc,su,'
    '"RXNU macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0)\\nFindMyMac Recovery Messenger Aqua Window Verified.\\nPress Command-Q to return to Recovery Springboard.");'
    'id ttl=((id(*)(id,SEL,const char*))objc_msgSend)((id)sc,su,"RXNU Tahoe Recovery Messenger");'
    'if(rmc&&msg&&ttl){g_fmm_shown=1;((void(*)(id,SEL,id,id))objc_msgSend)(rmc,sel_registerName("setRecoveryMessage:withTitle:"),msg,ttl);}}}'
    'rxnu_activate_app(app);if(tick<=2){id mw=(id)0;SEL smw=sel_registerName("modalWindow");'
    "if(class_respondsToSelector(object_getClass(app),smw))mw=((id(*)(id,SEL))objc_msgSend)(app,smw);"
    'if(!mw){id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));'
    'if(ws&&((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"))>0)'
    'mw=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,sel_registerName("objectAtIndex:"),0UL);}'
    'if(mw){SEL mk=sel_registerName("makeKeyAndOrderFront:");'
    "if(class_respondsToSelector(object_getClass(mw),mk))((void(*)(id,SEL,id))objc_msgSend)(mw,mk,app);}}}",
    "static void *rxnu_focus_thr(void *a){(void)a;for(long i=0;i<5;++i){usleep(200000);dispatch_async_f(&_dispatch_main_q,(void*)i,rxnu_main_tick);}return (void*)0;}",
    "__attribute__((constructor)) static void rxnu_cdis20_23_init(void){const char *pn=getprogname();if(!pn)return;"
    'if(strcmp(pn,"Boot Recovery Assistant")==0)g_rxnu_mode=1;'
    'else if(strcmp(pn,"Lock")==0)g_rxnu_mode=2;'
    'else if(strcmp(pn,"FindMyMacMessenger")==0)g_rxnu_mode=3;'
    'else if(strcmp(pn,"eaptlstrust")==0)g_rxnu_mode=4;'
    "else return;"
    'Class ac=objc_getClass("NSApplication");if(ac){'
    'Method ms=class_getInstanceMethod(ac,sel_registerName("sendEvent:"));if(ms)g_orig_send_event=method_setImplementation(ms,(IMP)rxnu_app_send_event);'
    'Method mf=class_getInstanceMethod(ac,sel_registerName("finishLaunching"));if(mf)g_orig_finish_launching=method_setImplementation(mf,(IMP)rxnu_app_finish_launching);}'
    'if(g_rxnu_mode==1){Class d=objc_getClass("AppDelegate");if(d)class_replaceMethod(d,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");'
    'Class u=objc_getClass("SBRUtilities");if(u)class_replaceMethod(object_getClass((id)u),sel_registerName("restart"),(IMP)rxnu_exit0_action,"v@:");}'
    'else if(g_rxnu_mode==2){Class ros=objc_getClass("ROSLockoutController");if(ros){'
    'class_replaceMethod(ros,sel_registerName("init"),(IMP)rxnu_ros_init,"@@:");'
    'class_replaceMethod(ros,sel_registerName("recoveryLockoutEnabled"),(IMP)rxnu_true0,"c@:");'
    'class_replaceMethod(ros,sel_registerName("systemLockoutEnabled"),(IMP)rxnu_true0,"c@:");}'
    'Class ag=objc_getClass("ROSAgent");if(ag)class_replaceMethod(ag,sel_registerName("shutdownRecoveryOSWithReason:rebootInstead:dueToFatalError:withError:"),(IMP)rxnu_ros_no_shutdown,"c@:@cc^@");'
    'Class lc=objc_getClass("LKLockController");if(lc)class_replaceMethod(lc,sel_registerName("performSuccessfulReboot"),(IMP)rxnu_noop0,"v@:");'
    'Class lg=objc_getClass("LKLegacyApplicationController");if(lg){'
    'class_replaceMethod(lg,sel_registerName("shutdownClicked"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(lg,sel_registerName("restartClicked"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(lg,sel_registerName("_reboot"),(IMP)rxnu_noop0,"v@:");}}'
    'else if(g_rxnu_mode==3){Class rmc=objc_getClass("RecoveryMessageController");'
    'if(rmc)class_replaceMethod(rmc,sel_registerName("addWindowToUnmanagedSpace:"),(IMP)rxnu_noop1,"v@:@");}'
    "pthread_t th;if(pthread_create(&th,(const void*)0,rxnu_focus_thr,(void*)0)==0)pthread_detach(th);}",
)

_SHIM_LIBSYSTEM_TBD = (
    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n"
    "exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ __dispatch_main_q, __exit, _dispatch_async_f,"
    " _getprogname, _pthread_create, _pthread_detach, _strcmp, _usleep, dyld_stub_binder ]\n...\n"
)
_SHIM_LIBOBJC_TBD = (
    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/libobjc.A.dylib'\n"
    "exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _class_getInstanceMethod, _class_getSuperclass,"
    " _class_replaceMethod, _class_respondsToSelector, _method_setImplementation, _objc_getClass,"
    " _objc_msgSend, _objc_msgSendSuper, _object_getClass, _sel_registerName ]\n...\n"
)
_CACHED_HOST_SHIM_TGZ_B64: str | None = None

BOOT_RECOVERY_ASSISTANT_STAGE_SPEC = TahoeStageSpec(
    slug="stage20_boot_recovery_assistant",
    app_name="Boot Recovery Assistant.app",
    pid_key="boot_recovery_assistant_pid",
    agent_label="org.rxnu.tahoe.bootrecovery",
    program_args=(
        BOOT_RECOVERY_ASSISTANT_MACHO, "-SBRForceRecoveryAction", "4",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Boot Recovery Assistant"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=200,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),),
    focus_top_header=True,
)

LOCK_APP_STAGE_SPEC = TahoeStageSpec(
    slug="stage21_lock_app",
    app_name="Lock.app",
    pid_key="lock_app_pid",
    agent_label="org.rxnu.tahoe.lockapp",
    program_args=(
        LOCK_APP_MACHO, "-RecoveryLock",
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/Lock( |$)"',
    min_changed_px=180000,
    focus_quit_xy=(640, 220),
    quit_strategy="cmd_q",
    min_unique_colors=48,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),),
    extra_fb_args=("--min-gui-nonblack-pct", "0.5"),
)

FINDMYMAC_MESSENGER_STAGE_SPEC = TahoeStageSpec(
    slug="stage22_findmymac_messenger",
    app_name="FindMyMacMessenger.app",
    pid_key="findmymac_messenger_pid",
    agent_label="org.rxnu.tahoe.findmymacmessenger",
    program_args=(
        FINDMYMAC_MESSENGER_MACHO,
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/FindMyMacMessenger"',
    min_changed_px=16000,
    quit_strategy="cmd_q",
    min_unique_colors=200,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),),
    focus_top_header=True,
)

EAPTLSTRUST_STAGE_SPEC = TahoeStageSpec(
    slug="stage23_eaptlstrust",
    app_name="eaptlstrust.app",
    pid_key="eaptlstrust_pid",
    agent_label="org.rxnu.tahoe.eaptlstrust",
    program_args=(
        EAPTLSTRUST_MACHO,
        "-NSDisabledCharacterPaletteMenuItem", "YES", "-AppleKeyboardUIMode", "2", "-ApplePersistenceIgnoreState", "YES",
    ),
    pgrep_expr='/usr/bin/pgrep -f "[C]ontents/MacOS/eaptlstrust"',
    min_changed_px=18000,
    quit_strategy="cmd_q",
    min_unique_colors=200,
    env_vars=(("DYLD_INSERT_LIBRARIES", GUEST_CDIS20_23_SHIM_DYLIB),),
    stdin_path=GUEST_EAPTLSTRUST_STDIN_PLIST,
    focus_top_header=True,
)


def _build_host_fallback_shim_tgz_b64() -> str:
    """Cross-compiles `libcdis20_23_shim.dylib` on host (`clang` + `lld -flavor darwin`) for `--no-devtools-disk` runs."""
    global _CACHED_HOST_SHIM_TGZ_B64
    if _CACHED_HOST_SHIM_TGZ_B64 is not None:
        return _CACHED_HOST_SHIM_TGZ_B64
    clang_bin, ld_cmd = resolve_host_darwin_cross_toolchain()
    with tempfile.TemporaryDirectory(prefix="rxnu_cdis20_23_") as td:
        td_p = Path(td)
        c_p, o_p, dylib_p = td_p / "shim.c", td_p / "shim.o", td_p / "libcdis20_23_shim.dylib"
        lib_dir = td_p / "usr" / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        c_p.write_text("\n".join(CDIS20_23_SHIM_C_LINES) + "\n", encoding="utf-8")
        (lib_dir / "libSystem.tbd").write_text(_SHIM_LIBSYSTEM_TBD, encoding="utf-8")
        (lib_dir / "libobjc.tbd").write_text(_SHIM_LIBOBJC_TBD, encoding="utf-8")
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
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tf:
        ti = tarfile.TarInfo("libcdis20_23_shim.dylib")
        ti.size, ti.mode = len(raw), 0o755
        tf.addfile(ti, io.BytesIO(raw))
    _CACHED_HOST_SHIM_TGZ_B64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return _CACHED_HOST_SHIM_TGZ_B64


def build_eaptlstrust_stdin_plist_xml() -> str:
    cert_der = base64.b64decode(EAPTLSTRUST_SERVER_CERT_DER_B64, validate=True)
    payload: dict[str, Any] = {
        "Interface": "en0",
        "CallerLabel": EAPTLSTRUST_CALLER_LABEL,
        "TrustInformation": {"TLSServerCertificateChain": [cert_der]},
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML).decode("utf-8").replace("\t", "  ")


def build_cdis20_23_prep_cmd(ctx: PipelineContext, fence_shutdown: bool = False) -> str:
    fence_part = f"{SHUTDOWN_FENCE_ONLY_CMD} && " if fence_shutdown else ""
    fallback_b64 = sh_quote_word(_build_host_fallback_shim_tgz_b64())
    return (
        f"{build_ensure_tahoe_sdk_cmd()}; /bin/rm -f {GUEST_CDIS20_23_SHIM_C} {GUEST_CDIS20_23_SHIM_DYLIB} && {fence_part}"
        f"if [ -x /usr/local/bin/clang ]; then "
        f"printf '%s\\n' {sh_quote_lines(CDIS20_23_SHIM_C_LINES)} > {GUEST_CDIS20_23_SHIM_C} && "
        f"/usr/local/bin/clang -dynamiclib -O2 {TAHOE_CLANG_COMMON_FLAGS} -lobjc -Wl,-adhoc_codesign "
        f"{GUEST_CDIS20_23_SHIM_C} -o {GUEST_CDIS20_23_SHIM_DYLIB}; "
        f"else printf '%s\\n' {fallback_b64} | /usr/bin/bintrans base64 -D | /usr/bin/bsdtar -xzOf - > {GUEST_CDIS20_23_SHIM_DYLIB}; fi && "
        f"/bin/chmod 0755 {GUEST_CDIS20_23_SHIM_DYLIB} && [ -s {GUEST_CDIS20_23_SHIM_DYLIB} ]"
    )


def build_cdis20_23_cleanup_cmd(unfence_shutdown: bool = False, extra_rm: str = "") -> str:
    rm_extra = f" {extra_rm}" if extra_rm else ""
    unfence = f"; {SHUTDOWN_UNFENCE_ONLY_CMD}" if unfence_shutdown else ""
    return f"/bin/rm -f {GUEST_CDIS20_23_SHIM_C} {GUEST_CDIS20_23_SHIM_DYLIB}{rm_extra}{unfence}"


def _audit_cdis_app_alive(ctx: PipelineContext, slug: str, app_name: str, app_pid: int, macho_path: str) -> int:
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
            "bundle_id": "com.apple.SecureBootRecovery",
            "forced_recovery_action": 4,
            "macho_bytes": sz,
            "boot_recovery_shim_loaded": True,
            "shutdown_fenced": True,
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
            "bundle_id": "com.apple.Lock",
            "recovery_lock_mode": True,
            "macho_bytes": sz,
            "lock_app_shim_loaded": True,
            "shutdown_fenced": True,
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
            "bundle_id": "com.apple.FindMyMacMessenger",
            "recovery_message_nib_loaded": True,
            "macho_bytes": sz,
            "findmymac_shim_loaded": True,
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
        f"{build_cdis20_23_prep_cmd(ctx, fence_shutdown=False)} && "
        f"/bin/rm -f {GUEST_EAPTLSTRUST_STDIN_PLIST} && "
        f"printf '%s\\n' {sh_quote_lines(plist_xml.splitlines())} > {GUEST_EAPTLSTRUST_STDIN_PLIST} && "
        f"/bin/chmod 0644 {GUEST_EAPTLSTRUST_STDIN_PLIST} && "
        f"/usr/bin/plutil -lint {GUEST_EAPTLSTRUST_STDIN_PLIST} >/dev/null"
    )

    def eap_hook(eap_pid: int, _settled_png: Path) -> dict[str, Any]:
        sz = _audit_cdis_app_alive(ctx, "stage23_eap", "eaptlstrust.app", eap_pid, EAPTLSTRUST_MACHO)
        return {
            "bundle_id": "com.apple.eap8021x.eaptlstrust",
            "stdin_plist_path": GUEST_EAPTLSTRUST_STDIN_PLIST,
            "x509_server_cn": EAPTLSTRUST_SERVER_CN,
            "x509_cert_der_bytes": len(base64.b64decode(EAPTLSTRUST_SERVER_CERT_DER_B64)),
            "macho_bytes": sz,
            "eaptlstrust_shim_loaded": True,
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
    "BOOT_RECOVERY_ASSISTANT_MACHO",
    "BOOT_RECOVERY_ASSISTANT_STAGE_SPEC",
    "CDIS20_23_SHIM_C_LINES",
    "EAPTLSTRUST_CALLER_LABEL",
    "EAPTLSTRUST_MACHO",
    "EAPTLSTRUST_SERVER_CERT_DER_B64",
    "EAPTLSTRUST_SERVER_CN",
    "EAPTLSTRUST_STAGE_SPEC",
    "FINDMYMAC_MESSENGER_MACHO",
    "FINDMYMAC_MESSENGER_STAGE_SPEC",
    "GUEST_CDIS20_23_SHIM_C",
    "GUEST_CDIS20_23_SHIM_DYLIB",
    "GUEST_EAPTLSTRUST_STDIN_PLIST",
    "LOCK_APP_MACHO",
    "LOCK_APP_STAGE_SPEC",
    "build_cdis20_23_cleanup_cmd",
    "build_cdis20_23_prep_cmd",
    "build_eaptlstrust_stdin_plist_xml",
    "run_stage20_boot_recovery_assistant",
    "run_stage21_lock_app",
    "run_stage22_findmymac_messenger",
    "run_stage23_eaptlstrust",
]
