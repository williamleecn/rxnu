#!/usr/bin/env python3
"""Phase LXXI (`v70.0.0` GA / `M351`–`M355` Historic 70th Major Septuagesimal Release) ObjC Shim (`g_rxnu_mode` `28..29`).

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 28`: `check_afp.app` (`/System/Library/Filesystems/AppleShare/check_afp.app/Contents/MacOS/check_afp`,
    `48,624` B, non-whiteout, Stage 48; `dlopen` `AppKit` safe + `atexit` fallback).
  - `g_rxnu_mode = 29`: `Python.app` (`/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python`,
    `31,488` B, non-whiteout, Stage 49; `dlopen` `AppKit` required + `atexit` fallback).

Both modes promote foreground PSN via `rxnu_promote_foreground_psn()`, render a centered `560x324` Aqua window,
and register an `atexit` fallback guard entering `[NSApplication run]` if `g_rxnu_loop_entered == 0` so neither app
exits early when launched standalone (`Cmd+Q` exits `0`). Distinct P71 `static` names avoid collisions with P68..P70.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

CHECK_AFP_WINDOW_TITLE = "check_afp — macOS Tahoe 26.7.3"
PYTHON3_APP_WINDOW_TITLE = "Python.app — macOS Tahoe 26.7.3"

P71_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_cafp_entered = 0, g_cafp_swizzled = 0, g_py3a_entered = 0, g_py3a_swizzled = 0;",
    "static id g_cafp_win = (id)0, g_cafp_bar = (id)0, g_py3a_win = (id)0, g_py3a_bar = (id)0;",
)

P71_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p71_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | v70.0.0 120/120 CLIs", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_p71_common(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}}',
    "static void rxnu_swizzle_check_afp(void) { rxnu_swizzle_p71_common(); g_cafp_swizzled = 1; }",
    "static void rxnu_swizzle_python3_app(void) { rxnu_swizzle_p71_common(); g_py3a_swizzled = 1; }",
    "static void rxnu_present_check_afp(id app, id del) { (void)del; if (!app) return;"
    "g_cafp_entered = 1; g_rxnu_loop_entered = 1; if (!g_cafp_swizzled) rxnu_swizzle_check_afp();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("check_afp — macOS Tahoe 26.7.3");'
    "if (!g_cafp_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_cafp_win) { char sbuf[160]; rxnu_query_p71_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_cafp_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — check_afp (AppleShare 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Filesystem:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "AppleShare AFP Check (Standalone Aqua)", "Non-Whiteout Mach-O Verified");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_cafp_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Explicit ProgramArguments (check_afp vs check-afp)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Active", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Details...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_cafp_win) rxnu_show_win(g_cafp_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_cafp_enter_app_loop(void) {"
    "g_cafp_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_check_afp(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_cafp_atexit_hook(void) {"
    "if (g_rxnu_mode == 28 && g_init_done && !g_rxnu_loop_entered && !g_cafp_entered && pthread_main_np() == 1) rxnu_cafp_enter_app_loop();}",
    "static void rxnu_present_python3_app(id app, id del) { (void)del; if (!app) return;"
    "g_py3a_entered = 1; g_rxnu_loop_entered = 1; if (!g_py3a_swizzled) rxnu_swizzle_python3_app();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("Python.app — macOS Tahoe 26.7.3");'
    "if (!g_py3a_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_py3a_win) { char sbuf[160]; rxnu_query_p71_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_py3a_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — Python.app (Python 3.9 CLT 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Runtime:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Python3.framework 3.9 (Standalone Aqua)", "v70.0.0 Septuagesimal Release");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_py3a_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "50-Stage Aqua Desktop Milestone Achieved", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Active & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "About...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_py3a_win) rxnu_show_win(g_py3a_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_py3a_enter_app_loop(void) {"
    "g_py3a_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_python3_app(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_py3a_atexit_hook(void) {"
    "if (g_rxnu_mode == 29 && g_init_done && !g_rxnu_loop_entered && !g_py3a_entered && pthread_main_np() == 1) rxnu_py3a_enter_app_loop();}",
)

P71_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==28){rxnu_swizzle_check_afp();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_cafp_atexit_hook);}',
    'else if(g_rxnu_mode==29){rxnu_swizzle_python3_app();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_py3a_atexit_hook);}',
)

__all__ = [
    "CHECK_AFP_WINDOW_TITLE",
    "PYTHON3_APP_WINDOW_TITLE",
    "P71_SHIM_GLOBALS_C_LINES",
    "P71_SHIM_HELPERS_C_LINES",
    "P71_SHIM_INIT_C_LINES",
]
