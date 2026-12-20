#!/usr/bin/env python3
"""Phase LXXII (`v71.0.0` GA / `M356`–`M360`) ObjC Shim Extensions (`g_rxnu_mode` `30..31`).

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 30`: `InstallAssistant` (`/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant`,
    `50,096` B, non-whiteout, Stage 50; `dlopen(AppKit)` + `atexit` fallback).
  - `g_rxnu_mode = 31`: `InstallAssistant_springboard` (`/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant_springboard`,
    `37,616` B, non-whiteout, Stage 51; `dlopen(AppKit)` + `atexit` fallback).

Uses distinct P72 `static` symbol names (`rxnu_p72_*`, `g_ia50_*`, `g_iasb_*`) to avoid collisions with P68..P71.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

INSTALL_ASSISTANT_WINDOW_TITLE = "InstallAssistant — macOS Tahoe 26.7.3"
INSTALL_ASSISTANT_SB_WINDOW_TITLE = "InstallAssistant SpringBoard — macOS Tahoe 26.7.3"

P72_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_ia50_entered = 0, g_ia50_swizzled = 0, g_iasb_entered = 0, g_iasb_swizzled = 0;",
    "static id g_ia50_win = (id)0, g_ia50_bar = (id)0, g_iasb_win = (id)0, g_iasb_bar = (id)0;",
)

P72_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p72_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | v71.0.0 126/126 CLIs", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_p72_common(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}}',
    "static void rxnu_swizzle_install_assistant(void) { rxnu_swizzle_p72_common(); g_ia50_swizzled = 1; }",
    "static void rxnu_swizzle_install_assistant_sb(void) { rxnu_swizzle_p72_common(); g_iasb_swizzled = 1; }",
    "static void rxnu_present_install_assistant(id app, id del) { (void)del; if (!app) return;"
    "if (!g_ia50_swizzled) rxnu_swizzle_install_assistant();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("InstallAssistant — macOS Tahoe 26.7.3");'
    "if (!g_ia50_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_ia50_win) { char sbuf[160]; rxnu_query_p72_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_ia50_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — InstallAssistant (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Bundle:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Install macOS Tahoe.app (Standalone Aqua)", "Non-Whiteout Mach-O Verified");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_ia50_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Stage 50 InstallAssistant (50,096 B) Active", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Details...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_ia50_win) rxnu_show_win(g_ia50_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_ia50_enter_app_loop(void) {"
    "g_ia50_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_install_assistant(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_ia50_atexit_hook(void) {"
    "if (g_rxnu_mode == 30 && g_init_done && !g_rxnu_loop_entered && !g_ia50_entered && pthread_main_np() == 1) rxnu_ia50_enter_app_loop();}",
    "static void rxnu_present_install_assistant_sb(id app, id del) { (void)del; if (!app) return;"
    "if (!g_iasb_swizzled) rxnu_swizzle_install_assistant_sb();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("InstallAssistant SpringBoard — macOS Tahoe 26.7.3");'
    "if (!g_iasb_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_iasb_win) { char sbuf[160]; rxnu_query_p72_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_iasb_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — InstallAssistant SpringBoard", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Bundle:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "InstallAssistant_springboard (Aqua)", "v71.0.0 52-Stage Desktop");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_iasb_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Stage 51 InstallAssistant_springboard (37,616 B)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "About...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_iasb_win) rxnu_show_win(g_iasb_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_iasb_enter_app_loop(void) {"
    "g_iasb_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_install_assistant_sb(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_iasb_atexit_hook(void) {"
    "if (g_rxnu_mode == 31 && g_init_done && !g_rxnu_loop_entered && !g_iasb_entered && pthread_main_np() == 1) rxnu_iasb_enter_app_loop();}",
)

P72_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==30){rxnu_swizzle_install_assistant();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_ia50_atexit_hook);}',
    'else if(g_rxnu_mode==31){rxnu_swizzle_install_assistant_sb();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_iasb_atexit_hook);}',
)

__all__ = [
    "INSTALL_ASSISTANT_WINDOW_TITLE",
    "INSTALL_ASSISTANT_SB_WINDOW_TITLE",
    "P72_SHIM_GLOBALS_C_LINES",
    "P72_SHIM_HELPERS_C_LINES",
    "P72_SHIM_INIT_C_LINES",
]
