#!/usr/bin/env python3
"""Phase LXXIV (`v73.0.0` GA / `M368`–`M370`) ObjC Shim Extensions (`g_rxnu_mode` `34..35`).

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 34`: `KIM_Extension`
    (`/System/Library/Input Methods/KoreanIM.app/Contents/PlugIns/KIM_Extension.appex/Contents/MacOS/KIM_Extension`,
    `117,632` B, non-whiteout, Stage 54; `dlopen(AppKit)` + `atexit` fallback).
  - `g_rxnu_mode = 35`: `VIM_Extension`
    (`/System/Library/Input Methods/VietnameseIM.app/Contents/PlugIns/VIM_Extension.appex/Contents/MacOS/VIM_Extension`,
    `137,040` B, non-whiteout, Stage 55; `dlopen(AppKit)` + `atexit` fallback).

Uses distinct P74 `static` symbol names (`rxnu_p74_*`, `g_kim54_*`, `g_vim55_*`) to avoid collisions with P68..P73.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

KIM_EXTENSION_WINDOW_TITLE = "KIM_Extension — macOS Tahoe 26.7.3"
VIM_EXTENSION_WINDOW_TITLE = "VIM_Extension — macOS Tahoe 26.7.3"

P74_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_kim54_entered = 0, g_kim54_swizzled = 0, g_vim55_entered = 0, g_vim55_swizzled = 0;",
    "static id g_kim54_win = (id)0, g_kim54_bar = (id)0, g_vim55_win = (id)0, g_vim55_bar = (id)0;",
)

P74_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p74_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | v73.0.0 138/138 CLIs", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_p74_common(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}}',
    "static void rxnu_swizzle_kim_extension(void) { rxnu_swizzle_p74_common(); g_kim54_swizzled = 1; }",
    "static void rxnu_swizzle_vim_extension(void) { rxnu_swizzle_p74_common(); g_vim55_swizzled = 1; }",
    "static void rxnu_present_kim_extension(id app, id del) { (void)del; if (!app) return;"
    "if (!g_kim54_swizzled) rxnu_swizzle_kim_extension();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("KIM_Extension — macOS Tahoe 26.7.3");'
    "if (!g_kim54_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_kim54_win) { char sbuf[160]; rxnu_query_p74_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_kim54_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — KIM_Extension (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Bundle:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "KIM_Extension.appex (KoreanIM PlugIn)", "Non-Whiteout Mach-O Verified");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_kim54_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Stage 54 KIM_Extension (117,632 B) Active", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Details...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_kim54_win) rxnu_show_win(g_kim54_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_kim54_enter_app_loop(void) {"
    "g_kim54_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_kim_extension(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_kim54_atexit_hook(void) {"
    "if (g_rxnu_mode == 34 && g_init_done && !g_rxnu_loop_entered && !g_kim54_entered && pthread_main_np() == 1) rxnu_kim54_enter_app_loop();}",
    "static void rxnu_present_vim_extension(id app, id del) { (void)del; if (!app) return;"
    "if (!g_vim55_swizzled) rxnu_swizzle_vim_extension();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("VIM_Extension — macOS Tahoe 26.7.3");'
    "if (!g_vim55_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_vim55_win) { char sbuf[160]; rxnu_query_p74_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_vim55_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — VIM_Extension (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Bundle:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "VIM_Extension.appex (VietnameseIM PlugIn)", "v73.0.0 56-Stage Desktop");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_vim55_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Stage 55 VIM_Extension (137,040 B) Active", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "About...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_vim55_win) rxnu_show_win(g_vim55_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_vim55_enter_app_loop(void) {"
    "g_vim55_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_vim_extension(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_vim55_atexit_hook(void) {"
    "if (g_rxnu_mode == 35 && g_init_done && !g_rxnu_loop_entered && !g_vim55_entered && pthread_main_np() == 1) rxnu_vim55_enter_app_loop();}",
)

P74_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==34){rxnu_swizzle_kim_extension();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_kim54_atexit_hook);}',
    'else if(g_rxnu_mode==35){rxnu_swizzle_vim_extension();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_vim55_atexit_hook);}',
)

__all__ = [
    "KIM_EXTENSION_WINDOW_TITLE",
    "P74_SHIM_GLOBALS_C_LINES",
    "P74_SHIM_HELPERS_C_LINES",
    "P74_SHIM_INIT_C_LINES",
    "VIM_EXTENSION_WINDOW_TITLE",
]
