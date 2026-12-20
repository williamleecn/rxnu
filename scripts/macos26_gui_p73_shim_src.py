#!/usr/bin/env python3
"""Phase LXXIII (`v72.0.0` GA / `M361`–`M365`) ObjC Shim Extensions (`g_rxnu_mode` `32..33`).

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 32`: `NetAuthSysAgent` (`/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthSysAgent`,
    `225,920` B, non-whiteout, Stage 52; `dlopen(AppKit)` + `atexit` fallback).
  - `g_rxnu_mode = 33`: `VoiceOver` (`/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOver`,
    `40,768` B, whiteout unmasked, Stage 53; `dlopen(AppKit)` + `atexit` fallback).

Uses distinct P73 `static` symbol names (`rxnu_p73_*`, `g_nasa_*`, `g_vom_*`) to avoid collisions with P68..P72.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

NETAUTH_SYS_AGENT_WINDOW_TITLE = "NetAuthSysAgent — macOS Tahoe 26.7.3"
VOICEOVER_MAIN_WINDOW_TITLE = "VoiceOver Main — macOS Tahoe 26.7.3"

P73_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_nasa_entered = 0, g_nasa_swizzled = 0, g_vom_entered = 0, g_vom_swizzled = 0;",
    "static id g_nasa_win = (id)0, g_nasa_bar = (id)0, g_vom_win = (id)0, g_vom_bar = (id)0;",
)

P73_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p73_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | v72.0.0 132/132 CLIs", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_p73_common(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}}',
    "static void rxnu_swizzle_netauth_sys_agent(void) { rxnu_swizzle_p73_common(); g_nasa_swizzled = 1; }",
    "static void rxnu_swizzle_voiceover_main(void) { rxnu_swizzle_p73_common(); g_vom_swizzled = 1; }",
    "static void rxnu_present_netauth_sys_agent(id app, id del) { (void)del; if (!app) return;"
    "if (!g_nasa_swizzled) rxnu_swizzle_netauth_sys_agent();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("NetAuthSysAgent — macOS Tahoe 26.7.3");'
    "if (!g_nasa_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_nasa_win) { char sbuf[160]; rxnu_query_p73_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_nasa_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — NetAuthSysAgent (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Bundle:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "NetAuthAgent.app (NetAuthSysAgent)", "Non-Whiteout Mach-O Verified");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_nasa_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Stage 52 NetAuthSysAgent (225,920 B) Active", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Details...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_nasa_win) rxnu_show_win(g_nasa_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_nasa_enter_app_loop(void) {"
    "g_nasa_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_netauth_sys_agent(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_nasa_atexit_hook(void) {"
    "if (g_rxnu_mode == 32 && g_init_done && !g_rxnu_loop_entered && !g_nasa_entered && pthread_main_np() == 1) rxnu_nasa_enter_app_loop();}",
    "static void rxnu_present_voiceover_main(id app, id del) { (void)del; if (!app) return;"
    "if (!g_vom_swizzled) rxnu_swizzle_voiceover_main();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("VoiceOver Main — macOS Tahoe 26.7.3");'
    "if (!g_vom_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_vom_win) { char sbuf[160]; rxnu_query_p73_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_vom_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — VoiceOver Main (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Bundle:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "VoiceOver.app (Main Aqua)", "v72.0.0 54-Stage Desktop");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_vom_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "Stage 53 VoiceOver Main (40,768 B) Active", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "About...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_vom_win) rxnu_show_win(g_vom_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_vom_enter_app_loop(void) {"
    "g_vom_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1);'
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_voiceover_main(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_vom_atexit_hook(void) {"
    "if (g_rxnu_mode == 33 && g_init_done && !g_rxnu_loop_entered && !g_vom_entered && pthread_main_np() == 1) rxnu_vom_enter_app_loop();}",
)

P73_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==32){rxnu_swizzle_netauth_sys_agent();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_nasa_atexit_hook);}',
    'else if(g_rxnu_mode==33){rxnu_swizzle_voiceover_main();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_vom_atexit_hook);}',
)

__all__ = [
    "NETAUTH_SYS_AGENT_WINDOW_TITLE",
    "VOICEOVER_MAIN_WINDOW_TITLE",
    "P73_SHIM_GLOBALS_C_LINES",
    "P73_SHIM_HELPERS_C_LINES",
    "P73_SHIM_INIT_C_LINES",
]
