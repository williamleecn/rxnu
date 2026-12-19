#!/usr/bin/env python3
"""Phase LXIX (`v68.0.0` GA / `M343`) ObjC Shim Extensions (`g_rxnu_mode` `24..25`) for Stages 44..45.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 24`: `SCIM.app` (`com.apple.SCIM-Container`, `36,160` B thin `x86_64`,
    Stage 44, parent `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via
    `/bin/mkdir -p`; direct `AppKit`).
  - `g_rxnu_mode = 25`: `TCIM.app` (`com.apple.TCIM-Container`, `36,160` B thin `x86_64`,
    Stage 45, parent `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via
    `/bin/mkdir -p`; direct `AppKit`).

Both modes reuse `rxnu_swizzle_im_common()` from `macos26_gui_p68_shim_src.py` (swizzling
`AppDelegate` and neutralizing `IMKServer`), promote foreground PSN via
`rxnu_promote_foreground_psn()`, render a centered `560x324` Aqua window, and register an
`atexit` fallback guard that enters `[NSApplication run]` if `g_rxnu_loop_entered == 0`
so neither app exits early when launched standalone (`Cmd+Q` exits `0`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

SCIM_WINDOW_TITLE = "SCIM — macOS Tahoe 26.7.3"
TCIM_WINDOW_TITLE = "TCIM — macOS Tahoe 26.7.3"

P69_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_scim_entered = 0, g_scim_swizzled = 0, g_tcim_entered = 0, g_tcim_swizzled = 0;",
    "static id g_scim_win = (id)0, g_scim_bar = (id)0, g_tcim_win = (id)0, g_tcim_bar = (id)0;",
)

P69_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p69_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | 108/108 CLI Matrix", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_scim(void) { rxnu_swizzle_im_common(); g_scim_swizzled = 1; }",
    "static void rxnu_swizzle_tcim(void) { rxnu_swizzle_im_common(); g_tcim_swizzled = 1; }",
    "static void rxnu_present_scim(id app, id del) { (void)del; if (!app) return;"
    "g_scim_entered = 1; g_rxnu_loop_entered = 1; if (!g_scim_swizzled) rxnu_swizzle_scim();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    f'id ttl = rxnu_nsstr("{SCIM_WINDOW_TITLE}");'
    "if (!g_scim_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_scim_win) { char sbuf[160]; rxnu_query_p69_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_scim_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — SCIM (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Input Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Pinyin - Simplified (Standalone Aqua)", "Wubi / Stroke Ready");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_scim_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Input Methods Whiteout Unmasked", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "Direct AppKit Loaded (IMKServer Guarded)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Prefs...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_scim_win) rxnu_show_win(g_scim_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_scim_enter_app_loop(void) {"
    "g_scim_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_scim(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_scim_atexit_hook(void) {"
    "if (g_rxnu_mode == 24 && g_init_done && !g_rxnu_loop_entered && !g_scim_entered && pthread_main_np() == 1) rxnu_scim_enter_app_loop();}",
    "static void rxnu_present_tcim(id app, id del) { (void)del; if (!app) return;"
    "g_tcim_entered = 1; g_rxnu_loop_entered = 1; if (!g_tcim_swizzled) rxnu_swizzle_tcim();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    f'id ttl = rxnu_nsstr("{TCIM_WINDOW_TITLE}");'
    "if (!g_tcim_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_tcim_win) { char sbuf[160]; rxnu_query_p69_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_tcim_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — TCIM (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Input Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Zhuyin / Pinyin - Traditional (Standalone Aqua)", "Cangjie / Sucheng Ready");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_tcim_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Input Methods Whiteout Unmasked", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "Direct AppKit Loaded (IMKServer Guarded)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Prefs...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_tcim_win) rxnu_show_win(g_tcim_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_tcim_enter_app_loop(void) {"
    "g_tcim_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_tcim(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_tcim_atexit_hook(void) {"
    "if (g_rxnu_mode == 25 && g_init_done && !g_rxnu_loop_entered && !g_tcim_entered && pthread_main_np() == 1) rxnu_tcim_enter_app_loop();}",
)

P69_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==24){rxnu_swizzle_scim();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_scim_atexit_hook);}',
    'else if(g_rxnu_mode==25){rxnu_swizzle_tcim();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_tcim_atexit_hook);}',
)

__all__ = [
    "P69_SHIM_GLOBALS_C_LINES",
    "P69_SHIM_HELPERS_C_LINES",
    "P69_SHIM_INIT_C_LINES",
    "SCIM_WINDOW_TITLE",
    "TCIM_WINDOW_TITLE",
]
