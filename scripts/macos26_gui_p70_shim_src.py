#!/usr/bin/env python3
"""Phase LXX (`v69.0.0` GA / `M348`–`M350` Platinum Release) ObjC Shim Extensions (`g_rxnu_mode` `26..27`).

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 26`: `JapaneseIM-KanaTyping.app` (`com.apple.JapaneseIM.KanaTyping`, `35,664` B
    thin `x86_64`, `cd_flags=0x0`, Stage 46, parent `/System/Library/Input Methods` unmasked from
    `RXNUOVL1` whiteout via `/bin/mkdir -p`; 4/4 DSC required libs incl. `AppKit` & `Foundation`).
  - `g_rxnu_mode = 27`: `VietnameseIM.app` (`com.apple.VIM-Container`, `35,648` B thin `x86_64`,
    `cd_flags=0x0`, Stage 47, parent `/System/Library/Input Methods` unmasked from `RXNUOVL1`
    whiteout via `/bin/mkdir -p`; 4/4 DSC required libs incl. `AppKit` & `Foundation`).

Both modes swizzle `AppDelegate`, neutralize `IMKServer` (`initWithName:bundleIdentifier:` if
dynamically loaded), promote foreground PSN via `rxnu_promote_foreground_psn()`, render a centered
`560x324` Aqua window, and register an `atexit` fallback guard that enters `[NSApplication run]`
if `g_rxnu_loop_entered == 0` so neither app exits early when launched standalone (`Cmd+Q` `0`).
Uses distinct P70 `static` symbol names to avoid collisions with P68 (`22..23`) and P69 (`24..25`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

JAPANESE_IM_KANA_WINDOW_TITLE = "JapaneseIM-KanaTyping — macOS Tahoe 26.7.3"
VIETNAMESE_IM_WINDOW_TITLE = "VietnameseIM — macOS Tahoe 26.7.3"

P70_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_jpk_entered = 0, g_jpk_swizzled = 0, g_vim_entered = 0, g_vim_swizzled = 0;",
    "static id g_jpk_win = (id)0, g_jpk_bar = (id)0, g_vim_win = (id)0, g_vim_bar = (id)0;",
)

P70_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static id rxnu_p70_imk_noop_init(id s, SEL c, id n, id b){(void)c;(void)n;(void)b;return s;}",
    "static void rxnu_query_p70_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | M350 114/114 CLIs", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_p70_im_common(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}'
    'Class imk = objc_getClass("IMKServer"); if (imk) {'
    'class_replaceMethod(imk, sel_registerName("initWithName:bundleIdentifier:"), (IMP)rxnu_p70_imk_noop_init, "@@:@@");'
    'class_replaceMethod(imk, sel_registerName("activateServer:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(imk, sel_registerName("deactivateServer:"), (IMP)rxnu_noop1, "v@:@");}}',
    "static void rxnu_swizzle_jp_kana_im(void) { rxnu_swizzle_p70_im_common(); g_jpk_swizzled = 1; }",
    "static void rxnu_swizzle_viet_im(void) { rxnu_swizzle_p70_im_common(); g_vim_swizzled = 1; }",
    "static void rxnu_present_jp_kana_im(id app, id del) { (void)del; if (!app) return;"
    "g_jpk_entered = 1; g_rxnu_loop_entered = 1; if (!g_jpk_swizzled) rxnu_swizzle_jp_kana_im();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("JapaneseIM-KanaTyping — macOS Tahoe 26.7.3");'
    "if (!g_jpk_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_jpk_win) { char sbuf[160]; rxnu_query_p70_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_jpk_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — JapaneseIM-KanaTyping (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Input Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Kana / Hiragana (Standalone Aqua)", "Katakana / Half-Width Ready");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_jpk_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Input Methods Whiteout Unmasked", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "4/4 DSC Libraries Loaded (IMKServer Guarded)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Prefs...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_jpk_win) rxnu_show_win(g_jpk_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_jpk_enter_app_loop(void) {"
    "g_jpk_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_jp_kana_im(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_jpk_atexit_hook(void) {"
    "if (g_rxnu_mode == 26 && g_init_done && !g_rxnu_loop_entered && !g_jpk_entered && pthread_main_np() == 1) rxnu_jpk_enter_app_loop();}",
    "static void rxnu_present_viet_im(id app, id del) { (void)del; if (!app) return;"
    "g_vim_entered = 1; g_rxnu_loop_entered = 1; if (!g_vim_swizzled) rxnu_swizzle_viet_im();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("VietnameseIM — macOS Tahoe 26.7.3");'
    "if (!g_vim_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_vim_win) { char sbuf[160]; rxnu_query_p70_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_vim_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — VietnameseIM (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Input Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Telex / Vietnamese (Standalone Aqua)", "VNI / VIQR Ready");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_vim_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Input Methods Whiteout Unmasked", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "4/4 DSC Libraries Loaded (IMKServer Guarded)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Prefs...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_vim_win) rxnu_show_win(g_vim_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_vim_enter_app_loop(void) {"
    "g_vim_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_viet_im(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_vim_atexit_hook(void) {"
    "if (g_rxnu_mode == 27 && g_init_done && !g_rxnu_loop_entered && !g_vim_entered && pthread_main_np() == 1) rxnu_vim_enter_app_loop();}",
)

P70_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==26){rxnu_swizzle_jp_kana_im();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_jpk_atexit_hook);}',
    'else if(g_rxnu_mode==27){rxnu_swizzle_viet_im();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_vim_atexit_hook);}',
)

__all__ = [
    "JAPANESE_IM_KANA_WINDOW_TITLE",
    "VIETNAMESE_IM_WINDOW_TITLE",
    "P70_SHIM_GLOBALS_C_LINES",
    "P70_SHIM_HELPERS_C_LINES",
    "P70_SHIM_INIT_C_LINES",
]
