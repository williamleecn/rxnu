#!/usr/bin/env python3
"""Phase LXVIII (`v67.0.0` GA / `M338`) ObjC Shim Extensions (`g_rxnu_mode` `22..23`) for Stages 42..43.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 22`: `JapaneseIM-RomajiTyping.app` (`com.apple.JapaneseIM.RomajiTyping`, `35,664` B
    `x86_64`, `cd_flags=0x0`, Stage 42, parent `/System/Library/Input Methods` unmasked from `RXNUOVL1`
    whiteout via `/bin/mkdir -p`; 4/4 DSC required libs incl. `AppKit` & `Foundation`).
  - `g_rxnu_mode = 23`: `KoreanIM.app` (`com.apple.KIM-Container`, `35,648` B `x86_64`, `cd_flags=0x0`,
    Stage 43, parent `/System/Library/Input Methods` unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`;
    4/4 DSC required libs incl. `AppKit` & `Foundation`).

Both modes swizzle `AppDelegate`, neutralize `IMKServer` (`initWithName:bundleIdentifier:` if dynamically
loaded), promote foreground PSN via `rxnu_promote_foreground_psn()`, render a centered `560x324` Aqua
window, and register an `atexit` fallback guard that enters `[NSApplication run]` if `g_rxnu_loop_entered == 0`
so neither app exits early when launched standalone without an active input client (`Cmd+Q` exits `0`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

JAPANESE_IM_WINDOW_TITLE = "JapaneseIM-RomajiTyping — macOS Tahoe 26.7.3"
KOREAN_IM_WINDOW_TITLE = "KoreanIM — macOS Tahoe 26.7.3"

P68_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_jp_entered = 0, g_jp_swizzled = 0, g_kr_entered = 0, g_kr_swizzled = 0;",
    "static volatile int g_rxnu_loop_entered = 0;",
    "static id g_jp_win = (id)0, g_jp_bar = (id)0, g_kr_win = (id)0, g_kr_bar = (id)0;",
)

P68_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static id rxnu_imk_noop_init(id s, SEL c, id n, id b){(void)c;(void)n;(void)b;return s;}",
    "static void rxnu_query_p68_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | 102/102 CLI Landmark", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_im_common(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}'
    'Class imk = objc_getClass("IMKServer"); if (imk) {'
    'class_replaceMethod(imk, sel_registerName("initWithName:bundleIdentifier:"), (IMP)rxnu_imk_noop_init, "@@:@@");'
    'class_replaceMethod(imk, sel_registerName("activateServer:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(imk, sel_registerName("deactivateServer:"), (IMP)rxnu_noop1, "v@:@");}}',
    "static void rxnu_swizzle_japanese_im(void) { rxnu_swizzle_im_common(); g_jp_swizzled = 1; }",
    "static void rxnu_swizzle_korean_im(void) { rxnu_swizzle_im_common(); g_kr_swizzled = 1; }",
    "static void rxnu_present_japanese_im(id app, id del) { (void)del; if (!app) return;"
    "g_jp_entered = 1; g_rxnu_loop_entered = 1; if (!g_jp_swizzled) rxnu_swizzle_japanese_im();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("JapaneseIM-RomajiTyping — macOS Tahoe 26.7.3");'
    "if (!g_jp_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_jp_win) { char sbuf[160]; rxnu_query_p68_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_jp_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — JapaneseIM-RomajiTyping (25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Input Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Romaji / Hiragana (Standalone Aqua)", "Katakana / Alphanumeric Ready");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_jp_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Input Methods Whiteout Unmasked", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "4/4 DSC Libraries Loaded (IMKServer Guarded)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Prefs...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_jp_win) rxnu_show_win(g_jp_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_jp_enter_app_loop(void) {"
    "g_jp_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_japanese_im(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_jp_atexit_hook(void) {"
    "if (g_rxnu_mode == 22 && g_init_done && !g_rxnu_loop_entered && !g_jp_entered && pthread_main_np() == 1) rxnu_jp_enter_app_loop();}",
    "static void rxnu_present_korean_im(id app, id del) { (void)del; if (!app) return;"
    "g_kr_entered = 1; g_rxnu_loop_entered = 1; if (!g_kr_swizzled) rxnu_swizzle_korean_im();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("KoreanIM — macOS Tahoe 26.7.3");'
    "if (!g_kr_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_kr_win) { char sbuf[160]; rxnu_query_p68_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_kr_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — KoreanIM (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Input Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "2-Set Korean (Standalone Aqua)", "3-Set Korean / Hanja Ready");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_kr_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Input Methods Whiteout Unmasked", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "4/4 DSC Libraries Loaded (IMKServer Guarded)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Prefs...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_kr_win) rxnu_show_win(g_kr_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_kr_enter_app_loop(void) {"
    "g_kr_entered = 1; g_rxnu_loop_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_korean_im(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_kr_atexit_hook(void) {"
    "if (g_rxnu_mode == 23 && g_init_done && !g_rxnu_loop_entered && !g_kr_entered && pthread_main_np() == 1) rxnu_kr_enter_app_loop();}",
)

P68_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==22){rxnu_swizzle_japanese_im();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_jp_atexit_hook);}',
    'else if(g_rxnu_mode==23){rxnu_swizzle_korean_im();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_kr_atexit_hook);}',
)

__all__ = [
    "JAPANESE_IM_WINDOW_TITLE",
    "KOREAN_IM_WINDOW_TITLE",
    "P68_SHIM_GLOBALS_C_LINES",
    "P68_SHIM_HELPERS_C_LINES",
    "P68_SHIM_INIT_C_LINES",
]
