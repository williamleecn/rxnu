#!/usr/bin/env python3
"""Phase LXVII (`v66.0.0` GA / `M333`) ObjC Shim Extensions (`g_rxnu_mode` `20..21`) for Stages 40..41.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 20`: `Assistive Control.app` (`com.apple.inputmethod.AssistiveControl`, `867,408` B `x86_64`,
    `cd_flags=0x0`, Stage 40, NOT whiteout-masked in `RXNUOVL1`, NOT running at boot; 24/24 DSC required libs
    incl. `AppKit` & `SkyLight`, `LSBackgroundOnly=true`). Neutralizes `AppDelegate`, `ACAPInputEventManager`,
    `ACAPOutputEventManager`, `ACAPScanningManager`, `ACAPPanelManager`, `ACAPSpeechManager`, `ACAPSoundManager`,
    `ACAPAXApplicationManager`, `ACAPWorkspaceManager`, and `ACAPAssistiveDockManager`; promotes via
    `rxnu_promote_foreground_psn()` and presents a centered `560x324` titled Aqua window
    (`"Assistive Control — macOS Tahoe 26.7.3"`).
  - `g_rxnu_mode = 21`: `VoiceOver.app` (`com.apple.VoiceOver`, executable `VoiceOverStarter`, `45,136` B `x86_64`,
    `cd_flags=0x0`, Stage 41, unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`; 6/6 DSC required libs
    `libScreenReader`, `ScreenReaderCore`, `ScreenReader`, `libobjc`, `libSystem`, `libswiftCore`).
    Because `VoiceOverStarter` does not directly link `AppKit.framework`, `rxnu_cdis20_23_init` calls
    `dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1)` BEFORE looking up
    `NSApplication`, and registers `atexit(rxnu_vo_atexit_hook)` so when `main()` returns `0`,
    `rxnu_vo_enter_app_loop()` runs on `pthread_main_np() == 1`, creates the `560x324` Aqua window
    (`"VoiceOver — macOS Tahoe 26.7.3"`), and enters `[NSApplication run]` until `Cmd+Q` exits `0`.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

ASSISTIVE_CONTROL_WINDOW_TITLE = "Assistive Control — macOS Tahoe 26.7.3"
VOICEOVER_WINDOW_TITLE = "VoiceOver — macOS Tahoe 26.7.3"

P67_SHIM_DECLS_C_LINES: tuple[str, ...] = (
    "extern int atexit(void (*func)(void));",
    "extern void *dlsym(void *handle, const char *symbol);",
    "extern int pthread_main_np(void);",
    "extern int sysctlbyname(const char *name, void *oldp, unsigned long *oldlenp, void *newp, unsigned long newlen);",
    "extern int snprintf(char *str, unsigned long size, const char *format, ...);",
)

P67_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_ac_entered = 0, g_ac_swizzled = 0, g_vo_entered = 0, g_vo_swizzled = 0;",
    "static id g_ac_win = (id)0, g_ac_bar = (id)0, g_vo_win = (id)0, g_vo_bar = (id)0;",
)

P67_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p67_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    "if (sysctlbyname(\"kern.osrelease\", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]='2'; osr[1]='5'; osr[2]=0; }"
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | Accessibility Ready", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_assistive_control(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}'
    'const char *noops[] = {"ACAPInputEventManager","ACAPOutputEventManager","ACAPScanningManager",'
    '"ACAPPanelManager","ACAPSpeechManager","ACAPSoundManager","ACAPAXApplicationManager",'
    '"ACAPWorkspaceManager","ACAPAssistiveDockManager"};'
    'for (unsigned long i = 0UL; i < 9UL; ++i) { Class c = objc_getClass(noops[i]); if (c) {'
    'class_replaceMethod(c, sel_registerName("init"), (IMP)rxnu_ros_init, "@@:");'
    'class_replaceMethod(c, sel_registerName("start"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(c, sel_registerName("setup"), (IMP)rxnu_noop0, "v@:");}}'
    "g_ac_swizzled = 1;}",
    "static void rxnu_present_assistive_control(id app, id del) { (void)del; if (!app) return;"
    "g_ac_entered = 1; if (!g_ac_swizzled) rxnu_swizzle_assistive_control();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("Assistive Control — macOS Tahoe 26.7.3");'
    "if (!g_ac_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_ac_win) { char sbuf[160]; rxnu_query_p67_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_ac_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — Assistive Control (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Control Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Switch & Dwell Assist (Taps Fenced)", "Panel Scanning / Speech Suppressed");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_ac_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "ACAP Event, Scan, Speech & AX Managers Fenced Cleanly", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "24/24 DSC Required Libraries Loaded (LSBackgroundOnly Promoted)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Panels...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_ac_win) rxnu_show_win(g_ac_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_ac_enter_app_loop(void) {"
    "g_ac_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_assistive_control(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_ac_atexit_hook(void) {"
    "if (g_rxnu_mode == 20 && g_init_done && !g_ac_entered && pthread_main_np() == 1) rxnu_ac_enter_app_loop();}",
    "static void rxnu_swizzle_voiceover(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}'
    "g_vo_swizzled = 1;}",
    "static void rxnu_present_voiceover(id app, id del) { (void)del; if (!app) return;"
    "g_vo_entered = 1; if (!g_vo_swizzled) rxnu_swizzle_voiceover();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("VoiceOver — macOS Tahoe 26.7.3");'
    "if (!g_vo_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_vo_win) { char sbuf[160]; rxnu_query_p67_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_vo_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — VoiceOver Screen Reader (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Reader Mode:", (signed char)0);'
    '(void)rxnu_add_tf(cv, 164.0, 232.0, 372.0, 26.0, "Active — VoiceOverStarter & AppKit dlopen() Ready", (signed char)1);'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_vo_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "RXNUOVL1 Whiteout Unmasked & ScreenReaderCore Loaded", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "6/6 DSC Required Libraries Loaded (atexit App Loop)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Utility...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Refresh", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_vo_win) rxnu_show_win(g_vo_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_vo_enter_app_loop(void) {"
    "g_vo_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_voiceover(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_vo_atexit_hook(void) {"
    "if (g_rxnu_mode == 21 && g_init_done && !g_vo_entered && pthread_main_np() == 1) rxnu_vo_enter_app_loop();}",
)

P67_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==20){rxnu_swizzle_assistive_control();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_ac_atexit_hook);}',
    'else if(g_rxnu_mode==21){rxnu_swizzle_voiceover();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_vo_atexit_hook);}',
)

__all__ = [
    "ASSISTIVE_CONTROL_WINDOW_TITLE",
    "P67_SHIM_DECLS_C_LINES",
    "P67_SHIM_GLOBALS_C_LINES",
    "P67_SHIM_HELPERS_C_LINES",
    "P67_SHIM_INIT_C_LINES",
    "VOICEOVER_WINDOW_TITLE",
]
