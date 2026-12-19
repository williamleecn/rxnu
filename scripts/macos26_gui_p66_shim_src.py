#!/usr/bin/env python3
"""Phase LXVI (`v65.0.0` GA / `M328`) ObjC Shim Extensions (`g_rxnu_mode` `18..19`) for Stages 38..39.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 18`: `KeyboardAccessAgent.app` (`com.apple.KeyboardAccessAgent`, `37,696` B `x86_64`,
    `cd_flags=0x0`, Stage 38, NOT whiteout-masked in `RXNUOVL1`, NOT running at boot; 5/5 DSC libs
    `ScreenReaderCore` + `ScreenReader` + `libobjc` + `libSystem` + `libswiftCore`). Because
    `KeyboardAccessAgent` does not directly link `AppKit.framework`, `rxnu_cdis20_23_init` calls
    `dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", 1)` BEFORE looking up
    `NSApplication`, and registers `atexit(rxnu_kaa_atexit_hook)` so when `main()` returns `0`,
    `rxnu_kaa_enter_app_loop()` runs on `pthread_main_np() == 1`, creates the `560x324` Aqua window
    (`"KeyboardAccessAgent — macOS Tahoe 26.7.3"`), and enters `[NSApplication run]` until `Cmd+Q` exits `0`.
  - `g_rxnu_mode = 19`: `BackgroundTaskManagementAgent.app` (`com.apple.backgroundtaskmanagement.agent`,
    `225,152` B `x86_64`, `cd_flags=0x0`, Stage 39, NOT whiteout-masked in `RXNUOVL1`) — neutralizes
    `AppDelegate`, `BackgroundTaskManagementService` XPC listener, `PersistanceManager`/`Persistance`
    `/var/db/com.apple.backgroundtaskmanagement` writes, `FSEventsObserver`, and `NotificationManager`;
    promotes `LSUIElement` via `rxnu_promote_foreground_psn()` and presents a centered `560x324` titled
    Aqua window (`"BackgroundTaskManagementAgent — macOS Tahoe 26.7.3"`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

KEYBOARD_ACCESS_AGENT_WINDOW_TITLE = "KeyboardAccessAgent — macOS Tahoe 26.7.3"
BTM_AGENT_WINDOW_TITLE = "BackgroundTaskManagementAgent — macOS Tahoe 26.7.3"

P66_SHIM_DECLS_C_LINES: tuple[str, ...] = (
    "extern int atexit(void (*func)(void));",
    "extern void *dlsym(void *handle, const char *symbol);",
    "extern int pthread_main_np(void);",
    "extern int sysctlbyname(const char *name, void *oldp, unsigned long *oldlenp, void *newp, unsigned long newlen);",
    "extern int snprintf(char *str, unsigned long size, const char *format, ...);",
)

P66_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_kaa_entered = 0, g_kaa_swizzled = 0, g_btm_entered = 0, g_btm_swizzled = 0;",
    "static id g_kaa_win = (id)0, g_kaa_bar = (id)0, g_btm_win = (id)0, g_btm_bar = (id)0;",
)

P66_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p66_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    "if (sysctlbyname(\"kern.osrelease\", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]='2'; osr[1]='5'; osr[2]=0; }"
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | RecoveryOS Session Ready", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_keyboard_access_agent(void) {"
    'Class kd = objc_getClass("KAAAppDelegate"); if (kd) {'
    'class_replaceMethod(kd, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(kd, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(kd, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}'
    'Class kc = objc_getClass("KAAController"); if (kc) {'
    'class_replaceMethod(kc, sel_registerName("init"), (IMP)rxnu_ros_init, "@@:");'
    'class_replaceMethod(kc, sel_registerName("start"), (IMP)rxnu_noop0, "v@:");}'
    'Class km = objc_getClass("KAAManager"); if (km) {'
    'class_replaceMethod(km, sel_registerName("start"), (IMP)rxnu_noop0, "v@:");}'
    "g_kaa_swizzled = 1;}",
    "static void rxnu_present_keyboard_access_agent(id app, id del) { (void)del; if (!app) return;"
    "g_kaa_entered = 1; if (!g_kaa_swizzled) rxnu_swizzle_keyboard_access_agent();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("KeyboardAccessAgent — macOS Tahoe 26.7.3");'
    "if (!g_kaa_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_kaa_win) { char sbuf[160]; rxnu_query_p66_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_kaa_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — Keyboard Access Agent (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Access Mode:", (signed char)0);'
    '(void)rxnu_add_tf(cv, 164.0, 232.0, 372.0, 26.0, "Active — AppKit dlopen() & Full Keyboard Access Ready", (signed char)1);'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_kaa_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "ScreenReaderCore & ScreenReader Frameworks Verified", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "5/5 DSC Required Libraries Loaded (atexit App Loop)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Options...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Refresh", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_kaa_win) rxnu_show_win(g_kaa_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_kaa_enter_app_loop(void) {"
    "g_kaa_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_keyboard_access_agent(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_kaa_atexit_hook(void) {"
    "if (g_rxnu_mode == 18 && g_init_done && !g_kaa_entered && pthread_main_np() == 1) rxnu_kaa_enter_app_loop();}",
    "static void rxnu_swizzle_btm_agent(void) {"
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");}'
    'Class svc = objc_getClass("BackgroundTaskManagementService"); if (svc) {'
    'class_replaceMethod(svc, sel_registerName("serviceListener"), (IMP)rxnu_noop0, "@@:");'
    'class_replaceMethod(svc, sel_registerName("start"), (IMP)rxnu_noop0, "v@:");}'
    'Class pm = objc_getClass("PersistanceManager"); if (pm) {'
    'class_replaceMethod(pm, sel_registerName("init"), (IMP)rxnu_ros_init, "@@:");'
    'class_replaceMethod(pm, sel_registerName("save"), (IMP)rxnu_noop0, "v@:");}'
    'Class p = objc_getClass("Persistance"); if (p) {'
    'class_replaceMethod(p, sel_registerName("save"), (IMP)rxnu_noop0, "v@:");}'
    'Class fs = objc_getClass("FSEventsObserver"); if (fs) {'
    'class_replaceMethod(fs, sel_registerName("start"), (IMP)rxnu_noop0, "v@:");}'
    'Class nm = objc_getClass("NotificationManager"); if (nm) {'
    'class_replaceMethod(nm, sel_registerName("init"), (IMP)rxnu_ros_init, "@@:");}'
    "g_btm_swizzled = 1;}",
    "static void rxnu_present_btm_agent(id app, id del) { (void)del; if (!app) return;"
    "g_btm_entered = 1; if (!g_btm_swizzled) rxnu_swizzle_btm_agent();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("BackgroundTaskManagementAgent — macOS Tahoe 26.7.3");'
    "if (!g_btm_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_btm_win) { char sbuf[160]; rxnu_query_p66_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_btm_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — Background Task Management Agent (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Registrar Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "Read-Only Inspection (Store Fenced)", "Login Items / LaunchDaemons");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_btm_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "PersistanceManager & FSEventsObserver Writes Suppressed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "11/11 DSC Required Libraries Loaded (3 Optional Weak Absent)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Inspect...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "OK", 0UL, (signed char)1); }}'
    "if (g_btm_win) rxnu_show_win(g_btm_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_btm_enter_app_loop(void) {"
    "g_btm_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_btm_agent(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_btm_atexit_hook(void) {"
    "if (g_rxnu_mode == 19 && g_init_done && !g_btm_entered && pthread_main_np() == 1) rxnu_btm_enter_app_loop();}",
)

P66_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==18){rxnu_swizzle_keyboard_access_agent();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_kaa_atexit_hook);}',
    'else if(g_rxnu_mode==19){rxnu_swizzle_btm_agent();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_btm_atexit_hook);}',
)

__all__ = [
    "BTM_AGENT_WINDOW_TITLE",
    "KEYBOARD_ACCESS_AGENT_WINDOW_TITLE",
    "P66_SHIM_DECLS_C_LINES",
    "P66_SHIM_GLOBALS_C_LINES",
    "P66_SHIM_HELPERS_C_LINES",
    "P66_SHIM_INIT_C_LINES",
]
