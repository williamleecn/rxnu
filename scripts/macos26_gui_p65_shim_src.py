#!/usr/bin/env python3
"""Phase LXV (`v64.0.0` GA / `M323`) ObjC Shim Extensions (`g_rxnu_mode` `16..17`) for Stages 36..37.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 16`: `PowerChime.app` (`com.apple.PowerChime`, `151,184` B `x86_64`, `cd_flags=0x0`,
    Stage 36, unmasked from `RXNUOVL1` whiteout via `/bin/mkdir -p`) — neutralizes `PowerChimeController`
    (`AssertDisplayWake`, `ReleaseDisplayWakeAssertion`, `playChimeSound`, `invokeVisualEffect`, `doChime`),
    `ChimePlayer`, `SMCClient`, and `PCRemoteServiceConnection`, intercepts `_main` early-exit via `atexit`
    fallback, promotes `LSUIElement` via `rxnu_promote_foreground_psn()`, and presents a centered `560x320`
    titled Aqua Power & SMC Battery/AC Health Monitor window (`"PowerChime — macOS Tahoe 26.7.3"`).
  - `g_rxnu_mode = 17`: `loginwindowLite.app` (`com.apple.loginwindowLite`, `213,328` B `x86_64`,
    `cd_flags=0x0`, Stage 37, launched under `SHUTDOWN_FENCE_ONLY_CMD`) — neutralizes `LWLPreFinishLaunch`
    (`performPreFinishLaunchTasks`, `checkSiDPStatus`), `LWLPowerManager` (`LWLSleep`, `LWLSleep:`,
    `restart`, `shutdown`, `sleep`), `LWLSystemUnlock`, and `LWLSessionManager` restart/blocking logic,
    promotes `LSUIElement` via `rxnu_promote_foreground_psn()`, and presents a centered `560x324` titled
    Aqua Preboot Recovery Session & FileVault Unlock window (`"loginwindowLite — macOS Tahoe 26.7.3"`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

POWER_CHIME_WINDOW_TITLE = "PowerChime — macOS Tahoe 26.7.3"
LOGINWINDOW_LITE_WINDOW_TITLE = "loginwindowLite — macOS Tahoe 26.7.3"

P65_SHIM_DECLS_C_LINES: tuple[str, ...] = (
    "extern int atexit(void (*func)(void));",
    "extern void *dlsym(void *handle, const char *symbol);",
    "extern int pthread_main_np(void);",
    "extern int sysctlbyname(const char *name, void *oldp, unsigned long *oldlenp, void *newp, unsigned long newlen);",
    "extern int snprintf(char *str, unsigned long size, const char *format, ...);",
)

P65_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_pc_entered = 0, g_pc_swizzled = 0, g_lwl_entered = 0, g_lwl_swizzled = 0;",
    "static id g_pc_win = (id)0, g_pc_bar = (id)0, g_lwl_win = (id)0, g_lwl_bar = (id)0;",
)

P65_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_query_p65_sys_info(char *buf, unsigned long cap) {"
    "char osr[32]; unsigned long olen = sizeof(osr) - 1UL; int ncpu = 1; unsigned long long mem = 0ULL; unsigned long sz = 0UL;"
    "for (unsigned long i = 0UL; i < sizeof(osr); ++i) osr[i] = 0;"
    'if (sysctlbyname("kern.osrelease", osr, &olen, (void*)0, 0UL) != 0 || osr[0] == 0) { osr[0]=\'2\'; osr[1]=\'5\'; osr[2]=0; }'
    'sz = sizeof(ncpu); (void)sysctlbyname("hw.ncpu", &ncpu, &sz, (void*)0, 0UL);'
    'sz = sizeof(mem); (void)sysctlbyname("hw.memsize", &mem, &sz, (void*)0, 0UL);'
    'snprintf(buf, cap, "Darwin %s | %d vCPU | %llu MiB RAM | SMC AC Connected", osr, ncpu > 0 ? ncpu : 1, mem / (1024ULL * 1024ULL));}',
    "static void rxnu_swizzle_power_chime(void) {"
    'Class pcc = objc_getClass("PowerChimeController"); if (pcc) {'
    'class_replaceMethod(pcc, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(pcc, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(pcc, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");'
    'class_replaceMethod(pcc, sel_registerName("AssertDisplayWake"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pcc, sel_registerName("ReleaseDisplayWakeAssertion"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pcc, sel_registerName("playChimeSound"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pcc, sel_registerName("invokeVisualEffect"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pcc, sel_registerName("doChime"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pcc, sel_registerName("screenUnlocked:"), (IMP)rxnu_noop1, "v@:@");}'
    'Class cp = objc_getClass("ChimePlayer"); if (cp) {'
    'class_replaceMethod(cp, sel_registerName("playChimeSound"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(cp, sel_registerName("play"), (IMP)rxnu_noop0, "v@:");}'
    'Class smc = objc_getClass("SMCClient"); if (smc) {'
    'class_replaceMethod(smc, sel_registerName("init"), (IMP)rxnu_ros_init, "@@:");}'
    'Class pcr = objc_getClass("PCRemoteServiceConnection"); if (pcr) {'
    'class_replaceMethod(pcr, sel_registerName("start"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pcr, sel_registerName("resume"), (IMP)rxnu_noop0, "v@:");}'
    "g_pc_swizzled = 1;}",
    "static void rxnu_present_power_chime(id app, id del) { (void)del; if (!app) return;"
    "g_pc_entered = 1; if (!g_pc_swizzled) rxnu_swizzle_power_chime();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("PowerChime — macOS Tahoe 26.7.3");'
    "if (!g_pc_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_pc_win) { char sbuf[160]; rxnu_query_p65_sys_info(sbuf, sizeof(sbuf));"
    "id w = rxnu_make_aqua_win(360.0, 240.0, 560.0, 320.0); if (w) { g_pc_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 270.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — Power & SMC Battery/AC Health Monitor (Build 25G342)", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 232.0, 126.0, 24.0, "Power Source:", (signed char)0);'
    '(void)rxnu_add_tf(cv, 156.0, 230.0, 380.0, 26.0, "AC Power Adapter Connected (Chime Audio Suppressed)", (signed char)1);'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 512.0, 24.0, sbuf, (signed char)0);'
    "g_pc_bar = rxnu_add_prog_bar(cv, 24.0, 164.0, 512.0, 22.0, 100.0);"
    '(void)rxnu_add_btn(cv, 24.0, 122.0, 492.0, 22.0, "SMC ACSt Sensor Healthy — No DarkWake Assertion Leak", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 92.0, 492.0, 22.0, "BatteryUIKit Power Source Telemetry Active (100% Charged)", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 206.0, 18.0, 108.0, 30.0, "Settings...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Mute", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_pc_win) rxnu_show_win(g_pc_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_pc_enter_app_loop(void) {"
    "g_pc_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_power_chime(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_pc_atexit_hook(void) {"
    "if (g_rxnu_mode == 16 && g_init_done && !g_pc_entered && pthread_main_np() == 1) rxnu_pc_enter_app_loop();}",
    "static void rxnu_swizzle_loginwindow_lite(void) {"
    'Class pfl = objc_getClass("LWLPreFinishLaunch"); if (pfl) {'
    'class_replaceMethod(pfl, sel_registerName("performPreFinishLaunchTasks"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pfl, sel_registerName("checkSiDPStatus"), (IMP)rxnu_noop0, "v@:");'
    'Class pflm = object_getClass((id)pfl); if (pflm) {'
    'class_replaceMethod(pflm, sel_registerName("performPreFinishLaunchTasks"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pflm, sel_registerName("checkSiDPStatus"), (IMP)rxnu_noop0, "v@:");}}'
    'Class pm = objc_getClass("LWLPowerManager"); if (pm) {'
    'class_replaceMethod(pm, sel_registerName("LWLSleep"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pm, sel_registerName("LWLSleep:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(pm, sel_registerName("restart"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pm, sel_registerName("shutdown"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pm, sel_registerName("sleep"), (IMP)rxnu_noop0, "v@:");'
    'Class pmm = object_getClass((id)pm); if (pmm) {'
    'class_replaceMethod(pmm, sel_registerName("restart"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(pmm, sel_registerName("shutdown"), (IMP)rxnu_noop0, "v@:");}}'
    'Class su = objc_getClass("LWLSystemUnlock"); if (su) {'
    'class_replaceMethod(su, sel_registerName("unlock"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(su, sel_registerName("unlock:"), (IMP)rxnu_noop1, "v@:@");}'
    'Class sm = objc_getClass("LWLSessionManager"); if (sm) {'
    'class_replaceMethod(sm, sel_registerName("prepareSessionAtFinishLaunching"), (IMP)rxnu_noop0, "v@:");}'
    'Class ad = objc_getClass("AppDelegate"); if (ad) {'
    'class_replaceMethod(ad, sel_registerName("applicationWillFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationDidFinishLaunching:"), (IMP)rxnu_noop1, "v@:@");'
    'class_replaceMethod(ad, sel_registerName("applicationShouldTerminate:"), (IMP)rxnu_should_term, "Q@:@");'
    'class_replaceMethod(ad, sel_registerName("prepareSessionAtFinishLaunching"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(ad, sel_registerName("LWLStartPivotTransition"), (IMP)rxnu_noop0, "v@:");'
    'class_replaceMethod(ad, sel_registerName("LWLStartPivotTransitionWithOptions:reply:"), (IMP)rxnu_noop1, "v@:@@");}'
    "g_lwl_swizzled = 1;}",
    "static void rxnu_present_loginwindow_lite(id app, id del) { (void)del; if (!app) return;"
    "g_lwl_entered = 1; if (!g_lwl_swizzled) rxnu_swizzle_loginwindow_lite();"
    "rxnu_promote_foreground_psn(); rxnu_activate_app(app);"
    'id ttl = rxnu_nsstr("loginwindowLite — macOS Tahoe 26.7.3");'
    "if (!g_lwl_win || rxnu_vis_titled_area(app) < 120000.0) {"
    "if (!g_lwl_win) { id w = rxnu_make_aqua_win(360.0, 238.0, 560.0, 324.0); if (w) { g_lwl_win = w;"
    'id cv = ((id(*)(id,SEL))objc_msgSend)(w, sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv, 24.0, 274.0, 512.0, 26.0, "macOS Tahoe 26.7.3 — Preboot Recovery Session & FileVault Unlock", (signed char)0);'
    '(void)rxnu_add_tf(cv, 24.0, 234.0, 134.0, 24.0, "Session Mode:", (signed char)0);'
    '(void)rxnu_add_popup(cv, 164.0, 232.0, 372.0, 26.0, "RecoveryOS Preboot (Shutdown Fenced)", "FileVault Unlock / Pivot Standby");'
    '(void)rxnu_add_tf(cv, 24.0, 196.0, 134.0, 24.0, "Volume Status:", (signed char)0);'
    '(void)rxnu_add_tf(cv, 164.0, 194.0, 372.0, 26.0, "APFS SiDP Check Neutralized | Reboot Guard Armed", (signed char)1);'
    "g_lwl_bar = rxnu_add_prog_bar(cv, 24.0, 160.0, 512.0, 20.0, 92.0);"
    '(void)rxnu_add_btn(cv, 24.0, 120.0, 492.0, 22.0, "LWLPreFinishLaunch & LWLPowerManager Restart Hooks Fenced", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "LWLSystemUnlock Ready — No NVRAM recovery-boot-mode Write", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "Diagnostics...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Unlock", 0UL, (signed char)1); }}'
    "if (g_lwl_win) rxnu_show_win(g_lwl_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_lwl_enter_app_loop(void) {"
    "g_lwl_entered = 1; rxnu_promote_foreground_psn();"
    'Class ca = objc_getClass("NSApplication");'
    'id app = ca ? ((id(*)(id,SEL))objc_msgSend)((id)ca, sel_registerName("sharedApplication")) : (id)0;'
    'if (app) { rxnu_present_loginwindow_lite(app, (id)0); ((void(*)(id,SEL))objc_msgSend)(app, sel_registerName("run")); _exit(0); }}',
    "static void rxnu_lwl_atexit_hook(void) {"
    "if (g_rxnu_mode == 17 && g_init_done && !g_lwl_entered && pthread_main_np() == 1) rxnu_lwl_enter_app_loop();}",
)

P65_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==16){rxnu_swizzle_power_chime();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_pc_atexit_hook);}',
    'else if(g_rxnu_mode==17){rxnu_swizzle_loginwindow_lite();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_lwl_atexit_hook);}',
)

__all__ = [
    "LOGINWINDOW_LITE_WINDOW_TITLE",
    "P65_SHIM_DECLS_C_LINES",
    "P65_SHIM_GLOBALS_C_LINES",
    "P65_SHIM_HELPERS_C_LINES",
    "P65_SHIM_INIT_C_LINES",
    "POWER_CHIME_WINDOW_TITLE",
]
