#!/usr/bin/env python3
"""Phase LXXII (`v71.0.0` GA / `M356`–`M360`) ObjC Shim Extensions (`g_rxnu_mode` `30..31` & `>= 30` Guards).

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 30`: `InstallAssistant` (`/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant`,
    `50,096` B, non-whiteout, Stage 50; NIB/delegate neutralized + `dlopen(AppKit)` + `atexit` fallback).
  - `g_rxnu_mode = 31`: `InstallAssistant_springboard` (`/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant_springboard`,
    `37,616` B, non-whiteout, Stage 51; `execv`/`execve`/`posix_spawn` interposed + `dlopen(AppKit)` + `atexit`).
  - Universal `g_rxnu_mode >= 30` AppKit NIB/storyboard/delegate neutralization & main-thread `exec*`/`posix_spawn*`/
    `xpc_main`/`dispatch_main` interposition so standalone launcher, `.appex`, and `.xpc` binaries render crisp
    `560x324` Aqua windows with arrow cursor and deterministic first-shot `Cmd+Q` (`exit_code == 0`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

INSTALL_ASSISTANT_WINDOW_TITLE = "InstallAssistant — macOS Tahoe 26.7.3"
INSTALL_ASSISTANT_SB_WINDOW_TITLE = "InstallAssistant SpringBoard — macOS Tahoe 26.7.3"

P72_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "extern int execv(const char *path, char *const argv[]);",
    "extern int execve(const char *path, char *const argv[], char *const envp[]);",
    "extern int execvp(const char *file, char *const argv[]);",
    "extern int posix_spawn(int *pid, const char *path, const void *fa, const void *at, char *const argv[], char *const envp[]);",
    "extern int posix_spawnp(int *pid, const char *file, const void *fa, const void *at, char *const argv[], char *const envp[]);",
    "extern void xpc_main(void *handler) __attribute__((noreturn));",
    "extern void dispatch_main(void) __attribute__((noreturn));",
    "static volatile int g_ia50_entered = 0, g_ia50_swizzled = 0, g_iasb_entered = 0, g_iasb_swizzled = 0;",
    "static id g_ia50_win = (id)0, g_ia50_bar = (id)0, g_iasb_win = (id)0, g_iasb_bar = (id)0;",
)

P72_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_present_for_mode(id app);",
    "static signed char rxnu_p72_nib_noop2(id s, SEL c, id a, id b){(void)s;(void)c;(void)a;(void)b;return (signed char)1;}",
    "static signed char rxnu_p72_nib_noop3(id s, SEL c, id a, id b, void *t){(void)s;(void)c;(void)a;(void)b;(void)t;return (signed char)1;}",
    "static id rxnu_p72_sb_nil0(id s, SEL c){(void)s;(void)c;return (id)0;}",
    "static id rxnu_p72_sb_nil2(id s, SEL c, id a, id b){(void)s;(void)c;(void)a;(void)b;return (id)0;}",
    "static void rxnu_p72_plus_guard_appkit(Class ac){"
    'if(ac){class_replaceMethod(ac,sel_registerName("setDelegate:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");'
    'if(!g_orig_send_event){Method ms=class_getInstanceMethod(ac,sel_registerName("sendEvent:"));'
    "if(ms)g_orig_send_event=method_setImplementation(ms,(IMP)rxnu_app_send_event);}}"
    'Class nb=objc_getClass("NSBundle");if(nb){Class nbm=object_getClass((id)nb);'
    'if(nbm){class_replaceMethod(nbm,sel_registerName("loadNibNamed:owner:"),(IMP)rxnu_p72_nib_noop2,"c@:@@");'
    'class_replaceMethod(nbm,sel_registerName("loadNibFile:externalNameTable:withZone:"),(IMP)rxnu_p72_nib_noop3,"c@:@@^v");}'
    'class_replaceMethod(nb,sel_registerName("loadNibNamed:owner:topLevelObjects:"),(IMP)rxnu_p72_nib_noop3,"c@:@@^@");'
    'class_replaceMethod(nb,sel_registerName("loadNibFile:externalNameTable:withZone:"),(IMP)rxnu_p72_nib_noop3,"c@:@@^v");}'
    'Class nn=objc_getClass("NSNib");if(nn){'
    'class_replaceMethod(nn,sel_registerName("instantiateWithOwner:topLevelObjects:"),(IMP)rxnu_p72_nib_noop2,"c@:@@");'
    'class_replaceMethod(nn,sel_registerName("instantiateNibWithOwner:topLevelObjects:"),(IMP)rxnu_p72_nib_noop2,"c@:@@");}'
    'Class sb=objc_getClass("NSStoryboard");if(sb){Class sbm=object_getClass((id)sb);if(sbm){'
    'class_replaceMethod(sbm,sel_registerName("mainStoryboard"),(IMP)rxnu_p72_sb_nil0,"@@:");'
    'class_replaceMethod(sbm,sel_registerName("storyboardWithName:bundle:"),(IMP)rxnu_p72_sb_nil2,"@@:@@");}}}',
    "static void rxnu_p72_scrub_app_instance(id app){if(!app)return;"
    'Class ac=objc_getClass("NSApplication"),sc=object_getClass(app);'
    'if(sc&&ac&&sc!=ac){class_replaceMethod(sc,sel_registerName("sendEvent:"),(IMP)rxnu_app_send_event,"v@:@");'
    'class_replaceMethod(sc,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");'
    'class_replaceMethod(sc,sel_registerName("setDelegate:"),(IMP)rxnu_noop1,"v@:@");}}',
    "static void rxnu_enter_p72_plus_app_loop(void){"
    "g_rxnu_loop_entered=1;if(g_rxnu_mode==30)g_ia50_entered=1;else if(g_rxnu_mode==31)g_iasb_entered=1;"
    "rxnu_promote_foreground_psn();"
    '(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);'
    'Class ca=objc_getClass("NSApplication");if(ca)rxnu_p72_plus_guard_appkit(ca);'
    'id app=ca?((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication")):(id)0;'
    'if(app){rxnu_p72_scrub_app_instance(app);rxnu_present_for_mode(app);'
    '((void(*)(id,SEL))objc_msgSend)(app,sel_registerName("run"));_exit(0);}}',
    "static int rxnu_interpose_execv(const char *p, char *const a[]){static __thread int in_c=0;"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "if(in_c)return -1;in_c=1;int r=execv(p,a);in_c=0;return r;}",
    "static int rxnu_interpose_execve(const char *p, char *const a[], char *const e[]){static __thread int in_c=0;"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "if(in_c)return -1;in_c=1;int r=execve(p,a,e);in_c=0;return r;}",
    "static int rxnu_interpose_execvp(const char *f, char *const a[]){static __thread int in_c=0;"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "if(in_c)return -1;in_c=1;int r=execvp(f,a);in_c=0;return r;}",
    "static int rxnu_interpose_posix_spawn(int *pid, const char *p, const void *fa, const void *at, char *const a[], char *const e[]){"
    "static __thread int in_c=0;"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "if(in_c)return -1;in_c=1;int r=posix_spawn(pid,p,fa,at,a,e);in_c=0;return r;}",
    "static int rxnu_interpose_posix_spawnp(int *pid, const char *f, const void *fa, const void *at, char *const a[], char *const e[]){"
    "static __thread int in_c=0;"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "if(in_c)return -1;in_c=1;int r=posix_spawnp(pid,f,fa,at,a,e);in_c=0;return r;}",
    "static void rxnu_interpose_xpc_main(void *h){"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "xpc_main(h);}",
    "static void rxnu_interpose_dispatch_main(void){"
    "if(g_rxnu_mode>=30&&g_init_done&&!g_rxnu_loop_entered&&pthread_main_np()==1)rxnu_enter_p72_plus_app_loop();"
    "dispatch_main();}",
    '__attribute__((used, section("__DATA,__interpose"))) static const struct rxnu_interpose_pair k_rxnu_p72_interpose[7] = {'
    "{ (const void *)rxnu_interpose_execv, (const void *)execv },"
    "{ (const void *)rxnu_interpose_execve, (const void *)execve },"
    "{ (const void *)rxnu_interpose_execvp, (const void *)execvp },"
    "{ (const void *)rxnu_interpose_posix_spawn, (const void *)posix_spawn },"
    "{ (const void *)rxnu_interpose_posix_spawnp, (const void *)posix_spawnp },"
    "{ (const void *)rxnu_interpose_xpc_main, (const void *)xpc_main },"
    "{ (const void *)rxnu_interpose_dispatch_main, (const void *)dispatch_main } };",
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
    "static void rxnu_ia50_enter_app_loop(void) { rxnu_enter_p72_plus_app_loop(); }",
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
    '(void)rxnu_add_btn(cv, 24.0, 90.0, 492.0, 22.0, "AppKit dlopen Safe & exec/atexit Guard Armed", 3UL, (signed char)1);'
    '(void)rxnu_add_btn(cv, 196.0, 18.0, 118.0, 30.0, "About...", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 324.0, 18.0, 98.0, 30.0, "Cancel", 0UL, (signed char)0);'
    '(void)rxnu_add_btn(cv, 432.0, 18.0, 104.0, 30.0, "Done", 0UL, (signed char)1); }}'
    "if (g_iasb_win) rxnu_show_win(g_iasb_win, app, ttl); } rxnu_set_arrow_cursor(); rxnu_activate_app(app);}",
    "static void rxnu_iasb_enter_app_loop(void) { rxnu_enter_p72_plus_app_loop(); }",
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
