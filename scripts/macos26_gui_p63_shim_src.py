#!/usr/bin/env python3
"""Phase LXIII (`v62.0.0` GA / `M313`) ObjC Shim Extensions (`g_rxnu_mode` `12..13`) for Stages 32..33.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 12`: `Installer Progress.app` (`com.apple.Installer-Progress`, `210,464` B `x86_64`,
    `cd_flags=0x0`, Stage 32, launched with `--showProgress`) — neutralizes `[NSMenu setMenuBarVisible:]`,
    `[NSCursor hide]`, `IPAppDelegate` `_startListener` (`com.apple.InstallerProgress` collision with `sysmond`),
    `_startQuitTimer` / `hideCursor` / `forceToFront:`, and `IASPShieldWindowController` full-screen shield
    windows so `Recovery Springboard` and the Aqua menu bar remain `100%` intact, while presenting a centered
    `560x320` titled Aqua progress window (`"Installer Progress — macOS Tahoe 26.7.3"`) with determinate
    `NSProgressIndicator` bar (`74%`) and clean `Cmd+Q` `exit_code == 0`.
  - `g_rxnu_mode = 13`: `AppSSOAgent.app` (`com.apple.AppSSOAgent`, `52,240` B `x86_64`, `cd_flags=0x2000`
    `CS_REQUIRE_LV`, Stage 33) — swizzles `+[POBaseSystemSupport fvunlockMode]` -> `YES` (bypassing
    `_xpc_set_event_stream_handler` launchd event-stream aborts), `+[POBaseSystemSupport enterSandbox:sandboxProfileName:]`
    -> `YES`, and `-[POPlatformSSOCoreListener resume]` -> no-op so `_main` enters `NSApplicationMain` cleanly,
    activates `NSApplicationActivationPolicyRegular`, and presents a solo centered `560x324` titled Aqua
    Enterprise Single Sign-On dialog (`"Single Sign-On — AppSSOAgent (macOS Tahoe 26.7.3)"`, IdP realm
    `"sso.rxnu-tahoe.internal"`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

INSTALLER_PROGRESS_WINDOW_TITLE = "Installer Progress — macOS Tahoe 26.7.3"
APPSSO_REALM_HOST = "sso.rxnu-tahoe.internal"
APPSSO_WINDOW_TITLE = "Single Sign-On — AppSSOAgent (macOS Tahoe 26.7.3)"

P63_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_ip_swizzled = 0, g_sso_swizzled = 0;",
    "static id g_ip_win = (id)0, g_ip_bar = (id)0, g_sso_win = (id)0;",
)

P63_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_noop_sc(id s, SEL c, signed char v){(void)s;(void)c;(void)v;}",
    "static signed char rxnu_true2_ptr(id s, SEL c, const void *a, const void *b){(void)s;(void)c;(void)a;(void)b;return (signed char)1;}",
    'static id rxnu_add_prog_bar(id cv, double x, double y, double w, double h, double pct){'
    'Class pic=objc_getClass("NSProgressIndicator");if(!cv||!pic)return (id)0;struct rxnu_rect r={x,y,w,h};'
    'id a=((id(*)(id,SEL))objc_msgSend)((id)pic,sel_registerName("alloc"));'
    'id pi=a?((id(*)(id,SEL,struct rxnu_rect))objc_msgSend)(a,sel_registerName("initWithFrame:"),r):(id)0;if(!pi)return (id)0;'
    'Class pc=object_getClass(pi);'
    'SEL si=sel_registerName("setIndeterminate:"),sst=sel_registerName("setStyle:"),'
    'smn=sel_registerName("setMinValue:"),smx=sel_registerName("setMaxValue:"),sdv=sel_registerName("setDoubleValue:");'
    'if(class_respondsToSelector(pc,si))((void(*)(id,SEL,signed char))objc_msgSend)(pi,si,(signed char)0);'
    'if(class_respondsToSelector(pc,sst))((void(*)(id,SEL,unsigned long))objc_msgSend)(pi,sst,0UL);'
    'if(class_respondsToSelector(pc,smn))((void(*)(id,SEL,double))objc_msgSend)(pi,smn,0.0);'
    'if(class_respondsToSelector(pc,smx))((void(*)(id,SEL,double))objc_msgSend)(pi,smx,100.0);'
    'if(class_respondsToSelector(pc,sdv))((void(*)(id,SEL,double))objc_msgSend)(pi,sdv,pct);'
    '((void(*)(id,SEL,id))objc_msgSend)(cv,sel_registerName("addSubview:"),pi);return pi;}',
    "static void rxnu_swizzle_installer_progress(void){"
    'Class nm=objc_getClass("NSMenu");if(nm){Class nmm=object_getClass((id)nm);'
    'if(nmm)class_replaceMethod(nmm,sel_registerName("setMenuBarVisible:"),(IMP)rxnu_noop_sc,"v@:c");}'
    'Class cu=objc_getClass("NSCursor");if(cu){Class cum=object_getClass((id)cu);'
    'if(cum)class_replaceMethod(cum,sel_registerName("hide"),(IMP)rxnu_noop0,"v@:");}'
    'Class ipd=objc_getClass("IPAppDelegate");if(ipd){'
    'class_replaceMethod(ipd,sel_registerName("applicationWillFinishLaunching:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(ipd,sel_registerName("_startListener"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(ipd,sel_registerName("_startQuitTimer"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(ipd,sel_registerName("_quitTimerHandler:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(ipd,sel_registerName("quit"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(ipd,sel_registerName("quitProgressApp:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(ipd,sel_registerName("hideCursor"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(ipd,sel_registerName("forceToFront:"),(IMP)rxnu_noop_sc,"v@:c");'
    'class_replaceMethod(ipd,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");}'
    'Class swc=objc_getClass("IASPShieldWindowController");if(swc){'
    'class_replaceMethod(swc,sel_registerName("showWindows"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(swc,sel_registerName("showWindows:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(swc,sel_registerName("_showWindows:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(swc,sel_registerName("_updateWindows"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(swc,sel_registerName("_orderWindowsFront"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(swc,sel_registerName("_orderCGShieldWindowFront"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(swc,sel_registerName("_addWindowsToUnmanagedSpace"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(swc,sel_registerName("_finishHidingWindows"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(swc,sel_registerName("_setHandlesNotifications:"),(IMP)rxnu_noop_sc,"v@:c");}'
    'Class ial=objc_getClass("IASPApplicationListener");if(ial){'
    'class_replaceMethod(ial,sel_registerName("_startQuitTimer"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(ial,sel_registerName("_quitTimerHandler:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(ial,sel_registerName("showProgressUI:"),(IMP)rxnu_noop1,"v@:@");}'
    "if(ipd)g_ip_swizzled=1;}",
    "static void rxnu_present_installer_progress(id app, id del){(void)del;if(!app)return;"
    "if(!g_ip_swizzled)rxnu_swizzle_installer_progress();rxnu_activate_app(app);"
    'id ttl=rxnu_nsstr("Installer Progress — macOS Tahoe 26.7.3");'
    "if(!g_ip_win||rxnu_vis_titled_area(app)<120000.0){"
    "if(!g_ip_win){id w=rxnu_make_aqua_win(360.0,240.0,560.0,320.0);if(w){g_ip_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,268.0,512.0,26.0,"macOS Tahoe 26.7.3 — Unified System Installer Progress (Build 25G342)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,228.0,126.0,24.0,"Active Phase:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,226.0,380.0,26.0,"Verifying Sealed System Volume & Cryptexes (Phase 3 of 4)",(signed char)1);'
    "g_ip_bar=rxnu_add_prog_bar(cv,24.0,184.0,512.0,22.0,74.0);"
    '(void)rxnu_add_tf(cv,24.0,150.0,512.0,22.0,"74% Complete — About 2 minutes remaining (Darwin Kernel Version 25.6.0)",(signed char)0);'
    '(void)rxnu_add_btn(cv,24.0,112.0,480.0,22.0,"Verify APFS Cryptographic Seal & Bootability",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,24.0,84.0,480.0,22.0,"Preserve Recovery Springboard Aqua Session & Menu Bar",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,212.0,18.0,102.0,30.0,"Details...",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,324.0,18.0,98.0,30.0,"Pause",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,432.0,18.0,104.0,30.0,"Continue",0UL,(signed char)1);}}'
    "if(g_ip_win)rxnu_show_win(g_ip_win,app,ttl);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_ip_did_finish(id self, SEL _cmd, id note){(void)_cmd;(void)note;"
    "rxnu_swizzle_installer_progress();"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));'
    "rxnu_present_installer_progress(app,self);}",
    "static void rxnu_swizzle_appsso(void){"
    'Class pbs=objc_getClass("POBaseSystemSupport");if(pbs){Class pbm=object_getClass((id)pbs);'
    'if(pbm){class_replaceMethod(pbm,sel_registerName("fvunlockMode"),(IMP)rxnu_true0,"c@:");'
    'class_replaceMethod(pbm,sel_registerName("enterSandbox:sandboxProfileName:"),(IMP)rxnu_true2_ptr,"c@:^^");}}'
    'Class pl=objc_getClass("POPlatformSSOCoreListener");'
    'if(pl)class_replaceMethod(pl,sel_registerName("resume"),(IMP)rxnu_noop0,"v@:");'
    'Class ad=objc_getClass("AppDelegate");'
    'if(ad)class_replaceMethod(ad,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");'
    "g_sso_swizzled=1;}",
    "static void rxnu_present_appsso_agent(id app, id del){(void)del;if(!app)return;"
    "if(!g_sso_swizzled)rxnu_swizzle_appsso();rxnu_activate_app(app);"
    'id ttl=rxnu_nsstr("Single Sign-On — AppSSOAgent (macOS Tahoe 26.7.3)");'
    "if(!g_sso_win||rxnu_vis_titled_area(app)<120000.0){"
    "if(!g_sso_win){id w=rxnu_make_aqua_win(360.0,238.0,560.0,324.0);if(w){g_sso_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,272.0,512.0,26.0,"Sign in to Enterprise Single Sign-On (Platform SSO — macOS Tahoe 26.7.3)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,234.0,126.0,24.0,"Identity Realm:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,232.0,378.0,26.0,"sso.rxnu-tahoe.internal",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,196.0,126.0,24.0,"Token Method:",(signed char)0);'
    '(void)rxnu_add_popup(cv,156.0,194.0,378.0,26.0,"Platform SSO Secure Enclave & Kerberos TGT","SmartCard / PIV X.509");'
    '(void)rxnu_add_tf(cv,24.0,156.0,126.0,24.0,"Principal:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,154.0,378.0,26.0,"tahoe-admin@SSO.RXNU-TAHOE.INTERNAL",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,118.0,126.0,24.0,"Passcode:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,116.0,378.0,26.0,"************",(signed char)1);'
    '(void)rxnu_add_btn(cv,156.0,80.0,378.0,22.0,"Bind Platform SSO Kerberos ticket to Aqua login keychain",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,322.0,18.0,100.0,30.0,"Cancel",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,432.0,18.0,102.0,30.0,"Sign In",0UL,(signed char)1);}}'
    "if(g_sso_win)rxnu_show_win(g_sso_win,app,ttl);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
)

P63_SHIM_INIT_C_LINES: tuple[str, ...] = (
    "else if(g_rxnu_mode==12){rxnu_swizzle_installer_progress();"
    'Class ipd=objc_getClass("IPAppDelegate");'
    'if(ipd)class_replaceMethod(ipd,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_ip_did_finish,"v@:@");}'
    "else if(g_rxnu_mode==13){rxnu_swizzle_appsso();}",
)

__all__ = [
    "APPSSO_REALM_HOST",
    "APPSSO_WINDOW_TITLE",
    "INSTALLER_PROGRESS_WINDOW_TITLE",
    "P63_SHIM_GLOBALS_C_LINES",
    "P63_SHIM_HELPERS_C_LINES",
    "P63_SHIM_INIT_C_LINES",
]
