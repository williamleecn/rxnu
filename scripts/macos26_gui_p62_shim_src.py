#!/usr/bin/env python3
"""Phase LXII (`v61.0.0` GA / `M308`) ObjC Shim Extensions (`g_rxnu_mode` `10..11`) for Stages 30..31.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 10`: `FontRegistryUIAgent.app` (`com.apple.FontRegistryUIAgent` `v81.0`, `cd_flags=0x2000`,
    Stage 30) — swizzles `XTUIController` `terminateTimerFired:` / `setAlertCount:` -> no-op and
    `applicationShouldTerminate:` -> `NSTerminateNow (1)`, instantiates `FontDownloadWindowController`
    (`FontDownloadWindow.nib`), and centers/activates a `568x310` titled Aqua FontRegistryUIAgent window.
  - `g_rxnu_mode = 11`: `NetAuthAgent.app` (`com.apple.NetAuthAgent` `v6.2`, `cd_flags=0x10000` `CS_RUNTIME`,
    Stage 31) — swizzles `UARequestController` `+_startRequestsCompleteTimer` / `_checkRequestsComplete:` and
    `FocusMonitor` `_updateFocusOnWindowClose:` -> no-op, `NAAppController` `applicationShouldTerminate:` ->
    `NSTerminateNow (1)`, and presents authentic `AuthDialogController` (`AuthDialog.nib` `LSUIElementWindow`)
    titled `"smb://rxnu-tahoe-nas.local/RecoveryVault"` (skipping fallback `NSWindow` whenever `AuthDialog.nib` is visible).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

FONT_REGISTRY_UI_WINDOW_TITLE = "FontRegistryUIAgent — macOS Tahoe 26.7.3"
NETAUTH_SERVER_TITLE = "smb://rxnu-tahoe-nas.local/RecoveryVault"
NETAUTH_WINDOW_TITLE = NETAUTH_SERVER_TITLE

P62_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static IMP g_orig_fru_did_finish = (IMP)0, g_orig_na_did_finish = (IMP)0;",
    "static volatile int g_fru_swizzled = 0, g_fru_nib_called = 0, g_na_swizzled = 0, g_na_dlg_called = 0;",
    "static id g_fru_ctl = (id)0, g_fru_win = (id)0, g_na_ctl = (id)0, g_na_nib_win = (id)0, g_na_win = (id)0;",
)

P62_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_noop_ul(id s, SEL c, unsigned long n){(void)s;(void)c;(void)n;}",
    "static void rxnu_swizzle_font_registry_ui(void){"
    'Class xc=objc_getClass("XTUIController");if(!xc)return;'
    'class_replaceMethod(xc,sel_registerName("terminateTimerFired:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(xc,sel_registerName("setAlertCount:"),(IMP)rxnu_noop_ul,"v@:Q");'
    'class_replaceMethod(xc,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");'
    "g_fru_swizzled=1;}",
    "static void rxnu_present_font_registry_ui(id app, id del){(void)del;if(!app)return;"
    "if(!g_fru_swizzled)rxnu_swizzle_font_registry_ui();rxnu_activate_app(app);"
    'id ttl=rxnu_nsstr("FontRegistryUIAgent — macOS Tahoe 26.7.3");'
    'if(!g_fru_nib_called){Class fc=objc_getClass("FontDownloadWindowController");'
    'if(fc){g_fru_nib_called=1;SEL ssi=sel_registerName("sharedInstance");id ctl=(id)0;'
    "if(class_respondsToSelector(object_getClass((id)fc),ssi))ctl=((id(*)(id,SEL))objc_msgSend)((id)fc,ssi);"
    'if(!ctl){id a=((id(*)(id,SEL))objc_msgSend)((id)fc,sel_registerName("alloc"));'
    'if(a)ctl=((id(*)(id,SEL))objc_msgSend)(a,sel_registerName("init"));}'
    'if(ctl){g_fru_ctl=((id(*)(id,SEL))objc_msgSend)(ctl,sel_registerName("retain"));'
    'Class cc=object_getClass(ctl);SEL sw=sel_registerName("window"),ssw=sel_registerName("showWindow:"),sms=sel_registerName("setMainStatus:");'
    "id fw=class_respondsToSelector(cc,sw)?((id(*)(id,SEL))objc_msgSend)(ctl,sw):(id)0;"
    'if(class_respondsToSelector(cc,sms))((void(*)(id,SEL,id))objc_msgSend)(ctl,sms,rxnu_nsstr("Downloading macOS Tahoe 26.7.3 System Font Asset (SF Pro)..."));'
    "if(class_respondsToSelector(cc,ssw))((void(*)(id,SEL,id))objc_msgSend)(ctl,ssw,app);"
    "if(fw)rxnu_show_win(fw,app,ttl);}}}"
    "if(!g_fru_win||rxnu_vis_titled_area(app)<120000.0){"
    "if(!g_fru_win){id w=rxnu_make_aqua_win(356.0,245.0,568.0,310.0);if(w){g_fru_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,262.0,520.0,26.0,"macOS Tahoe 26.7.3 FontRegistryUIAgent v81.0 (ATS / CoreText)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,222.0,132.0,24.0,"Font Family:",(signed char)0);'
    '(void)rxnu_add_tf(cv,162.0,220.0,382.0,26.0,"SF Pro Display & SF Mono — CoreText / ATS",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,182.0,132.0,24.0,"Registry Scope:",(signed char)0);'
    '(void)rxnu_add_popup(cv,162.0,180.0,382.0,26.0,"Aqua Session User Fonts (Domain 1)","Persistent System Font Vault");'
    '(void)rxnu_add_tf(cv,24.0,142.0,520.0,22.0,"Status: Ready to register downloadable OpenType & TrueType font descriptors.",(signed char)0);'
    '(void)rxnu_add_btn(cv,162.0,108.0,382.0,22.0,"Verify OpenType cmap / glyf / DSIG tables",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,162.0,80.0,382.0,22.0,"Notify running CoreText & AppKit clients",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,218.0,18.0,98.0,30.0,"Skip",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,326.0,18.0,98.0,30.0,"Cancel",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,434.0,18.0,108.0,30.0,"Download",0UL,(signed char)1);}}'
    "if(g_fru_win)rxnu_show_win(g_fru_win,app,ttl);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_fru_did_finish(id self, SEL _cmd, id note){"
    "rxnu_swizzle_font_registry_ui();"
    "if(g_orig_fru_did_finish)((void(*)(id,SEL,id))g_orig_fru_did_finish)(self,_cmd,note);"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));'
    "rxnu_present_font_registry_ui(app,self);}",
    "static void rxnu_swizzle_netauth(void){"
    'Class uc=objc_getClass("UARequestController");if(uc){Class um=object_getClass((id)uc);'
    'class_replaceMethod(uc,sel_registerName("_checkRequestsComplete:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(uc,sel_registerName("_startRequestsCompleteTimer"),(IMP)rxnu_noop0,"v@:");'
    'if(um){class_replaceMethod(um,sel_registerName("startRequestsCompleteTimer"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(um,sel_registerName("stopRequestsCompleteTimer"),(IMP)rxnu_noop0,"v@:");}}'
    'Class fm=objc_getClass("FocusMonitor");'
    'if(fm)class_replaceMethod(fm,sel_registerName("_updateFocusOnWindowClose:"),(IMP)rxnu_noop1,"v@:@");'
    'Class nc=objc_getClass("NAAppController");'
    'if(nc)class_replaceMethod(nc,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");'
    "if(uc)g_na_swizzled=1;}",
    "static void rxnu_present_netauth_agent(id app, id del){(void)del;if(!app)return;"
    "if(!g_na_swizzled)rxnu_swizzle_netauth();rxnu_activate_app(app);"
    'id srv=rxnu_nsstr("smb://rxnu-tahoe-nas.local/RecoveryVault");'
    'if(!g_na_dlg_called){Class ac=objc_getClass("AuthDialogController");if(ac){g_na_dlg_called=1;'
    'id a=((id(*)(id,SEL))objc_msgSend)((id)ac,sel_registerName("alloc"));id ctl=(id)0;'
    'SEL sia=sel_registerName("initWithAuthType:");'
    "if(a&&class_respondsToSelector(ac,sia))ctl=((id(*)(id,SEL,int))objc_msgSend)(a,sia,1);"
    'else if(a)ctl=((id(*)(id,SEL))objc_msgSend)(a,sel_registerName("init"));'
    'if(ctl){g_na_ctl=((id(*)(id,SEL))objc_msgSend)(ctl,sel_registerName("retain"));'
    "id opts=rxnu_new_dict();rxnu_dset(opts,\"Server\",srv);rxnu_dset(opts,\"ServerDisplayName\",srv);"
    'rxnu_dset(opts,"Host",rxnu_nsstr("rxnu-tahoe-nas.local"));rxnu_dset(opts,"Scheme",rxnu_nsstr("smb"));'
    'rxnu_dset(opts,"UserName",rxnu_nsstr("tahoe-admin"));rxnu_dset(opts,"Name",rxnu_nsstr("tahoe-admin"));'
    'rxnu_dset(opts,"DefaultUserName",rxnu_nsstr("tahoe-admin"));'
    'Class cc=object_getClass(ctl);SEL sso=sel_registerName("setupAuthDialogWithOptions:"),'
    'ssa=sel_registerName("showAuthenticate:"),sw=sel_registerName("window");'
    "if(opts&&class_respondsToSelector(cc,sso))((void(*)(id,SEL,id))objc_msgSend)(ctl,sso,opts);"
    "if(class_respondsToSelector(cc,ssa))((void(*)(id,SEL,id))objc_msgSend)(ctl,ssa,(id)0);"
    "if(class_respondsToSelector(cc,sw)){id aw=((id(*)(id,SEL))objc_msgSend)(ctl,sw);"
    "if(aw){g_na_nib_win=aw;rxnu_show_win(aw,app,srv);}}}}}"
    'else if(g_na_ctl){SEL sw=sel_registerName("window");'
    "if(class_respondsToSelector(object_getClass(g_na_ctl),sw)){id aw=((id(*)(id,SEL))objc_msgSend)(g_na_ctl,sw);"
    "if(aw){g_na_nib_win=aw;rxnu_show_win(aw,app,srv);}}}"
    "if(!g_na_nib_win&&!rxnu_has_vis_win(app)){"
    "if(!g_na_win){id w=rxnu_make_aqua_win(360.0,238.0,560.0,324.0);if(w){g_na_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,272.0,512.0,26.0,"Enter your name and password for \\"rxnu-tahoe-nas.local\\".",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,234.0,126.0,24.0,"Server URL:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,232.0,378.0,26.0,"smb://rxnu-tahoe-nas.local/RecoveryVault",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,196.0,126.0,24.0,"Connect As:",(signed char)0);'
    '(void)rxnu_add_popup(cv,156.0,194.0,378.0,26.0,"Registered User (SMB3 / Kerberos)","Guest");'
    '(void)rxnu_add_tf(cv,24.0,156.0,126.0,24.0,"Name:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,154.0,378.0,26.0,"tahoe-admin",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,118.0,126.0,24.0,"Password:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,116.0,378.0,26.0,"************",(signed char)1);'
    '(void)rxnu_add_btn(cv,156.0,80.0,370.0,22.0,"Remember this password in my keychain",3UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,322.0,18.0,100.0,30.0,"Cancel",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,432.0,18.0,102.0,30.0,"Connect",0UL,(signed char)1);}}'
    "if(g_na_win)rxnu_show_win(g_na_win,app,srv);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_na_did_finish(id self, SEL _cmd, id note){"
    "rxnu_swizzle_netauth();"
    "if(g_orig_na_did_finish)((void(*)(id,SEL,id))g_orig_na_did_finish)(self,_cmd,note);"
    "rxnu_swizzle_netauth();"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));'
    "rxnu_present_netauth_agent(app,self);}",
)

P62_SHIM_INIT_C_LINES: tuple[str, ...] = (
    "else if(g_rxnu_mode==10){rxnu_swizzle_font_registry_ui();"
    'Class fd=objc_getClass("XTUIController");if(!fd)fd=objc_getClass("AppDelegate");'
    "if(fd){Method mf=class_getInstanceMethod(fd,sel_registerName(\"applicationDidFinishLaunching:\"));"
    "if(mf)g_orig_fru_did_finish=method_setImplementation(mf,(IMP)rxnu_fru_did_finish);"
    'else class_replaceMethod(fd,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_fru_did_finish,"v@:@");}}'
    "else if(g_rxnu_mode==11){rxnu_swizzle_netauth();"
    'Class nd=objc_getClass("NAAppController");if(!nd)nd=objc_getClass("AppDelegate");'
    "if(nd){Method mn=class_getInstanceMethod(nd,sel_registerName(\"applicationDidFinishLaunching:\"));"
    "if(mn)g_orig_na_did_finish=method_setImplementation(mn,(IMP)rxnu_na_did_finish);"
    'else class_replaceMethod(nd,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_na_did_finish,"v@:@");}}',
)

__all__ = [
    "FONT_REGISTRY_UI_WINDOW_TITLE",
    "NETAUTH_SERVER_TITLE",
    "NETAUTH_WINDOW_TITLE",
    "P62_SHIM_GLOBALS_C_LINES",
    "P62_SHIM_HELPERS_C_LINES",
    "P62_SHIM_INIT_C_LINES",
]
