#!/usr/bin/env python3
"""Freestanding ObjC Runtime Shim (`libcdis20_23_shim.dylib`, `g_rxnu_mode` `1..13`) & X.509 DER Fixtures.

Extracted from `macos26_gui_cdis_stages.py` for `< 500`-line modularity (`Phase LXIII` / `M313`), supporting:
  - `g_rxnu_mode = 1`: `Boot Recovery Assistant.app` (Stage 20)
  - `g_rxnu_mode = 2`: `Lock.app` (`-RecoveryLock`, Stage 21)
  - `g_rxnu_mode = 3`: `FindMyMacMessenger.app` (Stage 22)
  - `g_rxnu_mode = 4`: `eaptlstrust.app` & `webdav_cert_ui.app` (Stages 23..24)
  - `g_rxnu_mode = 5`: `DiskImages UI Agent.app` (`SLAController` / `SLAPane.nib`, Stage 25)
  - `g_rxnu_mode = 6`: `WiFiAgent.app` (`-BaseSystem`, `CWManualJoinDialog_SL` + `540x320` Aqua dialog, Stage 26)
  - `g_rxnu_mode = 7`: `AccessibilityVisualsAgent.app` (`AXVisualsAgent` Speech/Braille + `560x300` Aqua HUD, Stage 27)
  - `g_rxnu_mode = 8`: `DiskImageMounter.app` (`DiskImageMounterDelegate` + `540x320` Aqua window, Stage 28)
  - `g_rxnu_mode = 9`: `TextInputSwitcher.app` (`IMSwitcherApplication` + `540x300` Aqua HUD, Stage 29)
  - `g_rxnu_mode = 10`: `FontRegistryUIAgent.app` (`XTUIController` + `FontDownloadWindowController`, Stage 30)
  - `g_rxnu_mode = 11`: `NetAuthAgent.app` (`NAAppController` + `AuthDialogController`, Stage 31)
  - `g_rxnu_mode = 12`: `Installer Progress.app` (`--showProgress`, `IPAppDelegate` + `560x320` Aqua window, Stage 32)
  - `g_rxnu_mode = 13`: `AppSSOAgent.app` (`POBaseSystemSupport` + `560x324` Aqua Enterprise SSO window, Stage 33)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

from macos26_gui_p61_shim_src import (  # noqa: E402
    P61_SHIM_GLOBALS_C_LINES,
    P61_SHIM_HELPERS_C_LINES,
    P61_SHIM_INIT_C_LINES,
)
from macos26_gui_p62_shim_src import (  # noqa: E402
    P62_SHIM_GLOBALS_C_LINES,
    P62_SHIM_HELPERS_C_LINES,
    P62_SHIM_INIT_C_LINES,
)
from macos26_gui_p63_shim_src import (  # noqa: E402
    P63_SHIM_GLOBALS_C_LINES,
    P63_SHIM_HELPERS_C_LINES,
    P63_SHIM_INIT_C_LINES,
)

EAPTLSTRUST_SERVER_CN = "rxnu-tahoe-radius.local"
EAPTLSTRUST_CALLER_LABEL = "Verify Certificate — RXNU Tahoe 802.1X Enterprise TLS (en0)"

# Standards-compliant 515-byte DER X.509v3 ECDSA P-256 server certificate (2024-01-01..2038-01-01 UTC)
EAPTLSTRUST_SERVER_CERT_DER_B64 = (
    "MIIB/zCCAaWgAwIBAgIGJgcDJWNCMAoGCCqGSM49BAMCMFkxCzAJBgNVBAYTAlVTMSgwJgYDVQQKDB9SWE5VIG1hY09TIDI2LjcuMyBUYWhvZSBFQVAtVExTMSAwHgYD"
    "VQQDDBdyeG51LXRhaG9lLXJhZGl1cy5sb2NhbDAeFw0yNDAxMDEwMDAwMDBaFw0zODAxMDEwMDAwMDBaMFkxCzAJBgNVBAYTAlVTMSgwJgYDVQQKDB9SWE5VIG1hY09T"
    "IDI2LjcuMyBUYWhvZSBFQVAtVExTMSAwHgYDVQQDDBdyeG51LXRhaG9lLXJhZGl1cy5sb2NhbDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABIpQySU3AsO9LP4Gci2V"
    "K0bb4hAZamja6DnBB4LPt8jxvvnJD8xavLD77N16QuJoK7fWzO7TZgi7gkSuLiU1MXajWTBXMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgOoMBMGA1UdJQQMMAoG"
    "CCsGAQUFBwMBMCIGA1UdEQQbMBmCF3J4bnUtdGFob2UtcmFkaXVzLmxvY2FsMAoGCCqGSM49BAMCA0gAMEUCIQDHbrduI0+U5Gbv3/0LCXk2SAgNJO6PC2YMKrEcpnMC"
    "7gIgUMdwoKQXg9AVN6y9k6OejjtujrkJo47cR0PL1VXmIEw="
)


def build_eaptls_self_signed_cert_der_b64() -> str:
    """Returns the 515-byte self-signed ECDSA P-256 X.509v3 DER certificate as Base64."""
    return EAPTLSTRUST_SERVER_CERT_DER_B64


_TBD_HDR = ("-" * 3) + " !tapi-tbd\n"
SHIM_LIBSYSTEM_TBD = (
    _TBD_HDR + "tbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n"
    "exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ __dispatch_main_q, __exit, _dispatch_async_f,"
    " _getprogname, _pthread_create, _pthread_detach, _strcmp, _usleep, dyld_stub_binder ]\n...\n"
)
SHIM_LIBOBJC_TBD = (
    _TBD_HDR + "tbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: '/usr/lib/libobjc.A.dylib'\n"
    "exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ _class_getInstanceMethod, _class_getSuperclass,"
    " _class_replaceMethod, _class_respondsToSelector, _method_setImplementation, _objc_getClass,"
    " _objc_msgSend, _objc_msgSendSuper, _objc_msgSend_stret, _object_getClass, _sel_registerName ]\n...\n"
)

CDIS20_23_SHIM_C_LINES: tuple[str, ...] = (
    "typedef struct objc_object *id; typedef struct objc_selector *SEL; typedef struct objc_class *Class;",
    "typedef struct objc_method *Method; typedef void (*IMP)(void); typedef struct _opaque_pthread_t *pthread_t;",
    "struct objc_super { id receiver; Class super_class; }; struct rxnu_rect { double x; double y; double w; double h; };",
    "struct dispatch_queue_s; extern struct dispatch_queue_s _dispatch_main_q;",
    "extern Class objc_getClass(const char *n); extern Class object_getClass(id o); extern Class class_getSuperclass(Class c);",
    "extern SEL sel_registerName(const char *s); extern void objc_msgSend(void); extern void objc_msgSendSuper(void);",
    "extern void objc_msgSend_stret(void);",
    "extern Method class_getInstanceMethod(Class c, SEL n); extern IMP method_setImplementation(Method m, IMP i);",
    "extern IMP class_replaceMethod(Class c, SEL n, IMP i, const char *t); extern signed char class_respondsToSelector(Class c, SEL s);",
    "extern void dispatch_async_f(struct dispatch_queue_s *q, void *ctx, void (*fn)(void *));",
    "extern const char *getprogname(void); extern int strcmp(const char *a, const char *b); extern int usleep(unsigned int u);",
    "extern void _exit(int status) __attribute__((noreturn));",
    "extern int pthread_create(pthread_t *t, const void *a, void *(*fn)(void *), void *arg); extern int pthread_detach(pthread_t t);",
    "static IMP g_orig_send_event = (IMP)0, g_orig_finish_launching = (IMP)0, g_orig_axva_did_finish = (IMP)0;",
    "static int g_rxnu_mode = 0; static volatile int g_fmm_shown = 0, g_sla_shown = 0, g_ax_methods_called = 0;",
    "static id g_sla_ctl = (id)0, g_sla_win = (id)0, g_wifi_dlg = (id)0, g_wifi_win = (id)0, g_ax_agent = (id)0, g_ax_win = (id)0;",
    *P61_SHIM_GLOBALS_C_LINES,
    *P62_SHIM_GLOBALS_C_LINES,
    *P63_SHIM_GLOBALS_C_LINES,
    'static const char *k_rxnu_sla_utf8 = "APPLE INC. SOFTWARE LICENSE AGREEMENT FOR macOS TAHOE 26.7.3 (25G342)\\n"'
    '"Darwin Kernel Version 25.6.0 - RXNU Phase LXIII DiskImages UI Agent Verification\\n\\n"'
    '"PLEASE READ THIS SOFTWARE LICENSE AGREEMENT CAREFULLY BEFORE USING THE APPLE\\n"'
    '"SOFTWARE. BY CLICKING AGREE, YOU ARE AGREEING TO BE BOUND BY THE TERMS OF THIS\\n"'
    '"LICENSE. IF YOU DO NOT AGREE TO THE TERMS OF THIS LICENSE, CLICK DISAGREE OR\\n"'
    '"PRESS COMMAND-Q TO RETURN TO RECOVERY SPRINGBOARD.\\n\\n"'
    '"1. General. The Apple Software (macOS 26.7.3 Tahoe BaseSystem.dmg, Build 25G342)\\n"'
    '"and all bundled frameworks, fonts, utilities, and documentation are licensed,\\n"'
    '"not sold, to you by Apple Inc. for use only under the terms of this License.\\n\\n"'
    '"2. Permitted License Uses. Subject to the terms and conditions of this License,\\n"'
    '"you are granted a limited non-exclusive license to run and verify the macOS\\n"'
    '"Tahoe Aqua Desktop and Recovery environment.\\n";',
    'static id rxnu_nsstr(const char *s){Class c=objc_getClass("NSString");'
    'return (c&&s)?((id(*)(id,SEL,const char*))objc_msgSend)((id)c,sel_registerName("stringWithUTF8String:"),s):(id)0;}',
    'static id rxnu_new_dict(void){Class c=objc_getClass("NSMutableDictionary");'
    'return c?((id(*)(id,SEL))objc_msgSend)((id)c,sel_registerName("dictionary")):(id)0;}',
    'static void rxnu_dset(id d, const char *k, id v){id ks=rxnu_nsstr(k);'
    'if(d&&ks&&v)((void(*)(id,SEL,id,id))objc_msgSend)(d,sel_registerName("setObject:forKey:"),v,ks);}',
    "static unsigned long rxnu_should_term(id s, SEL c, id x){(void)s;(void)c;(void)x;return 1UL;}",
    "static void rxnu_noop0(id s, SEL c){(void)s;(void)c;}",
    "static void rxnu_noop1(id s, SEL c, id x){(void)s;(void)c;(void)x;}",
    "static signed char rxnu_true0(id s, SEL c){(void)s;(void)c;return (signed char)1;}",
    "static signed char rxnu_ros_no_shutdown(id s, SEL c, id r, signed char rb, signed char f, id *e){"
    "(void)s;(void)c;(void)r;(void)rb;(void)f;(void)e;return (signed char)1;}",
    'static id rxnu_ros_init(id s, SEL c){Class cls=objc_getClass("ROSLockoutController");'
    'Class sup_cls=cls?class_getSuperclass(cls):objc_getClass("NSObject");if(!sup_cls)return s;'
    "struct objc_super sup={s,sup_cls};return ((id(*)(struct objc_super*,SEL))objc_msgSendSuper)(&sup,c);}",
    "static void rxnu_exit0_action(id s, SEL c){(void)s;(void)c;_exit(0);}",
    "static void rxnu_quit_clean(id app) __attribute__((noreturn));",
    "static void rxnu_quit_clean(id app){if(app&&g_rxnu_mode>=4){"
    'SEL st=sel_registerName("terminate:");'
    "if(class_respondsToSelector(object_getClass(app),st))((void(*)(id,SEL,id))objc_msgSend)(app,st,(id)0);}_exit(0);}",
    "static void rxnu_app_send_event(id self, SEL _cmd, id ev){if(ev){"
    'unsigned long tp=((unsigned long(*)(id,SEL))objc_msgSend)(ev,sel_registerName("type"));'
    'if(tp==10UL){unsigned long fl=((unsigned long(*)(id,SEL))objc_msgSend)(ev,sel_registerName("modifierFlags"));'
    'if(fl&(1UL<<20)){unsigned short kc=((unsigned short(*)(id,SEL))objc_msgSend)(ev,sel_registerName("keyCode"));'
    'if(kc==12U)rxnu_quit_clean(self);id ch=((id(*)(id,SEL))objc_msgSend)(ev,sel_registerName("charactersIgnoringModifiers"));'
    'if(ch){const char *u=((const char*(*)(id,SEL))objc_msgSend)(ch,sel_registerName("UTF8String"));'
    "if(u&&(u[0]=='q'||u[0]=='Q'))rxnu_quit_clean(self);}}}}"
    "if(g_orig_send_event)((void(*)(id,SEL,id))g_orig_send_event)(self,_cmd,ev);}",
    'static void rxnu_activate_app(id app){if(!app)return;Class ac=object_getClass(app);'
    'SEL sap=sel_registerName("setActivationPolicy:"),act=sel_registerName("activateIgnoringOtherApps:");'
    "if(class_respondsToSelector(ac,sap))((signed char(*)(id,SEL,long))objc_msgSend)(app,sap,0L);"
    "if(class_respondsToSelector(ac,act))((void(*)(id,SEL,signed char))objc_msgSend)(app,act,(signed char)1);}",
    "static int rxnu_has_vis_win(id app){if(!app)return 0;"
    'id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));if(!ws)return 0;'
    'unsigned long n=((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"));'
    'SEL siv=sel_registerName("isVisible"),soa=sel_registerName("objectAtIndex:");'
    "for(unsigned long i=0UL;i<n;++i){id w=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,soa,i);"
    "if(w&&class_respondsToSelector(object_getClass(w),siv)&&((signed char(*)(id,SEL))objc_msgSend)(w,siv))return 1;}return 0;}",
    "static double rxnu_vis_titled_area(id app){if(!app)return 0.0;"
    'id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));if(!ws)return 0.0;'
    'unsigned long n=((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"));'
    'SEL siv=sel_registerName("isVisible"),soa=sel_registerName("objectAtIndex:"),ssm=sel_registerName("styleMask"),sfr=sel_registerName("frame");'
    "double tot=0.0;for(unsigned long i=0UL;i<n;++i){id w=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,soa,i);if(!w)continue;"
    "Class wc=object_getClass(w);if(!class_respondsToSelector(wc,siv)||!((signed char(*)(id,SEL))objc_msgSend)(w,siv))continue;"
    "unsigned long sm=class_respondsToSelector(wc,ssm)?((unsigned long(*)(id,SEL))objc_msgSend)(w,ssm):0UL;if((sm&1UL)==0UL)continue;"
    "if(class_respondsToSelector(wc,sfr)){struct rxnu_rect r=((struct rxnu_rect(*)(id,SEL))objc_msgSend_stret)(w,sfr);"
    "if(r.w>0.0&&r.h>0.0)tot+=r.w*r.h;}}return tot;}",
    "static void rxnu_show_win(id w, id app, id ttl){if(!w)return;Class wc=object_getClass(w);"
    'if(ttl){SEL st=sel_registerName("setTitle:");if(class_respondsToSelector(wc,st))((void(*)(id,SEL,id))objc_msgSend)(w,st,ttl);}'
    'SEL sc=sel_registerName("center"),mk=sel_registerName("makeKeyAndOrderFront:");'
    "if(class_respondsToSelector(wc,sc))((void(*)(id,SEL))objc_msgSend)(w,sc);"
    "if(class_respondsToSelector(wc,mk))((void(*)(id,SEL,id))objc_msgSend)(w,mk,app);}",
    'static id rxnu_add_tf(id cv, double x, double y, double w, double h, const char *txt, signed char ed){'
    'Class tfc=objc_getClass("NSTextField");if(!cv||!tfc)return (id)0;struct rxnu_rect r={x,y,w,h};'
    'id a=((id(*)(id,SEL))objc_msgSend)((id)tfc,sel_registerName("alloc"));'
    'id tf=a?((id(*)(id,SEL,struct rxnu_rect))objc_msgSend)(a,sel_registerName("initWithFrame:"),r):(id)0;if(!tf)return (id)0;'
    '((void(*)(id,SEL,signed char))objc_msgSend)(tf,sel_registerName("setEditable:"),ed);'
    '((void(*)(id,SEL,signed char))objc_msgSend)(tf,sel_registerName("setSelectable:"),ed);'
    '((void(*)(id,SEL,signed char))objc_msgSend)(tf,sel_registerName("setBezeled:"),ed);'
    '((void(*)(id,SEL,signed char))objc_msgSend)(tf,sel_registerName("setDrawsBackground:"),ed);'
    '((void(*)(id,SEL,id))objc_msgSend)(tf,sel_registerName("setStringValue:"),rxnu_nsstr(txt));'
    '((void(*)(id,SEL,id))objc_msgSend)(cv,sel_registerName("addSubview:"),tf);return tf;}',
    'static id rxnu_add_btn(id cv, double x, double y, double w, double h, const char *ttl, unsigned long btype, signed char is_def){'
    'Class btc=objc_getClass("NSButton");if(!cv||!btc)return (id)0;struct rxnu_rect r={x,y,w,h};'
    'id a=((id(*)(id,SEL))objc_msgSend)((id)btc,sel_registerName("alloc"));'
    'id b=a?((id(*)(id,SEL,struct rxnu_rect))objc_msgSend)(a,sel_registerName("initWithFrame:"),r):(id)0;if(!b)return (id)0;'
    'if(btype>0UL){((void(*)(id,SEL,unsigned long))objc_msgSend)(b,sel_registerName("setButtonType:"),btype);'
    '((void(*)(id,SEL,long))objc_msgSend)(b,sel_registerName("setState:"),(long)is_def);}'
    'else{((void(*)(id,SEL,unsigned long))objc_msgSend)(b,sel_registerName("setBezelStyle:"),1UL);'
    'if(is_def)((void(*)(id,SEL,id))objc_msgSend)(b,sel_registerName("setKeyEquivalent:"),rxnu_nsstr("\\r"));}'
    '((void(*)(id,SEL,id))objc_msgSend)(b,sel_registerName("setTitle:"),rxnu_nsstr(ttl));'
    '((void(*)(id,SEL,id))objc_msgSend)(cv,sel_registerName("addSubview:"),b);return b;}',
    'static id rxnu_add_popup(id cv, double x, double y, double w, double h, const char *t0, const char *t1){'
    'Class pbc=objc_getClass("NSPopUpButton");if(!cv||!pbc)return (id)0;struct rxnu_rect r={x,y,w,h};'
    'id a=((id(*)(id,SEL))objc_msgSend)((id)pbc,sel_registerName("alloc"));'
    'id pb=a?((id(*)(id,SEL,struct rxnu_rect,signed char))objc_msgSend)(a,sel_registerName("initWithFrame:pullsDown:"),r,(signed char)0):(id)0;'
    'if(!pb)return (id)0;if(t0)((void(*)(id,SEL,id))objc_msgSend)(pb,sel_registerName("addItemWithTitle:"),rxnu_nsstr(t0));'
    'if(t1)((void(*)(id,SEL,id))objc_msgSend)(pb,sel_registerName("addItemWithTitle:"),rxnu_nsstr(t1));'
    '((void(*)(id,SEL,id))objc_msgSend)(cv,sel_registerName("addSubview:"),pb);return pb;}',
    'static id rxnu_make_aqua_win(double x, double y, double w, double h){'
    'Class wc=objc_getClass("NSWindow");if(!wc)return (id)0;struct rxnu_rect wr={x,y,w,h};'
    'id wa=((id(*)(id,SEL))objc_msgSend)((id)wc,sel_registerName("alloc"));if(!wa)return (id)0;'
    'id win=((id(*)(id,SEL,struct rxnu_rect,unsigned long,unsigned long,signed char))objc_msgSend)'
    '(wa,sel_registerName("initWithContentRect:styleMask:backing:defer:"),wr,15UL,2UL,(signed char)0);'
    'if(win)((void(*)(id,SEL,signed char))objc_msgSend)(win,sel_registerName("setReleasedWhenClosed:"),(signed char)0);'
    "return win;}",
    "static void rxnu_build_fallback_sla_win(id app, id img){"
    'Class svc=objc_getClass("NSScrollView"),tvc=objc_getClass("NSTextView");if(!svc||!tvc)return;'
    "id w=rxnu_make_aqua_win(314.0,185.0,652.0,430.0);if(!w)return;g_sla_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    'SEL s_al=sel_registerName("alloc"),s_if=sel_registerName("initWithFrame:"),s_add=sel_registerName("addSubview:");'
    '(void)rxnu_add_popup(cv,20.0,390.0,180.0,26.0,"English",(const char*)0);'
    "if(cv){struct rxnu_rect sr={20.0,84.0,612.0,296.0},tr={0.0,0.0,594.0,296.0};"
    "id sv=((id(*)(id,SEL,struct rxnu_rect))objc_msgSend)(((id(*)(id,SEL))objc_msgSend)((id)svc,s_al),s_if,sr);"
    "id tv=((id(*)(id,SEL,struct rxnu_rect))objc_msgSend)(((id(*)(id,SEL))objc_msgSend)((id)tvc,s_al),s_if,tr);"
    'if(sv&&tv){((void(*)(id,SEL,signed char))objc_msgSend)(sv,sel_registerName("setHasVerticalScroller:"),(signed char)1);'
    '((void(*)(id,SEL,unsigned long))objc_msgSend)(sv,sel_registerName("setBorderType:"),2UL);'
    '((void(*)(id,SEL,signed char))objc_msgSend)(tv,sel_registerName("setEditable:"),(signed char)0);'
    '((void(*)(id,SEL,id))objc_msgSend)(tv,sel_registerName("setString:"),rxnu_nsstr(k_rxnu_sla_utf8));'
    '((void(*)(id,SEL,id))objc_msgSend)(sv,sel_registerName("setDocumentView:"),tv);'
    "((void(*)(id,SEL,id))objc_msgSend)(cv,s_add,sv);}}"
    '(void)rxnu_add_tf(cv,20.0,52.0,612.0,22.0,"If you agree with the terms of this software license agreement, click Agree.",(signed char)0);'
    '(void)rxnu_add_btn(cv,20.0,14.0,96.0,30.0,"Print...",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,124.0,14.0,96.0,30.0,"Save...",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,432.0,14.0,96.0,30.0,"Disagree",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,536.0,14.0,96.0,30.0,"Agree",0UL,(signed char)1);'
    "rxnu_show_win(w,app,img);}",
    "static void rxnu_present_diskimages_sla(id app){if(!app||g_sla_shown)return;g_sla_shown=1;"
    'id img=rxnu_nsstr("macOS Tahoe 26.7.3 BaseSystem.dmg"),sdat=rxnu_nsstr(k_rxnu_sla_utf8);'
    "id sbody=rxnu_new_dict(),end=rxnu_new_dict(),slist=rxnu_new_dict(),sdict=rxnu_new_dict();"
    'rxnu_dset(sbody,"UTF8",sdat);rxnu_dset(sbody,"CFString",sdat);rxnu_dset(end,"Language-Name",rxnu_nsstr("English"));'
    'rxnu_dset(end,"Agree-Button",rxnu_nsstr("Agree"));rxnu_dset(end,"Disagree-Button",rxnu_nsstr("Disagree"));'
    'rxnu_dset(end,"Print-Button",rxnu_nsstr("Print..."));rxnu_dset(end,"Save-Button",rxnu_nsstr("Save..."));'
    'rxnu_dset(end,"Instructions",rxnu_nsstr("If you agree with the terms of this software license agreement, click Agree."));'
    'rxnu_dset(end,"SLA",sbody);rxnu_dset(slist,"en_US",end);'
    'rxnu_dset(sdict,"Default-Language-Code",rxnu_nsstr("en_US"));rxnu_dset(sdict,"SLA-list",slist);'
    'Class sc=objc_getClass("SLAController");id ctl=g_sla_ctl;'
    'if(sc&&!ctl){SEL ss=sel_registerName("slaController");'
    'if(class_respondsToSelector(object_getClass((id)sc),ss)){ctl=((id(*)(id,SEL))objc_msgSend)((id)sc,ss);if(ctl)ctl=((id(*)(id,SEL))objc_msgSend)(ctl,sel_registerName("retain"));}'
    'if(!ctl){id a=((id(*)(id,SEL))objc_msgSend)((id)sc,sel_registerName("alloc"));'
    'if(a)ctl=((id(*)(id,SEL))objc_msgSend)(a,sel_registerName("init"));}g_sla_ctl=ctl;}'
    "if(ctl&&sdict&&img){Class cc=object_getClass(ctl);"
    'SEL p4=sel_registerName("presentSLA:forImage:modalDelegate:didEndSelector:");'
    'SEL p5=sel_registerName("presentSLA:forImage:modalDelegate:didEndSelector:contextInfo:");'
    'SEL p2=sel_registerName("presentSLA:forImage:");'
    "if(class_respondsToSelector(cc,p4))((void(*)(id,SEL,id,id,id,SEL))objc_msgSend)(ctl,p4,sdict,img,(id)0,(SEL)0);"
    "else if(class_respondsToSelector(cc,p5))((void(*)(id,SEL,id,id,id,SEL,void*))objc_msgSend)(ctl,p5,sdict,img,(id)0,(SEL)0,(void*)0);"
    "else if(class_respondsToSelector(cc,p2))((void(*)(id,SEL,id,id))objc_msgSend)(ctl,p2,sdict,img);"
    'SEL sw=sel_registerName("window");if(class_respondsToSelector(cc,sw)){'
    "id cw=((id(*)(id,SEL))objc_msgSend)(ctl,sw);rxnu_show_win(cw,app,(id)0);}}"
    'if(!rxnu_has_vis_win(app)){Class bc=objc_getClass("NSBundle");if(bc){'
    'id mb=((id(*)(id,SEL))objc_msgSend)((id)bc,sel_registerName("mainBundle"));'
    'SEL ln=sel_registerName("loadNibNamed:owner:topLevelObjects:");id top=(id)0;'
    'if(mb&&class_respondsToSelector(object_getClass(mb),ln))'
    '((signed char(*)(id,SEL,id,id,id*))objc_msgSend)(mb,ln,rxnu_nsstr("SLAPane"),ctl?ctl:app,&top);'
    'id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));'
    'if(ws&&((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"))>0UL){'
    'id w0=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,sel_registerName("objectAtIndex:"),0UL);'
    "rxnu_show_win(w0,app,img);}}}"
    "if(!rxnu_has_vis_win(app))rxnu_build_fallback_sla_win(app,img);rxnu_activate_app(app);}",
    "static void rxnu_present_wifi_agent(id app){if(!app)return;rxnu_activate_app(app);"
    'Class cj=objc_getClass("CWManualJoinDialog_SL");'
    'if(cj&&!g_wifi_dlg){SEL smj=sel_registerName("manualJoinDialogWithScanResults:remember:");'
    "if(class_respondsToSelector(object_getClass((id)cj),smj)){"
    "id dlg=((id(*)(id,SEL,id,signed char))objc_msgSend)((id)cj,smj,(id)0,(signed char)1);"
    'if(dlg){g_wifi_dlg=((id(*)(id,SEL))objc_msgSend)(dlg,sel_registerName("retain"));'
    'SEL ssw=sel_registerName("showWindow:"),sw=sel_registerName("window");'
    "if(class_respondsToSelector(object_getClass(dlg),ssw))((void(*)(id,SEL,id))objc_msgSend)(dlg,ssw,app);"
    "if(class_respondsToSelector(object_getClass(dlg),sw)){id dw=((id(*)(id,SEL))objc_msgSend)(dlg,sw);rxnu_show_win(dw,app,(id)0);}}}}"
    'else if(g_wifi_dlg){SEL sw=sel_registerName("window");'
    "if(class_respondsToSelector(object_getClass(g_wifi_dlg),sw)){id dw=((id(*)(id,SEL))objc_msgSend)(g_wifi_dlg,sw);rxnu_show_win(dw,app,(id)0);}}"
    'if(!rxnu_has_vis_win(app)||rxnu_vis_titled_area(app)<40000.0){id ttl=rxnu_nsstr("Find and join a Wi-Fi network — WiFiAgent");'
    "if(!g_wifi_win){id w=rxnu_make_aqua_win(370.0,240.0,540.0,320.0);if(w){g_wifi_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,256.0,492.0,40.0,"Enter the name and security type of the Wi-Fi network you want to join.",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,212.0,130.0,24.0,"Network Name:",(signed char)0);'
    '(void)rxnu_add_tf(cv,162.0,210.0,344.0,26.0,"RXNU-Tahoe-5G",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,168.0,130.0,24.0,"Security:",(signed char)0);'
    '(void)rxnu_add_popup(cv,162.0,166.0,240.0,26.0,"WPA3 Personal","WPA2/WPA3 Personal");'
    '(void)rxnu_add_btn(cv,162.0,124.0,220.0,24.0,"Show password",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,162.0,94.0,260.0,24.0,"Remember this network",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,300.0,18.0,100.0,30.0,"Cancel",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,412.0,18.0,100.0,30.0,"Join",0UL,(signed char)1);}}'
    "if(g_wifi_win)rxnu_show_win(g_wifi_win,app,ttl);}rxnu_activate_app(app);}",
    "static void rxnu_wifi_did_finish(id self, SEL _cmd, id note){(void)self;(void)_cmd;(void)note;"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));rxnu_present_wifi_agent(app);}',
    "static void rxnu_present_axva(id app, id del){if(!app)return;rxnu_activate_app(app);"
    'SEL s_del=sel_registerName("delegate");'
    "if(!del&&class_respondsToSelector(object_getClass(app),s_del))del=((id(*)(id,SEL))objc_msgSend)(app,s_del);"
    "id va=g_ax_agent;if(!va&&del){SEL sva=sel_registerName(\"visualsAgent\");"
    "if(class_respondsToSelector(object_getClass(del),sva)){va=((id(*)(id,SEL))objc_msgSend)(del,sva);"
    'if(va)va=((id(*)(id,SEL))objc_msgSend)(va,sel_registerName("retain"));}}'
    'if(!va){Class vac=objc_getClass("AXVisualsAgent");if(vac){'
    'id a=((id(*)(id,SEL))objc_msgSend)((id)vac,sel_registerName("alloc"));'
    'if(a)va=((id(*)(id,SEL))objc_msgSend)(a,sel_registerName("init"));}}g_ax_agent=va;'
    "if(va&&!g_ax_methods_called){g_ax_methods_called=1;Class vc=object_getClass(va);"
    'SEL s1=sel_registerName("showSpeechMenuWindow"),s2=sel_registerName("setSpeechMenuTitle:");'
    'SEL s3=sel_registerName("setCurrentSpeakingStateToPlaying"),s4=sel_registerName("showBrailleWindow");'
    "if(class_respondsToSelector(vc,s1))((void(*)(id,SEL))objc_msgSend)(va,s1);"
    'if(class_respondsToSelector(vc,s2))((void(*)(id,SEL,id))objc_msgSend)(va,s2,rxnu_nsstr("RXNU Tahoe 26.7.3 Speech Controller"));'
    "if(class_respondsToSelector(vc,s3))((void(*)(id,SEL))objc_msgSend)(va,s3);"
    "if(class_respondsToSelector(vc,s4))((void(*)(id,SEL))objc_msgSend)(va,s4);}"
    'if(rxnu_vis_titled_area(app)<80000.0){id ttl=rxnu_nsstr("Accessibility Visuals & Braille HUD — macOS Tahoe 26.7.3");'
    "if(!g_ax_win){id w=rxnu_make_aqua_win(360.0,250.0,560.0,300.0);if(w){g_ax_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,248.0,512.0,28.0,"macOS Tahoe 26.7.3 Accessibility Visuals & Speech Controller (AXVisualsAgent)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,206.0,146.0,24.0,"Speech Controller:",(signed char)0);'
    '(void)rxnu_add_tf(cv,176.0,204.0,356.0,26.0,"RXNU Tahoe 26.7.3 Speech Controller — Playing",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,164.0,146.0,24.0,"Braille Output:",(signed char)0);'
    '(void)rxnu_add_tf(cv,176.0,162.0,356.0,26.0,"RXNU Tahoe 26.7.3 Aqua Braille Caption Panel [Active]",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,122.0,146.0,24.0,"Speech Voice:",(signed char)0);'
    '(void)rxnu_add_popup(cv,176.0,120.0,240.0,26.0,"Samantha (Enhanced)","Alex");'
    '(void)rxnu_add_btn(cv,176.0,82.0,280.0,24.0,"Show Speech Controller & Braille HUD",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,208.0,18.0,110.0,30.0,"Stop Speech",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,328.0,18.0,100.0,30.0,"Hide HUD",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,438.0,18.0,98.0,30.0,"OK",0UL,(signed char)1);}}'
    "if(g_ax_win)rxnu_show_win(g_ax_win,app,ttl);}rxnu_activate_app(app);}",
    "static void rxnu_axva_did_finish(id self, SEL _cmd, id note){"
    "if(g_orig_axva_did_finish)((void(*)(id,SEL,id))g_orig_axva_did_finish)(self,_cmd,note);"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));rxnu_present_axva(app,self);}',
    *P61_SHIM_HELPERS_C_LINES,
    *P62_SHIM_HELPERS_C_LINES,
    *P63_SHIM_HELPERS_C_LINES,
    "static void rxnu_present_for_mode(id app){"
    "if(g_rxnu_mode==5)rxnu_present_diskimages_sla(app);"
    "else if(g_rxnu_mode==6)rxnu_present_wifi_agent(app);"
    "else if(g_rxnu_mode==7)rxnu_present_axva(app,(id)0);"
    "else if(g_rxnu_mode==8)rxnu_present_diskimage_mounter(app,(id)0);"
    "else if(g_rxnu_mode==9)rxnu_present_text_input_switcher(app,(id)0);"
    "else if(g_rxnu_mode==10)rxnu_present_font_registry_ui(app,(id)0);"
    "else if(g_rxnu_mode==11)rxnu_present_netauth_agent(app,(id)0);"
    "else if(g_rxnu_mode==12)rxnu_present_installer_progress(app,(id)0);"
    "else if(g_rxnu_mode==13)rxnu_present_appsso_agent(app,(id)0);}",
    "static void rxnu_on_did_finish(id self, SEL _cmd, id note){(void)_cmd;(void)note;rxnu_present_for_mode(self);}",
    "static void rxnu_app_finish_launching(id self, SEL _cmd){rxnu_activate_app(self);"
    'if(g_rxnu_mode>=5){Class nc_c=objc_getClass("NSNotificationCenter");if(nc_c){'
    'id nc=((id(*)(id,SEL))objc_msgSend)((id)nc_c,sel_registerName("defaultCenter"));'
    'SEL ao=sel_registerName("addObserver:selector:name:object:");'
    "if(nc&&class_respondsToSelector(object_getClass(nc),ao))((void(*)(id,SEL,id,SEL,id,id))objc_msgSend)"
    '(nc,ao,self,sel_registerName("rxnuDidFinishLaunching:"),rxnu_nsstr("NSApplicationDidFinishLaunchingNotification"),(id)0);}}'
    "if(g_orig_finish_launching)((void(*)(id,SEL))g_orig_finish_launching)(self,_cmd);"
    "rxnu_present_for_mode(self);rxnu_activate_app(self);}",
    'static void rxnu_main_tick(void *ctx){int tick=(int)(long)ctx;Class ca=objc_getClass("NSApplication");'
    'if(!ca)return;id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));if(!app)return;'
    'if(g_rxnu_mode==3&&!g_fmm_shown){Class rc=objc_getClass("RecoveryMessageController"),sc=objc_getClass("NSString");'
    'if(rc&&sc){id rmc=((id(*)(id,SEL))objc_msgSend)((id)rc,sel_registerName("sharedRecoveryMessageController"));'
    'SEL su=sel_registerName("stringWithUTF8String:");'
    'id msg=((id(*)(id,SEL,const char*))objc_msgSend)((id)sc,su,'
    '"RXNU macOS 26.7.3 Tahoe (25G342 / Darwin 25.6.0)\\nFindMyMac Recovery Messenger Aqua Window Verified.\\nPress Command-Q to return to Recovery Springboard.");'
    'id ttl=((id(*)(id,SEL,const char*))objc_msgSend)((id)sc,su,"RXNU Tahoe Recovery Messenger");'
    'if(rmc&&msg&&ttl){g_fmm_shown=1;((void(*)(id,SEL,id,id))objc_msgSend)(rmc,sel_registerName("setRecoveryMessage:withTitle:"),msg,ttl);}}}'
    "else if(g_rxnu_mode==5&&(!g_sla_shown||(tick>=1&&!rxnu_has_vis_win(app)))){g_sla_shown=0;rxnu_present_diskimages_sla(app);}"
    "else if(g_rxnu_mode==6&&(!rxnu_has_vis_win(app)||rxnu_vis_titled_area(app)<40000.0))rxnu_present_wifi_agent(app);"
    "else if(g_rxnu_mode==7&&rxnu_vis_titled_area(app)<80000.0)rxnu_present_axva(app,(id)0);"
    "else if(g_rxnu_mode==8&&(!g_dim_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_diskimage_mounter(app,(id)0);"
    "else if(g_rxnu_mode==9&&(!g_tis_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_text_input_switcher(app,(id)0);"
    "else if(g_rxnu_mode==10&&(!g_fru_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_font_registry_ui(app,(id)0);"
    "else if(g_rxnu_mode==11&&!g_na_nib_win&&!rxnu_has_vis_win(app))rxnu_present_netauth_agent(app,(id)0);"
    "else if(g_rxnu_mode==12&&(!g_ip_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_installer_progress(app,(id)0);"
    "else if(g_rxnu_mode==13&&(!g_sso_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_appsso_agent(app,(id)0);"
    'rxnu_activate_app(app);if(tick<=20){id mw=(id)0;SEL smw=sel_registerName("modalWindow");'
    "if(class_respondsToSelector(object_getClass(app),smw))mw=((id(*)(id,SEL))objc_msgSend)(app,smw);"
    "if(!mw&&g_rxnu_mode==6&&g_wifi_win)mw=g_wifi_win;"
    "else if(!mw&&g_rxnu_mode==7&&g_ax_win)mw=g_ax_win;"
    "else if(!mw&&g_rxnu_mode==8&&g_dim_win)mw=g_dim_win;"
    "else if(!mw&&g_rxnu_mode==9&&g_tis_win)mw=g_tis_win;"
    "else if(!mw&&g_rxnu_mode==10&&g_fru_win)mw=g_fru_win;"
    "else if(!mw&&g_rxnu_mode==11)mw=g_na_nib_win?g_na_nib_win:g_na_win;"
    "else if(!mw&&g_rxnu_mode==12&&g_ip_win)mw=g_ip_win;"
    "else if(!mw&&g_rxnu_mode==13&&g_sso_win)mw=g_sso_win;"
    'if(!mw){id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));'
    'if(ws&&((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"))>0)'
    'mw=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,sel_registerName("objectAtIndex:"),0UL);}'
    'if(mw){SEL mk=sel_registerName("makeKeyAndOrderFront:");'
    "if(class_respondsToSelector(object_getClass(mw),mk))((void(*)(id,SEL,id))objc_msgSend)(mw,mk,app);}}}",
    "static void *rxnu_focus_thr(void *a){(void)a;for(long i=0;i<25;++i){usleep(200000);dispatch_async_f(&_dispatch_main_q,(void*)i,rxnu_main_tick);}return (void*)0;}",
    "__attribute__((constructor)) static void rxnu_cdis20_23_init(void){const char *pn=getprogname();if(!pn)return;"
    'if(strcmp(pn,"Boot Recovery Assistant")==0)g_rxnu_mode=1;else if(strcmp(pn,"Lock")==0)g_rxnu_mode=2;'
    'else if(strcmp(pn,"FindMyMacMessenger")==0)g_rxnu_mode=3;'
    'else if(strcmp(pn,"eaptlstrust")==0||strcmp(pn,"webdav_cert_ui")==0)g_rxnu_mode=4;'
    'else if(strcmp(pn,"DiskImages UI Agent")==0)g_rxnu_mode=5;'
    'else if(strcmp(pn,"WiFiAgent")==0)g_rxnu_mode=6;'
    'else if(strcmp(pn,"AccessibilityVisualsAgent")==0)g_rxnu_mode=7;'
    'else if(strcmp(pn,"DiskImageMounter")==0)g_rxnu_mode=8;'
    'else if(strcmp(pn,"TextInputSwitcher")==0)g_rxnu_mode=9;'
    'else if(strcmp(pn,"FontRegistryUIAgent")==0)g_rxnu_mode=10;'
    'else if(strcmp(pn,"NetAuthAgent")==0)g_rxnu_mode=11;'
    'else if(strcmp(pn,"Installer Progress")==0)g_rxnu_mode=12;'
    'else if(strcmp(pn,"AppSSOAgent")==0)g_rxnu_mode=13;else return;'
    'Class ac=objc_getClass("NSApplication"),ims=(g_rxnu_mode==9)?objc_getClass("IMSwitcherApplication"):(Class)0;'
    'Class ec=ims?ims:ac;if(ec){'
    'Method ms=class_getInstanceMethod(ec,sel_registerName("sendEvent:"));if(ms)g_orig_send_event=method_setImplementation(ms,(IMP)rxnu_app_send_event);}'
    'if(ac){Method mf=class_getInstanceMethod(ac,sel_registerName("finishLaunching"));if(mf)g_orig_finish_launching=method_setImplementation(mf,(IMP)rxnu_app_finish_launching);'
    'class_replaceMethod(ac,sel_registerName("rxnuDidFinishLaunching:"),(IMP)rxnu_on_did_finish,"v@:@");}'
    'if(g_rxnu_mode==1){Class d=objc_getClass("AppDelegate");if(d)class_replaceMethod(d,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");'
    'Class u=objc_getClass("SBRUtilities");if(u)class_replaceMethod(object_getClass((id)u),sel_registerName("restart"),(IMP)rxnu_exit0_action,"v@:");}'
    'else if(g_rxnu_mode==2){Class ros=objc_getClass("ROSLockoutController");if(ros){'
    'class_replaceMethod(ros,sel_registerName("init"),(IMP)rxnu_ros_init,"@@:");'
    'class_replaceMethod(ros,sel_registerName("recoveryLockoutEnabled"),(IMP)rxnu_true0,"c@:");'
    'class_replaceMethod(ros,sel_registerName("systemLockoutEnabled"),(IMP)rxnu_true0,"c@:");}'
    'Class ag=objc_getClass("ROSAgent");if(ag)class_replaceMethod(ag,sel_registerName("shutdownRecoveryOSWithReason:rebootInstead:dueToFatalError:withError:"),(IMP)rxnu_ros_no_shutdown,"c@:@cc^@");'
    'Class lc=objc_getClass("LKLockController");if(lc)class_replaceMethod(lc,sel_registerName("performSuccessfulReboot"),(IMP)rxnu_noop0,"v@:");'
    'Class lg=objc_getClass("LKLegacyApplicationController");if(lg){'
    'class_replaceMethod(lg,sel_registerName("shutdownClicked"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(lg,sel_registerName("restartClicked"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(lg,sel_registerName("_reboot"),(IMP)rxnu_noop0,"v@:");}}'
    'else if(g_rxnu_mode==3){Class rmc=objc_getClass("RecoveryMessageController");'
    'if(rmc)class_replaceMethod(rmc,sel_registerName("addWindowToUnmanagedSpace:"),(IMP)rxnu_noop1,"v@:@");}'
    'else if(g_rxnu_mode==5){Class du=objc_getClass("DIUIAgent");if(du){'
    'class_replaceMethod(du,sel_registerName("doServerInit"),(IMP)rxnu_true0,"c@:");'
    'class_replaceMethod(du,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");}}'
    'else if(g_rxnu_mode==6){Class wd=objc_getClass("AppDelegate");if(wd){'
    'class_replaceMethod(wd,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_wifi_did_finish,"v@:@");'
    'class_replaceMethod(wd,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");}}'
    'else if(g_rxnu_mode==7){Class ad=objc_getClass("AXVAAppDelegate");if(ad){'
    'Method md=class_getInstanceMethod(ad,sel_registerName("applicationDidFinishLaunching:"));'
    'if(md)g_orig_axva_did_finish=method_setImplementation(md,(IMP)rxnu_axva_did_finish);'
    'else class_replaceMethod(ad,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_axva_did_finish,"v@:@");'
    'class_replaceMethod(ad,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");}}',
    *P61_SHIM_INIT_C_LINES,
    *P62_SHIM_INIT_C_LINES,
    *P63_SHIM_INIT_C_LINES,
    "pthread_t th;if(pthread_create(&th,(const void*)0,rxnu_focus_thr,(void*)0)==0)pthread_detach(th);}",
)

__all__ = [
    "CDIS20_23_SHIM_C_LINES",
    "EAPTLSTRUST_CALLER_LABEL",
    "EAPTLSTRUST_SERVER_CERT_DER_B64",
    "EAPTLSTRUST_SERVER_CN",
    "SHIM_LIBOBJC_TBD",
    "SHIM_LIBSYSTEM_TBD",
    "build_eaptls_self_signed_cert_der_b64",
]
