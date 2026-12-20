#!/usr/bin/env python3
"""Freestanding ObjC Runtime Shim (`libcdis20_23_shim.dylib`, `g_rxnu_mode` `1..35`) & X.509 DER Fixtures.

Modularized under `< 400` lines (`Phase LXV` / `M323`), supporting:
  - `g_rxnu_mode = 1..13`: Stages 20..33 (`Boot Recovery Assistant.app` .. `AppSSOAgent.app`)
  - `g_rxnu_mode = 14..21`: Stages 34..41 (`FileSystemUIAgent.app` .. `VoiceOver.app`)
  - `g_rxnu_mode = 22`: `JapaneseIM-RomajiTyping.app` (`IMKServer` guard + `atexit` `560x324` Aqua, Stage 42)
  - `g_rxnu_mode = 23`: `KoreanIM.app` (`IMKServer` guard + `atexit` `560x324` Aqua, Stage 43)
  - `g_rxnu_mode = 24`: `SCIM.app` (`IMKServer` guard + `atexit` `560x324` Aqua, Stage 44)
  - `g_rxnu_mode = 25`: `TCIM.app` (`IMKServer` guard + `atexit` `560x324` Aqua, Stage 45)
  - `g_rxnu_mode = 26..27`: `JapaneseIM-KanaTyping.app` / `VietnameseIM.app` (Stages 46..47)
  - `g_rxnu_mode = 28..29`: `check_afp.app` / `Python.app` (`dlopen` AppKit + `atexit`, Stages 48..49)
  - `g_rxnu_mode = 30..31`: `InstallAssistant` / `InstallAssistant_springboard` (Stages 50..51)
  - `g_rxnu_mode = 32..33`: `NetAuthSysAgent` / `VoiceOver` (`dlopen` AppKit + `atexit`, Stages 52..53)
  - `g_rxnu_mode = 34..35`: `KIM_Extension` / `VIM_Extension` (`dlopen` AppKit + `atexit`, Stages 54..55)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

from macos26_gui_p59_p60_shim_src import P59_P60_SHIM_HELPERS_C_LINES  # noqa: E402
from macos26_gui_p61_shim_src import P61_SHIM_GLOBALS_C_LINES, P61_SHIM_HELPERS_C_LINES, P61_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p62_shim_src import P62_SHIM_GLOBALS_C_LINES, P62_SHIM_HELPERS_C_LINES, P62_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p63_shim_src import P63_SHIM_GLOBALS_C_LINES, P63_SHIM_HELPERS_C_LINES, P63_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p64_shim_src import P64_SHIM_DECLS_C_LINES, P64_SHIM_GLOBALS_C_LINES, P64_SHIM_HELPERS_C_LINES, P64_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p65_shim_src import P65_SHIM_GLOBALS_C_LINES, P65_SHIM_HELPERS_C_LINES, P65_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p66_shim_src import P66_SHIM_DECLS_C_LINES, P66_SHIM_GLOBALS_C_LINES, P66_SHIM_HELPERS_C_LINES, P66_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p67_shim_src import P67_SHIM_GLOBALS_C_LINES, P67_SHIM_HELPERS_C_LINES, P67_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p68_shim_src import P68_SHIM_GLOBALS_C_LINES, P68_SHIM_HELPERS_C_LINES, P68_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p69_shim_src import P69_SHIM_GLOBALS_C_LINES, P69_SHIM_HELPERS_C_LINES, P69_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p70_shim_src import P70_SHIM_GLOBALS_C_LINES, P70_SHIM_HELPERS_C_LINES, P70_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p71_shim_src import P71_SHIM_GLOBALS_C_LINES, P71_SHIM_HELPERS_C_LINES, P71_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p72_shim_src import P72_SHIM_GLOBALS_C_LINES, P72_SHIM_HELPERS_C_LINES, P72_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p73_shim_src import P73_SHIM_GLOBALS_C_LINES, P73_SHIM_HELPERS_C_LINES, P73_SHIM_INIT_C_LINES  # noqa: E402
from macos26_gui_p74_shim_src import P74_SHIM_GLOBALS_C_LINES, P74_SHIM_HELPERS_C_LINES, P74_SHIM_INIT_C_LINES  # noqa: E402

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
    "exports:\n  - targets: [ x86_64-macos ]\n    symbols: [ __dispatch_main_q, __dyld_get_image_header,"
    " __exit, __tlv_bootstrap, _atexit, _dispatch_async_f, _dispatch_main, _dlopen, _dlsym, _execv, _execve, _execvp,"
    " _getattrlist, _getprogname, _launch_data_new_string, _os_log_type_enabled, _posix_spawn, _posix_spawnp,"
    " _pthread_create, _pthread_detach, _pthread_main_np, _snprintf, _strcmp, _sysctlbyname, _usleep, _xpc_main, dyld_stub_binder ]\n...\n"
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
    *P64_SHIM_DECLS_C_LINES,
    *P66_SHIM_DECLS_C_LINES,
    "static IMP g_orig_send_event = (IMP)0, g_orig_finish_launching = (IMP)0, g_orig_axva_did_finish = (IMP)0;",
    "static int g_rxnu_mode = 0; static volatile int g_fmm_shown = 0, g_sla_shown = 0, g_ax_methods_called = 0;",
    "static id g_sla_ctl = (id)0, g_sla_win = (id)0, g_wifi_dlg = (id)0, g_wifi_win = (id)0, g_ax_agent = (id)0, g_ax_win = (id)0;",
    *P61_SHIM_GLOBALS_C_LINES, *P62_SHIM_GLOBALS_C_LINES, *P63_SHIM_GLOBALS_C_LINES, *P64_SHIM_GLOBALS_C_LINES, *P65_SHIM_GLOBALS_C_LINES, *P66_SHIM_GLOBALS_C_LINES, *P67_SHIM_GLOBALS_C_LINES, *P68_SHIM_GLOBALS_C_LINES, *P69_SHIM_GLOBALS_C_LINES, *P70_SHIM_GLOBALS_C_LINES, *P71_SHIM_GLOBALS_C_LINES, *P72_SHIM_GLOBALS_C_LINES, *P73_SHIM_GLOBALS_C_LINES, *P74_SHIM_GLOBALS_C_LINES,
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
    "static void rxnu_quit_clean(id app){if(app&&g_rxnu_mode>=4&&g_rxnu_mode<=35){"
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
    *P59_P60_SHIM_HELPERS_C_LINES, *P61_SHIM_HELPERS_C_LINES, *P62_SHIM_HELPERS_C_LINES, *P63_SHIM_HELPERS_C_LINES, *P64_SHIM_HELPERS_C_LINES, *P65_SHIM_HELPERS_C_LINES, *P66_SHIM_HELPERS_C_LINES, *P67_SHIM_HELPERS_C_LINES, *P68_SHIM_HELPERS_C_LINES, *P69_SHIM_HELPERS_C_LINES, *P70_SHIM_HELPERS_C_LINES, *P71_SHIM_HELPERS_C_LINES, *P72_SHIM_HELPERS_C_LINES, *P73_SHIM_HELPERS_C_LINES, *P74_SHIM_HELPERS_C_LINES,
    "static void rxnu_present_for_mode(id app){"
    "if(g_rxnu_mode==5)rxnu_present_diskimages_sla(app);"
    "else if(g_rxnu_mode==6)rxnu_present_wifi_agent(app);"
    "else if(g_rxnu_mode==7)rxnu_present_axva(app,(id)0);"
    "else if(g_rxnu_mode==8)rxnu_present_diskimage_mounter(app,(id)0);"
    "else if(g_rxnu_mode==9)rxnu_present_text_input_switcher(app,(id)0);"
    "else if(g_rxnu_mode==10)rxnu_present_font_registry_ui(app,(id)0);"
    "else if(g_rxnu_mode==11)rxnu_present_netauth_agent(app,(id)0);"
    "else if(g_rxnu_mode==12)rxnu_present_installer_progress(app,(id)0);"
    "else if(g_rxnu_mode==13)rxnu_present_appsso_agent(app,(id)0);"
    "else if(g_rxnu_mode==14)rxnu_present_filesystem_ui_agent(app,(id)0);"
    "else if(g_rxnu_mode==15)rxnu_present_dwell_control(app,(id)0);"
    "else if(g_rxnu_mode==16)rxnu_present_power_chime(app,(id)0);"
    "else if(g_rxnu_mode==17)rxnu_present_loginwindow_lite(app,(id)0);"
    "else if(g_rxnu_mode==18)rxnu_present_keyboard_access_agent(app,(id)0);"
    "else if(g_rxnu_mode==19)rxnu_present_btm_agent(app,(id)0);"
    "else if(g_rxnu_mode==20)rxnu_present_assistive_control(app,(id)0);"
    "else if(g_rxnu_mode==21)rxnu_present_voiceover(app,(id)0);"
    "else if(g_rxnu_mode==22)rxnu_present_japanese_im(app,(id)0);"
    "else if(g_rxnu_mode==23)rxnu_present_korean_im(app,(id)0);"
    "else if(g_rxnu_mode==24)rxnu_present_scim(app,(id)0);"
    "else if(g_rxnu_mode==25)rxnu_present_tcim(app,(id)0);"
    "else if(g_rxnu_mode==26)rxnu_present_jp_kana_im(app,(id)0);"
    "else if(g_rxnu_mode==27)rxnu_present_viet_im(app,(id)0);"
    "else if(g_rxnu_mode==28)rxnu_present_check_afp(app,(id)0);"
    "else if(g_rxnu_mode==29)rxnu_present_python3_app(app,(id)0);"
    "else if(g_rxnu_mode==30)rxnu_present_install_assistant(app,(id)0);"
    "else if(g_rxnu_mode==31)rxnu_present_install_assistant_sb(app,(id)0);else if(g_rxnu_mode==32)rxnu_present_netauth_sys_agent(app,(id)0);else if(g_rxnu_mode==33)rxnu_present_voiceover_main(app,(id)0);else if(g_rxnu_mode==34)rxnu_present_kim_extension(app,(id)0);else if(g_rxnu_mode==35)rxnu_present_vim_extension(app,(id)0);}",
    "static void rxnu_on_did_finish(id self, SEL _cmd, id note){(void)_cmd;(void)note;rxnu_present_for_mode(self);}",
    "static void rxnu_app_finish_launching(id self, SEL _cmd){if(g_rxnu_mode>=30){g_rxnu_loop_entered=1;rxnu_p72_scrub_app_instance(self);}rxnu_activate_app(self);"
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
    "else if(g_rxnu_mode==14&&(!g_fsu_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_filesystem_ui_agent(app,(id)0);"
    "else if(g_rxnu_mode==15&&(!g_dc_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_dwell_control(app,(id)0);"
    "else if(g_rxnu_mode==16&&(!g_pc_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_power_chime(app,(id)0);"
    "else if(g_rxnu_mode==17&&(!g_lwl_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_loginwindow_lite(app,(id)0);"
    "else if(g_rxnu_mode==18&&(!g_kaa_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_keyboard_access_agent(app,(id)0);"
    "else if(g_rxnu_mode==19&&(!g_btm_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_btm_agent(app,(id)0);"
    "else if(g_rxnu_mode==20&&(!g_ac_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_assistive_control(app,(id)0);"
    "else if(g_rxnu_mode==21&&(!g_vo_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_voiceover(app,(id)0);"
    "else if(g_rxnu_mode==22&&(!g_jp_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_japanese_im(app,(id)0);"
    "else if(g_rxnu_mode==23&&(!g_kr_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_korean_im(app,(id)0);"
    "else if(g_rxnu_mode==24&&(!g_scim_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_scim(app,(id)0);"
    "else if(g_rxnu_mode==25&&(!g_tcim_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_tcim(app,(id)0);"
    "else if(g_rxnu_mode==26&&(!g_jpk_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_jp_kana_im(app,(id)0);"
    "else if(g_rxnu_mode==27&&(!g_vim_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_viet_im(app,(id)0);"
    "else if(g_rxnu_mode==28&&(!g_cafp_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_check_afp(app,(id)0);"
    "else if(g_rxnu_mode==29&&(!g_py3a_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_python3_app(app,(id)0);"
    "else if(g_rxnu_mode==30&&(!g_ia50_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_install_assistant(app,(id)0);"
    "else if(g_rxnu_mode==31&&(!g_iasb_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_install_assistant_sb(app,(id)0);"
    "else if(g_rxnu_mode==32&&(!g_nasa_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_netauth_sys_agent(app,(id)0);"
    "else if(g_rxnu_mode==33&&(!g_vom_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_voiceover_main(app,(id)0);"
    "else if(g_rxnu_mode==34&&(!g_kim54_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_kim_extension(app,(id)0);"
    "else if(g_rxnu_mode==35&&(!g_vim55_win||rxnu_vis_titled_area(app)<120000.0))rxnu_present_vim_extension(app,(id)0);"
    'if(g_rxnu_mode>=28)rxnu_set_arrow_cursor();if(g_rxnu_mode>=28&&(g_rxnu_mode<30||tick>=2)&&!g_rxnu_loop_entered){SEL sir=sel_registerName("isRunning");'
    'if(class_respondsToSelector(object_getClass(app),sir)&&!((signed char(*)(id,SEL))objc_msgSend)(app,sir)){'
    'g_rxnu_loop_entered=1;rxnu_promote_foreground_psn();rxnu_activate_app(app);'
    '((void(*)(id,SEL))objc_msgSend)(app,sel_registerName("run"));_exit(0);}}'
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
    "else if(!mw&&g_rxnu_mode==14&&g_fsu_win)mw=g_fsu_win;"
    "else if(!mw&&g_rxnu_mode==15&&g_dc_win)mw=g_dc_win;"
    "else if(!mw&&g_rxnu_mode==16&&g_pc_win)mw=g_pc_win;"
    "else if(!mw&&g_rxnu_mode==17&&g_lwl_win)mw=g_lwl_win;"
    "else if(!mw&&g_rxnu_mode==18&&g_kaa_win)mw=g_kaa_win;"
    "else if(!mw&&g_rxnu_mode==19&&g_btm_win)mw=g_btm_win;"
    "else if(!mw&&g_rxnu_mode==20&&g_ac_win)mw=g_ac_win;"
    "else if(!mw&&g_rxnu_mode==21&&g_vo_win)mw=g_vo_win;"
    "else if(!mw&&g_rxnu_mode==22&&g_jp_win)mw=g_jp_win;"
    "else if(!mw&&g_rxnu_mode==23&&g_kr_win)mw=g_kr_win;"
    "else if(!mw&&g_rxnu_mode==24&&g_scim_win)mw=g_scim_win;"
    "else if(!mw&&g_rxnu_mode==25&&g_tcim_win)mw=g_tcim_win;"
    "else if(!mw&&g_rxnu_mode==26&&g_jpk_win)mw=g_jpk_win;"
    "else if(!mw&&g_rxnu_mode==27&&g_vim_win)mw=g_vim_win;"
    "else if(!mw&&g_rxnu_mode==28&&g_cafp_win)mw=g_cafp_win;"
    "else if(!mw&&g_rxnu_mode==29&&g_py3a_win)mw=g_py3a_win;"
    "else if(!mw&&g_rxnu_mode==30&&g_ia50_win)mw=g_ia50_win;"
    "else if(!mw&&g_rxnu_mode==31&&g_iasb_win)mw=g_iasb_win;"
    "else if(!mw&&g_rxnu_mode==32&&g_nasa_win)mw=g_nasa_win;"
    "else if(!mw&&g_rxnu_mode==33&&g_vom_win)mw=g_vom_win;"
    "else if(!mw&&g_rxnu_mode==34&&g_kim54_win)mw=g_kim54_win;"
    "else if(!mw&&g_rxnu_mode==35&&g_vim55_win)mw=g_vim55_win;"
    'if(!mw){id ws=((id(*)(id,SEL))objc_msgSend)(app,sel_registerName("windows"));'
    'if(ws&&((unsigned long(*)(id,SEL))objc_msgSend)(ws,sel_registerName("count"))>0)'
    'mw=((id(*)(id,SEL,unsigned long))objc_msgSend)(ws,sel_registerName("objectAtIndex:"),0UL);}'
    'if(mw){SEL mk=sel_registerName("makeKeyAndOrderFront:");'
    "if(class_respondsToSelector(object_getClass(mw),mk))((void(*)(id,SEL,id))objc_msgSend)(mw,mk,app);}}}",
    "static void *rxnu_focus_thr(void *a){(void)a;for(long i=0;i<25;++i){usleep(200000);dispatch_async_f(&_dispatch_main_q,(void*)i,rxnu_main_tick);}return (void*)0;}",
    "__attribute__((constructor)) static void rxnu_cdis20_23_init(void){"
    "const char *pn=getprogname();if(!pn)return;"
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
    'else if(strcmp(pn,"AppSSOAgent")==0)g_rxnu_mode=13;'
    'else if(strcmp(pn,"FileSystemUIAgent")==0){g_rxnu_mode=14;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"Dwell Control")==0)g_rxnu_mode=15;'
    'else if(strcmp(pn,"PowerChime")==0)g_rxnu_mode=16;'
    'else if(strcmp(pn,"loginwindowLite")==0)g_rxnu_mode=17;'
    'else if(strcmp(pn,"KeyboardAccessAgent")==0){g_rxnu_mode=18;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"BackgroundTaskManagementAgent")==0)g_rxnu_mode=19;'
    'else if(strcmp(pn,"Assistive Control")==0)g_rxnu_mode=20;'
    'else if(strcmp(pn,"VoiceOverStarter")==0){g_rxnu_mode=21;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"JapaneseIM-RomajiTyping")==0)g_rxnu_mode=22;'
    'else if(strcmp(pn,"KoreanIM")==0)g_rxnu_mode=23;'
    'else if(strcmp(pn,"SCIM")==0)g_rxnu_mode=24;'
    'else if(strcmp(pn,"TCIM")==0)g_rxnu_mode=25;'
    'else if(strcmp(pn,"JapaneseIM-KanaTyping")==0)g_rxnu_mode=26;'
    'else if(strcmp(pn,"VietnameseIM")==0)g_rxnu_mode=27;'
    'else if(strcmp(pn,"check_afp")==0||strcmp(pn,"check-afp")==0){g_rxnu_mode=28;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"Python")==0){g_rxnu_mode=29;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"InstallAssistant")==0){g_rxnu_mode=30;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"InstallAssistant_springboard")==0){g_rxnu_mode=31;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"NetAuthSysAgent")==0){g_rxnu_mode=32;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"VoiceOver")==0){g_rxnu_mode=33;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"KIM_Extension")==0){g_rxnu_mode=34;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}'
    'else if(strcmp(pn,"VIM_Extension")==0){g_rxnu_mode=35;(void)dlopen("/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",1);}else return;'
    'Class ac=objc_getClass("NSApplication"),ims=(g_rxnu_mode==9)?objc_getClass("IMSwitcherApplication"):(Class)0;'
    'Class ec=ims?ims:ac;if(ec){'
    'Method ms=class_getInstanceMethod(ec,sel_registerName("sendEvent:"));if(ms)g_orig_send_event=method_setImplementation(ms,(IMP)rxnu_app_send_event);}'
    'if(ac){Method mf=class_getInstanceMethod(ac,sel_registerName("finishLaunching"));if(mf)g_orig_finish_launching=method_setImplementation(mf,(IMP)rxnu_app_finish_launching);'
    'class_replaceMethod(ac,sel_registerName("rxnuDidFinishLaunching:"),(IMP)rxnu_on_did_finish,"v@:@");if(g_rxnu_mode>=30)rxnu_p72_plus_guard_appkit(ac);}'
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
    *P61_SHIM_INIT_C_LINES, *P62_SHIM_INIT_C_LINES, *P63_SHIM_INIT_C_LINES, *P64_SHIM_INIT_C_LINES, *P65_SHIM_INIT_C_LINES, *P66_SHIM_INIT_C_LINES, *P67_SHIM_INIT_C_LINES, *P68_SHIM_INIT_C_LINES, *P69_SHIM_INIT_C_LINES, *P70_SHIM_INIT_C_LINES, *P71_SHIM_INIT_C_LINES, *P72_SHIM_INIT_C_LINES, *P73_SHIM_INIT_C_LINES, *P74_SHIM_INIT_C_LINES,
    "g_init_done=1;"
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
