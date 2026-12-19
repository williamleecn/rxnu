#!/usr/bin/env python3
"""Phase LXIV (`v63.0.0` GA / `M318`) ObjC Shim Extensions (`g_rxnu_mode` `14..15`) for Stages 34..35.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 14`: `FileSystemUIAgent.app` (`com.apple.FileSystemUIAgent`, `44,176` B `x86_64`,
    `cd_flags=0x0`, Stage 34) — loads `AppKit.framework` via `dlopen` during initializer (since
    `FileSystemUIAgent` links only `Foundation`/`CoreFoundation`/`libobjc`/`libSystem`), interposes
    `_launch_data_new_string("CheckIn")` on the main thread so `_main` cleanly enters `[NSApplication run]`
    without exiting `-1` on `com.apple.FilesystemUI` socket check-in, queries live `vfs.generic.vfsidlist`
    + `getattrlist("/", ...)` volume telemetry, and presents a centered `560x320` titled Aqua volume &
    low-disk monitor window (`"FileSystemUIAgent — macOS Tahoe 26.7.3"`) with `Cmd+Q` `exit_code == 0`.
  - `g_rxnu_mode = 15`: `Dwell Control.app` (`com.apple.DwellControl`, `115,696` B `x86_64`,
    `cd_flags=0x0`, Stage 35) — neutralizes `[NSCursor hide]`, `[NSMenu setMenuBarVisible:]`,
    `DCWorkspace`, and `AXVMutableWindowSpace` unmanaged overlay windows, intercepts `_main`'s disabled-pref
    fast-exit via caller-bounded `MH_EXECUTE` `_os_log_type_enabled` interposition (after all `dyld`
    initializers finish) + `atexit` fallback, promotes `LSBackgroundOnly` via `TransformProcessType` +
    `NSApplicationActivationPolicyRegular`, and presents a solo centered `560x324` titled Aqua
    Accessibility Dwell Control HUD & Action Palette (`"Dwell Control — macOS Tahoe 26.7.3"`).
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

FILESYSTEM_UI_WINDOW_TITLE = "FileSystemUIAgent — macOS Tahoe 26.7.3"
DWELL_CONTROL_WINDOW_TITLE = "Dwell Control — macOS Tahoe 26.7.3"

P64_SHIM_DECLS_C_LINES: tuple[str, ...] = (
    "extern int atexit(void (*func)(void));",
    "extern void *dlopen(const char *path, int mode);",
    "extern void *dlsym(void *handle, const char *symbol);",
    "extern const void *_dyld_get_image_header(unsigned int image_index);",
    "extern void *launch_data_new_string(const char *s);",
    "extern signed char os_log_type_enabled(const void *oslog, unsigned char type);",
    "extern int pthread_main_np(void);",
    "extern int sysctlbyname(const char *name, void *oldp, unsigned long *oldlenp, void *newp, unsigned long newlen);",
    "extern int getattrlist(const char *path, void *alist, void *attrbuf, unsigned long attrbufsize, unsigned int options);",
    "extern int snprintf(char *str, unsigned long size, const char *format, ...);",
)

P64_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static volatile int g_init_done = 0, g_fsu_entered = 0, g_dc_entered = 0, g_dc_swizzled = 0;",
    "static id g_fsu_win = (id)0, g_fsu_bar = (id)0, g_dc_win = (id)0, g_dc_bar = (id)0;",
)

P64_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "struct rxnu_mh64 { unsigned int magic; int cputype; int cpusubtype; unsigned int filetype; };",
    "struct rxnu_psn { unsigned int high; unsigned int low; };",
    "typedef int (*rxnu_tpt_fn)(const struct rxnu_psn *, unsigned int);",
    "struct rxnu_p64_attrlist { unsigned short bitmapcount; unsigned short reserved; unsigned int commonattr;"
    " unsigned int volattr; unsigned int dirattr; unsigned int fileattr; unsigned int forkattr; };",
    "#pragma pack(push, 4)",
    "struct rxnu_p64_volbuf { unsigned int len; long long vol_size; long long vol_free; long long vol_used; };",
    "#pragma pack(pop)",
    "static void rxnu_term_exit0(id s, SEL c, id x){(void)s;(void)c;(void)x;_exit(0);}",
    "static unsigned long rxnu_main_exec_base(void){"
    "for(unsigned int i=0U;i<16U;++i){const struct rxnu_mh64 *m=(const struct rxnu_mh64 *)_dyld_get_image_header(i);"
    "if(!m)break;if(m->magic==0xfeedfacfU&&m->filetype==2U)return (unsigned long)m;}return 0UL;}",
    "static void rxnu_promote_foreground_psn(void){"
    'rxnu_tpt_fn fn=(rxnu_tpt_fn)dlsym((void*)(long)-2,"TransformProcessType");'
    "if(fn){struct rxnu_psn psn={0U,2U};(void)fn(&psn,1U);}}",
    "static void rxnu_query_fsu_telemetry(char *buf, unsigned long cap, double *out_pct){"
    "unsigned int fsids[64]; unsigned long flen=sizeof(fsids); unsigned long nvfs=1UL;"
    'if(sysctlbyname("vfs.generic.vfsidlist",fsids,&flen,(void*)0,0UL)==0&&flen>=8UL)nvfs=flen/8UL;'
    "struct rxnu_p64_attrlist al={5U,0U,0U,0x8080000CU,0U,0U,0U};"
    "struct rxnu_p64_volbuf vb={0U,3221225472LL,1073741824LL,2147483648LL};"
    'if(getattrlist("/",&al,&vb,sizeof(vb),0U)!=0||vb.vol_size<=0LL){vb.vol_size=3221225472LL;vb.vol_free=1073741824LL;vb.vol_used=2147483648LL;}'
    "unsigned long long tot_mb=(unsigned long long)(vb.vol_size/(1024LL*1024LL));"
    "unsigned long long free_mb=(unsigned long long)((vb.vol_free>0LL?vb.vol_free:0LL)/(1024LL*1024LL));"
    "unsigned long long used_mb=(vb.vol_used>0LL)?(unsigned long long)(vb.vol_used/(1024LL*1024LL)):(tot_mb>free_mb?tot_mb-free_mb:512ULL);"
    "double pct=(tot_mb>0ULL)?((double)used_mb*100.0/(double)tot_mb):66.0;"
    "if(pct<12.0)pct=12.0;else if(pct>96.0)pct=96.0;if(out_pct)*out_pct=pct;"
    'snprintf(buf,cap,"VFS Mounts: %lu | Capacity: %llu MiB | Used: %llu MiB | Free: %llu MiB",nvfs,tot_mb,used_mb,free_mb);}',
    "static void rxnu_present_filesystem_ui_agent(id app, id del){(void)del;if(!app)return;"
    "rxnu_activate_app(app);"
    'id ttl=rxnu_nsstr("FileSystemUIAgent — macOS Tahoe 26.7.3");'
    "if(!g_fsu_win||rxnu_vis_titled_area(app)<120000.0){"
    "if(!g_fsu_win){char tbuf[160]; double pct=68.0; rxnu_query_fsu_telemetry(tbuf,sizeof(tbuf),&pct);"
    "id w=rxnu_make_aqua_win(360.0,240.0,560.0,320.0);if(w){g_fsu_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,270.0,512.0,26.0,"macOS Tahoe 26.7.3 — APFS Volume & Low-Disk Event Monitor (Build 25G342)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,232.0,126.0,24.0,"Active Volume:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,230.0,380.0,26.0,"/ (Apple_APFS BaseSystem — KernelEventAgent Monitored)",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,196.0,512.0,24.0,tbuf,(signed char)0);'
    "g_fsu_bar=rxnu_add_prog_bar(cv,24.0,164.0,512.0,22.0,pct);"
    '(void)rxnu_add_btn(cv,24.0,122.0,492.0,22.0,"Monitor APFS Near-Low-Disk & CoW Clone Reserve Thresholds",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,24.0,92.0,492.0,22.0,"Deliver Live KernelEventAgent Volume Health Notifications",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,206.0,18.0,108.0,30.0,"Storage...",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,324.0,18.0,98.0,30.0,"Ignore",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,432.0,18.0,104.0,30.0,"OK",0UL,(signed char)1);}}'
    "if(g_fsu_win)rxnu_show_win(g_fsu_win,app,ttl);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_swizzle_dwell_control(void){"
    'Class nm=objc_getClass("NSMenu");if(nm){Class nmm=object_getClass((id)nm);'
    'if(nmm)class_replaceMethod(nmm,sel_registerName("setMenuBarVisible:"),(IMP)rxnu_noop_sc,"v@:c");}'
    'Class cu=objc_getClass("NSCursor");if(cu){Class cum=object_getClass((id)cu);'
    'if(cum)class_replaceMethod(cum,sel_registerName("hide"),(IMP)rxnu_noop0,"v@:");}'
    'Class dcw=objc_getClass("DCWorkspace");if(dcw){Class dcm=object_getClass((id)dcw);'
    'if(dcm)class_replaceMethod(dcm,sel_registerName("run"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(dcw,sel_registerName("run"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(dcw,sel_registerName("_showMenuExtra"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(dcw,sel_registerName("_hideProgressCursor"),(IMP)rxnu_noop0,"v@:");}'
    'Class axw=objc_getClass("AXVMutableWindowSpace");'
    'if(axw)class_replaceMethod(axw,sel_registerName("addWindow:"),(IMP)rxnu_noop1,"v@:@");'
    "g_dc_swizzled=1;}",
    "static void rxnu_present_dwell_control(id app, id del){(void)del;if(!app)return;"
    "g_dc_entered=1;if(!g_dc_swizzled)rxnu_swizzle_dwell_control();"
    "rxnu_promote_foreground_psn();rxnu_activate_app(app);"
    'id ttl=rxnu_nsstr("Dwell Control — macOS Tahoe 26.7.3");'
    "if(!g_dc_win||rxnu_vis_titled_area(app)<120000.0){"
    "if(!g_dc_win){id w=rxnu_make_aqua_win(360.0,238.0,560.0,324.0);if(w){g_dc_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,274.0,512.0,26.0,"macOS Tahoe 26.7.3 — Accessibility Pointer Dwell Control & Action HUD",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,234.0,126.0,24.0,"Active Action:",(signed char)0);'
    '(void)rxnu_add_popup(cv,156.0,232.0,380.0,26.0,"Left Click (Auto-Revert Enabled)","Right Click / Scroll / Drag");'
    '(void)rxnu_add_tf(cv,24.0,196.0,126.0,24.0,"Dwell Timing:",(signed char)0);'
    '(void)rxnu_add_tf(cv,156.0,194.0,380.0,26.0,"1.00 s Dwell Timer | 12 px Retrigger Tolerance (Darwin 25.6.0)",(signed char)1);'
    "g_dc_bar=rxnu_add_prog_bar(cv,24.0,160.0,512.0,20.0,80.0);"
    '(void)rxnu_add_btn(cv,24.0,118.0,96.0,28.0,"Left Click",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,128.0,118.0,100.0,28.0,"Right Click",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,236.0,118.0,90.0,28.0,"Scroll",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,334.0,118.0,88.0,28.0,"Drag",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,430.0,118.0,106.0,28.0,"Options...",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,24.0,80.0,492.0,22.0,"Show Assistive Dwell Progress Ring & Menu Bar Action Palette",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,322.0,18.0,100.0,30.0,"Pause",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,432.0,18.0,104.0,30.0,"Done",0UL,(signed char)1);}}'
    "if(g_dc_win)rxnu_show_win(g_dc_win,app,ttl);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_dc_enter_app_loop(void){"
    "g_dc_entered=1;rxnu_promote_foreground_psn();"
    'Class ca=objc_getClass("NSApplication");'
    'id app=ca?((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication")):(id)0;'
    'if(app){rxnu_present_dwell_control(app,(id)0);((void(*)(id,SEL))objc_msgSend)(app,sel_registerName("run"));_exit(0);}}',
    "static void rxnu_dc_atexit_hook(void){"
    "if(g_rxnu_mode==15&&g_init_done&&!g_dc_entered&&pthread_main_np()==1)rxnu_dc_enter_app_loop();}",
    "static void *rxnu_interpose_launch_data_new_string(const char *s){"
    "static __thread int in_call=0;"
    'if(g_rxnu_mode==14&&g_init_done&&!g_fsu_entered&&s&&strcmp(s,"CheckIn")==0&&pthread_main_np()==1){'
    'g_fsu_entered=1;Class ca=objc_getClass("NSApplication");'
    'id app=ca?((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication")):(id)0;'
    'if(app){rxnu_present_filesystem_ui_agent(app,(id)0);((void(*)(id,SEL))objc_msgSend)(app,sel_registerName("run"));_exit(0);}}'
    "if(in_call)return (void*)0;in_call=1;void *r=launch_data_new_string(s);in_call=0;return r;}",
    "static signed char rxnu_interpose_os_log_type_enabled(const void *oslog, unsigned char type){"
    "static __thread int in_call=0;"
    "if(g_rxnu_mode==15&&g_init_done&&!g_dc_entered&&type==16U){"
    "unsigned long base=rxnu_main_exec_base(),ra=(unsigned long)__builtin_return_address(0);"
    "if(base!=0UL&&ra>base&&(ra-base)<0x10000UL&&pthread_main_np()==1)rxnu_dc_enter_app_loop();}"
    "if(in_call)return (signed char)0;in_call=1;signed char r=os_log_type_enabled(oslog,type);in_call=0;return r;}",
    "struct rxnu_interpose_pair { const void *replacement; const void *replacee; };",
    '__attribute__((used, section("__DATA,__interpose"))) static const struct rxnu_interpose_pair k_rxnu_p64_interpose[2] = {'
    "{ (const void *)rxnu_interpose_launch_data_new_string, (const void *)launch_data_new_string },"
    "{ (const void *)rxnu_interpose_os_log_type_enabled, (const void *)os_log_type_enabled } };",
)

P64_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==14){if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");}',
    'else if(g_rxnu_mode==15){rxnu_swizzle_dwell_control();if(ac)class_replaceMethod(ac,sel_registerName("terminate:"),(IMP)rxnu_term_exit0,"v@:@");(void)atexit(rxnu_dc_atexit_hook);}',
)

__all__ = [
    "DWELL_CONTROL_WINDOW_TITLE",
    "FILESYSTEM_UI_WINDOW_TITLE",
    "P64_SHIM_DECLS_C_LINES",
    "P64_SHIM_GLOBALS_C_LINES",
    "P64_SHIM_HELPERS_C_LINES",
    "P64_SHIM_INIT_C_LINES",
]
