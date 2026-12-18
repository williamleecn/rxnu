#!/usr/bin/env python3
"""Phase LXI (`v60.0.0` GA / `M303`) ObjC Shim Extensions (`g_rxnu_mode` `8..9`) for Stages 28..29.

Provides freestanding C/ObjC lines spliced into `CDIS20_23_SHIM_C_LINES` (`libcdis20_23_shim.dylib`):
  - `g_rxnu_mode = 8`: `DiskImageMounter.app` (`com.apple.DiskImageMounter`, Stage 28) — swizzles
    `DiskImageMounterDelegate` `applicationShouldTerminate:` -> `NSTerminateNow (1)`, inspects delegate
    `window`, and centers/activates a `540x320` titled Aqua `DiskImageMounter — macOS Tahoe 26.7.3` window.
  - `g_rxnu_mode = 9`: `TextInputSwitcher.app` (`com.apple.TextInputSwitcher`, `IMSwitcherApplication`,
    Stage 29) — swizzles `IMSwitcherApplicationDelegate` & `HUDWindowController` `touchHideTimer:` /
    `hideHUDPanel:` -> no-op and `applicationShouldTerminate:` -> `NSTerminateNow (1)`, invokes
    `showHUDPanelNow`, and centers/activates a `540x300` titled Aqua Input Source Switcher HUD window.
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

DISKIMAGE_MOUNTER_WINDOW_TITLE = "DiskImageMounter — macOS Tahoe 26.7.3"
TEXT_INPUT_SWITCHER_WINDOW_TITLE = "Text Input Switcher — macOS Tahoe 26.7.3"

P61_SHIM_GLOBALS_C_LINES: tuple[str, ...] = (
    "static IMP g_orig_dim_did_finish = (IMP)0, g_orig_tis_did_finish = (IMP)0;",
    "static volatile int g_tis_swizzled = 0, g_tis_hud_called = 0;",
    "static id g_dim_win = (id)0, g_tis_win = (id)0;",
)

P61_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    "static void rxnu_set_arrow_cursor(void){Class cc=objc_getClass(\"NSCursor\");if(!cc)return;"
    'id ac=((id(*)(id,SEL))objc_msgSend)((id)cc,sel_registerName("arrowCursor"));'
    'if(ac)((void(*)(id,SEL))objc_msgSend)(ac,sel_registerName("set"));}',
    "static void rxnu_present_diskimage_mounter(id app, id del){if(!app)return;rxnu_activate_app(app);"
    'SEL s_del=sel_registerName("delegate"),s_win=sel_registerName("window");'
    "if(!del&&class_respondsToSelector(object_getClass(app),s_del))del=((id(*)(id,SEL))objc_msgSend)(app,s_del);"
    'id ttl=rxnu_nsstr("DiskImageMounter — macOS Tahoe 26.7.3");'
    "if(del&&class_respondsToSelector(object_getClass(del),s_win)){"
    'id dw=((id(*)(id,SEL))objc_msgSend)(del,s_win);if(dw&&dw!=g_dim_win)((void(*)(id,SEL,id))objc_msgSend)(dw,sel_registerName("orderOut:"),(id)0);}'
    "if(!g_dim_win){id w=rxnu_make_aqua_win(370.0,240.0,540.0,320.0);if(w){g_dim_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,270.0,492.0,26.0,"macOS Tahoe 26.7.3 DiskImageMounter (com.apple.DiskImageMounter)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,230.0,136.0,24.0,"Image Controller:",(signed char)0);'
    '(void)rxnu_add_tf(cv,166.0,228.0,348.0,26.0,"IOHDIXController — Apple_APFS + RXNUOVL1",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,190.0,136.0,24.0,"Mounted Volume:",(signed char)0);'
    '(void)rxnu_add_tf(cv,166.0,188.0,348.0,26.0,"/dev/disk4s1 -> / (macOS Base System 25G342)",(signed char)1);'
    '(void)rxnu_add_tf(cv,24.0,148.0,136.0,24.0,"Attach Policy:",(signed char)0);'
    '(void)rxnu_add_popup(cv,166.0,146.0,348.0,26.0,"Verify CRC-32 & SHA-256 Checksums","Read-Only Shadow Attach");'
    '(void)rxnu_add_btn(cv,166.0,108.0,330.0,24.0,"Verify disk image checksums before mounting",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,166.0,80.0,330.0,24.0,"Reveal mounted APFS volume in Recovery Aqua",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,192.0,18.0,98.0,30.0,"Eject",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,302.0,18.0,98.0,30.0,"Cancel",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,412.0,18.0,102.0,30.0,"Mount",0UL,(signed char)1);}}'
    "if(g_dim_win)rxnu_show_win(g_dim_win,app,ttl);rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_dim_did_finish(id self, SEL _cmd, id note){"
    "if(g_orig_dim_did_finish)((void(*)(id,SEL,id))g_orig_dim_did_finish)(self,_cmd,note);"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));'
    "rxnu_present_diskimage_mounter(app,self);}",
    "static void rxnu_swizzle_nohide_cls(const char *cn){Class c=objc_getClass(cn);if(!c)return;"
    'class_replaceMethod(c,sel_registerName("touchHideTimer:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(c,sel_registerName("touchHideTimer"),(IMP)rxnu_noop0,"v@:");'
    'class_replaceMethod(c,sel_registerName("hideHUDPanel:"),(IMP)rxnu_noop1,"v@:@");'
    'class_replaceMethod(c,sel_registerName("hideHUDPanel"),(IMP)rxnu_noop0,"v@:");}',
    "static void rxnu_present_text_input_switcher(id app, id del){if(!app)return;"
    "if(!g_tis_swizzled){rxnu_swizzle_nohide_cls(\"IMSwitcherApplicationDelegate\");"
    "rxnu_swizzle_nohide_cls(\"HUDWindowController\");rxnu_swizzle_nohide_cls(\"SourceIndicatorWindowController\");"
    'if(objc_getClass("HUDWindowController"))g_tis_swizzled=1;}'
    'rxnu_activate_app(app);SEL s_del=sel_registerName("delegate");'
    "if(!del&&class_respondsToSelector(object_getClass(app),s_del))del=((id(*)(id,SEL))objc_msgSend)(app,s_del);"
    'if(del&&!g_tis_hud_called){SEL sh=sel_registerName("showHUDPanelNow");'
    "if(class_respondsToSelector(object_getClass(del),sh)){g_tis_hud_called=1;((void(*)(id,SEL))objc_msgSend)(del,sh);}}"
    'if(!g_tis_win||rxnu_vis_titled_area(app)<120000.0){id ttl=rxnu_nsstr("Text Input Switcher — macOS Tahoe 26.7.3");'
    "if(!g_tis_win){id w=rxnu_make_aqua_win(370.0,250.0,540.0,300.0);if(w){g_tis_win=w;"
    'id cv=((id(*)(id,SEL))objc_msgSend)(w,sel_registerName("contentView"));'
    '(void)rxnu_add_tf(cv,24.0,256.0,492.0,26.0,"macOS Tahoe 26.7.3 Input Source Switcher (com.apple.TextInputSwitcher)",(signed char)0);'
    '(void)rxnu_add_tf(cv,24.0,218.0,136.0,24.0,"Active Source:",(signed char)0);'
    'id pb=rxnu_add_popup(cv,166.0,216.0,348.0,26.0,"U.S.","Unicode Hex Input");'
    'if(pb){((void(*)(id,SEL,id))objc_msgSend)(pb,sel_registerName("addItemWithTitle:"),rxnu_nsstr("Japanese - Romaji"));'
    '((void(*)(id,SEL,id))objc_msgSend)(pb,sel_registerName("addItemWithTitle:"),rxnu_nsstr("Simplified Chinese - Pinyin"));}'
    '(void)rxnu_add_btn(cv,36.0,178.0,476.0,22.0,"U.S. — Standard QWERTY Keyboard Layout [Selected]",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,36.0,150.0,476.0,22.0,"Unicode Hex Input — Option + UTF-16 Code Point",3UL,(signed char)1);'
    '(void)rxnu_add_btn(cv,36.0,122.0,476.0,22.0,"Japanese - Romaji — Kana / Kanji Input Method",3UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,36.0,94.0,476.0,22.0,"Simplified Chinese - Pinyin — SCIM / ITABC",3UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,158.0,18.0,144.0,30.0,"Keyboard Settings...",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,312.0,18.0,94.0,30.0,"Cancel",0UL,(signed char)0);'
    '(void)rxnu_add_btn(cv,416.0,18.0,98.0,30.0,"Select",0UL,(signed char)1);}}'
    "if(g_tis_win)rxnu_show_win(g_tis_win,app,ttl);}rxnu_set_arrow_cursor();rxnu_activate_app(app);}",
    "static void rxnu_tis_did_finish(id self, SEL _cmd, id note){"
    "if(g_orig_tis_did_finish)((void(*)(id,SEL,id))g_orig_tis_did_finish)(self,_cmd,note);"
    'Class ca=objc_getClass("NSApplication");if(!ca)return;'
    'id app=((id(*)(id,SEL))objc_msgSend)((id)ca,sel_registerName("sharedApplication"));'
    "rxnu_present_text_input_switcher(app,self);}",
)

P61_SHIM_INIT_C_LINES: tuple[str, ...] = (
    'else if(g_rxnu_mode==8){Class dd=objc_getClass("DiskImageMounterDelegate");if(!dd)dd=objc_getClass("AppDelegate");'
    "if(dd){Method md=class_getInstanceMethod(dd,sel_registerName(\"applicationDidFinishLaunching:\"));"
    "if(md)g_orig_dim_did_finish=method_setImplementation(md,(IMP)rxnu_dim_did_finish);"
    'else class_replaceMethod(dd,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_dim_did_finish,"v@:@");'
    'class_replaceMethod(dd,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");}}'
    "else if(g_rxnu_mode==9){rxnu_swizzle_nohide_cls(\"IMSwitcherApplicationDelegate\");"
    "rxnu_swizzle_nohide_cls(\"HUDWindowController\");rxnu_swizzle_nohide_cls(\"SourceIndicatorWindowController\");"
    'Class td=objc_getClass("IMSwitcherApplicationDelegate");if(!td)td=objc_getClass("AppDelegate");'
    "if(td){Method mt=class_getInstanceMethod(td,sel_registerName(\"applicationDidFinishLaunching:\"));"
    "if(mt)g_orig_tis_did_finish=method_setImplementation(mt,(IMP)rxnu_tis_did_finish);"
    'else class_replaceMethod(td,sel_registerName("applicationDidFinishLaunching:"),(IMP)rxnu_tis_did_finish,"v@:@");'
    'class_replaceMethod(td,sel_registerName("applicationShouldTerminate:"),(IMP)rxnu_should_term,"Q@:@");}}',
)

__all__ = [
    "DISKIMAGE_MOUNTER_WINDOW_TITLE",
    "P61_SHIM_GLOBALS_C_LINES",
    "P61_SHIM_HELPERS_C_LINES",
    "P61_SHIM_INIT_C_LINES",
    "TEXT_INPUT_SWITCHER_WINDOW_TITLE",
]
