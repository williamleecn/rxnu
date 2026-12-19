#!/usr/bin/env python3
"""Phases LIX-LX (`g_rxnu_mode` `5..7`) ObjC Shim Presentation Helpers for Stages 25..27.

Extracted from `macos26_gui_cdis_shim_src.py` for Phase LXIV `< 450`-line universal Python modularity:
  - `g_rxnu_mode = 5`: `DiskImages UI Agent.app` (`SLAController` / `SLAPane.nib`, Stage 25)
  - `g_rxnu_mode = 6`: `WiFiAgent.app` (`-BaseSystem`, `CWManualJoinDialog_SL` + `540x320` Aqua dialog, Stage 26)
  - `g_rxnu_mode = 7`: `AccessibilityVisualsAgent.app` (`AXVisualsAgent` Speech/Braille + `560x300` Aqua HUD, Stage 27)
"""

from __future__ import annotations
import sys

sys.dont_write_bytecode = True

P59_P60_SHIM_HELPERS_C_LINES: tuple[str, ...] = (
    'static const char *k_rxnu_sla_utf8 = "APPLE INC. SOFTWARE LICENSE AGREEMENT FOR macOS TAHOE 26.7.3 (25G342)\\n"'
    '"Darwin Kernel Version 25.6.0 - RXNU DiskImages UI Agent Verification\\n\\n"'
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
    'id va=g_ax_agent;if(!va&&del){SEL sva=sel_registerName("visualsAgent");'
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
)

__all__ = ["P59_P60_SHIM_HELPERS_C_LINES"]
