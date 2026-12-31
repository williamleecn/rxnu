// rxnu-exc-hook.dylib: Optional DYLD_INSERT_LIBRARIES ObjC exception & menu-item tracer.
// Logs uncaught NSExceptions + NSContextMenuItemView keyEquivalent details to /tmp/rxnu_exc.log.

#import <Cocoa/Cocoa.h>
#import <objc/runtime.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

static void log_line(NSString *msg) {
    int fd = open("/tmp/rxnu_exc.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd >= 0) {
        NSString *line = [NSString stringWithFormat:@"[pid=%d proc=%s] %@\n",
                          getpid(), getprogname() ?: "?", msg];
        NSData *d = [line dataUsingEncoding:NSUTF8StringEncoding];
        if (d) (void)write(fd, d.bytes, d.length);
        close(fd);
    }
    fprintf(stderr, "[rxnu-exc-hook pid=%d] %s\n", getpid(), [msg UTF8String]);
}

static IMP g_orig_crashOnException = NULL;
static void hook_crashOnException(id self, SEL _cmd, NSException *exc) {
    log_line([NSString stringWithFormat:@"_crashOnException: name=%@ reason=%@\n  userInfo=%@\n  stack=%@",
              exc.name, exc.reason, exc.userInfo, exc.callStackSymbols]);
    if (g_orig_crashOnException) {
        ((void (*)(id, SEL, id))g_orig_crashOnException)(self, _cmd, exc);
    }
}

static IMP g_orig_excRaise = NULL;
static void hook_excRaise(id self, SEL _cmd) {
    NSException *exc = (NSException *)self;
    log_line([NSString stringWithFormat:@"NSException.raise: name=%@ reason=%@", exc.name, exc.reason]);
    if (g_orig_excRaise) {
        ((void (*)(id, SEL))g_orig_excRaise)(self, _cmd);
    }
}

static IMP g_orig_updateKE = NULL;
static void hook_updateKE(id self, SEL _cmd, BOOL incApp) {
    NSMenuItem *item = nil;
    if ([self respondsToSelector:@selector(menuItem)]) {
        item = [self performSelector:@selector(menuItem)];
    }
    if (item) {
        NSString *ke = item.keyEquivalent ?: @"";
        NSMutableString *hex = [NSMutableString string];
        for (NSUInteger i = 0; i < ke.length; i++) {
            [hex appendFormat:@"%04X ", [ke characterAtIndex:i]];
        }
        NSString *mtitle = item.menu.title ?: @"?";
        log_line([NSString stringWithFormat:@"updateKE menu='%@' title='%@' ke='%@' [%@] mods=0x%lx",
                  mtitle, item.title ?: @"", ke, hex, (unsigned long)item.keyEquivalentModifierMask]);
    }
    if (g_orig_updateKE) {
        ((void (*)(id, SEL, BOOL))g_orig_updateKE)(self, _cmd, incApp);
    }
}

__attribute__((constructor))
static void rxnu_exc_hook_init(void) {
    log_line(@"loaded rxnu-exc-hook.dylib");

    Class nsapp = objc_getClass("NSApplication");
    if (nsapp) {
        Method m = class_getClassMethod(nsapp, sel_registerName("_crashOnException:"));
        if (m) g_orig_crashOnException = method_setImplementation(m, (IMP)hook_crashOnException);
    }

    Class nsexc = objc_getClass("NSException");
    if (nsexc) {
        Method m = class_getInstanceMethod(nsexc, @selector(raise));
        if (m) g_orig_excRaise = method_setImplementation(m, (IMP)hook_excRaise);
    }

    Class cmiv = objc_getClass("NSContextMenuItemView");
    if (cmiv) {
        Method m = class_getInstanceMethod(cmiv, sel_registerName("_updateKeyEquivalentIncludingAppearance:"));
        if (m) g_orig_updateKE = method_setImplementation(m, (IMP)hook_updateKE);
    }
}
