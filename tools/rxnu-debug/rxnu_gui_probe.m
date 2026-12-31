// rxnu-gui-probe: Fast CoreGraphics / LaunchServices GUI health probe for rxnu-diag.
// Prints front app, per-app CGSEventIsAppUnresponsive state, and onscreen/offscreen windows.

#import <Cocoa/Cocoa.h>
#import <CoreGraphics/CoreGraphics.h>
#include <dlfcn.h>
#include <stdio.h>

typedef int CGSConnectionID;
typedef CGSConnectionID (*CGSDefaultConnFn)(void);
typedef Boolean (*CGSIsUnresponsiveFn)(CGSConnectionID cid, const ProcessSerialNumber *psn);
typedef OSStatus (*GetPSNForPIDFn)(pid_t pid, ProcessSerialNumber *psn);

int main(int argc, char **argv) {
    @autoreleasepool {
        int show_all = (argc > 1 && strcmp(argv[1], "--all-windows") == 0);
        void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY);
        void *as = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY);
        CGSDefaultConnFn get_cid = cg ? (CGSDefaultConnFn)dlsym(cg, "_CGSDefaultConnection") : NULL;
        CGSIsUnresponsiveFn is_unr = cg ? (CGSIsUnresponsiveFn)dlsym(cg, "CGSEventIsAppUnresponsive") : NULL;
        GetPSNForPIDFn pid_to_psn = as ? (GetPSNForPIDFn)dlsym(as, "GetProcessForPID") : NULL;
        CGSConnectionID cid = get_cid ? get_cid() : 0;

        printf("=== GUI Windows ===\n");
        CGWindowListOption opts = show_all ? kCGWindowListOptionAll : kCGWindowListOptionOnScreenOnly;
        CFArrayRef wins = CGWindowListCopyWindowInfo(opts, kCGNullWindowID);
        int onscreen_cnt = 0;
        if (wins) {
            CFIndex n = CFArrayGetCount(wins);
            for (CFIndex i = 0; i < n; i++) {
                NSDictionary *w = (__bridge NSDictionary *)CFArrayGetValueAtIndex(wins, i);
                int wid = [w[(__bridge NSString *)kCGWindowNumber] intValue];
                int pid = [w[(__bridge NSString *)kCGWindowOwnerPID] intValue];
                int layer = [w[(__bridge NSString *)kCGWindowLayer] intValue];
                int onscr = [w[(__bridge NSString *)kCGWindowIsOnscreen] intValue];
                NSString *owner = w[(__bridge NSString *)kCGWindowOwnerName] ?: @"?";
                NSString *name = w[(__bridge NSString *)kCGWindowName] ?: @"";
                NSDictionary *b = w[(__bridge NSString *)kCGWindowBounds];
                int x = [b[@"X"] intValue], y = [b[@"Y"] intValue];
                int bw = [b[@"Width"] intValue], bh = [b[@"Height"] intValue];
                if (onscr) onscreen_cnt++;
                printf("  wid=%-4d pid=%-4d layer=%-5d on=%d %dx%d@(%d,%d) owner='%s' title='%s'\n",
                       wid, pid, layer, onscr, bw, bh, x, y,
                       [owner UTF8String], [name UTF8String]);
            }
            CFRelease(wins);
        }
        printf("  (total onscreen=%d, cid=%d)\n", onscreen_cnt, cid);

        if (cid && is_unr && pid_to_psn) {
            printf("\n=== GUI App Responsiveness ===\n");
            NSArray<NSRunningApplication *> *apps = [[NSWorkspace sharedWorkspace] runningApplications];
            for (NSRunningApplication *app in apps) {
                if (app.activationPolicy == NSApplicationActivationPolicyProhibited) continue;
                pid_t pid = app.processIdentifier;
                ProcessSerialNumber psn = {0, 0};
                Boolean unr = false;
                if (pid_to_psn(pid, &psn) == noErr) {
                    unr = is_unr(cid, &psn);
                }
                printf("  pid=%-4d active=%d policy=%ld unr=%s name='%s' bid='%s'\n",
                       pid, app.active ? 1 : 0, (long)app.activationPolicy,
                       unr ? "YES(HANG!)" : "no",
                       [(app.localizedName ?: @"?") UTF8String],
                       [(app.bundleIdentifier ?: @"?") UTF8String]);
            }
        }
    }
    return 0;
}
