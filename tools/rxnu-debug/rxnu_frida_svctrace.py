#!/usr/bin/env python3
"""rxnu-frida-svctrace: log Mach/XPC service lookups made by an app right after launch.

Launches (or waits for) the target process, attaches with Frida as early as possible and logs
bootstrap_look_up*/xpc_connection_create*/NSXPCConnection service names, plus lookup results
(1102 = BOOTSTRAP_UNKNOWN_SERVICE). Useful when an app silently hangs waiting for a daemon.

usage: rxnu-frida-svctrace <process-name> [secs] [--open "<App Name>"]
"""
import subprocess
import sys
import time

import frida

JS = r"""
function h(n, cb) { var a = Module.findGlobalExportByName(n); if (a) Interceptor.attach(a, cb); }
['bootstrap_look_up', 'bootstrap_look_up2', 'bootstrap_look_up3'].forEach(function (n) {
  h(n, { onEnter: function (a) { try { this.s = a[1].readUtf8String(); } catch (e) { this.s = '?'; } },
         onLeave: function (r) { send(n + '(' + this.s + ') = ' + r.toInt32()); } });
});
h('xpc_connection_create_mach_service', { onEnter: function (a) { send('xpc_mach(' + a[0].readUtf8String() + ')'); } });
h('xpc_connection_create', { onEnter: function (a) { if (!a[0].isNull()) send('xpc_service(' + a[0].readUtf8String() + ')'); } });
if (ObjC.available) {
  var c = ObjC.classes.NSXPCConnection;
  ['- initWithMachServiceName:options:', '- initWithServiceName:'].forEach(function (m) {
    if (c[m]) Interceptor.attach(c[m].implementation, { onEnter: function (a) { send('NSXPC ' + m + ' ' + new ObjC.Object(a[2]).toString()); } });
  });
}
"""


def main() -> int:
    name = sys.argv[1]
    secs = float(sys.argv[2]) if len(sys.argv) > 2 and not sys.argv[2].startswith("--") else 15.0
    if "--open" in sys.argv:
        app = sys.argv[sys.argv.index("--open") + 1]
        subprocess.Popen(["launchctl", "asuser", "501", "/usr/bin/open", "-a", app])
    pid = None
    t0 = time.time()
    while pid is None and time.time() - t0 < 20:
        r = subprocess.run(["pgrep", "-x", name], capture_output=True, text=True)
        if r.stdout.strip():
            pid = int(r.stdout.split()[0])
        else:
            time.sleep(0.05)
    if pid is None:
        print("process not found")
        return 1
    sess = frida.attach(pid)
    seen = set()

    def on_msg(m, _d):
        p = m.get("payload", str(m))
        if p not in seen:
            seen.add(p)
            print(f"[{time.time() - t0:6.2f}s] {p}", flush=True)

    sc = sess.create_script(JS)
    sc.on("message", on_msg)
    sc.load()
    print(f"[{time.time() - t0:6.2f}s] attached pid={pid}", flush=True)
    time.sleep(secs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
