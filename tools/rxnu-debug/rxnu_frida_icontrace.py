#!/usr/bin/env python3
"""rxnu-frida-icontrace: trace how iconservicesagent resolves an icon for a path.

Attaches to the running gui/501 iconservicesagent, hooks KextManagerCreateURLForBundleIdentifier
(args + returned URL), DADisk* lookups and open()/openat() paths, then triggers
`rxnu-icon-probe <path>` as uid 501 and prints everything observed.

usage: rxnu-frida-icontrace <path> [wait_secs]
"""
import subprocess
import sys
import time

import frida

JS = r"""
function cfstr(p) {
  if (p.isNull()) return 'NULL';
  try { return new ObjC.Object(p).toString(); } catch (e) { return p.toString(); }
}
function hook(name, onEnter, onLeave) {
  const a = Module.findGlobalExportByName(name);
  if (a === null) { send('missing ' + name); return; }
  Interceptor.attach(a, { onEnter: onEnter, onLeave: onLeave });
}
hook('KextManagerCreateURLForBundleIdentifier',
  function (args) { this.id = cfstr(args[1]); },
  function (ret) { send('KextManagerCreateURLForBundleIdentifier(' + this.id + ') -> ' + cfstr(ret)); });
hook('DADiskCreateFromVolumePath', null,
  function (ret) { send('DADiskCreateFromVolumePath -> ' + ret); });
hook('DADiskCopyDescription',
  function (args) { this.d = args[0]; },
  function (ret) {
    let s = cfstr(ret);
    send('DADiskCopyDescription -> ' + s.replace(/\s+/g, ' ').slice(0, 900));
  });
['open', 'openat'].forEach(function (n) {
  hook(n, function (args) {
    const p = (n === 'open') ? args[0] : args[1];
    try { this.path = p.readUtf8String(); } catch (e) { this.path = '?'; }
  }, function (ret) {
    if (this.path && !this.path.startsWith('/dev/')) send(n + '(' + this.path + ') = ' + ret.toInt32());
  });
});
"""


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else "/"
    wait = float(sys.argv[2]) if len(sys.argv) > 2 else 3.0
    pid = int(subprocess.check_output(["pgrep", "-x", "iconservicesagent"], text=True).split()[0])
    sess = frida.attach(pid)
    script = sess.create_script(JS)
    script.on("message", lambda m, d: print("  " + (m.get("payload") if m["type"] == "send" else str(m)), flush=True))
    script.load()
    print(f"[attached iconservicesagent pid={pid}] probing {target}", flush=True)
    out = subprocess.run(["launchctl", "asuser", "501", "/usr/local/bin/rxnu-icon-probe", target,
                          "/tmp/rxnu-icontrace.png", "64"], capture_output=True, text=True).stdout
    print("probe:", out.strip().splitlines()[-1] if out.strip() else "no output", flush=True)
    time.sleep(wait)
    script.unload()
    sess.detach()
    return 0


if __name__ == "__main__":
    sys.exit(main())
