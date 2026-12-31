#!/usr/bin/env python3
"""rxnu-frida-objc-bt: print a symbolicated backtrace whenever an ObjC method (or C symbol) is hit.

Frida 17's default runtime has no ObjC bridge, so this resolves method IMPs through the ObjC runtime C
API (objc_getClass / sel_registerName / class_getMethodImplementation) and hooks them with Interceptor.
Optional argument filter: --arg N=VALUE only reports calls whose Nth argument (0 = self, 1 = _cmd,
2.. = method args) equals VALUE (integer).

usage:
  rxnu-frida-objc-bt <pid|name> "-[NSError initWithDomain:code:userInfo:]" [--arg 3=513] [--secs 20]
  rxnu-frida-objc-bt <pid|name> "+[NSError errorWithDomain:code:userInfo:]" --arg 3=513
  rxnu-frida-objc-bt <pid|name> "open" --secs 5             # plain C symbol
  rxnu-frida-objc-bt <pid|name> ... --gate /tmp/x           # touch a gate file after hooks are live
"""
import argparse
import re
import subprocess
import time

import frida

JS = r"""
const spec = %SPEC%;
const argIdx = %ARGIDX%;
const argVal = %ARGVAL%;
function fn(name, ret, args) {
  return new NativeFunction(Module.findGlobalExportByName(name), ret, args);
}
let target = null;
const m = spec.match(/^([+-])\[(\S+) (.+)\]$/);
if (m) {
  const getClass = fn('objc_getClass', 'pointer', ['pointer']);
  const getMeta = fn('object_getClass', 'pointer', ['pointer']);
  const selReg = fn('sel_registerName', 'pointer', ['pointer']);
  const getImp = fn('class_getMethodImplementation', 'pointer', ['pointer', 'pointer']);
  let cls = getClass(Memory.allocUtf8String(m[2]));
  if (cls.isNull()) throw new Error('class not found: ' + m[2]);
  if (m[1] === '+') cls = getMeta(cls);
  target = getImp(cls, selReg(Memory.allocUtf8String(m[3])));
} else {
  target = Module.findGlobalExportByName(spec);
}
if (target === null || target.isNull()) throw new Error('target not found: ' + spec);
send('hooked ' + spec + ' @ ' + target);
Interceptor.attach(target, {
  onEnter(args) {
    if (argIdx >= 0 && args[argIdx].toInt32() !== argVal) return;
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE).map(a => {
      const s = DebugSymbol.fromAddress(a);
      return '    ' + a + ' ' + (s.moduleName || '?') + '`' + (s.name || '?');
    }).join('\n');
    send('HIT ' + spec + ' tid=' + Process.getCurrentThreadId() +
         (argIdx >= 0 ? (' arg' + argIdx + '=' + argVal) : '') + '\n' + bt);
  }
});
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="pid or process name")
    ap.add_argument("spec", help='"-[Class sel:]", "+[Class sel:]" or a C symbol name')
    ap.add_argument("--arg", default=None, help="N=VALUE argument filter")
    ap.add_argument("--secs", type=float, default=15.0)
    ap.add_argument("--gate", default=None, help="file to create once hooks are installed")
    a = ap.parse_args()
    pid = int(a.target) if a.target.isdigit() else int(
        subprocess.check_output(["pgrep", "-x", a.target], text=True).split()[0])
    idx, val = -1, 0
    if a.arg:
        k, v = a.arg.split("=", 1)
        idx, val = int(k), int(v, 0)
    js = JS.replace("%SPEC%", repr(a.spec)).replace("%ARGIDX%", str(idx)).replace("%ARGVAL%", str(val))
    sess = frida.attach(pid)
    sc = sess.create_script(js)
    sc.on("message", lambda m, d: print(m.get("payload") if m["type"] == "send" else m.get("description", m),
                                        flush=True))
    sc.load()
    if a.gate:
        open(a.gate, "w").close()
    t_end = time.time() + a.secs
    try:
        while time.time() < t_end:
            time.sleep(0.2)
    except (KeyboardInterrupt, frida.InvalidOperationError):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
