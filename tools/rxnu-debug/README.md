# `tools/rxnu-debug` — RXNU 客户机常驻调试工具源码

本目录存放运行在 RXNU macOS 26.7.3 客户机 `/usr/local/{bin,lib}` 下的轻量级调试工具源码：

- `rxnu_bt.c` → `/usr/local/bin/rxnu-bt`：基于 `task_for_pid` + `task_threads` + `thread_get_state` + `mach_vm_read_overwrite` + `dladdr` 的 0.1 秒全线程带符号调用栈与寄存器抓栈工具。
- `rxnu_gui_probe.m` → `/usr/local/bin/rxnu-gui-probe`：基于 CoreGraphics / LaunchServices 的桌面窗口与 `CGSEventIsAppUnresponsive` 响应性探针。
- `rxnu_diag.py` → `/usr/local/bin/rxnu-diag`：整合系统信息、`rxnu-gui-probe`、`kern.rxnu_sched_dump`、`kern.rxnu_sched_exit_summary` 与错误日志的一键体检脚本。
- `rxnu_truss.py` → `/usr/local/bin/rxnu-truss`：封装内核 `kern.rxnu_trace_pid` / `kern.rxnu_trace_dump` 的零常态开销系统调用追踪 CLI。
- `rxnu_exc_hook.m` → `/usr/local/lib/rxnu-exc-hook.dylib`：`DYLD_INSERT_LIBRARIES` 按需注入的 ObjC `NSException` / `_crashOnException:` 与菜单项上下文记录动态库。
- `rxnu_icon_probe.m` → `/usr/local/bin/rxnu-icon-probe`：用 `NSWorkspace iconForFile:` 解析任意路径图标，打印表示层、卷属性与不透明像素占比并导出 PNG（定位空白/消失的图标）。
- `rxnu_frida_icontrace.py` → `/usr/local/bin/rxnu-frida-icontrace`：Frida 挂接 `iconservicesagent`，跟踪 `KextManagerCreateURLForBundleIdentifier`、`DADisk*` 与 `open()`，还原图标解析链路。
- `rxnu_frida_svctrace.py` → `/usr/local/bin/rxnu-frida-svctrace`：启动或等待目标 App 后尽早 attach，记录 Mach/XPC 服务查找及结果（`1102` = 服务不存在）。

完整使用指南、宿主机 `scripts/desktop_dev.py` 命令说明、Frida 17.31.1 内核支撑清单与编译安装步骤，请参阅 [docs/RXNU_DEBUG_AND_FRIDA_TOOLS.md](../../docs/RXNU_DEBUG_AND_FRIDA_TOOLS.md)。
