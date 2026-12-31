# RXNU macOS 26.7.3 调试、追踪与 Frida 动态插桩工具链文档

本文档介绍 RXNU 在 **内核态、客户机态、宿主机态** 三层配套构建的完整调试、系统调用追踪、崩溃诊断、桌面自动化回归及 **Frida 17.31.1** 动态插桩工具链。

---

## 1. 工具链总览

| 层级 | 工具 / 接口 | 路径 | 用途 |
| :--- | :--- | :--- | :--- |
| **宿主机 CLI** | `desktop_dev.py` | [scripts/desktop_dev.py](../scripts/desktop_dev.py) | 一键启停 6 GiB 桌面 VM、SSH、诊断、抓栈、系统调用追踪、崩溃汇总、截图、HID 点击/按键、自动化冒烟回归 |
| **客户机工具** | `rxnu-bt` | `/usr/local/bin/rxnu-bt`（源码 [rxnu_bt.c](../tools/rxnu-debug/rxnu_bt.c)） | 0.1 秒内抓取目标进程 **全部活体线程** 符号化调用栈及 16-GPR 寄存器 |
| **客户机工具** | `rxnu-diag` + `rxnu-gui-probe` | `/usr/local/bin/rxnu-diag`（源码 [rxnu_diag.py](../tools/rxnu-debug/rxnu_diag.py)、[rxnu_gui_probe.m](../tools/rxnu-debug/rxnu_gui_probe.m)） | 一键输出系统内存/任务数、前台应用、所有窗口几何与层级、各 App 无响应状态（`CGSEventIsAppUnresponsive`）、调度器状态与最近退出/错误日志 |
| **客户机工具** | `rxnu-truss` | `/usr/local/bin/rxnu-truss`（源码 [rxnu_truss.py](../tools/rxnu-debug/rxnu_truss.py)） | 零常态开销的按 PID 内核系统调用追踪 CLI（含 Darwin BSD / Mach Trap 名称解码与微秒时间戳） |
| **客户机工具** | `rxnu-exc-hook.dylib` | `/usr/local/lib/rxnu-exc-hook.dylib`（源码 [rxnu_exc_hook.m](../tools/rxnu-debug/rxnu_exc_hook.m)） | 通过 `DYLD_INSERT_LIBRARIES` 按需注入 Cocoa 应用，完整记录 `NSException`、`_crashOnException:` 与菜单快捷键上下文到 `/tmp/rxnu_exc.log` |
| **宿主机 CLI** | `desktop_bootprof.py` | [scripts/desktop_bootprof.py](../scripts/desktop_bootprof.py) | 冷启动（或 `--attach` 现有 VM）时间线：宿主 QEMU CPU% + 客户机各进程在 CPU 上的线程采样 + SSH/桌面就绪里程碑，自动判定 CPU 何时回落 |
| **宿主机 CLI** | `desktop_audit.py` | [scripts/desktop_audit.py](../scripts/desktop_audit.py) | 从 PID 1 启动开始记录全部执行程序、文件访问（区分卷来源与 `X/O/R/W/M/S/D/L` 标志）及 `dyld_shared_cache` 4 KiB 页级缺页位图，并与 `.map` 交叉映射分析每个内置 dylib 的真实使用率 |
| **宿主机 CLI** | `slim_desktop_image.py` | [scripts/slim_desktop_image.py](../scripts/slim_desktop_image.py) | 基于 `desktop_audit.py` 审计结果与安全闭包重建精简双卷 APFS 桌面镜像（支持原生 Type 4 分块 zlib 透明压缩及 `lossless`/`prune-unused-dylibs`/`prune-unfaulted-pages` 三种 DSC 处理模式） |
| **客户机工具** | `rxnu-icon-probe` | `/usr/local/bin/rxnu-icon-probe`（源码 [rxnu_icon_probe.m](../tools/rxnu-debug/rxnu_icon_probe.m)） | 以 `NSWorkspace iconForFile:` 解析任意路径的图标，输出表示层/卷属性/不透明像素占比并导出 PNG，定位“图标空白/消失” |
| **客户机工具** | `rxnu-frida-icontrace` | `/usr/local/bin/rxnu-frida-icontrace`（源码 [rxnu_frida_icontrace.py](../tools/rxnu-debug/rxnu_frida_icontrace.py)） | Frida 挂接 `iconservicesagent`，打印 `KextManagerCreateURLForBundleIdentifier` 参数/返回值、`DADisk*` 与 `open()` 路径，看清图标解析链路 |
| **客户机工具** | `rxnu-frida-svctrace` | `/usr/local/bin/rxnu-frida-svctrace`（源码 [rxnu_frida_svctrace.py](../tools/rxnu-debug/rxnu_frida_svctrace.py)） | 启动/等待目标 App 后尽早 attach，记录 `bootstrap_look_up*` / `xpc_connection_create*` 服务名与结果（`1102` = 服务不存在），定位“App 静默卡住等某个守护进程” |
| **动态插桩** | **Frida 17.31.1** + `frida-tools 14.13.2` | `/usr/local/bin/frida*`、`/usr/local/lib/python3.15/site-packages/frida` | 原生 x86_64 进程列举、活体 `attach`、JS/ObjC 运行时探针、`Interceptor.attach` inline hook 与返回值改写 |
| **内核原语** | `rxnu_trace`、`[RXNU-CRASH]`、Frida Mach/VM MIG | `kernel/rxnu-bsd/src/sched/{debug_hooks,rxnu_trace}.rs`、`kernel/rxnu-mig-iokit/src/thread_debug_hooks.rs` | 为上述全部调试器与 Frida 提供完整底层的线程/内存/追踪支撑 |

---

## 2. 宿主机一键调试与回归 CLI（`scripts/desktop_dev.py`）

无需手拼冗长的 QEMU 参数、QMP JSON 或 SSH 参数，所有日常开发操作均可直接通过 `scripts/desktop_dev.py` 完成。默认配置为 **6 GiB 内存**、4 vCPU（HVF）、overlay 放在 `/Volumes/RamDisk2/rxnu_run/`，并自动映射 **SSH `127.0.0.1:2222 -> 22`** 与 **Frida `127.0.0.1:27042 -> 27042`**。

### 常用子命令

```bash
# 1. 启动无头 6 GiB 桌面 VM 并自动等待 SSH + WindowServer/Finder/Dock 就绪（冷启动约 9~10 秒）
python3 scripts/desktop_dev.py boot --headless --mem 6144 --restart --wait-ready

# 2. 启动带 Cocoa 图形窗口的交互式桌面 VM（供手工操作测试）
python3 scripts/desktop_dev.py boot --gui --mem 6144 --restart --wait-ready

# 3. 复用已有 qcow2 overlay 快速重启（保留上次会话中 Frida 解压的缓存等）
python3 scripts/desktop_dev.py boot --headless --keep-overlay --restart --wait-ready

# 4. 优雅关闭正在运行的 QEMU
python3 scripts/desktop_dev.py stop

# 5. 一键桌面与内核健康诊断（--all-windows 查看含离屏窗口，--sched 查看详细线程状态）
python3 scripts/desktop_dev.py diag
python3 scripts/desktop_dev.py diag --all-windows --sched

# 6. 秒级抓取任意进程的全线程符号化调用栈（支持 PID 或进程名，--regs 打印全部 16 GPR）
python3 scripts/desktop_dev.py bt Finder
python3 scripts/desktop_dev.py bt WindowServer --regs

# 7. 抓取指定进程的系统调用（默认 1.0 秒，结束后自动关闭追踪恢复零开销）
python3 scripts/desktop_dev.py truss Finder 0.5

# 8. 一键汇总串口日志中的全部 [RXNU-CRASH] / 异常 / abort_with_payload 记录
python3 scripts/desktop_dev.py crashes
python3 scripts/desktop_dev.py crashes --tail 20

# 9. 截屏（通过 QMP screendump + macOS sips 转 PNG，不依赖第三方 Python 库）
python3 scripts/desktop_dev.py shot /Volumes/RamDisk2/rxnu_run/screen.png

# 10. 模拟绝对坐标点击/移动（1280x800 逻辑坐标）与快捷键发送
python3 scripts/desktop_dev.py click 168 12            # 点击顶部菜单栏 Edit
python3 scripts/desktop_dev.py click 900 300           # 点击桌面切回 Finder
python3 scripts/desktop_dev.py key q --mods meta_l     # 发送 Cmd+Q

# 11. 直接执行客户机命令
python3 scripts/desktop_dev.py ssh "ps -ax | head -n 20"

# 12. 自动化桌面与 Frida 冒烟回归（覆盖健康检查、rxnu-bt、rxnu-truss、Frida、Terminal、桌面切焦点、Finder File/Edit 菜单、零崩溃断言）
python3 scripts/desktop_dev.py smoke
```

---

## 3. 客户机常驻调试工具（`tools/rxnu-debug/`）

工具源码统一维护在 [tools/rxnu-debug/](../tools/rxnu-debug/)，编译产物已永久安装在桌面镜像的数据卷 `/usr/local/bin/` 与 `/usr/local/lib/` 下。

### 3.1 `rxnu-bt` —— 极速全线程符号化抓栈工具

- **原理**：依次调用 `task_for_pid` → `task_threads`（内核 `MIG 3402` 返回全部活体线程）→ `thread_get_state(x86_THREAD_STATE64)`（内核 `MIG 3603` 返回完整 16 GPR）→ `mach_vm_read_overwrite`（逐帧回溯 RBP 链）。利用 RXNU 进程间共享缓存 `dyld_shared_cache` 同基址特性，直接通过进程内 `dladdr()` 毫秒级还原 `AppKit`/`CoreFoundation`/`SkyLight`/`libdispatch`/`libsystem` 符号，并回退查目标进程 `TASK_DYLD_INFO` 镜像列表定位主程序与 dylib 偏移。
- **用法**：
  ```bash
  rxnu-bt <pid> [--regs] [--max-frames N]
  ```
- **适用场景**：排查应用无响应（彩球）、线程死锁、主线程卡在哪个 Mach IPC / 锁 / 系统调用。

### 3.2 `rxnu-diag` 与 `rxnu-gui-probe` —— 桌面与内核全景体检

- **输出内容**：
  1. 整机物理内存（`hw.memsize`）、活跃任务数（`kern.num_tasks`）和线程数（`kern.num_threads`）；
  2. 当前前台应用 ASN（`lsappinfo front`）；
  3. 屏幕窗口列表（`wid`、`pid`、`layer`、`onscreen`、宽高与位置、所属应用、标题）；
  4. 每个 GUI 应用的真实响应状态（`CGSEventIsAppUnresponsive`：正常为 `unr=no`，卡死立即标红 `YES(HANG!)`）；
  5. 内核调度器线程状态分布统计（解析 `kern.rxnu_sched_dump` TSV）及值得关注的阻塞/运行线程；
  6. 最近退出进程摘要（`kern.rxnu_sched_exit_summary`）以及 `/tmp/rxnu_exc.log`、`/var/log/launchd.log` 尾部记录。
- **用法**：
  ```bash
  rxnu-diag [--all-windows] [--sched]
  launchctl asuser 501 /usr/local/bin/rxnu-gui-probe [--all-windows]
  ```

### 3.3 `rxnu-truss` —— 零常态开销内核系统调用追踪器

- **原理**：封装内核只读/可写 sysctl `kern.rxnu_trace_pid`（`[1, 290]`）与 `kern.rxnu_trace_dump`（`[1, 291]`）。未开启（`pid=0`）时内核仅执行一次 `Relaxed` 原子读，对平时系统性能 **零开销**；开启后以微秒级时间戳记录全部 BSD 系统调用、Mach Trap、IOKit Trap 与错误码（512 条环形缓冲），`rxnu-truss` 自动把编号解码为可读的 Darwin 调用名。
- **用法**：
  ```bash
  rxnu-truss <pid> [seconds]         # 追踪运行中的进程（默认 1.0 秒，退出自动置 0）
  rxnu-truss --cmd <prog> [args...]  # 追踪新启动命令的系统调用
  rxnu-truss --off                   # 手动确保关闭内核追踪
  ```
- **典型用法**：当进程因某个系统调用返回 `EINVAL`/`EACCES`/`ENOSYS` 异常退出或死循环时，直接用 `rxnu-truss` 几秒定位确切调用号、参数与返回值。

### 3.4 `rxnu-exc-hook.dylib` —— Cocoa 异常与菜单上下文拦截库

- **原理**：按需通过 `DYLD_INSERT_LIBRARIES` 注入目标 Cocoa 应用，自动 swizzle：
  - `+[NSApplication _crashOnException:]`：捕获未处理异常的名称、`reason`、`userInfo` 和完整符号化 `callStackSymbols`；
  - `-[NSException raise]`：第一时间记录异常抛出；
  - `-[NSContextMenuItemView _updateKeyEquivalentIncludingAppearance:]`：记录菜单项标题、快捷键字符码点与修饰键掩码。
- **输出**：同时追加写入 `/tmp/rxnu_exc.log` 并打印到 `stderr`。
- **用法**：
  ```bash
  # 示例：带异常钩子启动目标 GUI 应用（或对 launchd 托管的 Finder 使用 launchctl setenv/unsetenv）
  launchctl asuser 501 /usr/bin/env DYLD_INSERT_LIBRARIES=/usr/local/lib/rxnu-exc-hook.dylib \
      /System/Applications/TextEdit.app/Contents/MacOS/TextEdit
  tail -n 50 /tmp/rxnu_exc.log
  ```

### 3.5 重新编译与安装到桌面镜像

客户机内置 SDK 不含完整 Cocoa 头文件，C/ObjC 调试工具统一在 **宿主机 macOS** 上使用 `clang -arch x86_64` 编译后写入镜像的数据卷 `/usr/local/`（确保 QEMU 已停止）：

```bash
python3 scripts/desktop_dev.py stop
hdiutil attach -imagekey diskimage-class=CRawDiskImage /Volumes/DATA1/rxnu_desktop_26/macOS_26.7.3_Desktop_rxnu.img

DATA_LOCAL="/Volumes/Macintosh HD - Data/usr/local"
clang -arch x86_64 -O2 -Wall -Wextra tools/rxnu-debug/rxnu_bt.c -o "$DATA_LOCAL/bin/rxnu-bt"
clang -arch x86_64 -O2 -fobjc-arc -framework Cocoa -framework CoreGraphics tools/rxnu-debug/rxnu_gui_probe.m -o "$DATA_LOCAL/bin/rxnu-gui-probe"
clang -arch x86_64 -O2 -dynamiclib -fobjc-arc -framework Cocoa tools/rxnu-debug/rxnu_exc_hook.m -o "$DATA_LOCAL/lib/rxnu-exc-hook.dylib"
cp tools/rxnu-debug/rxnu_diag.py "$DATA_LOCAL/bin/rxnu-diag"
cp tools/rxnu-debug/rxnu_truss.py "$DATA_LOCAL/bin/rxnu-truss"
clang -arch x86_64 -O2 -fobjc-arc -framework Cocoa tools/rxnu-debug/rxnu_icon_probe.m -o "$DATA_LOCAL/bin/rxnu-icon-probe"
cp tools/rxnu-debug/rxnu_frida_icontrace.py "$DATA_LOCAL/bin/rxnu-frida-icontrace"
cp tools/rxnu-debug/rxnu_frida_svctrace.py "$DATA_LOCAL/bin/rxnu-frida-svctrace"
chmod 755 "$DATA_LOCAL/bin/rxnu-"* "$DATA_LOCAL/lib/rxnu-exc-hook.dylib"

hdiutil detach /dev/disk15   # 替换为实际挂载的磁盘号
```

---

## 4. Frida 17.31.1 动态插桩环境

桌面镜像已预装与客户机 `/usr/local/bin/python3`（Python 3.15, x86_64）完全匹配的 **Frida 17.31.1** 与 **frida-tools 14.13.2**（含全部纯 Python 依赖 `colorama`、`prompt_toolkit`、`pygments`、`wcwidth`、`websockets`），以及 17 个 `/usr/local/bin/frida*` CLI 命令（`frida`、`frida-ps`、`frida-trace`、`frida-discover`、`frida-kill`、`frida-ls-devices` 等）。`_frida.abi3.so` 自带完整本地 Darwin x86_64 注入引擎（`frida-helper` + `frida-agent.dylib` + `idund`），无需额外守护进程即可直接本地附加调试。

### 4.1 内核为 Frida 实现的关键原语清单

| 模块 / 文件 | 能力 | 作用 |
| :--- | :--- | :--- |
| [thread_debug_hooks.rs](../kernel/rxnu-mig-iokit/src/thread_debug_hooks.rs) & [debug_hooks.rs](../kernel/rxnu-bsd/src/sched/debug_hooks.rs) | `MIG 3402` (`task_threads`) | 枚举目标进程全部活体线程，供 Frida / `rxnu-bt` / `lldb` 遍历 |
| 同上 | `MIG 3411` (`thread_create`) / `MIG 3412` (`thread_create_running`) | 跨进程在目标任务中创建挂起或直接运行的远端 Mach 线程（Frida bootstrapper 核心） |
| [launchd_mach_mig_ext.rs](../kernel/rxnu-mig-iokit/src/launchd_mach_mig_ext.rs) & [debug_hooks.rs](../kernel/rxnu-bsd/src/sched/debug_hooks.rs) | `MIG 3603` / `MIG 3604` (`thread_get_state` / `thread_set_state`) | 全 16-GPR + RIP/RFLAGS 实时读写（同时支持 `x86_THREAD_STATE64=4` 与 `x86_THREAD_STATE=7`） |
| [thread_debug_hooks.rs](../kernel/rxnu-mig-iokit/src/thread_debug_hooks.rs) | `MIG 3628` (`thread_convert_thread_state`) | x86_64 线程状态转换恒等透传 |
| [thread_policy_mig.rs](../kernel/rxnu-mig-iokit/src/thread_policy_mig.rs) & [syscall_post_wake.rs](../kernel/rxnu-bsd/src/sched/syscall_post_wake.rs) | `MIG 3600` (`thread_terminate`) / `MIG 3606` (`thread_resume`) | 正确终止远端/自身 Mach 线程（含防覆盖 `Exited` 保护）并立即唤醒空闲 AP 核 |
| [vm_read_query_mig.rs](../kernel/rxnu-mig-iokit/src/vm_read_query_mig.rs) | `MIG 4806` (`mach_vm_write`) & `MIG 4819` (`mach_vm_page_info`) | 跨进程 OOL 内存写入（两阶段加锁防自死锁）与页面属性查询 |
| [mach_traps.rs](../kernel/rxnu-bsd/src/syscall/mach_traps.rs) & [mach_port_space_mig.rs](../kernel/rxnu-mig-iokit/src/mach_port_space_mig.rs) | 跨进程 `_kernelrpc_*_trap` 回退 & `MIG 3215` (`mach_port_extract_right`) | 当目标非本进程时返回 `MACH_SEND_INVALID_DEST (0x10000003)`，自动回退跨进程 MIG RPC；正确回传提取权限类型 |
| [fs_rw_vm_ext.rs](../kernel/rxnu-bsd/src/syscall/fs_rw_vm_ext.rs) | `SYS_MUNMAP` 页对齐校验 | 非 4 KiB 对齐地址严格返回 `EINVAL` 且保留原页，防止 Frida 尾部裁剪误卸载有效页 |
| [mmap_sysctl_p64.rs](../kernel/rxnu-bsd/src/syscall/info_sync_ext/mmap_sysctl_p64.rs) & [vm_ops.rs](../kernel/rxnu-mach/src/vm/task_ctx/vm_ops.rs) | 原生 x86_64 匿名 RWX `mmap` 与代码页 CoW RWX `mprotect`/`mach_vm_protect` | 允许 Frida Gum 在目标代码附近分配 RWX 跳板页并对 `__TEXT`/共享缓存代码页执行 CoW inline hook |

### 4.2 客户机内使用示例

```bash
# 列举全部运行中进程
frida-ps

# 动态追踪指定进程的 C/ObjC 函数调用
frida-trace -p <pid> -i "open*"
frida-trace -n Finder -m "-[NSMenu* *]"

# Python 脚本快速 attach 并用 Interceptor 拦截函数 / 修改返回值
/usr/local/bin/python3 - << 'EOF'
import frida, sys
session = frida.attach(int(sys.argv[1]))
script = session.create_script("""
Interceptor.attach(Module.getExportByName(null, "getpid"), {
    onLeave(retval) {
        send({ hooked_getpid: retval.toInt32() });
    }
});
""")
script.on("message", lambda m, d: print(m))
script.load()
input("Press Enter to detach...")
session.detach()
EOF
```

> **提示（通过 SSH 非交互命令首次运行 Frida）**：每次冷启动首次调用 `frida` 时，它会解压并拉起后台守护进程 `idund --background`（约需 10~15 秒）。在非交互 `ssh host "frida-ps"` 中，`idund` 可能继承 SSH 的 stdout 管道导致命令不立即返回 EOF；建议首次通过 `stdin/stdout/stderr` 重定向到 `/dev/null` 预热一次，或直接使用交互式 SSH 会话。

---

## 5. 内核内置诊断接口与日志规范

### 5.1 诊断 `sysctl` 一览

| Sysctl 名称 | MIB | 权限/类型 | 说明 |
| :--- | :--- | :--- | :--- |
| `kern.rxnu_sched_dump` | `[1, 287]` | RD String | TSV 格式导出全系统调度器线程表（`PID`, `TID`, `WQ_ROLE`, `RIP`, `COMM`, `STATE`） |
| `kern.rxnu_sched_exit_summary` | `[1, 288]` | RD String | 最近退出进程列表（含退出码/信号、`rip`、`comm` 与末尾 `stderr`） |
| `kern.rxnu_trace_pid` | `[1, 290]` | RW Int | 按 PID 系统调用追踪开关：`0`=关闭（零开销），`>0`=追踪指定 PID，`-1`=全系统追踪；写入即清空缓冲 |
| `kern.rxnu_trace_dump` | `[1, 291]` | RD String | 导出最近 512 条按时间排序的系统调用记录（微秒时间戳、PID、TID、类别/号、前 3 个参数与返回值/错误码） |
| `kern.rxnu_boot_audit` | `[1, 361]` | RW Int | 启动程序/文件/DSC 审计开关：`0`=关（零常态开销），`1`=开，`2`=清零并开启；可通过启动参数 `rxnu_boot_audit=1` 从 PID 1 起武装 |
| `kern.rxnu_boot_audit_summary` | `[1, 362]` | RD String | 启动审计总览：唯一执行程序数、按卷（`sys`/`data`/`ovl`/`dsc`）分类文件数、以及各 `dyld_shared_cache` 分片的 4 KiB 缺页占比 |
| `kern.rxnu_boot_audit_execs` | `[1, 363]` | RD String | TSV 导出所有唯一执行程序与按时间排序的 `execve`/`posix_spawn` 完整事件流 |
| `kern.rxnu_boot_audit_files` | `[1, 364]` | RD String | TSV 导出所有访问过的文件/目录/符号链接（卷归属、`X/O/R/W/M/S/D/L` 访问标志、文件大小、命中次数与首次时间戳） |
| `kern.rxnu_boot_audit_dsc_map` | `[1, 365]` | RD String | TSV 导出 `dyld_shared_cache` 各分片文件与 `shared_region_map_and_slide_2_np` 映射段（原始 VA、slide 后 VA、文件偏移、段大小与使用页数） |
| `kern.rxnu_boot_audit_dsc_ranges` | `[1, 366]` | RD String | RLE 游程编码导出每个 DSC 分片精确到 4 KiB 页的缺页（`fault`）与直接读取（`read`）区间，供宿主机映射到内置 dylib |

### 5.2 串口结构化崩溃日志（`[RXNU-CRASH]`）

当任意用户态进程发生未捕获 CPU 异常（`#UD`/`#GP`/`#PF`/`#BP`）或调用 `abort_with_payload` / `terminate_with_payload` 时，内核会自动向串口（`/Volumes/RamDisk2/rxnu_run/serial.log`）输出机器可解析的 `[RXNU-CRASH]` 块：

- 最多 **24 帧 RBP 回溯**（`frames=[0x... ...]`）；
- 异常点前后机器码（`op=...`）与栈顶返回地址（`ret0`/`ret1`）；
- `rax`/`rdi` 指向的最多 **1024 字节** UTF-8 字符串（完整保留 Cocoa `NSException` 名称与调用栈前缀）；
- 宿主机直接执行 `python3 scripts/desktop_dev.py crashes` 即可一键筛选。

---

## 5.3 新增排障工具用法（启动 CPU / 图标 / 服务依赖）

```bash
# 冷启动剖析：每秒一行 host CPU + 客户机在 CPU 上的进程（数值 = 平均运行线程数）
python3 scripts/desktop_bootprof.py --gui --interval 1 --json /tmp/bootprof.json
# 对已运行的 VM 剖析（不重启）
python3 scripts/desktop_bootprof.py --attach --max-secs 60

# 图标为何空白：渲染并统计不透明像素（0% = 透明占位图标）
launchctl asuser 501 /usr/local/bin/rxnu-icon-probe / /tmp/vol.png 64
# 图标解析链路（KextManager / open 路径）
/usr/local/bin/python3 /usr/local/bin/rxnu-frida-icontrace /

# 启动程序/文件/dyld_shared_cache 全链路审计（从 PID 1 启动记录并遍历所有预装应用与常用 CLI）
python3 scripts/desktop_audit.py capture --out /Volumes/DATA1/rxnu_desktop_26/audit_out --exercise-all
# 仅基于已有抓取目录离线重算报告
python3 scripts/desktop_audit.py analyze --dir /Volumes/DATA1/rxnu_desktop_26/audit_out

# 基于审计结果精简双卷 APFS 桌面镜像（`--host-system` 零精简保留 System Settings、Safari、TextEdit、Disk Utility、System Information 等全部 16 个常用桌面软件及其依赖；默认 lossless 无损 Type 4 zlib 压缩 DSC，另支持 prune-unused-dylibs / prune-unfaulted-pages）
python3 scripts/slim_desktop_image.py \
  --host-system \
  --src-img /Volumes/DATA1/rxnu_desktop_26/macOS_26.7.3_Desktop_rxnu.img \
  --audit-dir /Volumes/DATA1/rxnu_desktop_26/audit_out \
  --out-img /Volumes/DATA1/rxnu_desktop_26/macOS_26.7.3_Desktop_rxnu.fullapps.img \
  --dsc-mode lossless --zlib-level 6

# App 卡住等哪个服务（1102 = BOOTSTRAP_UNKNOWN_SERVICE）
/usr/local/bin/python3 /usr/local/bin/rxnu-frida-svctrace "System Settings" 20 --open "System Settings"
```

> [!IMPORTANT]
> - 客户机 `ps` 的 `TIME` 列在 RXNU 上不是真实 CPU 计账，判断谁在烧 CPU 请用 `desktop_bootprof.py`（基于 `kern.rxnu_sched_dump` 的 Running/Runnable 采样）。
> - 从宿主机热拷贝系统文件到客户机必须用 `tar --no-mac-metadata --no-xattrs --no-fflags`：宿主 `/System` 文件带 `UF_COMPRESSED` 标志，不去掉会在客户机得到 0 字节文件。
> - Frida 17 默认运行时不再内置 `ObjC` 桥，脚本里请只用 `Module.findGlobalExportByName` 挂 C 符号；`frida -f`（挂起态 spawn）目前在 RXNU 上会超时，请改用 attach。
> - IconServices 卷图标依赖 `com.apple.KernelExtensionServer`（`rxnu-kextmanager-stub`）+ `/System/Library/Extensions/IOStorageFamily.kext/Contents/Resources/*.icns`；改动后需清 `/Library/Caches/com.apple.iconservices.store/*` 并重启 `iconservicesagent` 才能看到效果。

---

## 6. 排障速查工作流

| 问题现象 | 推荐排查路径（通常 < 10 秒定位） |
| :--- | :--- |
| 桌面/应用卡死、出现彩球 | `desktop_dev.py diag` 确认 `YES(HANG!)` 的 PID → `desktop_dev.py bt <PID>` 直接看全部线程卡在哪个函数/锁 |
| 应用闪退、菜单栏消失 | `desktop_dev.py crashes` 查看 `[RXNU-CRASH]` 24 帧栈与异常文本；若是 Cocoa 异常，配合 `rxnu-exc-hook.dylib` 或 Frida 打印触发对象 |
| 某进程 CPU 飙升 / 空转 / 某操作报错 | `desktop_dev.py truss <PID> 0.5` 直接看反复失败的系统调用号与错误码 |
| 需要动态检查运行时状态、参数、修改分支验证假设 | 使用 `frida` / `frida-trace` / Python `frida.attach` 动态挂钩 C/ObjC 方法，无需重编系统或应用 |
| 开机后 CPU 长时间偏高 | `desktop_bootprof.py --gui` 看是哪个进程持续在 CPU 上 → `desktop_dev.py bt <PID>` + `truss <PID> 0.5` 看它在做什么 |
| 图标空白 / 显示后消失 | `rxnu-icon-probe <path>` 看不透明像素 → `rxnu-frida-icontrace <path>` 看解析链路缺哪个服务或资源 |
| App 打开无窗口、静默卡住 | `rxnu-frida-svctrace <进程名> 20 --open <App>` 找 `= 1102` 的缺失服务 → `desktop_dev.py crashes` 看相关守护进程是否 dyld 失败 |
| 修改内核或镜像后验证无回归 | `desktop_dev.py boot --headless --restart --wait-ready && desktop_dev.py smoke` |
