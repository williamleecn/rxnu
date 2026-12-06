# RXNU 阶段 M18 详细设计（`v2.4.0`）

## 1. 阶段目标
打通交互式桌面/工作站终端与标准 C/POSIX 动态内存运行库闭环：

1. **完备化 `/usr/lib/libSystem.B.dylib`（62 个导出符号 + 线程安全用户态堆分配器）**：
   - 在 `userspace/libsystem-darwin` 中实现基于 `AtomicU32` 自旋锁与 `_mmap` 64 KiB 匿名 Arena 的空闲链表分配器（支持 16 字节对齐块分裂与相邻释放块合并），原生导出 `_malloc`、`_calloc`、`_realloc`、`_free`。
   - 补齐 `_lseek`、`_rmdir`、`_access`、`_chmod`、`_ioctl`、`_tcgetattr`、`_tcsetattr`、`_tcgetpgrp`、`_tcsetpgrp`、`_kill`、`_sigaction`、`_sigreturn`、`_getpgrp`、`_setpgid`、`_setsid`、`_isatty` 等标准 Darwin 符号。
2. **完整 Darwin `termios` 行规程、作业控制进程组与 `SIGINT`/`SIGTSTP` 信号路由（`rxnu-bsd`）**：
   - 实现 72 字节 Darwin `x86_64` `struct termios`（`TIOCGETA`/`TIOCSETA`/`TIOCGPGRP`/`TIOCSPGRP`/`TIOCSWINSZ`）。
   - 支持 `ICANON` 规范模式（含 `0x7F`/`0x08` 退格行内编辑）与非规范 Raw 模式无缝切换；支持 `ISIG` 下输入 `0x03`（`Ctrl-C`）与 `0x1A`（`Ctrl-Z`）自动向前台进程组 `fg_pgid` 投递 `SIGINT`/`SIGTSTP`；补齐 `#81 getpgrp`、`#82 setpgid`、`#147 setsid` 及跨进程/进程组 `#37 kill`。
3. **`#![forbid(unsafe_code)]` 8×16 点阵字体 VT100/ANSI 图形帧缓冲终端模拟器（`drivers/drv-gop-fb`）**：
   - 内置完整 95 个可打印 ASCII 字符（`0x20..=0x7E`）清晰 8×16 像素位图字库。
   - 实现 `Vt100FramebufferConsole` 状态机：支持 16 色 ANSI SGR（`\x1b[31m`、`\x1b[1;32m`、`\x1b[44m`、`\x1b[0m`）、CSI 光标定位（`\x1b[H`）、清屏/清行（`\x1b[2J`/`\x1b[K`）、换行滚屏，并直接向 UEFI GOP `0xC000_0000` 物理显存实时渲染像素字形。
