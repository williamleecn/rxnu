# RXNU 阶段 M19 详细设计（`v2.5.0`）

## 1. 阶段目标
构建达到日常系统管理、文本编辑与脚本自动化标准的完整纯 Rust Darwin `Mach-O` 用户态工作环境：

1. **内核系统监控与统计 `sysctl` MIB 扩展（`rxnu-bsd::syscall` + `vfs`）**：
   - 新增 `CTL_KERN, KERN_PROC` `(1, 14)` 活跃进程快照表（导出 `PID`、`PGID`、`UID` 与命令名）、`CTL_HW` `(6, 24)` 物理页帧/多 Arena 内核堆/SMP 核心实时遥测、以及 `CTL_VFS` `(3, 1)` 已挂载文件系统容量统计。
   - 在抢占调度器 `terminate_current_entry` 中于进程退出瞬间自动执行 `fds.close_all()`，确保多级 UNIX 管道上游写端退出时下游进程立即收到精确 EOF。
2. **多合一纯 Rust 工具集 `userspace/bin-corebox`（`/bin/corebox`）**：
   - 动态链接 62 符号 `/usr/lib/libSystem.B.dylib`，单个 `MH_EXECUTE | MH_PIE` 二进制提供 17 个常用 POSIX 工具：`ls`、`cat`、`cp`、`mv`、`rm`、`mkdir`、`head`、`tail`、`wc`（`-c`/`-l`/`-w`）、`grep`、`find`、IEEE POSIX.1 USTAR 512B 归档器 `tar`（`-cf`/`-xf`/`-tf`）、`ps`、`top`、`df`、`free`、`kill`。
3. **模态终端文本编辑器 `userspace/bin-rxvi`（`/bin/rxvi`）**：
   - 基于 `libSystem.B.dylib` `_malloc`/`_realloc`/`_free` 动态行缓冲区与 `termios` Raw 模式，支持 Normal 模式（`h`/`j`/`k`/`l`/`0`/`$`/`x`/`dd`/`i`/`a`/`o`）、Insert 模式（多行输入与退格）以及 Ex 命令模式（`:w`、`:q`、`:wq`、`:q!`）。
4. **通用词法/语法解析 Shell `/bin/rxsh`（`userspace/bin-rxsh`）**：
   - 支持脚本文件执行（`/bin/rxsh script.sh`）、`;` 命令序列、`&` 后台异步作业与 `wait`、任意级数跨 `CR3` 管道（`cmd1 | cmd2 | cmd3`）、以及输入输出重定向（`<`、`>`、`>>`）与 `$PATH` / `corebox` 自动解析。
