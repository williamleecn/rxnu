# RXNU 阶段 M13 详细设计（`v1.3.0`）

## 1. 阶段目标
构建完整 **Darwin `x86_64` POSIX 文件系统、I/O 多路复用与 `fork()` 硬件写时复制（CoW）进程克隆兼容层**，并升级纯 Rust 用户态 `libSystem.B.dylib` 与交互式多命令 `/bin/rxsh`：
1. **`tcb/rxnu-hal` & `rxnu-mach` 硬件级 `fork()` 写时复制（`#2`）**：
   - `TaskVmSpace::fork_cow_isolated_cr3` 为子进程分配独立 4 级硬件页表 `UserPmap`（新 `CR3`），将父进程所有可写区域（栈、`.data`/`.bss`、匿名 `mmap`）快照封装为引用计数只读物理帧 `SharedCowFrame`，并在父子两个 `CR3` 中同时降级映射为 `PagePerms::USER_RO`。
   - 新增 `run_forked_ring3_context` 完整恢复 15 个通用寄存器与 TLS `%gs` 并返回双寄存器契约（父进程 `(child_pid, 0)`，子进程 `(parent_pid, 1)`），父子任一方写入触发 `#PF`（Vector 14）按 4KiB 页按需分裂。
2. **Darwin `x86_64` POSIX 文件与目录系统调用族**：
   - `#10 unlink`、`#12 chdir`、`#15 chmod`、`#33 access`、`#92 fcntl`（`F_GETFL`/`F_SETFL`/`O_NONBLOCK`/`F_GETPATH`）、`#128 rename`、`#136 mkdir`、`#137 rmdir`、`#230 poll`、`#304 getcwd`、`#338 stat64` / `#339 fstat64` / `#340 lstat64`（144 字节 Darwin ABI）、`#344 getdirentries64`（Darwin 64-bit `dirent`）。
3. **纯 Rust 用户态 `libSystem.B.dylib` 与增强型 `/bin/rxsh`**：
   - 导出 `_fork`、`_mkdir`、`_unlink`、`_rename`、`_chdir`、`_getcwd`、`_stat64`、`_fstat64`、`_getdirentries64`、`_fcntl`、`_poll`。
   - 保留 `/bin/rxsh -c "uname -a | wc -c"` 精确兼容性的同时，支持 `/bin/rxsh -c "posix-suite"` 在 CPL=3 下执行 `mkdir`、`chdir`/`getcwd`、文件读写、`stat64`、`getdirentries64` 目录遍历、`rename`/`unlink`、`poll` 以及真实 `fork()` 硬件 CoW 子进程隔离验证。
