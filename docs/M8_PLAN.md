# 阶段 M8 详细设计：Mach VM `#PF` 按需缺页与硬件写时复制（CoW）、POSIX 信号、管道/伪终端（PTY）及多线程 `ulock` 同步

## 1. 阶段 M8 核心目标

阶段 M8（`v0.8.0`）补齐现代 macOS `libSystem`、`libpthread`、`libdispatch` 及交互式命令行程序强依赖的虚拟内存异常自愈、进程间流通信、信号投递与内核多线程同步机制（上层 100% `#![forbid(unsafe_code)]`）：
1. **Mach VM 硬件缺页异常（`#PF` Vector 14）按需调页与写时复制（CoW）**：`map_lazy_demand_zero` 惰性保留虚拟地址区间（初始零物理页分配），首次访问在 `#PF` 中动态分配物理页；`map_hardware_cow` + `Arc<SharedCowFrame>` 以硬件 `USER_RO` 共享模板页，首次写入在 `#PF` 中分裂私有 `USER_RW` 页帧。
2. **POSIX 信号投递与上下文恢复（`#46` `sigaction`、`#37` `kill`、`#48` `sigprocmask`、`#184` `sigreturn`）**：向用户栈压入 168 字节 `UContextWire` 保存完整寄存器现场并进入用户态信号处理器，经 `sigreturn` 精确恢复原指令流。
3. **XNU 双寄存器返回匿名管道（`#42` `pipe`、`#90` `dup2`）与伪终端（`/dev/ptmx` + `/dev/ttys000` PTY 行规程）**：支持 `%rax` + `%rdx` 双返回值、`dup2` 重定向及带 ONLCR/ECHO 与 `TIOCGWINSZ` (`#54`) 的主从伪终端对。
4. **同进程共享 `CR3` 多线程与 `__ulock_wait` (`#515`) / `__ulock_wake` (`#516`) Futex 同步**：支持 `#360` `bsdthread_create`、`#361` `bsdthread_terminate`、`#372` `thread_selfid` 与 `#366`/`#368` `workq_*`。

## 2. 验收标准与双核 QEMU Q35 实测日志
- [x] 全上层内核与驱动 crate 继续保持 `100% #![forbid(unsafe_code)]` 且零警告编译；
- [x] 11 个可测 crate 共 23 项宿主机单元测试全部通过；
- [x] QEMU Q35 双核实测通过（`./scripts/run_qemu_m8.sh`，退出码 `33`）：

```text
--- [Phase 8] Stage M8 #PF Demand Paging & CoW, POSIX Signals, Pipe/PTY & bsdthread/ulock Suite ---
[M8 PASS 1/5] Configured 16KiB lazy DemandZero @ 0x300000000 (0 upfront frames) & USER_RO CoW @ 0x300010000 (tmpl_pa=0x2215000)
  [user PID=301 /sbin/m8_posix_suite] #PF CoW/Demand + Signal + Pipe/PTY + Thread/ulock OK!
[M8 PASS 2/5] CPL=3 PID=301 main + worker bsdthread (shared CR3=0x222b000) exited cleanly (switches=2, syscalls=26)
[M8 PASS 3/5] Live #PF handler resolved DemandFaults=1 & CowFaults=1 (template 0x2215000 'COW_ORIG' untouched!)
[M8 PASS 4/5] Verified SIGUSR1->sigreturn (0x51600030), dual-reg pipe+dup2 ('PIPE_OK!'), & PTY ONLCR echo ('pty_in\r\n')
[M8 PASS 5/5] Verified bsdthread_create (worker TID=0x12d0002) + __ulock_wait/__ulock_wake futex wakeup!
================================================================
[M8 COMPLETE] All Stage M1..M8 RXNU subsystems, #PF CoW/Demand, Signals, Pipe/PTY & Pthread/ulock verified!
================================================================
```
