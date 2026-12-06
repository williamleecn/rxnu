# 阶段 M4 详细设计：BSD/VFS 子系统、`Commpage`、`Mach-O` + `dyld` 动态加载、`#536` 共享缓存映射与原生用户态进程点亮

## 1. 阶段 M4 核心目标

阶段 M4 在已打通的 MIG `2800` 二进制协议与硬件 `SYSCALL` 底座之上，构建完整的 **100% `#![forbid(unsafe_code)]` `rxnu-bsd` 子系统**，对齐原版 Apple XNU (`bsd/kern/mach_loader.c`、`bsd/kern/kern_exec.c`、`osfmk/i386/cpu_capabilities.h` 与 `osfmk/mach/shared_region.h`) 的进程启动契约：
- 不再由内核预先向寄存器塞入硬编码句柄，而是通过 **`execve("/sbin/iokit_diag", argv, envp)`** 从模块化 VFS 加载标准 64 位 **`Mach-O` (`0xFEEDFACF`, `MH_EXECUTE | MH_PIE`)** 可执行文件，自动串联 `LC_LOAD_DYLINKER` 加载 **`/usr/lib/dyld` (`MH_DYLINKER`)**，建立标准 XNU 用户栈与只读 **`Commpage` (`0x0000_7FFF_FFE0_0000`)**；
- 在真实 **CPL=3 Ring 3** 用户态中由 `/usr/lib/dyld` 完成 TLS 初始化（Mdep `#3`）、`dyld_shared_cache_x86_64` 映射与指针重定位滑动（BSD `#294` + `#536`）、解析主程序 `LC_MAIN` 并跳转进入 `main(argc, argv, envp, apple)`；
- 主程序在用户态自主调用 `host_self_trap` (`#29`)、`task_self_trap` (`#28`)、`mach_reply_port` (`#26`) 获取动态 Mach 端口，经 `mach_msg2_trap` (`#47`) 走完 `IOServiceGetMatchingServices` → `IOIteratorNext` → `IOServiceOpen` → `IOConnectCallMethod` + Trap `#100` 读取动态 `.rkext` AHCI 硬件信息，并通过 BSD `write(1, ...)` (`#4`) 输出至控制台后调用 `exit(0)` (`#1`) 正常退出。

## 2. 精确对标 XNU 源码的五层模块设计

### M4.1 `tcb/rxnu-hal` 与 `kernel/rxnu-mach::vm` 扩展
1. **BSD `unix_syscall64` `RFLAGS.CF` 进位标志语义**（对齐 `xnu/bsd/dev/i386/systemcalls.c`）：
   - `SyscallAction::ReturnToUser(i64)`：清除保存的 `user_rflags` 第 0 位（`CF = 0`），表示 Mach Trap 或 BSD 系统调用成功；
   - `SyscallAction::ReturnBsdError(u32)`：置位 `user_rflags` 第 0 位（`CF = 1`），`%rax` 返回正值 POSIX `errno`（支撑 `libsyscall` 中 `syscall; jc cerror` 判定约定）。
2. **Mdep `#3` `thread_fast_set_cthread_self64` 用户态 `%gs` TLS 基址切换**：
   - 在 `swapgs` 激活的 Ring 0 上下文中校验用户态传入的 `tls_vaddr < 0x0000_8000_0000_0000`（规范化低半区地址），写入 `IA32_KERNEL_GS_BASE` (`0xC000_0102`)，当 `sysretq` 前执行 `swapgs` 时硬件自动将其切入 CPL=3 活跃 `%gs` 基址，绝不污染内核 `BSP_GS_SCRATCH`。
3. **`TaskVmSpace::map_fixed_range` 精确虚拟地址区间映射**：
   - 支持按页对齐映射任意规范化用户虚拟地址区间（含 `MH_EXECUTE` PIE 段、`MH_DYLINKER` 段、`0x0000_7FFF_5FBF_0000` 用户栈、`mmap` 匿名/文件映射及 `0x0000_7FF8_0000_0000` `dyld` Shared Region），自动处理 `vmsize > filesize` 的 `.bss` 零填充页与 `W^X` 权限保护。

### M4.2 `rxnu-bsd::commpage`（64 位 `Commpage` 精确布局）
对齐 `xnu/osfmk/i386/cpu_capabilities.h`（`_COMM_PAGE_THIS_VERSION = 14`），在 `_COMM_PAGE64_BASE_ADDRESS = 0x0000_7FFF_FFE0_0000` 映射全局只读用户页（`PagePerms::USER_RO_COMMPAGE`）：
- `+0x000`: `"commpage 64-bit\0"`（16 字节签名）
- `+0x010`: `_cpu_capabilities64: u64`
- `+0x01E`: `version: u16 = 14`
- `+0x022`: `ncpus: u8 = 1`；`+0x026`: `cache_linesize: u16 = 64`
- `+0x034..0x038`: `active/physical/logical/clusters = 1`；`+0x038`: `memory_size: u64`
- `+0x04D`: `kernel_page_shift: u8 = 12`；`+0x04E`: `user_page_shift_64: u8 = 12`
- `+0x050`: `nt_tsc_base: u64`；`+0x058`: `nt_scale: u32`；`+0x05C`: `nt_shift: u32 = 32`；`+0x060`: `nt_ns_base: u64`；`+0x068`: `nt_generation: u32 = 2`（非零偶数表示稳定快照）
- `+0x100`: `dyld_flags: u64`

### M4.3 `rxnu-bsd::vfs`（模块化 VFS 与文件描述符表）
- 定义纯 Safe Rust `FileSystem` Trait 与内存态 `RamFs`，挂载根命名空间：
  - 设备节点：`/dev/console`（绑定串口输出与进程输出捕获缓冲）、`/dev/null`；
  - 系统镜像：`/usr/lib/dyld`（`MH_DYLINKER`）、`/System/Library/dyld/dyld_shared_cache_x86_64`（共享缓存镜像）、`/sbin/iokit_diag`（`MH_EXECUTE` 用户态诊断工具）、`/etc/rxnu-release`。
- 每进程 `FdTable` 默认打开 `0 (stdin)`、`1 (stdout)`、`2 (stderr)` 指向 `/dev/console`，支持 `open`、`read`、`write`、`lseek`、`close` 与 `mmap` 文件映射。

### M4.4 `rxnu-bsd::macho` & `shared_region`（64 位 `Mach-O` 双阶段加载器与 `#536` 共享缓存）
- **`Mach-O` 64-bit 加载器（对齐 `mach_loader.c`）**：
  - 校验 `MH_MAGIC_64 (0xFEEDFACF)` 与 `CPU_TYPE_X86_64 (0x0100_0007)`；
  - 解析 `LC_SEGMENT_64 (0x19)`：跳过或记录 `__PAGEZERO` 空指针保护区，按段初始权限（`VM_PROT_READ/WRITE/EXECUTE`）并强制 `W^X` 映射 `__TEXT` (`USER_RX`)、`__DATA_CONST` (`USER_RO`) 与 `__DATA` (`USER_RW` + `.bss` 零扩展)，支持 `MH_PIE` ASLR `slide`；
  - 解析 `LC_UUID (0x1B)`、`LC_MAIN (0x8000_0028)`、`LC_UNIXTHREAD (0x05)` 与 `LC_LOAD_DYLINKER (0x0E)`：当主程序包含 `LC_LOAD_DYLINKER` 时，内核按 XNU 真机行为**不直接使用 `LC_MAIN.entryoff` 作为初始 `%rip`**，而是继续从 VFS 加载 `/usr/lib/dyld` 并以其 `LC_UNIXTHREAD` 入口启动 CPL=3，由用户态 `dyld` 自行解析主程序 `mh_execute_header` 中的 `LC_MAIN`！
- **`dyld` Shared Region（BSD `#294` & `#536`，对齐 `osfmk/mach/shared_region.h`）**：
  - `SHARED_REGION_BASE_X86_64 = 0x0000_7FF8_0000_0000`，容量 `0x0000_0007_FE00_0000`；
  - `#294` `shared_region_check_np(u64 *start_address)`：若当前任务已挂载共享缓存则写入基址并返回 `0`，否则返回 `EINVAL (22)` 触发 `dyld` 执行映射；
  - `#536` `shared_region_map_and_slide_2_np`：精确解码 12 字节 `struct shared_file_np` 与 48 字节 `struct shared_file_mapping_slide_np`，从 `sf_fd` 读取共享缓存文件区间，在 `sms_address + sf_slide` 建立映射，并对标记 `VM_PROT_SLIDE (0x20)` 的数据页按偏移列表自动加上 `sf_slide` 完成指针重定位！

### M4.5 `rxnu-bsd::proc` & `syscall`（进程 `execve` 栈与三类系统调用统一路由）
- **XNU 标准 64 位 `execve` 初始栈布局**（16 字节对齐，栈顶向下生长）：
  - `[rsp + 0]` = `mh_execute_header` 虚拟地址（如 `0x0000_0001_0001_0000`，含 PIE slide）
  - `[rsp + 8]` = `argc` (`u64`)
  - `[rsp + 16 ..]` = `argv[0..argc]` 指针数组 + `0 (NULL)`
  - 紧随 `envp[0..]` + `0 (NULL)` 与 `apple[0..]`（如 `"executable_path=/sbin/iokit_diag"`）+ `0 (NULL)`
- **全分类系统调用表**：
  - **Mach (`0x01`)**：`#26` `mach_reply_port`、`#27` `thread_self_trap`、`#28` `task_self_trap`、`#29` `host_self_trap`、`#31`/`#47` `mach_msg[2]_trap`（双向支持 MIG 请求与 `wake_port` 异步通知接收）、`#100` `iokit_user_client_trap`；
  - **BSD (`0x02`)**：`#1` `exit`、`#3` `read`、`#4` `write`、`#5` `open`、`#6` `close`、`#20` `getpid`、`#197` `mmap`、`#199` `lseek`、`#202` `sysctl`、`#294` `shared_region_check_np`、`#327` `issetugid`、`#500` `getentropy`、`#536` `shared_region_map_and_slide_2_np`；
  - **Mdep (`0x03`)**：`#3` `thread_fast_set_cthread_self64`。

## 3. 阶段 M4 验收标准（Definition of Done）
- [x] `kernel/rxnu-bsd` 与全部上层内核/驱动 crate 严格保持 `#![forbid(unsafe_code)]` 且零警告编译；
- [x] 宿主机单元测试覆盖 `Commpage` 字段偏移、`RamFs`/`FdTable`、`Mach-O` 64 位段与加载命令解析、`#536` 共享缓存重定位滑动及 `execve` 栈构造；
- [x] QEMU Q35 + OVMF 64-bit UEFI 全链路实测通过：`execve("/sbin/iokit_diag")` 在真实 CPL=3 用户态走通 `/usr/lib/dyld` → Commpage 读取 → `%gs` TLS 设置 → `#294`/`#536` 映射并调用 `dyld_shared_cache` 函数 → 动态获取 Mach 端口 → MIG `2881`/`2802`/`2862`/`2865` & Trap `#100` 访问动态 `.rkext` AHCI 硬件 → `write(1, ...)` 打印实时硬件参数并 `exit(0)` 返回内核！

## 4. 阶段 M4 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m4.sh`（通过 9 个可测 crate 共 14 项宿主机单元测试，零警告构建 `rxnu-boot-uefi.efi`、独立 `q35_ahci.rkext` 与 `rxnu-kernel` v0.4.0，并在 QEMU Q35 中实测运行 CPL=3 用户态 `/usr/lib/dyld` → `/sbin/iokit_diag` 全套 19 次硬件 `syscall` 交互）：

```text
--- [Phase 4] Stage M4 BSD/VFS, Commpage, Mach-O + dyld, #536 SharedCache & User Process Suite ---
[M4 PASS 1/5] Global 64-bit Commpage v14 mapped at 0x7fffffe00000 (phys=0x1d62000, nt_scale=0x5eadf4e0)
[M4 PASS 2/5] rxnu-bsd RamFs VFS mounted (/dev/console, /usr/lib/dyld, dyld_shared_cache_x86_64, /sbin/iokit_diag)
[M4 PASS 3/5] execve loaded PIE Mach-O '/sbin/iokit_diag' @ 0x100010000 + dyld @ 0x108000000 (entry=0x108000200, rsp=0x7fff5fbff700)
  [user PID=1001 /sbin/iokit_diag] dyld + SharedCache + Commpage + IOKit AHCI OK!
[M4 PASS 4/5] CPL=3 PID=1001 exited with code 0 (MachTraps=9, BsdSyscalls=9, MdepTraps=1)
[M4 PASS 5/5] Verified dyld TLS gs:[0]=0xd11dcafe64000001, #536 SharedCache @ 0x7ff800200000 (rebased 'SHCACHE4'), & User IOKit AHCI VS=0x00010000 PI=0x3f
================================================================
[M4 COMPLETE] All Stage M1..M4 subsystems & live Mach-O + dyld Ring 3 process verified!
================================================================
```
