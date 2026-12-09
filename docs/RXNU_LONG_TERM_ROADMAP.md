# RXNU 长期架构演进与工程实施总计划（v3.0 → v6.0）

**文档版本**：2026-12-09 `v4.0.0` GA 达成版

**当前代码基线**：`v4.0.0` GA（已完成阶段 **M1–M26**，含自研纯 Rust 用户态及一字不改原生引导苹果官方 `macOS 15.2` `/usr/lib/dyld`、`/bin/ps`、`/bin/bash` 与 `/usr/bin/curl` HTTP/HTTPS）

**目标用户态基线**：`macOS 15.2 (Build 24C101)` Base System 最小根文件系统（`rxnu_macos15_base.zip`，`185` 个常规文件 + `90` 个符号链接 = `204.20 MiB`）

## 一、现状基线与核心战略转向

经过第一至第四阶段（M1–M20，`v0.5.0` → `v3.0.0`）的建设，RXNU 已建成严格遵循 **Framekernel** 安全隔离范式的 `x86_64` 内核底座：底层硬件 `unsafe` 100% 收敛于 `tcb/rxnu-hal`（`5,649` 行），上层 19 个内核、文件系统、网络协议栈、现代密码学引擎与 PCIe/NVMe/xHCI/`e1000e`/VirtIO/GOP 驱动（合计 `33,562` 行）全部强制开启 `#![forbid(unsafe_code)]` 且零编译警告，并在双核 QEMU Q35 + Intel VT-d IOMMU 环境下跑通了自研纯 Rust Darwin `Mach-O` 用户态（63 符号 `libSystem.B.dylib`、`/bin/rxsh`、`/bin/corebox`、`/bin/rxvi`、`/bin/netbox`、`/sbin/rxsshd`）。

从 **第五阶段（Phase V，`v3.1.0` → `v4.0.0`）** 起，RXNU 的战略重心正式从“运行自研精简版 `no_std` Darwin 二进制”转向 **“一字不改原生引导并运行苹果官方编译的 macOS 15.2 (`24C101`) 用户态二进制体系”**。

### 1.1 `macOS 15.2` 最小根文件系统实测技术特征

对目标根文件系统（提取自 `/Volumes/macOS Base System`）的全量二进制审计确立了以下关键工程前提：

| 审计维度 | 实测指标 | 架构影响与红利 | 
| ----- | ----- | ----- | 
| **二进制规模与架构** | `167` 个 `Mach-O` 文件（`203.19 MiB`），全部为单架构 `x86_64`（`0xFEEDFACF`, `cpu=0x01000007`） | 初期无需解析 `0xCAFEBABE` 胖二进制，100% 匹配现有 `x86_64` 硬件页表与系统调用入口 | 
| **共享缓存解耦度** | 全部 `167` 个文件 `MH_DYLIB_IN_CACHE = False`（`vmaddr = 0x0` 独立落盘 `.dylib` / `.framework`） | 彻底绕开数 GB 的 `dyld_shared_cache` 解包难题，由真实 `/usr/lib/dyld` 直接从磁盘按需加载动态库 | 
| **依赖闭包完整性** | 强依赖（`LC_LOAD_DYLIB` / `LC_REEXPORT_DYLIB`）缺失数为 **0**；47 个未包含框架均为 `LC_LOAD_WEAK_DYLIB` | 零用户态库伪造工作量；`/bin/bash`（137 个库，`169.37 MiB`）、`/bin/ps`（136 个库）、`/usr/bin/curl`（137 个库）强闭包完全自洽 | 
| **重定位格式分布** | 162 个采用 `LC_DYLD_CHAINED_FIXUPS`（`ptr_format = 6`），5 个底层库采用 `LC_DYLD_INFO_ONLY` | 内核**停止**预改用户态 `__DATA`，将全部重定位与符号绑定完全移交 Ring 3 苹果原版 `/usr/lib/dyld`（入口 `0x5000`） | 
| **隐式框架拉起链** | `libSystem.B.dylib` 重导出 38 个子库，其中 `libxpc.dylib` 强链接 `CoreFoundation.framework`（连带拉入 `libobjc.A`、`libc++.1`、`libicucore`） | 哪怕仅启动 `/bin/bash`，也必须在进入 `main()` 前完整跑通 `dyld4` → `libobjc` → `_libSystem_initializer` → `CoreFoundation` 初始化链 | 
| **TLS 后端双栈支持** | `/usr/lib/libcurl.4.dylib` 同时内置 `LibreSSL`（`SSL_CTX_new`）与 `SecureTransport`，且包内自带 `/private/etc/ssl/cert.pem` | 跑通 `curl https://` 可直接走纯用户态 `LibreSSL` + `cert.pem` 验签，无需启动复杂的 `trustd` XPC 守护进程 | 

## 二、架构去伪存真与工作包裁剪决策

为避免过度设计与无效工期消耗，长期路线图对候选工作包作出如下刚性架构裁决：

| 候选方向 | 架构裁决 | 工程理由与收敛策略 | 
| ----- | ----- | ----- | 
| **`rxnu-hfs` 只读 HFS+ 驱动** | **砍掉（不做）** | HFS+ 已被现代 macOS 弃用，且根文件包已是标准目录树；直接在现有 `#![forbid(unsafe_code)]` `rxnu-apfs` 上补充约 120 行 `S_IFLNK` 符号链接记录即可生成原生 512 MiB GPT+APFS 根盘 | 
| **早期点亮 `/sbin/launchd` (PID 1)** | **延后至第六阶段** | 最小根文件包本身声明 `no launchd`；`launchd` 强耦合 `EVFILT_WORKLOOP`、Audit Token、Coalition、Sandbox `#381` 等重型私有机制。第五阶段直接采用 **XNU 单用户模式（Single-User Mode）** 由内核以 PID 1（或轻量 `init`）拉起 `/bin/bash`，对 `bootstrap_port` 返回单用户降级码即可让 `libxpc` / `libsystem_info` 自动回退读取 `/etc/passwd` 与 `/etc/resolv.conf` | 
| **每线程独立 Ring 0 内核栈切换** | **第五阶段不做，保持无栈 Continuation** | 真 XNU 自身即以无栈 Mach Continuation 闻名；RXNU 的 AHCI/NVMe 读盘为 \~20µs 同步 DMA，`#PF` 缺页无需跨线程睡眠，而 `pipe`/`tty`/`select`/`poll`/`kevent`/`socket` 均处于系统调用入口边界，直接扩展 `rxnu-bsd::sched` 现有的无栈 `Blocked*` + `WaitQueue` 状态机即可安全阻塞唤醒，省去高风险汇编栈切换 | 
| **CPU `FXSAVE` 向量上下文** | **第五阶段首优必做** | `dyld`、`libsystem_platform`（`memmove`/`bzero`）与 `CoreFoundation` 大量使用 `xmm0..xmm15`；抢占调度与信号上下文必须完整保存恢复 512B `FXSAVE` 区域 | 
| **VMA 区间树 + 文件按需 `#PF` + 共享页缓存** | **第五阶段核心底座必做** | `dyld` 标准加载动作为先 `vm_allocate` 预留整块地址再 `mmap(MAP_FIXED | MAP_PRIVATE)` 分段贴入；且 `169.37 MiB` 动态库闭包必须在全局只读 Page Cache 中按 4KiB 页惰性加载并跨进程共享物理帧 | 
| **重型面向对象 `Vnode` 树重写** | **简化为流式 APFS + RamFs Overlay** | 无需推倒重写 VFS；底层挂载基于 `ApfsStreamingVolume` 的只读流式 APFS 根层，上层叠加 `RamFs` 可写层（承接 `/tmp`、`/private/var` 与运行时写入）并加入 `S_IFLNK` 递归软链解析即可 | 

## 三、总体三期演进路线图概览（Phase V → Phase VII）

| 大阶段 | 目标版本 | 里程碑跨度 | 核心达成目标 | 预计新增代码量 | 预估工程周期 | 
| ----- | ----- | ----- | ----- | ----- | ----- | 
| **第五阶段（Phase V，已完成 ✅）** | **`v4.0.0` GA** | **M21 → M26** | 原生引导 `macOS 15.2` Base System，一字不改点亮苹果原版 `/usr/lib/dyld` (`dyld-1241.17`)、`/bin/bash` (`3.2.57(1)-release`)、`/bin/ps` 与 `/usr/bin/curl`（实机 `e1000e` HTTP/1.1 + `LibreSSL` X.509 HTTPS） | 已交付并通过双核 QEMU Q35 全量验收 | **已完成（`v4.0.0` GA）** | 
| **第六阶段（Phase VI）** | **`v5.0.0` GA** | **M27 → M30** | 双核/多核对称 Ring 3 抢占调度、`Fat Mach-O` 与 Homebrew 开发工具链兼容（`git`/`clang`/`python3`）、`EVFILT_WORKLOOP` + 原生 `launchd` 服务总线与 `x86_64` 物理真机引导 | \~`5,500` 行 Rust | 7 – 10 周 | 
| **第七阶段（Phase VII）** | **`v6.0.0` GA** | **M31 → M34** | APFS `decmpfs` 透明压缩与大盘直挂、`IOSurface` 零拷贝共享显存、轻量 Quartz/CoreGraphics 窗口合成器、音频子系统与 MAC 代码签名沙箱 | \~`6,500` 行 Rust | 10 – 14 周 | 

## 四、第五阶段详细实施计划：原生点亮 macOS 15.2 最小根文件系统（M21 → M26，`v4.0.0`）

本阶段是近期最高优先级工程主线，拆分为 **6 个边界清晰、每步均可通过双核 QEMU Q35 自动化与交互双模验证的里程碑**。

### 4.1 阶段 M21（`v3.1.0`）：CPU 浮点向量上下文、`Commpage` 19 项对齐与 1GiB 物理内存基座

* **预估工作量**：约 `380` 行代码（3 天）

* **涉及模块**：`tcb/rxnu-hal/src/{arch.rs, mm.rs}`、`kernel/rxnu-bsd/src/{commpage.rs, signal.rs}`、`scripts/run_qemu_*.sh`

* **核心工程任务**：

  1. **开启并隔离用户态 SIMD 上下文**：在 BSP 与 AP 初始化路径中显式置位 `CR0.MP`、`CR0.NE`，清除 `CR0.EM`，置位 `CR4.OSFXSR` 与 `CR4.OSXMMEXCPT`；在 `SavedRing3Context` 与信号栈 `UContextWire` 中嵌入 16 字节对齐的 512 字节 `FXSAVE64` 缓冲，在 `SYSCALL` 阻塞切换、定时器抢占中断及信号投递/恢复时执行硬件 `fxsave64` / `fxrstor64`。

  2. **对齐 macOS 15.2 核心库直读的全部 19 处 `Commpage` 偏移**：根据对 `dyld`、`libsystem_kernel`、`libsystem_platform`、`libsystem_pthread`、`libsystem_malloc` 与 `libdispatch` 的机器码实测扫描，精确填充 `0x0000_7FFF_FFE0_0000` 下的 `+0x010`（版本 14）、`+0x017`（Cache Line 64B）、`+0x01E`/`+0x020`（`CPU_CAPABILITIES64`：严格根据真实 `CPUID` 导出 `SSE2`/`SSSE3`/`SSE4.1`/`SSE4.2` 标志位，严禁虚报未启用之 `AVX512` 以防 `#UD`）、`+0x034..+0x036`（在线/物理/逻辑核数）、`+0x038`（`MEMORY_SIZE` 字节数）、`+0x044..+0x04C`（`KDEBUG` / `ATM` / `DYLD_FLAGS`）、`+0x050`（TSC 时间比例因子）、`+0x080`（近似时间）、`+0x0C0..+0x0D0`（`NEWTIMEOFDAY`）及 `+0x100..+0x108`（Boot UUID 与 `libmalloc` 配置槽）。

  3. **物理内存与 QEMU CPU 配置升级**：将 QEMU 运行配置升级为 `-m 1024M` 与 `-cpu qemu64,+ssse3,+sse4.1,+sse4.2,+xsave,+rdtscp`，验证 `FrameAllocator` 与高半区直映支持 `1 GiB` 物理空间。

* **验收门禁**：双核抢占下并发运行两个密集改写 `xmm0..xmm15` 寄存器的 Ring 3 进程 1,000 次上下文切换零寄存器串扰；`Commpage` 全部 19 处偏移通过主机单元测试与 Ring 3 读取校验。

### 4.2 阶段 M22（`v3.2.0`）：VMA 区间树、按需文件 `mmap`、全局只读页缓存与 512 MiB 流式 APFS 根盘

* **预估工作量**：约 `1,050` 行代码（1.5 周）

* **涉及模块**：`kernel/rxnu-mach/src/vm.rs`、`kernel/rxnu-apfs/src/lib.rs`、`kernel/rxnu-bsd/src/{vfs.rs, ubc.rs, syscall.rs}`、`tools/elf2macho`（新增 `pack-macos-rootfs` 模式）

* **核心工程任务**：

  1. **`TaskVmSpace` 升级为真正的 VMA 区间树**：支持任意页对齐区间的拆分（Split）、合并与 `MAP_FIXED` 局部覆盖重映射（满足 `dyld` 先 `vm_allocate` 预留整块虚拟地址、再用多次 `mmap(MAP_FIXED | MAP_PRIVATE, fd, off)` 贴入 `__TEXT` / `__DATA_CONST` / `__DATA` 的标准加载序列）；完善 `munmap` 与 `mprotect`（支持 `__DATA_CONST` / `__TPRO_CONST` 初始化后由 RW 锁为 RO）的区间切分。

  2. **文件背书 `#PF` 按需缺页与跨进程只读共享 Page Cache**：`mmap` 文件时仅登记 `(file_id, file_offset, file_len, vmsize, prot, is_private)` VMA 元数据，**0 物理页预分配**；当 Ring 3 访问触发 `#PF` 时：

     * 若为只读映射或 `MAP_PRIVATE` 读访问：优先查询全局 `UnifiedBufferCache` 物理帧表；命中则直接将同一物理帧只读映射入当前进程 `CR3`（使 137 个系统库在 `bash`、`ps`、`curl` 多进程间 100% 共享同一份物理内存），未命中则经 `ApfsStreamingVolume` 同步 DMA 读入单个 4KiB 块并填入全局缓存（对超出 `filesize` 的段尾 BSS 区间自动按规范清零）。

     * 若为 `MAP_PRIVATE` 写访问：自动触发硬件写时复制（CoW）分配私有可写物理帧。

  3. **APFS `S_IFLNK` 符号链接与流式 Overlay VFS**：在 `rxnu-apfs` 中新增 `S_IFLNK (0o120000)` inode 与目标路径存储，将 `macos15_base`（`185` 文件 + `90` 软链，`204.20 MiB`）完整打包为 `512 MiB` GPT+APFS 镜像挂载于 NVMe（或 SATA）；VFS 路径解析支持最多 16 层符号链接跳转（打通 `/etc → private/etc`、`/var → private/var`、`/tmp → private/tmp` 及全部 `.framework/Versions/Current`），新增 `#58 readlink`、`#340 lstat64`（不跟随末尾软链）、`/dev/tty` 与 `/dev/urandom` 设备节点，并以内存 `RamFs` 作为可写上层承接临时文件创建与修改。

* **验收门禁**：在 QEMU 中零内存暴涨挂载 `512 MiB` `macos15_base` 根盘，通过软链路径 `/etc/passwd`、`/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation` 准确读取并按需 `mmap(MAP_FIXED)` 映射文件，物理内存占用增幅控制在数 MiB 以内。

### 4.3 阶段 M23（`v3.3.0`）：规范 XNU `execve`、明文崩溃诊断与点亮苹果原版 `/usr/lib/dyld`

* **预估工作量**：约 `780` 行代码（1 周）

* **涉及模块**：`kernel/rxnu-bsd/src/{macho.rs, proc.rs, syscall.rs}`

* **核心工程任务**：

  1. **原生 `dyld` 双镜像 `execve` 激活路径**：当目标 `Mach-O` 含有 `LC_LOAD_DYLINKER ("/usr/lib/dyld")` 且根盘存在真实 `MH_DYLINKER` 时，内核仅按段权限（支持 `__TEXT`、`__DATA_CONST`、`__DATA`、`__DATA_DIRTY`、`__TPRO_CONST`、`__LINKEDIT` 6 段及尾页零扩展）将主程序与 `/usr/lib/dyld` 按需映射入新 `CR3`，**严禁**在内核态篡改 `__DATA` 链式指针槽；按反汇编 `dyld[0x5000]`（`mov rdi, rsp`）验证的真 XNU `KernelArgs` ABI 在用户栈顶精确构造 `[mh_execute_header_va, argc, argv..., 0, envp..., 0, apple...]`（填入 `"executable_path=..."`、`"stack_guard=0x..."`、`"malloc_entropy=0x...,0x..."`、`"ptr_munge=0x..."`），直接跳入 `dyld_base + LC_UNIXTHREAD.rip (0x5000)`。

  2. **第一优先级诊断利器（`#520/#521` Payload 解码器）**：完整实现 BSD `#520 terminate_with_payload`、`#521 abort_with_payload` 与 `#323 __pthread_kill` 的内核串口明文解码输出（直接打印 `dyld` / `libSystem` 报错的 `namespace`、`code`、缺失库路径与错误描述字符串），彻底告别黑盒盲调。

  3. **`dyld4` 磁盘回退热路径系统调用**：配置 `#294 shared_region_check_np` 在无共享缓存模式下返回 `EINVAL` 使 `dyld4` 自动切入磁盘独立 `.dylib` 加载分支；补齐 `#169 csops` / `#170 csops_audittoken`、`#92 fcntl`（`F_GETPATH=50`、`F_ADDFILESIGS_RETURN=97`、`F_CHECK_LV=98`、`F_SPECULATIVE_READ=101`）、`#345/#346/#347 statfs64/fstatfs64/getfsstat64`、`#220 getattrlist`、`#75 madvise`、`#327 issetugid` 与 `#483 csrctl`。

* **验收门禁**：在 QEMU 中执行 `execve("/bin/ps")` 或 `execve("/bin/bash")`，真实苹果 `/usr/lib/dyld` 成功自举，支持 `DYLD_PRINT_LIBRARIES=1` 在串口实时打印出递归加载 `libSystem.B.dylib` 及 130+ 个动态库并完成全部 `ptr_format=6` 链式重定位与 `LC_DYLD_INFO_ONLY` 绑定，顺利进入 C++ / ObjC / `libSystem` 初始化阶段。

### 4.4 阶段 M24（`v3.4.0`）：Mach VM/Port Traps、`libobjc` / `CoreFoundation` 初始化与单用户降级通关

* **预估工作量**：约 `1,050` 行代码（1.5 – 2 周）

* **涉及模块**：`kernel/rxnu-mach/src/{lib.rs, vm.rs, wire.rs}`、`kernel/rxnu-bsd/src/{syscall.rs, sched.rs}`

* **核心工程任务**：

  1. **补齐 `_kernelrpc` Mach Traps 与核心 Mach MIG 子集**：在 `rxnu-bsd` / `rxnu-mach` 中实现 `libsystem_malloc` 与 `dyld` 必调的 Mach Traps `#10` (`_kernelrpc_mach_vm_allocate_trap`)、`#12` (`_kernelrpc_mach_vm_deallocate_trap`)、`#14` (`_kernelrpc_mach_vm_protect_trap`)、`#15` (`_kernelrpc_mach_vm_map_trap`)、`#16..#25` (`_kernelrpc_mach_port_allocate/deallocate/mod_refs/insert_right/construct/destruct/guard`)、`#36` (`semaphore_wait_trap` / `signal`)、`#59/#61` (`swtch_pri` / `thread_switch`)、`#89` (`mach_timebase_info_trap`)；在 `mach_msg` / `mach_msg2` 路由器中补齐最小必需 MIG 例程（`host_info` / `host_get_clock_service`、`task_info` / `task_get_special_port`、`mach_vm_region` / `mach_vm_map`、`thread_get_state`）。

  2. **`libsystem_pthread` 与 `*_nocancel` 系统调用族**：实现 `#366 bsdthread_register`（保存用户态 `threadstart` / `wqthread` 入口与 `pthsize` 偏移）、`#372 thread_selfid`、`#367/#368 workq_open/workq_kernreturn` 最小可用实现，以及 `libsystem_c` / `CoreFoundation` 大量调用的 `#396..#423` `*_nocancel`（`read_nocancel`、`write_nocancel`、`open_nocancel`、`close_nocancel`、`fcntl_nocancel`、`select_nocancel`、`wait4_nocancel`）直接映射。

  3. **无 `launchd` 单用户模式 `libxpc` / `libsystem_secinit` / `libsystem_info` 平滑降级**：在进程 `TASK_BOOTSTRAP_PORT` 上提供内置单用户模式 MIG/XPC 降级响应（并在 `sysctl` `kern.singleuser=1` 中显式声明单用户态），使 `_libSystem_initializer` → `_xpc_initializer` → `_libsecinit_initializer` → `__CFInitialize` 全链路零 `abort` 通过，并让 `libsystem_info`（`getpwuid` / `getpwnam` / `getaddrinfo`）自动回退读取 `/private/etc/passwd`、`/private/etc/hosts` 与 `/private/etc/resolv.conf`。

* **验收门禁**：完整通过 `libobjc`、`libSystem`、`libxpc` 与 `CoreFoundation` 全部全局初始化函数，苹果官方编译的二进制正式进入 `main()` 并执行标准 `stdout` 输出与干净 `exit(0)`。

### 4.5 阶段 M25（`v3.5.0`）：点亮苹果原版 `/bin/bash` 交互环境与 `/bin/ps` 进程监控

* **预估工作量**：约 `520` 行代码（1 周）

* **涉及模块**：`kernel/rxnu-bsd/src/{syscall.rs, sched.rs, ipc_tty.rs, proc.rs}`

* **核心工程任务**：

  1. **原版 `/bin/bash` 与 `libncurses.5.4` 补全**：补齐 `#23/#24/#25/#43/#47/#126/#127`（`setuid`/`getuid`/`geteuid`/`getegid`/`getgid`/`setreuid`/`setregid`）、`#194/#195`（`getrlimit`/`setrlimit`，返回充足栈与文件描述符上限 `RLIMIT_NOFILE=256`）、`#93 select`（对接通用无栈 `BlockedSelect` 状态机，同时监听串口/PTY、管道与超时）、完整读写掩码的 `#48 sigprocmask`、`#117 getrusage`、`#116 gettimeofday` 以及 `/usr/share/terminfo/78/xterm-256color` 读取支持；确保 `bash` 下的 `fork` + `execve` + 多级管道 + `Ctrl-C` 前台进程组信号回收闭环稳定。

  2. **原版 `/bin/ps` 二进制进程表 ABI**：实现 `#336 proc_info`（支持 `PROC_PIDLISTPIDS`、`PROC_PIDTBSDINFO`、`PROC_PIDTASKALLINFO`、`PROC_PIDPATHINFO`）并将 `SYS_SYSCTL` `[CTL_KERN=1, KERN_PROC=14, ...]` 升级为标准 Darwin `x86_64` **648 字节 `struct kinfo_proc`** 二进制数组输出（填充 `kp_proc.p_pid`、`p_comm`、`p_stat`、`kp_eproc.e_pcred`、`e_ucred.cr_uid`、`e_pgid`、`e_tdev` 对应 `/dev/console`）。

* **验收门禁**：RXNU 启动后直接进入苹果原版 `bash-3.2#` 交互提示符（同时支持 `COM1` 串口与 8×16 `VT100 GOP` 屏幕），在原版 `bash` 中运行内建语法、脚本、管道，并直接敲击 `/bin/ps aux` 准确打印出内核实时进程表。

### 4.6 阶段 M26（`v4.0.0` GA）：物理网卡 Socket 实时桥接与点亮苹果原版 `/usr/bin/curl`（HTTP + HTTPS）

* **预估工作量**：约 `550` 行代码（1 周）

* **涉及模块**：`kernel/rxnu-net/src/lib.rs`、`drivers/drv-intel-e1000e`、`kernel/rxnu-bsd/src/{syscall.rs, kqueue.rs, sched.rs}`

* **核心工程任务**：

  1. **BSD Socket ↔ Intel `e1000e` 物理收发环实时桥接**：将 `rxnu-net::NetStack` 的 `nic_tx_queue` 与 `drv-intel-e1000e` 硬件 TX/RX 环及 MSI-X `Vector 0x34` 中断正式打通；支持基于 DHCP 租约（`10.0.3.15`，网关 `10.0.3.2`，DNS `10.0.3.3`）的外网路由转发、ARP 自动解析缓存、非阻塞 TCP `connect`（`EINPROGRESS` → 三次握手完成后触发 `poll`/`select`/`kqueue EVFILT_WRITE` 就绪）及并发多套接字收发阻塞唤醒。

  2. **`libcurl.4` 与网络框架系统调用补齐**：完善 `#105 setsockopt` 与 `#118 getsockopt`（真实返回 `SO_ERROR`、`SO_NREAD`、`SO_RCVBUF`/`SO_SNDBUF`、`TCP_NODELAY`、`SO_NOSIGPIPE`）、`#31 getpeername`、`#32 getsockname`、`#27 recvmsg` / `#28 sendmsg`（供 `libsystem_info` DNS 解析与 `libcurl` 使用），并在 `kqueue` 中新增 `EVFILT_TIMER (-7)` 毫秒级超时过滤器。

  3. **HTTP 与 HTTPS 端到端闭环**：在 `/private/etc/profile` 默认导出 `CURL_SSL_BACKEND=openssl`（引导 `libcurl.4.dylib` 启用内置纯用户态 `LibreSSL` 后端与 `/private/etc/ssl/cert.pem` 根证书包，配合 `#500 getentropy` 与 `/dev/urandom` 硬件熵源），无需 `trustd` 守护进程即可完成完整 TLS 1.2 / 1.3 证书链校验与加密传输。

* **验收门禁（`v4.0.0` GA 发布标志）**：在双核 QEMU Q35 的苹果原版 `/bin/bash` 交互环境中，直接执行 `/usr/bin/curl -v http://...` 与 `/usr/bin/curl -v https://...` 经 `e1000e` 千兆网卡成功抓取外部及本地服务响应并校验退出码 `0`。

### 4.7 第五阶段（M21 → M26，`v4.0.0` GA）实机 QEMU Q35 验收实测记录（已全部达成 ✅）

在双核 QEMU Q35（`-smp 2 -m 1024M -device intel-iommu` + `NVMe` + `xHCI` + `Intel e1000e` + 512 MiB 流式 APFS `macOSBaseHD`）环境下，52 项主机单元测试与 Phases 1–26 全量硬件闭环测试一次性通过（`exit code 33`，上层 crate 100% `#![forbid(unsafe_code)]`，0 编译警告）：

* **M21 (`v3.1.0`)**：BSP+AP 双核 `FXSAVE64`/`FXRSTOR64` 512B 向量上下文、XNU `SIDT` CPU 编号、`Commpage` v14 全部 19 处偏移与 `1 GiB` 物理内存验证通过。
* **M22 (`v3.2.0`)**：VMA 区间拆分合并、按需文件 `#PF` `mmap` + 跨进程 `SharedFilePageCache`、16 层 `S_IFLNK` 软链解析与 512 MiB 流式 APFS `macOSBaseHD` 挂载（仅读取 19 个元数据块 / 25 次 DMA、0 文件帧预拷贝）验证通过。
* **M23 (`v3.3.0`)**：标准 XNU 双镜像按需缺页 `execve`（`MH_EXECUTE` + `/usr/lib/dyld @ 0x108000000 -> _dyld_start 0x108005000`、`8 MiB` 惰性用户栈、8 键 `apple[]`）与 `#520/#521` 明文诊断器验证通过，苹果原版 `dyld-1241.17` 磁盘回退动态链接成功。
* **M24 (`v3.4.0`)**：严格遵循 XNU `osfmk/ipc/ipc_entry.h` `MACH_PORT_MAKE` 编码（满足 `os_unfair_lock` 与 `libdispatch` `DLOCK_OWNER_MASK`）、`_kernelrpc` Mach Traps（含 `#50 thread_get_special_reply_port`、`#41/#42` `ip_context` 与 `mach_msg_mac_trailer_t`）、5 大 Mach MIG 子系统（含 `TASK_AUDIT_TOKEN`）与 `XPC_NULL_BOOTSTRAP` 单用户初始化全部跑通，`libSystem.B` + `libobjc.A` + `CoreFoundation` + `libxpc` 零崩溃进入 `main()`。
* **M25 (`v3.5.0`)**：精确对齐 Darwin 16B `struct sigaction` `oact` ABI 与 648B `struct kinfo_proc` `sysctl` + `KERN_PROCARGS2` + `#336 proc_info`；一字不改运行苹果原版 `/bin/ps -ax` 与 `/bin/bash`（`BASH_VERSION=3.2.57(1)-release`，验证 `#!/bin/bash` shebang、`fork+execve+wait4_nocancel`、多级管道 `|` 与 `$(...)` 命令替换）并以退出码 `0` 完成。
* **M26 (`v4.0.0` GA)**：打通 `rxnu-net::NetStack` (`10.0.3.15`) ↔ `drv-intel-e1000e` 物理网卡实时收发桥接（含 ARP 自动应答、网关路由、多 MSS `<=1400B` TCP 分段、POSIX `fdalloc` 最小空闲 FD 复用、全双工 `socketpair`、LP64 32 位 `timeval.tv_usec` 与进程级隐式 `KEVENT_FLAG_WORKQ` `kqueue`）；一字不改通过苹果原版 `/bin/bash` 调用 `/usr/bin/curl` 完成实机 `e1000e` UDP DNS、HTTP/1.1 以及 `LibreSSL` X.509 根证书 + SAN 严格验签的 HTTPS 加密抓取（`Intel VT-d FSTS = 0`）。

## 五、第六阶段远期规划：多核对称调度、开发工具链与 `launchd` 服务生态（M27 → M30，`v5.0.0`）

在 `v4.0.0` 达成苹果原生 `bash + ps + curl` 生产可用基线后，第六阶段向完整多核服务器/开发工作站操作系统演进：

1. **阶段 M27（`v4.1.0`）—— 对称多核（SMP）Ring 3 抢占调度与跨核 TLB Shootdown**：

   * 将 Ring 3 进程调度器从 BSP 单核时间片扩展至全部在线 AP 核心并行执行用户线程；实现 `UserPmap` `munmap`/`mprotect`/CoW 页表修改时的跨核 IPI **TLB Shootdown** 同步协议，使多线程编译与并发服务吃满多核物理算力。

2. **阶段 M28（`v4.2.0`）—— Universal `Fat Mach-O` 支持与原生开发工具链兼容**：

   * 在 `rxnu-bsd::macho` 中支持 `0xCAFEBABE` / `0xCAFEBABF` 胖二进制自动提取 `x86_64` Slice，并引入内核态 `rxnu-fat32`（VFAT 长文件名可读写驱动）以便直接通过 FAT32 数据盘导入标准 macOS / Homebrew 工具包（如 `git`、`vim`、`python3`、`make`、`clang`）。

3. **阶段 M29（`v4.3.0`）—— `EVFILT_WORKLOOP`、Mach 端口通知与原生服务守护体系**：

   * 补齐 `libdispatch` 高并发工作环（`kevent_id` / `EVFILT_WORKLOOP` / `EVFILT_MACHPORT`）、Mach Port Set 与 `MACH_NOTIFY_NO_SENDERS` / `DEAD_NAME` 生命周期通知、完整 `posix_spawnattr` / `file_actions`，支撑苹果原生 `/sbin/launchd`（或 100% XPC 协议兼容的纯 Rust `rxlaunchd`）作为 PID 1 管理后台多守护进程。

4. **阶段 M30（`v5.0.0` GA）—— `x86_64` 物理真机部署与外设驱动矩阵**：

   * 提供一键生成物理 UEFI / OpenCore 启动 U 盘工具；强化 `drv-nvme` 多队列中断合并与写持久化、补齐 `bus-xhci` USB Mass Storage（BOT/UASP）与 USB HID 鼠标滚轮驱动、扩展 Intel `igc`（I225/I226 2.5GbE）物理网卡支持及 ACPI S5/Reboot 真机电源控制。

## 六、第七阶段远期愿景：图形桌面合成、多媒体与安全沙箱（M31 → M34，`v6.0.0`）

1. **阶段 M31（`v5.1.0`）—— APFS `decmpfs` 透明解压与原厂 macOS 数据卷直挂**：支持 APFS 扩展属性与 `LZVN` / `LZFSE` / `Zlib` `decmpfs` 透明压缩文件读取，允许直接只读挂载未经解包的原厂 macOS 系统卷。

2. **阶段 M32（`v5.2.0`）—— `IOSurface` 跨进程零拷贝显存与轻量图形合成器**：基于 `rio-kit` 与 `drv-gop-fb`（及 VirtIO-GPU 2D/3D）实现 `IOSurface.framework` 内核 `IOUserClient`，支撑多窗口帧缓冲零拷贝合成与图形终端模拟器。

3. **阶段 M33（`v5.3.0`）—— PCIe Intel HDA / VirtIO-Sound 音频子系统**：基于 `rio-kit` `IOAudioEngine` 模型提供低延迟 PCM 环形 DMA 音频播放能力。

4. **阶段 M34（`v6.0.0` GA）—— 代码签名校验与细粒度权限沙箱**：在 `rxnu-crypto`（SHA-256 / Ed25519）基础上实现 `LC_CODE_SIGNATURE` CodeDirectory 页哈希按需校验（CS Validation）与进程级 VFS/网络访问控制策略。

## 七、全生命周期架构红线与工程纪律

1. **Framekernel 零破窗铁律**：无论功能如何扩展，100% 硬件 `unsafe` 代码永远严格限制在 `tcb/rxnu-hal` 最小可信计算基内（如 M21 的 `fxsave64`/`fxrstor64` 与 M27 的跨核 TLB IPI）；所有上层内核模块、VMA、文件系统、网络栈、MIG 服务与硬件驱动一律维持 `#![forbid(unsafe_code)]` 与 **零编译警告**。

2. **双轨回归门禁**：每一里程碑提交前，必须同时通过（a）主机端全量 `cargo test` 单元测试、（b）既有 M1–M20 自研用户态回归套件零退化，以及（c）基于 `macos15_base` 根盘的双核 QEMU Q35 实机启动验收脚本。

3. **资产与版权隔离纪律**：苹果官方 `macOS 15.2` 二进制根文件系统（`macos15_base/` 及生成的 `.img` 根盘镜像）严格通过 `.gitignore` 隔离在本地构建环境与测试脚本中，绝不提交或推送至公开 GitHub 代码仓库；仓库仅托管 100% 纯自研开源 Rust 内核、驱动、工具源码与自动化打包脚本。