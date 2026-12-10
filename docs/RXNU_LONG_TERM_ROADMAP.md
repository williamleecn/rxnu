# RXNU 长期架构演进与工程实施总计划（v3.0 → v7.0）

**文档版本**：2026-12-10 `v6.1.0`（第八阶段 Phase VIII **M36 → M40** 正式立项，里程碑 **M36** 已完成交付验收）

**当前代码基线**：`v6.1.0`（已完成阶段 **M1–M36**，全面落实三项强制 Rust 代码规范与 `v4` 架构审查全部 P0–P2 整改项；在 4 核 `2048 MiB` QEMU Q35 + Intel VT-d IOMMU + 动态 `.rkext` `64 KiB` 多 PRDT SG-DMA SATA AHCI + Intel `e1000e` 实机环境下直接挂载苹果官方 `BaseSystem_15.2_24C101.dmg` 提取的完整 HFS+ v4 根卷，由 `PID 0 kernel_task` 原生拉起一字不改的苹果官方 `/sbin/launchd` 作为 `PID 1`，通过 4 核统一 Per-CPU 抢占运行队列与零拷贝 B-Tree 节点/双模正负路径/`64 KiB` 簇预读缓存将纯软件 TCG 冷启动耗时从 `58.0s` 压缩至 `23.51s`，完整运行 `/bin/launchctl`、`/bin/bash`、`/bin/sh`、`/bin/dash`、`/bin/ps`、`/usr/bin/uname`、`/usr/bin/sw_vers`、`/bin/ls`、`grep`/`sed`/`awk`、`vi`、`tar`、`find`、`/usr/bin/curl` HTTP/1.1 与 ECDSA TLS 1.3 HTTPS 及 `/sbin/reboot`）

**目标用户态基线**：苹果官方 `macOS 15.2 (Build 24C101)` `BaseSystem_15.2_24C101.dmg` 完整 HFS+ v4 根文件系统（`54,920` 个文件、`12,466` 个目录、`167` 个原生 LaunchDaemons `.plist`，零 RAM 预加载按需挂载）及可读写持久化 APFS / VFAT 数据卷

## 一、现状基线与核心战略演进

经过第一至第七阶段（M1–M35，`v0.5.0` → `v6.0.0` GA）建设，RXNU 建成了严格遵循 **Framekernel** 安全隔离范式的 `x86_64` 多核操作系统内核（底层硬件 `unsafe` 100% 收敛于 `tcb/rxnu-hal` 与 `boot/`，上层全部内核与驱动 crate 强制开启 `#![forbid(unsafe_code)]` 且零编译警告），并实现了由 `PID 0 kernel_task` 直接从 `BaseSystem_15.2_24C101.dmg` 启动原厂 `/sbin/launchd`（`PID 1`）接管系统服务生命周期与多 Shell 交互环境的跨越。

在此基础上，**第八阶段（Phase VIII，M36–M40，`v6.1.0` → `v7.0.0` GA）** 聚焦于打通 `BaseSystem_15.2_24C101.dmg` 中沉睡的原厂 XPC 系统守护进程生态、完整的扩展属性与 `decmpfs` 透明解压体系、完备的 POSIX 终端作业控制与原厂 `/usr/sbin/sshd` 远程会话，以及 `LC_CODE_SIGNATURE` 代码签名校验与 `IOSurface` 跨进程零拷贝帧缓冲架构。目前首站里程碑 **M36（`v6.1.0` ✅）** 已完成实机验收。

### 1.1 `BaseSystem_15.2_24C101.dmg` 原厂根卷实测资产画像

| 审计维度 | 实测指标 | 架构影响与落地红利 |
| ----- | ----- | ----- |
| **卷格式与目录规模** | GPT + Apple `HFS+` v4（`4 KiB` 分配块，`54,920` 个文件，`12,466` 个目录） | `rxnu-hfsplus` 驱动配备零拷贝 `Arc<[u8]>` B-Tree 节点缓存、正负双模路径缓存与 `64 KiB` 连续簇预读，零文件预读秒级挂载 `/` |
| **原厂系统工具与守护进程** | `/bin`（`33` 个）、`/sbin`（`74` 个）、`/usr/sbin`（`70` 个）、`LaunchDaemons`（`167` 个 `.plist`） | 镜像内原生具备 `notifyd`、`logd`、`cfprefsd`、`dirhelper`、`configd`、`mDNSResponder`、`trustd`、`diskarbitrationd`、`sshd`、`ifconfig`、`ping`、`diskutil`、`ioreg` 等完整组件 |
| **共享缓存解耦度** | BaseSystem 内全部核心二进制与 `.dylib` / `.framework` 独立落盘，强依赖闭包完整 | 苹果原版 `/usr/lib/dyld`（`dyld-1241.17`）通过按需缺页 `#PF` 与确定性跨进程 `GLOBAL_FILE_PAGE_CACHE` 零拷贝共享只读物理页 |
| **`PID 1` 监督器架构** | `/sbin/launchd`（`Darwin Bootstrapper 7.0.0`，`UUID 2ECF7810-98BB-3B75-A7DC-2C65370C7991`） | `PID 0 kernel_task` 以空初始 FD 表生成 `PID 1 /sbin/launchd`，自动通过 `corecrypto.dylib` 22 项 `FIPS_POST` 自检并由 `xpcproxy` 拉起受管服务 |

## 二、架构审查闭环与核心技术决策

| 架构议题 | 架构裁决与落地状态 | 工程依据与实测效果 |
| ----- | ----- | ----- |
| **`v4` 架构审查 P0/P1 安全与资源短板** | **第七阶段 M31/M32 100% 整改闭环 ✅** | TCB 分级 Slab+FreeList 可回收堆、`iretq`/`sysretq` 规范地址与 `RFLAGS` 净化、ChaCha20 CSPRNG、`setuid` `EPERM` 校验、两级 `FdTable -> Arc<OpenFile>`、完整 1..=31 信号位图与孤儿进程重挂载至 `PID 1` |
| **Apple `TN1150` `rxnu-hfsplus` 驱动** | **第七阶段 M33 落地，M36 深度提速 ✅** | 纯安全 Rust 实现 Catalog / Extents Overflow B-Tree；M36 引入 `Arc<[u8]>` 零拷贝节点缓存、正负双模路径缓存与 `64 KiB` 簇预读 + AHCI `16-PRDT` SG-DMA |
| **原厂 `/sbin/launchd` 作为 `PID 1`** | **第七阶段 M34/M35 实机闭环 ✅** | 遵循 XNU `PID 0 kernel_task` + `PID 1 /sbin/launchd` 规范模型，补齐跨任务 `ipc_kmsg` 端口权限与 OOL 内存转换、`MACH_RCV_LARGE` 非破坏性探测、`#25 ipc_right_destruct` 与 `libdispatch` Workloop 线程池 |
| **4 核 Per-CPU 抢占调度与工作窃取合一** | **第八阶段 M36 已完成 ✅** | `SchedulerInner` 集成 `SmpPreemptBalancer`（4 核独立双端就绪队列、最繁忙远端核尾部工作窃取与防自窃取公平轮转），同步维护每核派发计数与线程亲和性 |
| **多核 Ring 0 栈与跨核页表同步** | **第六阶段 M27 已完成 ✅** | Per-CPU GDT、`Tss64`、`PER_CPU_GS_SCRATCH` 与 `Vector 0x43` 跨核 IPI TLB Shootdown |

## 三、总体四期演进路线图概览（Phase V → Phase VIII）

| 大阶段 | 目标版本 | 里程碑跨度 | 核心达成目标 | 交付状态 |
| ----- | ----- | ----- | ----- | ----- |
| **第五阶段（Phase V，已完成 ✅）** | **`v4.0.0` GA** | **M21 → M26** | 原生引导 `macOS 15.2` 最小根盘，一字不改点亮苹果原版 `/usr/lib/dyld`、`/bin/bash`、`/bin/ps` 与 `/usr/bin/curl` HTTP/HTTPS | **已完成（`v4.0.0` GA）** |
| **第六阶段（Phase VI，已完成 ✅）** | **`v5.0.0` GA** | **M27 → M30** | 4 核 SMP Ring 3 调度与跨核 TLB Shootdown、`psynch_*` + Universal `Fat Mach-O` + 可读写 FAT32、`EVFILT_WORKLOOP` + Port Set、USB 3.0 存储与 Intel 2.5GbE | **已完成（`v5.0.0` GA）** |
| **第七阶段（Phase VII，已完成 ✅）** | **`v6.0.0` GA** | **M31 → M35** | `v4` 架构审查全面加固、`rxnu-hfsplus` 直挂 `BaseSystem_15.2_24C101.dmg`、跨进程 `ipc_kmsg`、原厂 `/sbin/launchd`（`PID 1`）+ `xpcproxy` 服务管理与常用 Shell/工具链全量跑通 | **已完成（`v6.0.0` GA）** |
| **第八阶段（Phase VIII，推进中 🚀）** | **`v7.0.0` GA** | **M36 → M40** | 4 核 SMP 抢占调度合一与 `64 KiB` SG-DMA 启动提速（M36 ✅）、原厂核心 XPC 守护进程群与网络工具（M37 ✅）、扩展属性/`decmpfs` 透明解压与 Firmlink 双卷架构（M38）、完整终端作业控制与原厂 `sshd`（M39）、`LC_CODE_SIGNATURE` 代码签名校验与 `IOSurface` 图形栈（M40） | **推进中（M36 `v6.1.0`、M37 `v6.2.0` 已完成 ✅）** |

## 四、第五至第七阶段实施回顾（M21 → M35，`v4.0.0` → `v6.0.0` GA ✅）

* **Phase V（M21 → M26，`v4.0.0` GA ✅）**：完成 BSP+AP `FXSAVE64`/`FXRSTOR64` 512B 向量上下文、`Commpage` v14 全部 19 处偏移、VMA 区间树与跨进程 `SharedFilePageCache`、标准 XNU 双镜像按需缺页 `execve`（`/usr/lib/dyld` `dyld-1241.17`）、5 大 Mach MIG 子系统、648B `kinfo_proc` 以及 `rxnu-net` ↔ `drv-intel-e1000e` 实机 HTTP/1.1 与 `LibreSSL` HTTPS 通信。

* **Phase VI（M27 → M30，`v5.0.0` GA ✅）**：完成 4 核 Per-CPU GDT/TSS/`swapgs` 与 `Vector 0x43` 跨核 TLB Shootdown、`libpthread` `psynch_*` 同步原语、`0xCAFEBABE` Universal `Fat Mach-O` 加载、可读写 `rxnu-fat32`、`EVFILT_WORKLOOP` + Mach Port Set、`SparseFrameAllocator` 64 GiB 物理内存归一化、`drv-usb-storage` USB 3.0 存储、`drv-intel-igc` 2.5GbE 驱动及一键物理 U 盘镜像构建器。

* **Phase VII（M31 → M35，`v6.0.0` GA ✅）**：完成 TCB 9 级 Slab+FreeList 可回收分配器、Ring 3 `iretq`/`sysretq` 规范地址与 `RFLAGS` 净化、ChaCha20 CSPRNG、两级 `FdTable -> Arc<OpenFile>`、1..=31 完整信号位图与孤儿重挂载、纯安全 Rust `rxnu-hfsplus` 驱动（直挂 `BaseSystem_15.2_24C101.dmg`）、跨任务 `ipc_kmsg` 引擎、非破坏性 `MACH_RCV_LARGE`、`#25 ipc_right_destruct`、`libdispatch` Workloop TSD 并发与原厂 `/sbin/launchd`（`PID 1`）端到端自举。

## 五、第八阶段实施规划与交付进展：多核性能跃升、原厂 XPC 守护进程群、透明压缩双卷、SSH 终端与代码签名/图形栈（M36 → M40，`v6.1.0` → `v7.0.0` GA）

### 5.1 阶段 M36（`v6.1.0` ✅ 已完成）：4 核 Per-CPU 抢占调度合一、`64 KiB` 多 PRDT SG-DMA 与冷启动大幅提速

* **核心交付模块**：`drivers/drv-q35-ahci-rkext/src/{consts.rs, lib.rs}`、`kernel/rxnu-hfsplus/src/{consts.rs, cache.rs, btree.rs, lib.rs}`、`kernel/rxnu-bsd/src/{sched/smp_preempt.rs, sched/mod.rs, vfs/hfsplus_mount.rs}`、`kernel/rxnu-kernel/src/production_boot.rs`、`kernel/rxnu-hfsplus/tests/m36_cache_cluster_tests.rs`、`kernel/rxnu-bsd/tests/m36_smp_preempt_tests.rs`。

* **已验证工程成果**：

  1. **4 核统一 Per-CPU 抢占运行队列与工作窃取负载均衡（`SmpPreemptBalancer`）**：将 `SchedulerInner` 升级为按 `MAX_SMP_CPUS` 维护独立双端就绪队列（`[VecDeque<u64>; MAX_SMP_CPUS]`），本地核前端 `O(1)` 弹出等待同伴任务，空闲核自动从最繁忙远端核尾部执行工作窃取（Work-Stealing）并杜绝刚被抢占线程优先于就绪同伴被自窃取，实时记录每核派发计数与线程 CPU 亲和性。

  2. **动态 `.rkext` SATA AHCI `16-PRDT`（`64 KiB`）Scatter-Gather DMA 与 VT-d 精确映射**：按规范抽离 `drv-q35-ahci-rkext/src/consts.rs`，将 `AhciDmaRing` 升级为 16 页物理内存池（单条硬件命令支持 `1..=16` 个 `4 KiB` PRDT 描述符、单次 `64 KiB` DMA 传输），导出 `DataPagesIOVA` 并在 `production_boot.rs` Intel VT-d Domain 6 中精确建立 IOVA 页映射（实机 `VT-d FSTS == 0`）。

  3. **`rxnu-hfsplus` 零拷贝节点缓存、正负双模路径缓存、`64 KiB` 簇预读与 VFS 零分配快速路径**：消除 B-Tree 查找中的节点 `Vec<u8>` 深拷贝（升级为 `Arc<[u8]>` `BTreeNodeLruCache`）与非目标父目录的 `UTF-16BE` 冗余解码；同时缓存 `follow_leaf = false/true` 正向命中与 `NotFound` 负向查询（`8,192` 项 `DentryLruCache` + `4,096` 项 `PathLruCache`），配合连续 Extent `64 KiB` 整簇预读与 `RamFs::resolve_with_mounts` 零堆分配快速路径，将 4 核 QEMU 纯软件 TCG 模式下 `PID 1 /sbin/launchd -> console ready` 冷启动耗时从 `~58.0s` 压缩至 **`23.51s`**（降幅 **`59.5%`**，提速 **`2.47x`**），全仓 `86` 项主机集成测试、M1–M30 全量回归与原厂 `launchd` 实机套件 100% 通过。

### 5.2 阶段 M37（`v6.2.0` 下一执行目标 🎯）：原厂核心 XPC 系统守护进程群点亮与原生网络/系统诊断工具集

* **工程目标**：消除当前用户态命令启动时的 `failed lookup: com.apple.logd / notification_center / cfprefsd / dirhelper / configd` 降级回退，使 `PID 1 /sbin/launchd` 原生托管运行 `BaseSystem` 核心守护进程群，并跑通原厂网络与系统配置工具。

* **核心交付计划**：

  1. **原厂 XPC 守护进程群解锁**：补齐 `/dev/oslog` 与 `os_log` 共享环形缓冲接口、POSIX 共享内存 `shm_open`（`#266`）/ `shm_unlink`（`#267`）（支撑 `notifyd` 跨进程通知表）以及 `audit_session_self` / `NECP` 桩接口，由 `launchd` 按需拉起原厂 `notifyd`、`logd`、`cfprefsd`、`dirhelper`、`configd`、`mDNSResponder` 与 `trustd`。

  2. **路由与系统控制套接字及原厂网络工具**：实现 `AF_ROUTE` / `PF_SYSTEM`（`SYSPROTO_CONTROL` / `SYSPROTO_EVENT`）、`ioctl(SIOCGIFCONF / SIOCGIFFLAGS / SIOCGIFADDR / SIOCGIFNETMASK)` 与 `sysctl(NET_RT_DUMP / NET_RT_IFLIST2)`，一字不改跑通 `/sbin/ifconfig`、`/sbin/ping`、`/sbin/route`、`/usr/sbin/scutil`、`/usr/sbin/sysctl -a` 及基于 Apple `SecureTransport` + `trustd` 的原生 TLS 校验。

### 5.3 阶段 M38（`v6.3.0` 规划）：HFS+/APFS 扩展属性、`decmpfs` 透明解压、Firmlink 持久化双卷与磁盘管理栈

* **工程目标**：对齐现代 macOS 只读系统卷 + 可写 `/System/Volumes/Data` Firmlink 持久化双卷架构，消除 `bsdtar` 时间戳告警并打通原厂存储与 IORegistry 诊断工具链。

* **核心交付计划**：

  1. **Attributes B-Tree 与 `com.apple.decmpfs` 透明解压**：在 `rxnu-hfsplus` 与 `rxnu-apfs` 中实现扩展属性 B-Tree，接通 `#234 getxattr`、`#235 fgetxattr`、`#236 setxattr`、`#240 listxattr`，并实现 Apple `decmpfs`（`cmpf` 魔数，Type 3/4 `zlib` 与 Type 7/8 `LZVN`）透明按需解压读取。

  2. **Firmlink 双卷持久化与文件系统元数据系统调用**：挂载持久化可读写 CoW APFS 数据卷至 `/System/Volumes/Data`，打通 `/Users`、`/Library`、`/private/var` Firmlink 双向透明穿越；补齐 `futimens` / `utimensat` / `utimes` / `setattrlist` 与真实 `statfs64` / `fstatfs64` / `getfsstat64`，跑通 `/sbin/mount`、`/bin/df -h`、`/usr/sbin/ioreg -l` 与 `diskarbitrationd` + `/usr/sbin/diskutil list`。

### 5.4 阶段 M39（`v6.4.0` 规划）：完备 POSIX 终端行规程、作业控制、物理 GOP+xHCI 终端与原厂 `/usr/sbin/sshd`

* **工程目标**：将终端子系统从基础流转发升级为完整的 BSD 终端行规程与会话/进程组作业控制引擎，点亮原厂 OpenSSH 服务与物理图形控制台。

* **核心交付计划**：

  1. **完整 TTY 行规程与 Shell 作业控制**：完整实现 `struct termios`（`ICANON`、`ECHO`、`ISIG`、`ICRNL`、`ONLCR`、`VMIN`/`VTIME`）、会话与控制终端管理（`setsid`、`setpgid`、`TIOCSCTTY`、`TIOCSPGRP`、`TIOCGPGRP`、`TIOCGWINSZ`）及 `Ctrl-C`（`SIGINT`）/ `Ctrl-Z`（`SIGTSTP`）/ `fg` / `bg`，一字不改支持 `/bin/stty -a` 与全屏交互式 `/usr/bin/vi`。

  2. **物理 GOP+xHCI 交互控制台与原厂 `/usr/sbin/sshd`**：将 `bus-xhci` USB HID 键盘输入与 `drv-gop-fb` `1280x800` VT100 渲染器接入 `/dev/ttyv0`，并由 `launchd` 托管 `BaseSystem` 自带 `ssh.plist`（`/usr/sbin/sshd` + `/usr/bin/ssh-keygen`），实现宿主机真实 `ssh root@...` 多会话远程登录。

### 5.5 阶段 M40（`v7.0.0` GA 收官规划）：`LC_CODE_SIGNATURE` 代码签名校验、`drv-virtio-gpu` + `IOSurface` 零拷贝图形栈与发布验收

* **工程目标**：补齐 Darwin 安全子系统核心拼图（Mach-O 代码签名与 Entitlements 授权体系）及跨进程零拷贝图形共享显存底座，完成 `v7.0.0` GA 正式发布。

* **核心交付计划**：

  1. **Mach-O `LC_CODE_SIGNATURE` 与 `#169 csops` 真实解析**：在 `#![forbid(unsafe_code)]` 下解析 `CS_SuperBlob`（`0xFADE0CC0`）、`CS_CodeDirectory`（在 `#PF` 缺页路径按需校验 SHA-256 页哈希）与内嵌 XML/DER Entitlements（`0xFADE7171`），向 `launchd`、`xpcproxy` 与 `trustd` 提供真实的 `csops(CS_OPS_STATUS / CS_OPS_ENTITLEMENTS_BLOB / CS_OPS_IDENTITY)`。

  2. **`drv-virtio-gpu` 2D 与 `IOSurfaceRootUserClient` 零拷贝帧缓冲**：基于 `rio-kit` 新增纯安全 Rust `drv-virtio-gpu` 驱动与内核 `IOSurfaceRoot` `IOUserClient`（跨进程 Mach 端口句柄传递与物理显存页零拷贝共享映射），支撑 `BaseSystem` 内 `IOSurface.framework` / `CoreGraphics.framework` 初始化并完成 `v7.0.0` GA 全量回归发布。

## 六、全生命周期架构红线、代码规范与工程纪律

### 6.1 架构与安全红线

1. **Framekernel 零破窗铁律**：100% 硬件 `unsafe` 代码永远严格限制在 `tcb/rxnu-hal` 与 `boot/` 最小可信计算基内；所有上层内核模块、VMA、文件系统（含 `rxnu-hfsplus`、`rxnu-apfs`、`rxnu-fat32`）、服务总线（`rxnu-launchd`）、网络栈、MIG 服务与硬件驱动一律维持 `#![forbid(unsafe_code)]` 与 **零编译警告（`-D warnings`）**。

2. **内核源码正向开发准则**：所有 Mach / BSD / VFS / Pthread / Kqueue 行为一律以官方开源 Darwin XNU（`osfmk/`、`bsd/`）、Apple 开源组件（`libpthread`、`libdispatch`、`dyld`、`xpc`）、Apple `TN1150` 及 POSIX / 硬件规范文档为权威依据正向实现。

3. **资产与版权隔离纪律**：苹果官方 `BaseSystem_15.2_24C101.dmg`、提取的 `macos15_base/` 目录以及任何 `.dmg` / `.img` / `.pem` / `.key` 文件严格隔离在仓库之外或 `.gitignore` 忽略列表中，绝不暂存或提交至 GitHub 代码仓库。

### 6.2 Rust 代码组织与测试强制规范（全仓库 100% 强制门禁）

1. **纯集成测试隔离规范（`tests/` 目录专职化）**：所有 Rust 测试一律采用各 crate 顶层 `tests/*.rs` 独立集成测试目录组织，**严禁**在 `src/*.rs` 生产源码内混写 `#[cfg(test)]` 或 `#[test]` 内联测试（全仓 `180` 个 `.rs` 文件扫描违规数 = **0**）。

2. **单文件体量上限规范（`800 ~ 1,000` 行以内）**：严格按子系统职责拆分模块与子文件，全仓每一个 `.rs` 文件行数均严格控制在 **`<= 1,000` 行以内**（当前全仓最大文件 `995` 行）。

3. **密集常量独立抽离规范（`consts.rs` 专职存放）**：包含较多协议魔数、系统调用号、Mach Trap / MIG ID、寄存器位掩码、HFS+/FAT32 磁盘常量或 ABI 偏移常量的模块一律抽离独立 `consts.rs` / `*_consts.rs` 集中维护。

4. **三轨自动化发布门禁**：每次发布均同时通过 20 个主机可测 crate 全量 `cargo test --tests` 集成测试（`86` 项全部通过）、4 核 QEMU Q35 M1–M30 全量硬件回归套件（`scripts/run_qemu_m30.sh` → `exit code 33`）以及 4 核 QEMU Q35 原厂 `/sbin/launchd`（PID 1）端到端实机验证（`scripts/run_qemu_v6_launchd.sh --verify` → `exit code 33`）。