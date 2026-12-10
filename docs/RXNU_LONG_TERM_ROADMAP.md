# RXNU 长期架构演进与工程实施总计划（v3.0 → v7.0）

**文档版本**：2026-12-10 `v7.0.0` GA（第八阶段 Phase VIII **M36 → M40** 全部里程碑已完成实机交付验收）

**当前代码基线**：`v7.0.0` GA（已完成阶段 **M1–M40**，全面落实三项强制 Rust 代码规范与 `v4` 架构审查全部 P0–P2 整改项；在 4 核 `2048 MiB` QEMU Q35 + Intel VT-d IOMMU + 动态 `.rkext` `64 KiB` 多 PRDT SG-DMA SATA AHCI + Intel `e1000e` + `IOSurfaceRoot` 实机环境下直接挂载苹果官方 `BaseSystem_15.2_24C101.dmg` 提取的完整 HFS+ v4 根卷与 `/System/Volumes/Data` APFS 数据卷，由 `PID 0 kernel_task` 原生拉起一字不改的苹果官方 `/sbin/launchd` 作为 `PID 1`，通过 4 核统一 Per-CPU 抢占运行队列与零拷贝 B-Tree 节点/双模正负路径/`64 KiB` 簇预读缓存将纯软件 TCG 冷启动耗时从 `58.0s` 压缩至 `23.51s`，完整运行核心 XPC 守护进程（`notifyd`、`cfprefsd`、`dirhelper`）以及 `/bin/launchctl`、`/bin/bash`、`/bin/sh`、`/bin/dash`、`/bin/ps`、`/usr/bin/uname`、`/usr/bin/sw_vers`、`/bin/ls`、`grep`/`sed`/`awk`、`vi`、`tar`、`find`、`/usr/bin/curl` HTTP/1.1 与 ECDSA TLS 1.3 HTTPS、`/usr/sbin/sysctl`、`/usr/sbin/scutil`、`/sbin/ifconfig`、`/sbin/route`、`/sbin/ping`、`/sbin/mount`、`/bin/df -h`、`/usr/sbin/ioreg`、`/bin/stty -a`、`/usr/sbin/sshd`、`/usr/bin/codesign` 与 `/sbin/reboot`）

**目标用户态基线**：苹果官方 `macOS 15.2 (Build 24C101)` `BaseSystem_15.2_24C101.dmg` 完整 HFS+ v4 根文件系统（`54,920` 个文件、`12,466` 个目录、`167` 个原生 LaunchDaemons `.plist`，零 RAM 预加载按需挂载）及可读写持久化 `/System/Volumes/Data` APFS / VFAT Firmlink 双卷

## 一、现状基线与核心战略演进

经过第一至第七阶段（M1–M35，`v0.5.0` → `v6.0.0` GA）建设，RXNU 建成了严格遵循 **Framekernel** 安全隔离范式的 `x86_64` 多核操作系统内核（底层硬件 `unsafe` 100% 收敛于 `tcb/rxnu-hal` 与 `boot/`，上层全部内核与驱动 crate 强制开启 `#![forbid(unsafe_code)]` 且零编译警告），并实现了由 `PID 0 kernel_task` 直接从 `BaseSystem_15.2_24C101.dmg` 启动原厂 `/sbin/launchd`（`PID 1`）接管系统服务生命周期与多 Shell 交互环境的跨越。

在此基础上，**第八阶段（Phase VIII，M36–M40，`v6.1.0` → `v7.0.0` GA ✅）** 全面打通了 `BaseSystem_15.2_24C101.dmg` 原厂 XPC 系统守护进程生态与网络诊断栈、完整的 HFS+ `AttributesFile` 扩展属性与 `decmpfs`（`zlib` + `LZVN`）透明解压及 `/System/Volumes/Data` Firmlink 双卷体系、完备的 72 字节 Darwin LP64 `termios` 终端作业控制与原厂 `/usr/sbin/sshd` 守护进程，以及 Mach-O `LC_CODE_SIGNATURE` SHA-256 代码签名校验、`#169 csops` Entitlements 授权导出与 `drv-virtio-gpu` + `IOSurfaceRoot` 跨进程零拷贝帧缓冲架构，全部五个里程碑（**M36 `v6.1.0` → M40 `v7.0.0` GA ✅**）均已完成四核 QEMU Q35 实机验收。

### 1.1 `BaseSystem_15.2_24C101.dmg` 原厂根卷实测资产画像

| 审计维度 | 实测指标 | 架构影响与落地红利 |
| ----- | ----- | ----- |
| **卷格式与目录规模** | GPT + Apple `HFS+` v4（`4 KiB` 分配块，`54,920` 个文件，`12,466` 个目录，`6 MiB` `AttributesFile`） | `rxnu-hfsplus` 驱动配备零拷贝 `Arc<[u8]>` B-Tree 节点缓存、正负双模路径缓存、`64 KiB` 连续簇预读与 `decmpfs` 透明解压，零文件预读秒级挂载 `/` |
| **原厂系统工具与守护进程** | `/bin`（`33` 个）、`/sbin`（`74` 个）、`/usr/sbin`（`70` 个）、`LaunchDaemons`（`167` 个 `.plist`） | 镜像内原生具备 `notifyd`、`cfprefsd`、`dirhelper`、`sshd`、`ifconfig`、`route`、`ping`、`scutil`、`mount`、`df`、`ioreg`、`stty`、`codesign` 等完整组件 |
| **共享缓存解耦度** | BaseSystem 内全部核心二进制与 `.dylib` / `.framework` 独立落盘，强依赖闭包完整 | 苹果原版 `/usr/lib/dyld`（`dyld-1241.17`）通过按需缺页 `#PF` 与确定性跨进程 `GLOBAL_FILE_PAGE_CACHE` 零拷贝共享只读物理页 |
| **`PID 1` 监督器架构** | `/sbin/launchd`（`Darwin Bootstrapper 7.0.0`，`UUID 2ECF7810-98BB-3B75-A7DC-2C65370C7991`） | `PID 0 kernel_task` 以空初始 FD 表生成 `PID 1 /sbin/launchd`，自动通过 `corecrypto.dylib` 22 项 `FIPS_POST` 自检并由 `xpcproxy` 拉起受管服务 |

## 二、架构审查闭环与核心技术决策

| 架构议题 | 架构裁决与落地状态 | 工程依据与实测效果 |
| ----- | ----- | ----- |
| **`v4` 架构审查 P0/P1 安全与资源短板** | **第七阶段 M31/M32 100% 整改闭环 ✅** | TCB 分级 Slab+FreeList 可回收堆、`iretq`/`sysretq` 规范地址与 `RFLAGS` 净化、ChaCha20 CSPRNG、`setuid` `EPERM` 校验、两级 `FdTable -> Arc<OpenFile>`、完整 1..=31 信号位图与孤儿进程重挂载至 `PID 1` |
| **Apple `TN1150` `rxnu-hfsplus` 驱动** | **第七阶段 M33 落地，M36/M38 深度完善 ✅** | 纯安全 Rust 实现 Catalog / Extents Overflow / Attributes B-Tree；M36 引入 `Arc<[u8]>` 零拷贝节点缓存与 `64 KiB` 簇预读，M38 补齐 `xattr` 与 `decmpfs`（`zlib` + `LZVN`）透明解压 |
| **原厂 `/sbin/launchd` 作为 `PID 1`** | **第七阶段 M34/M35 落地，M37 守护进程扩展 ✅** | 遵循 XNU `PID 0 kernel_task` + `PID 1 /sbin/launchd` 规范模型，支撑 `notifyd`、`cfprefsd`、`dirhelper` 等核心 XPC 守护进程与 `/dev/oslog` / `shm_open` 共享内存 |
| **4 核 Per-CPU 抢占调度与工作窃取合一** | **第八阶段 M36 已完成 ✅** | `SchedulerInner` 集成 `SmpPreemptBalancer`（4 核独立双端就绪队列、最繁忙远端核尾部工作窃取与防自窃取公平轮转），同步维护每核派发计数与线程亲和性 |
| **Mach-O 代码签名与 `IOSurface` 零拷贝底座** | **第八阶段 M40 已完成 ✅** | `LC_CODE_SIGNATURE` `CS_SuperBlob` / `CS_CodeDirectory` SHA-256 页哈希校验（篡改页 `EBADEXEC` 拦截）、`#169 csops` Entitlements 导出及 `IOSurfaceRootUserClient` 跨进程物理页共享 |

## 三、总体四期演进路线图概览（Phase V → Phase VIII）

| 大阶段 | 目标版本 | 里程碑跨度 | 核心达成目标 | 交付状态 |
| ----- | ----- | ----- | ----- | ----- |
| **第五阶段（Phase V，已完成 ✅）** | **`v4.0.0` GA** | **M21 → M26** | 原生引导 `macOS 15.2` 最小根盘，一字不改点亮苹果原版 `/usr/lib/dyld`、`/bin/bash`、`/bin/ps` 与 `/usr/bin/curl` HTTP/HTTPS | **已完成（`v4.0.0` GA）** |
| **第六阶段（Phase VI，已完成 ✅）** | **`v5.0.0` GA** | **M27 → M30** | 4 核 SMP Ring 3 调度与跨核 TLB Shootdown、`psynch_*` + Universal `Fat Mach-O` + 可读写 FAT32、`EVFILT_WORKLOOP` + Port Set、USB 3.0 存储与 Intel 2.5GbE | **已完成（`v5.0.0` GA）** |
| **第七阶段（Phase VII，已完成 ✅）** | **`v6.0.0` GA** | **M31 → M35** | `v4` 架构审查全面加固、`rxnu-hfsplus` 直挂 `BaseSystem_15.2_24C101.dmg`、跨进程 `ipc_kmsg`、原厂 `/sbin/launchd`（`PID 1`）+ `xpcproxy` 服务管理与常用 Shell/工具链全量跑通 | **已完成（`v6.0.0` GA）** |
| **第八阶段（Phase VIII，已完成 ✅）** | **`v7.0.0` GA** | **M36 → M40** | 4 核 SMP 抢占调度合一与 `64 KiB` SG-DMA 启动提速（M36 ✅）、原厂核心 XPC 守护进程群与网络工具（M37 ✅）、扩展属性/`decmpfs` 透明解压与 Firmlink 双卷架构（M38 ✅）、完整终端作业控制与原厂 `sshd`（M39 ✅）、`LC_CODE_SIGNATURE` 代码签名校验与 `IOSurface` 图形栈（M40 ✅） | **已完成（`v7.0.0` GA ✅）** |

## 四、第五至第七阶段实施回顾（M21 → M35，`v4.0.0` → `v6.0.0` GA ✅）

* **Phase V（M21 → M26，`v4.0.0` GA ✅）**：完成 BSP+AP `FXSAVE64`/`FXRSTOR64` 512B 向量上下文、`Commpage` v14 全部 19 处偏移、VMA 区间树与跨进程 `SharedFilePageCache`、标准 XNU 双镜像按需缺页 `execve`（`/usr/lib/dyld` `dyld-1241.17`）、5 大 Mach MIG 子系统、648B `kinfo_proc` 以及 `rxnu-net` ↔ `drv-intel-e1000e` 实机 HTTP/1.1 与 `LibreSSL` HTTPS 通信。

* **Phase VI（M27 → M30，`v5.0.0` GA ✅）**：完成 4 核 Per-CPU GDT/TSS/`swapgs` 与 `Vector 0x43` 跨核 TLB Shootdown、`libpthread` `psynch_*` 同步原语、`0xCAFEBABE` Universal `Fat Mach-O` 加载、可读写 `rxnu-fat32`、`EVFILT_WORKLOOP` + Mach Port Set、`SparseFrameAllocator` 64 GiB 物理内存归一化、`drv-usb-storage` USB 3.0 存储、`drv-intel-igc` 2.5GbE 驱动及一键物理 U 盘镜像构建器。

* **Phase VII（M31 → M35，`v6.0.0` GA ✅）**：完成 TCB 9 级 Slab+FreeList 可回收分配器、Ring 3 `iretq`/`sysretq` 规范地址与 `RFLAGS` 净化、ChaCha20 CSPRNG、两级 `FdTable -> Arc<OpenFile>`、1..=31 完整信号位图与孤儿重挂载、纯安全 Rust `rxnu-hfsplus` 驱动（直挂 `BaseSystem_15.2_24C101.dmg`）、跨任务 `ipc_kmsg` 引擎、非破坏性 `MACH_RCV_LARGE`、`#25 ipc_right_destruct`、`libdispatch` Workloop TSD 并发与原厂 `/sbin/launchd`（`PID 1`）端到端自举。

## 五、第八阶段实施交付详情：多核性能跃升、原厂 XPC 守护进程群、透明压缩双卷、SSH 终端与代码签名/图形栈（M36 → M40，`v6.1.0` → `v7.0.0` GA ✅）

### 5.1 阶段 M36（`v6.1.0` ✅ 已完成）：4 核 Per-CPU 抢占调度合一、`64 KiB` 多 PRDT SG-DMA 与冷启动大幅提速

* **核心交付模块**：`drivers/drv-q35-ahci-rkext/src/{consts.rs, lib.rs}`、`kernel/rxnu-hfsplus/src/{consts.rs, cache.rs, btree.rs, lib.rs}`、`kernel/rxnu-bsd/src/{sched/smp_preempt.rs, sched/mod.rs, vfs/hfsplus_mount.rs}`、`kernel/rxnu-kernel/src/production_boot.rs`、`kernel/rxnu-hfsplus/tests/m36_cache_cluster_tests.rs`、`kernel/rxnu-bsd/tests/m36_smp_preempt_tests.rs`。

* **已验证工程成果**：

  1. **4 核统一 Per-CPU 抢占运行队列与工作窃取负载均衡（`SmpPreemptBalancer`）**：将 `SchedulerInner` 升级为按 `MAX_SMP_CPUS` 维护独立双端就绪队列（`[VecDeque<u64>; MAX_SMP_CPUS]`），本地核前端 `O(1)` 弹出等待同伴任务，空闲核自动从最繁忙远端核尾部执行工作窃取（Work-Stealing）并杜绝刚被抢占线程优先于就绪同伴被自窃取，实时记录每核派发计数与线程 CPU 亲和性。

  2. **动态 `.rkext` SATA AHCI `16-PRDT`（`64 KiB`）Scatter-Gather DMA 与 VT-d 精确映射**：按规范抽离 `drv-q35-ahci-rkext/src/consts.rs`，将 `AhciDmaRing` 升级为 16 页物理内存池（单条硬件命令支持 `1..=16` 个 `4 KiB` PRDT 描述符、单次 `64 KiB` DMA 传输），导出 `DataPagesIOVA` 并在 `production_boot.rs` Intel VT-d Domain 6 中精确建立 IOVA 页映射（实机 `VT-d FSTS == 0`）。

  3. **`rxnu-hfsplus` 零拷贝节点缓存、正负双模路径缓存、`64 KiB` 簇预读与 VFS 零分配快速路径**：消除 B-Tree 查找中的节点 `Vec<u8>` 深拷贝（升级为 `Arc<[u8]>` `BTreeNodeLruCache`）与非目标父目录的 `UTF-16BE` 冗余解码；同时缓存 `follow_leaf = false/true` 正向命中与 `NotFound` 负向查询（`8,192` 项 `DentryLruCache` + `4,096` 项 `PathLruCache`），配合连续 Extent `64 KiB` 整簇预读与 `RamFs::resolve_with_mounts` 零堆分配快速路径，将 4 核 QEMU 纯软件 TCG 模式下 `PID 1 /sbin/launchd -> console ready` 冷启动耗时从 `~58.0s` 压缩至 **`23.51s`**（降幅 **`59.5%`**，提速 **`2.47x`**）。

### 5.2 阶段 M37（`v6.2.0` ✅ 已完成）：原厂核心 XPC 系统守护进程群点亮与原生网络/系统诊断工具集

* **已验证工程成果**：

  1. **原厂 XPC 守护进程群与 POSIX 共享内存解锁**：实现 `/dev/oslog` 与 `/dev/oslog_stream` 环形日志设备、跨进程 `MAP_SHARED` POSIX 共享内存 `shm_open`（`#266`）/ `shm_unlink`（`#267`）及 `audit_session_self` / `NECP` 接口，由 `PID 1 /sbin/launchd` 原生托管 `com.apple.notifyd`、`com.apple.cfprefsd.xpc.daemon` 与 `com.apple.bsd.dirhelper`。

  2. **`AF_ROUTE` / `IPPROTO_ICMP` 路由与网络诊断工具链**：按 Darwin LP64 `#pragma pack(4)` 规范实现 `sysctl(NET_RT_DUMP / NET_RT_IFLIST2)`、`AF_ROUTE`（`RTM_GET`）、`SIOCGIFCONF` / `SIOCGIFFLAGS` / `SIOCGIFADDR` / `SIOCGIFNETMASK` / `SIOCGIFMEDIA` 及 `IPPROTO_ICMP` 套接字，实机一字不改跑通 `/sbin/ifconfig`、`/sbin/route -n get default`、`/sbin/ping`（`0%` 丢包）、`/usr/sbin/scutil` 与 `/usr/sbin/sysctl`。

### 5.3 阶段 M38（`v6.3.0` ✅ 已完成）：HFS+ 扩展属性、`decmpfs` 透明解压、Firmlink 持久化双卷与 `IORegistry` 树遍历

* **已验证工程成果**：

  1. **Attributes B-Tree 与 `com.apple.decmpfs` 透明解压**：在 `rxnu-hfsplus` 中实现 `AttributesFile`（`CNID=8`）扩展属性 B-Tree，全面接通 `#234..#241` `getxattr`/`setxattr`/`removexattr`/`listxattr`，并在纯安全 Rust 下实现 `com.apple.decmpfs`（`zlib` Type `3`/`4` 与 Apple `LZVN` Type `7`/`8`）透明按需解压读取。

  2. **Firmlink 双卷持久化与完整 `IORegistry` MIG**：实现 `/System/Volumes/Data` APFS 数据卷挂载及 `/Users`、`/Library`、`/private/var` Firmlink 双向透明路由（含 `fcntl(F_GETPATH_NOFIRMLINK)`）、`utimes`/`futimes`/`setattrlist` 时间戳持久化、多挂载点 `statfs64`/`getfsstat64` 及完整 `IORegistry` MIG（`2800..2889`），实机跑通 `/sbin/mount`、`/bin/df -h`、`/usr/sbin/ioreg` 完整设备树及零时间恢复警告 `tar -xf`。

### 5.4 阶段 M39（`v6.4.0` ✅ 已完成）：完备 POSIX 终端行规程、作业控制、物理 GOP+xHCI 终端与原厂 `/usr/sbin/sshd`

* **已验证工程成果**：

  1. **72 字节 Darwin LP64 `struct termios` 与会话/作业控制**：精确对齐 XNU `bsd/sys/termios.h`（72 字节 LP64 布局与 20 项 `c_cc` 控制字符）、会话与进程组控制（`#61 chroot`、`#82 setpgid`、`#147 setsid`、`#151 getpgid`、`#310 getsid`、`TIOCSCTTY`、`TIOCNOTTY`、`TIOCFLUSH`、`TIOCSPGRP`、`TIOCGPGRP`、`TIOCGWINSZ`/`TIOCSWINSZ` + `SIGWINCH`）及 `Ctrl-C`（`SIGINT`）/ `Ctrl-Z`（`SIGTSTP`），实机一字不改跑通 `/bin/stty -a`。

  2. **物理 `/dev/ttyv0` VT100 控制台与原厂 `/usr/sbin/sshd`**：打通 GOP `1280x800` + USB HID 物理终端 `/dev/ttyv0`，在 `rxnu-crypto` 中实现纯 Rust RFC 8032 Ed25519 `openssh-key-v1` 主机密钥动态签发（通过宿主机 `ssh-keygen -y` 字节级互操作校验），实机点亮苹果原版 `/usr/sbin/sshd` 守护进程。

### 5.5 阶段 M40（`v7.0.0` GA ✅ 已完成）：`LC_CODE_SIGNATURE` 代码签名校验、`drv-virtio-gpu` + `IOSurface` 零拷贝图形栈与发布验收

* **核心交付模块**：`kernel/rxnu-bsd/src/{codesign_consts.rs, codesign.rs, errno.rs, proc.rs, syscall/info_sync.rs}`、`drivers/drv-virtio-gpu/{Cargo.toml, src/consts.rs, src/lib.rs, tests/virtio_gpu_tests.rs}`、`kernel/rxnu-bsd/tests/m40_codesign_iosurface_tests.rs`。

* **已验证工程成果**：

  1. **Mach-O `LC_CODE_SIGNATURE` SHA-256 校验器与 `#169 csops` / `#170 csops_audittoken`**：在 100% `#![forbid(unsafe_code)]` 下解析大端 `CS_SuperBlob`（`0xFADE0CC0`）、`CS_CodeDirectory`（`0xFADE0C02`）、20 字节 `CDHash` 与内嵌 XML（`0xFADE7171`）/ DER（`0xFADE7172`）Entitlements；在 `execve` / `posix_spawn` 路径校验签名二进制的代码页 SHA-256 摘要（篡改代码页确定性返回 `EBADEXEC = 85` 拦截），支持 XNU 两阶段 8 字节 `CS_GenericBlob` `ERANGE` 长度探测协议，实机跑通 `/usr/bin/codesign -dv /bin/ls`（`Identifier=com.apple.ls`）。

  2. **`drv-virtio-gpu` 2D 与 `IOSurfaceRootUserClient` 跨进程零拷贝共享显存**：新增纯安全 Rust `drv-virtio-gpu`（`1af4:1050` VirtIO-GPU 2D 控制协议编解码器）及 `IOSurfaceRoot` / `IOSurfaceRootUserClient` 服务，通过 `IOConnectMapMemory64`（MIG `2863` `SharedMemGrant`）实现跨进程物理显存页零拷贝映射与原子 `seed` 锁计数同步，实机 `/usr/sbin/ioreg -b -n "IOSurfaceRoot"` 完整导出服务属性字典。

## 六、全生命周期架构红线、代码规范与工程纪律

### 6.1 架构与安全红线

1. **Framekernel 零破窗铁律**：100% 硬件 `unsafe` 代码永远严格限制在 `tcb/rxnu-hal` 与 `boot/` 最小可信计算基内；所有上层内核模块、VMA、文件系统（含 `rxnu-hfsplus`、`rxnu-apfs`、`rxnu-fat32`）、服务总线（`rxnu-launchd`）、网络栈、MIG 服务与硬件驱动一律维持 `#![forbid(unsafe_code)]` 与 **零编译警告（`-D warnings`）**。

2. **内核源码正向开发准则**：所有 Mach / BSD / VFS / Pthread / Kqueue 行为一律以官方开源 Darwin XNU（`osfmk/`、`bsd/`）、Apple 开源组件（`libpthread`、`libdispatch`、`dyld`、`xpc`）、Apple `TN1150` 及 POSIX / 硬件规范文档为权威依据正向实现。

3. **资产与版权隔离纪律**：苹果官方 `BaseSystem_15.2_24C101.dmg`、提取的 `macos15_base/` 目录以及任何 `.dmg` / `.img` / `.pem` / `.key` 文件严格隔离在仓库之外或 `.gitignore` 忽略列表中，绝不暂存或提交至 GitHub 代码仓库。

### 6.2 Rust 代码组织与测试强制规范（全仓库 100% 强制门禁）

1. **纯集成测试隔离规范（`tests/` 目录专职化）**：所有 Rust 测试一律采用各 crate 顶层 `tests/*.rs` 独立集成测试目录组织，**严禁**在 `src/*.rs` 生产源码内混写 `#[cfg(test)]` 或 `#[test]` 内联测试（全仓 `211` 个 `.rs` 文件扫描违规数 = **0**）。

2. **单文件体量上限规范（`800 ~ 1,000` 行以内）**：严格按子系统职责拆分模块与子文件，全仓每一个 `.rs` 文件行数均严格控制在 **`<= 1,000` 行以内**（当前全仓最大文件 `996` 行，违规数 = **0**）。

3. **密集常量独立抽离规范（`consts.rs` 专职存放）**：包含较多协议魔数、系统调用号、Mach Trap / MIG ID、寄存器位掩码、HFS+/FAT32 磁盘常量或 ABI 偏移常量的模块一律抽离独立 `consts.rs` / `*_consts.rs` 集中维护。

4. **三轨自动化发布门禁**：每次发布均同时通过全工作区主机可测 crate 全量 `cargo test --tests` 集成测试（`97/97` 项全部通过）、4 核 QEMU Q35 M1–M30 全量硬件回归套件（`scripts/run_qemu_m30.sh` → `exit code 33`）以及 4 核 QEMU Q35 原厂 `/sbin/launchd`（PID 1）端到端实机验证（`scripts/run_qemu_v6_launchd.sh --verify` → `exit code 33`）。

## 七、第八阶段（Phase VIII：`M36 → M40`，`v6.1.0 → v7.0.0` GA）实机验收总结 ✅

| 里程碑与版本 | 核心交付架构组件（100% `#![forbid(unsafe_code)]`） | 主机测试与四核 QEMU Q35 实机验收指标 |
| ----- | ----- | ----- |
| **M36（`v6.1.0` ✅）** | `SmpPreemptBalancer` 四核抢占与工作窃取调度合一、AHCI `64 KiB` `16-PRDT` SG-DMA、`rxnu-hfsplus` 零拷贝 `Arc<[u8]>` B-Tree 节点缓存 + 正负双模路径缓存 + `64 KiB` 簇预读 | `86/86` 主机集成测试通过；4 核 TCG `PID 1 /sbin/launchd` 冷启动耗时由 `58.0s` 降至 **`23.51s`（提速 `2.47x`）** |
| **M37（`v6.2.0` ✅）** | 原厂核心 XPC 守护进程群（`notifyd`、`cfprefsd`、`dirhelper`）、`/dev/oslog` 与 `/dev/oslog_stream`、POSIX `shm_open`/`MAP_SHARED`、`AF_ROUTE` `NET_RT_IFLIST2`（LP64 `#pragma pack(4)`）与 `IPPROTO_ICMP` 原始套接字 | `88/88` 主机集成测试通过；实机原生跑通 `/bin/launchctl list`、`/usr/sbin/sysctl`、`/usr/sbin/scutil`、`/sbin/ifconfig`、`/sbin/route -n get default` 与 `/sbin/ping`（`0%` 丢包） |
| **M38（`v6.3.0` ✅）** | HFS+ `AttributesFile`（`CNID=8`）扩展属性 B-Tree、`com.apple.decmpfs`（`zlib` Types `3`/`4` + Apple `LZVN` Types `7`/`8`）透明解压、`/System/Volumes/Data` Firmlink 双向路由与 `F_GETPATH_NOFIRMLINK`、多挂载点 `statfs64`/`getfsstat64` 及完整 `IORegistry` MIG（`2800..2889`） | `92/92` 主机集成测试通过；实机原生跑通 `/Users <-> /System/Volumes/Data/Users` Firmlink、`/sbin/mount`、`/bin/df -h`、`/usr/sbin/ioreg` 完整设备树及零时间恢复警告 `tar -xf` |
| **M39（`v6.4.0` ✅）** | 72 字节 Darwin LP64 `struct termios` 行规程、POSIX 会话与作业控制（`setsid`/`setpgid`/`TIOCSCTTY`/`TIOCSPGRP`/`SIGWINCH`/`SIGINT`/`SIGTSTP`）、GOP `1280x800` + USB HID `/dev/ttyv0` VT100 物理终端、`rxnu-crypto` RFC 8032 Ed25519 `openssh-key-v1` 主机密钥动态签发 | `94/94` 主机集成测试（含宿主机 `ssh-keygen -y` 逐字节校验）通过；实机原生跑通 `/bin/stty -a`、`/dev/ttyv0` 与原厂 `/usr/sbin/sshd` 守护进程监听 |
| **M40（`v7.0.0` GA ✅）** | Mach-O `LC_CODE_SIGNATURE`（`0x1D`）`CS_SuperBlob`（`0xFADE0CC0`）+ `CS_CodeDirectory` SHA-256 分页哈希校验器（篡改页 `EBADEXEC` 拦截）+ XML/DER Entitlements（`#169 csops`）、`drv-virtio-gpu` VirtIO-GPU 2D + `IOSurfaceRootUserClient` 跨进程零拷贝共享物理帧缓冲 | **`97/97` 主机集成测试通过**；M1-M30 全回归 `exit 33`；4 核 QEMU 实机跑通 `/usr/bin/codesign -dv /bin/ls`（`Identifier=com.apple.ls`）与 `IOSurfaceRoot` 注册表发现，`0` 编译警告，`0` 架构规范违规 |
