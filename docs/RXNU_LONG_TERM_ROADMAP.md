# RXNU 长期架构演进与工程实施总计划（v3.0 → v8.0）

**文档版本**：2026-12-10 `v7.0.0` GA 基线 / 第九阶段（Phase IX：**M41 → M45**，`v7.1.0 → v8.0.0` GA）正式立项规划

**当前代码基线**：`v7.0.0` GA（提交 `9552644`，已完成阶段 **M1–M40**，`97/97` 宿主机集成测试、M1–M30 硬件回归与 4 核 `BaseSystem_15.2_24C101.dmg` 实机套件 100% 通过；全面落实三项强制 Rust 代码规范与 Framekernel 安全隔离红线，全仓 `211` 个 `.rs` 源文件零超 `1,000` 行、零内联测试、TCB/Boot 之外 100% `#![forbid(unsafe_code)]` 且零编译警告）

**目标用户态基线**：苹果官方 `macOS 15.2 (Build 24C101)` `BaseSystem_15.2_24C101.dmg` 完整 HFS+ v4 根卷（`54,920` 个文件、`12,466` 个目录、`167` 个原生 LaunchDaemons `.plist`）+ `/System/Volumes/Data` 可读写持久化 APFS Firmlink 数据卷

## 一、现状基线与第九阶段战略演进

经过第一至第八阶段（**M1–M40**，`v0.5.0` → `v7.0.0` GA）的持续工程建设，RXNU 已在 4 核 `x86_64` QEMU Q35 + Intel VT-d IOMMU + 动态 `.rkext` `64 KiB` SG-DMA SATA AHCI + Intel `e1000e` 硬件平台上实现了以下核心能力：

* 由 `PID 0 kernel_task` 直接挂载原厂 `BaseSystem_15.2_24C101.dmg` HFS+ v4 根卷（含 `AttributesFile` `xattr` 与 `decmpfs` `zlib`/`LZVN` 透明解压）与 `/System/Volumes/Data` Firmlink 数据卷，并在 `23.51s`（纯软件 TCG）内完成原厂 `PID 1 /sbin/launchd`（含 `corecrypto.dylib` 22 项 `FIPS_POST`）引导；

* 原生托管 `notifyd`、`cfprefsd`、`dirhelper` 与 `/usr/sbin/sshd` 守护进程，一字不改运行 `/bin/bash`、`/bin/sh`、`/bin/dash`、`/bin/launchctl`、`/bin/ps`、`/usr/bin/curl`（HTTP/1.1 与 ECDSA TLS 1.3 HTTPS）、`/sbin/ifconfig`、`/sbin/route`、`/sbin/ping`、`/sbin/mount`、`/bin/df -h`、`/usr/sbin/ioreg`、`/bin/stty -a` 与 `/usr/bin/codesign`。

对 `v7.0.0` GA 实机运行日志与 `BaseSystem_15.2_24C101.dmg` 全量二进制目录（`/sbin` `74` 个、`/usr/sbin` `70` 个、`/usr/bin` `190` 个、`/usr/libexec` `142` 个、`LaunchDaemons` `167` 个）进行交叉审计后，**第九阶段（Phase IX，M41–M45，`v7.1.0` → `v8.0.0` GA 🎯）** 聚焦于攻克最后五项系统级深水区：

1. **完备 Darwin `attrlist` VFS 元数据引擎、`IORegistry` `#pragma pack(4)` 状态修复与 `#PF` 全代码页 SHA-256 按需校验**（消除 `df: getattrlist failed` 与 `ioreg: error: can't obtain state.`）；

2. **三大核心系统服务总线守护进程点亮**（`/usr/libexec/logd`、`/usr/libexec/opendirectoryd`、`/usr/libexec/configd`，消除用户态 `failed lookup` 回退警告）；

3. **标准 `IOStorageFamily` 块设备树、`diskarbitrationd` 与 `proc_info` 进程/句柄内省栈**（点亮 `/usr/sbin/diskutil`、`/usr/sbin/gpt`、`/usr/sbin/lsof`、`/usr/bin/hostinfo`）；

4. **`PF_SYSTEM` 内核控制/事件套接字、双栈 IPv6（`AF_INET6`）与原厂 `/usr/sbin/sshd` TCP `:22` 端到端加密登录会话**（消除 `ifconfig` IPv6 `ioctl` 警告，跑通 `ping6`、`netstat`、`dig` 与真实 SSH 远程 Shell）；

5. **PCIe `VirtIO-GPU 2D`（`1af4:1050`）硬件 DMA 扫描输出、`IOSurface` 零拷贝合成上屏与 `amfid` 代码签名信任闭环**（正式达成 `v8.0.0` GA）。

## 二、总体五期演进路线图概览（Phase V → Phase IX）

| 大阶段 | 目标版本 | 里程碑跨度 | 核心达成目标 | 交付状态 | 
| ----- | ----- | ----- | ----- | ----- | 
| **第五阶段（Phase V）** | **`v4.0.0` GA** | **M21 → M26** | 原生引导 `macOS 15.2` 最小根盘，一字不改点亮苹果原版 `/usr/lib/dyld`、`/bin/bash`、`/bin/ps` 与 `/usr/bin/curl` HTTP/HTTPS | **已完成（`v4.0.0` GA ✅）** | 
| **第六阶段（Phase VI）** | **`v5.0.0` GA** | **M27 → M30** | 4 核 SMP Ring 3 调度与跨核 TLB Shootdown、`psynch_*` + Universal `Fat Mach-O` + 可读写 FAT32、`EVFILT_WORKLOOP` + Port Set、USB 3.0 存储与 Intel 2.5GbE | **已完成（`v5.0.0` GA ✅）** | 
| **第七阶段（Phase VII）** | **`v6.0.0` GA** | **M31 → M35** | `v4` 架构审查全面加固、`rxnu-hfsplus` 直挂 `BaseSystem_15.2_24C101.dmg`、跨进程 `ipc_kmsg`、原厂 `/sbin/launchd`（`PID 1`）+ `xpcproxy` 服务管理与常用 Shell/工具链全量跑通 | **已完成（`v6.0.0` GA ✅）** | 
| **第八阶段（Phase VIII）** | **`v7.0.0` GA** | **M36 → M40** | 4 核 `SmpPreemptBalancer` + `64 KiB` SG-DMA 启动提速 `2.47x`、核心 XPC 守护进程与网络工具、HFS+ `xattr`/`decmpfs`/Firmlink 双卷、72B `termios` + 原厂 `sshd`、`LC_CODE_SIGNATURE` + `IOSurfaceRoot` | **已完成（`v7.0.0` GA ✅）** | 
| **第九阶段（Phase IX）** | **`v8.0.0` GA** | **M41 → M45** | Darwin `getattrlist`/`getattrlistbulk` + `#PF` 全代码页验签（M41）、`logd`/`opendirectoryd`/`configd` 服务闭环（M42）、`IOStorageFamily` + `diskutil`/`lsof`（M43）、`PF_SYSTEM` + IPv6 + `sshd` 远程登录（M44）、PCIe `VirtIO-GPU 2D` + `IOSurface` 硬件上屏与 `amfid`（M45） | **正式规划立项 🎯** | 

## 三、第八阶段（Phase VIII：`M36 → M40`，`v6.1.0 → v7.0.0` GA ✅）实机验收回顾

| 里程碑与版本 | 核心交付架构组件（100% `#![forbid(unsafe_code)]`） | 主机测试与四核 QEMU Q35 实机验收指标 | 
| ----- | ----- | ----- | 
| **M36（`v6.1.0` ✅）** | `SmpPreemptBalancer` 四核抢占与工作窃取调度合一、AHCI `64 KiB` `16-PRDT` SG-DMA、`rxnu-hfsplus` 零拷贝 `Arc<[u8]>` B-Tree 节点缓存 + 正负双模路径缓存 + `64 KiB` 簇预读 | `86/86` 主机集成测试通过；4 核 TCG `PID 1 /sbin/launchd` 冷启动耗时由 `58.0s` 降至 **`23.51s`（提速 `2.47x`）** | 
| **M37（`v6.2.0` ✅）** | 原厂核心 XPC 守护进程群（`notifyd`、`cfprefsd`、`dirhelper`）、`/dev/oslog` 与 `/dev/oslog_stream`、POSIX `shm_open`/`MAP_SHARED`、`AF_ROUTE` `NET_RT_IFLIST2`（LP64 `#pragma pack(4)`）与 `IPPROTO_ICMP` 原始套接字 | `88/88` 主机集成测试通过；实机原生跑通 `/bin/launchctl list`、`/usr/sbin/sysctl`、`/usr/sbin/scutil`、`/sbin/ifconfig`、`/sbin/route -n get default` 与 `/sbin/ping`（`0%` 丢包） | 
| **M38（`v6.3.0` ✅）** | HFS+ `AttributesFile`（`CNID=8`）扩展属性 B-Tree、`com.apple.decmpfs`（`zlib` Types `3`/`4` + Apple `LZVN` Types `7`/`8`）透明解压、`/System/Volumes/Data` Firmlink 双向路由与 `F_GETPATH_NOFIRMLINK`、多挂载点 `statfs64`/`getfsstat64` 及完整 `IORegistry` MIG（`2800..2889`） | `92/92` 主机集成测试通过；实机原生跑通 `/Users <-> /System/Volumes/Data/Users` Firmlink、`/sbin/mount`、`/bin/df -h`、`/usr/sbin/ioreg` 完整设备树及零时间恢复警告 `tar -xf` | 
| **M39（`v6.4.0` ✅）** | 72 字节 Darwin LP64 `struct termios` 行规程、POSIX 会话与作业控制（`setsid`/`setpgid`/`TIOCSCTTY`/`TIOCSPGRP`/`SIGWINCH`/`SIGINT`/`SIGTSTP`）、GOP `1280x800` + USB HID `/dev/ttyv0` VT100 物理终端、`rxnu-crypto` RFC 8032 Ed25519 `openssh-key-v1` 主机密钥动态签发 | `94/94` 主机集成测试（含宿主机 `ssh-keygen -y` 逐字节校验）通过；实机原生跑通 `/bin/stty -a`、`/dev/ttyv0` 与原厂 `/usr/sbin/sshd` 守护进程监听 | 
| **M40（`v7.0.0` GA ✅）** | Mach-O `LC_CODE_SIGNATURE`（`0x1D`）`CS_SuperBlob`（`0xFADE0CC0`）+ `CS_CodeDirectory` SHA-256 分页哈希校验器（篡改页 `EBADEXEC` 拦截）+ XML/DER Entitlements（`#169 csops`）、`drv-virtio-gpu` VirtIO-GPU 2D + `IOSurfaceRootUserClient` 跨进程零拷贝共享物理帧缓冲 | **`97/97` 主机集成测试通过**；M1–M30 全回归 `exit 33`；4 核 QEMU 实机跑通 `/usr/bin/codesign -dv /bin/ls`（`Identifier=com.apple.ls`）与 `IOSurfaceRoot` 注册表发现，`0` 编译警告，`0` 架构规范违规 | 

## 四、第九阶段详细实施规划：零降级系统服务闭环、Darwin `attrlist`/存储管理、双栈 IPv6/SSH 会话与硬件图形上屏（M41 → M45，`v7.1.0` → `v8.0.0` GA）

### 4.1 阶段 M41（`v7.1.0` 首站目标 🎯）：完备 Darwin `attrlist` VFS 元数据引擎、`IORegistry` `#pragma pack(4)` 状态修复与 `#PF` 全代码页 SHA-256 按需校验

* **工程目标**：消除 `v7.0.0` 实机中 `/bin/df -h` 的 `getattrlist failed: Operation not supported` 与 `/usr/sbin/ioreg` 的 `error: can't obtain state.` 两处协议缺口，并将 Mach-O 代码页哈希校验推广至 `#PF` 按需调页全路径。

* **拟交付模块**：`kernel/rxnu-bsd/src/vfs/{attrlist_consts.rs, attrlist.rs}`、`kernel/rxnu-bsd/src/{codesign.rs, proc.rs, syscall/fs_ops.rs}`、`kernel/rxnu-mig-iokit/src/registry_mig.rs`、`kernel/rxnu-bsd/tests/m41_attrlist_cs_pf_ioreg_tests.rs`。

* **核心技术任务**：

  1. **Darwin `getattrlist`（`#220`）/ `fgetattrlist`（`#228`）/ `getattrlistat`（`#476`）/ `getattrlistbulk`（`#461`）VFS 属性打包引擎**：严格对齐 XNU `bsd/sys/attr.h` 与 `bsd/vfs/vfs_attrlist.c` 字节顺序（含 `ATTR_CMN_RETURNED_ATTRS`、`ATTR_VOL_SPACEUSED` 紧随 `ATTR_VOL_SPACEAVAIL`、`attrreference_t` 自相对偏移、`ATTR_CMN_FNDRINFO`、`FSOPT_ATTR_CMN_EXTENDED` 以及 `getattrlistbulk` 8 字节记录对齐与游标迭代），彻底消除 `/bin/df -h` 降级告警并支撑 `CoreFoundation` / `/usr/bin/jq` / `/usr/bin/PlistBuddy` 高速目录遍历。

  2. **`IORegistry` MIG `2856`（`io_service_get_state`）`#pragma pack(4)` 56 字节应答修复**：移除 LP64 冗余填充字，按 Mach MIG `#pragma pack(4)` 精确返回 56 字节（`state = kIOServiceRegisteredState | kIOServiceMatchedState = 6`），使 `/usr/sbin/ioreg` 零报错输出 `registered, matched, active`。

  3. **`VerifiedCodePageSource` 按需缺页 `#PF` 全代码页 SHA-256 校验（`ubc_cs_page_validate`）**：为携带 `CS_CodeDirectory` SHA-256 页哈希表的主程序与 `dyld` 挂载受校验 `FilePageSource` 包装层，任意代码页（含非首页 Page `1..N`）在 `#PF` 调入时逐页核验 SHA-256 摘要，篡改页即时拒绝映射（`KernReturn::ProtectionFailure`），同时通过独立确定性 `cache_id` 维持跨进程 `GLOBAL_FILE_PAGE_CACHE` 零拷贝共享。

### 4.2 阶段 M42（`v7.2.0` 规划）：原厂统一日志、目录服务与系统配置 XPC 守护进程闭环（`logd`、`opendirectoryd`、`configd`）

* **工程目标**：点亮 `BaseSystem` 内建的 `/usr/libexec/logd`、`/usr/libexec/opendirectoryd` 与 `/usr/libexec/configd`，消除用户态工具启动时的 `failed lookup: com.apple.logd / opendirectoryd.libinfo / SystemConfiguration.configd` 告警。

* **核心技术任务**：

  1. **统一日志服务 `com.apple.logd` 与 `/usr/bin/log`**：完善 `#533 SYS_LOG_DATA`、`kern.oslog*` `sysctl` 与 `/dev/oslog*` Firehose 环形缓冲协议，由 `PID 1 /sbin/launchd` 托管 `com.apple.logd.plist`（`/usr/libexec/logd`），实机跑通 `/usr/bin/logger` 与 `/usr/bin/log show`。

  2. **目录解析服务 `opendirectoryd`（`libinfo`）与 `/usr/bin/id` / `/usr/bin/dscl`**：打通 `com.apple.system.opendirectoryd.libinfo` 与 `com.apple.system.DirectoryService.membership_v1` XPC 通道，使 `bash`、`ls`、`tar`、`sshd`、`/usr/bin/id` 与 `/usr/bin/dscl` 原生完成 UID/GID/UUID 与本地用户组解析。

  3. **系统配置服务 `configd`（`SCDynamicStore`）与 `/usr/sbin/scutil` / `/usr/bin/defaults`**：拉起 `com.apple.configd.plist`（`/usr/libexec/configd`），使 `/usr/sbin/scutil`（`--dns`、`--nwi`、`list`）建立真实 `SCDynamicStore` 会话，消除 `Configuration daemon not (no longer) available`。

### 4.3 阶段 M43（`v7.3.0` 规划）：`IOStorageFamily` 块设备树、`diskarbitrationd` 与 `/usr/sbin/diskutil` / `/usr/sbin/lsof` 内省栈

* **工程目标**：构建完整的 Apple `IOStorageFamily` 注册表拓扑与 BSD `#336 proc_info` 句柄/套接字内省引擎，点亮原厂存储与系统诊断工具集。

* **核心技术任务**：

  1. **`IOStorageFamily` 设备层级、`diskarbitrationd` 与 `/usr/sbin/diskutil`**：在 `IORegistry` 中挂载 `IOBlockStorageDriver` → 整盘 `IOMedia`（`disk0`、`disk1`）→ `AppleGUIDPartitionScheme` → 分区 `IOMedia`（`disk0s2` HFS+、`disk1s1` APFS，导出 `BSD Name`、`Content`、`Size`、`Preferred Block Size`、`Whole`、`Leaf`、`Writable`、`UUID`），在 `/dev/disk*` 与 `/dev/rdisk*` 上实现 `DKIOCGETBLOCKSIZE` / `DKIOCGETBLOCKCOUNT` / `DKIOCISWRITABLE`，实机跑通 `/usr/libexec/diskarbitrationd`、`/usr/sbin/diskutil list` / `diskutil info` 与 `/usr/sbin/gpt -r show`。

  2. **`#336 proc_info` 全量句柄内省与 Mach Host 统计（`/usr/sbin/lsof`、`/usr/bin/hostinfo`）**：补齐 `PROC_PIDLISTFDS`、`PROC_PIDFDVNODEPATHINFO`、`PROC_PIDFDSOCKETINFO`、`PROC_PIDFDPIPEINFO` 及 `host_statistics64`（`HOST_VM_INFO64` / `HOST_CPU_LOAD_INFO`），一字不改跑通 `/usr/sbin/lsof` 与 `/usr/bin/hostinfo`。

### 4.4 阶段 M44（`v7.4.0` 规划）：`PF_SYSTEM` 内核控制/事件套接字、双栈 IPv6（`AF_INET6`）与原厂 `/usr/sbin/sshd` 端到端远程登录

* **工程目标**：补齐 Darwin 特有的 `PF_SYSTEM` 内核控制总线与 IPv6 双栈协议，实现真实 SSH-2.0 客户端通过 TCP `:22` 加密登录 guest 内原厂 `/usr/sbin/sshd` 并执行交互式远程 Shell 命令。

* **核心技术任务**：

  1. **`PF_SYSTEM`（`SYSPROTO_CONTROL` / `SYSPROTO_EVENT`）与双栈 IPv6（`AF_INET6`）**：实现 `CTLIOCGINFO` 内核控制注册表与 KEV 系统网络事件广播；在 `rxnu-net` 中引入 `::1/128` 回环与 `fe80::/64` 链路本地 IPv6 协议栈、ICMPv6 Echo/NDP、`SIOCGIFINFO_IN6` / `SIOCGIFAFLAG_IN6` 及 `NET_RT_DUMP` TCP/UDP PCB 表导出，消除 `ifconfig` IPv6 `ioctl` 警告并跑通 `/sbin/ping6 ::1`、`/usr/sbin/netstat -rn` / `netstat -an` 与 `/usr/bin/dig`。

  2. **原厂 `/usr/sbin/sshd` TCP `:22` 端到端加密登录会话**：打通 OpenSSH privilege-separation 子进程所需的 `audit` / PAM / PTY 主从切换细节，使用真实 RFC 4253 `curve25519-sha256` + `ssh-ed25519` + `chacha20-poly1305@openssh.com` 客户端连接 guest `:22` 端口完成认证并执行远程 `/bin/bash` 命令闭环。

### 4.5 阶段 M45（`v8.0.0` GA 收官规划）：PCIe `VirtIO-GPU 2D` 硬件扫描输出、`IOSurface` 零拷贝合成上屏与 `amfid` 信任闭环

* **工程目标**：打通从用户态 `IOSurface` 共享帧缓冲到 PCIe `virtio-gpu-pci`（`1af4:1050`）硬件扫描输出的零拷贝图形管线，补齐 `amfid` 代码签名信任守护进程，完成 **`v8.0.0` GA** 正式发布。

* **核心技术任务**：

  1. **PCIe `virtio-gpu-pci`（`1af4:1050`）硬件 DMA 驱动与 `IOSurface` 零拷贝上屏**：解析 VirtIO PCI `0x09` Vendor Capabilities（CommonCfg/Notify/ISR/DeviceCfg），在 Intel VT-d IOMMU 保护下驱动 ControlQ Virtqueue DMA 环，将 `IOSurfaceRootUserClient` 分配的物理帧缓冲页直接通过 `RESOURCE_CREATE_2D` → `RESOURCE_ATTACH_BACKING` → `SET_SCANOUT` → `TRANSFER_TO_HOST_2D` → `RESOURCE_FLUSH` 零拷贝合成上屏，支撑 `IOSurface.framework` / `CoreGraphics.framework` 离屏与在屏渲染。

  2. **`amfid` 代码签名信任链守护进程与 `v8.0.0` GA 全量门禁验收**：实现 `AppleMobileFileIntegrity` 内核侧校验委托接口，点亮 `/usr/libexec/amfid` 与 `/usr/bin/codesign -v` / `/usr/sbin/spctl` 验签闭环；完成全工作区 `110+` 项宿主机集成测试、M1–M30 全硬件回归（`exit 33`）、4 核 `BaseSystem_15.2_24C101.dmg` 全套守护进程/存储/IPv6/SSH/图形实机验收（`exit 33`）及全仓代码规范零违规审计，发布 **`v8.0.0` GA**。

## 五、全生命周期架构红线、代码规范与工程纪律（持续 100% 强制执行）

1. **Framekernel 零破窗铁律**：100% 硬件 `unsafe` 代码严格限制在 `tcb/rxnu-hal` 与 `boot/` 最小可信计算基内；上层全部内核模块、文件系统、服务总线、网络栈、MIG 服务与硬件驱动强制开启 `#![forbid(unsafe_code)]` 且维持 **零编译警告（`-D warnings`）**。

2. **纯集成测试隔离规范（`tests/` 目录专职化）**：100% Rust 测试位于各 crate 顶层 `tests/*.rs`，**严禁**在 `src/*.rs` 生产源码内混写 `#[cfg(test)]` 或 `#[test]`。

3. **单文件体量上限规范（`<= 1,000` 行）**：严格按子系统职责拆分模块，全仓每一个 `.rs` 文件行数均严格控制在 **`<= 1,000` 行以内**（对接近 `990` 行的 `fd_table.rs` 与 `rxnu-mach/src/lib.rs` 采取新增独立子模块策略，绝不突破上限）。

4. **密集常量独立抽离规范（`consts.rs` 专职存放）**：协议魔数、系统调用号、MIG ID、寄存器位掩码与磁盘/属性 ABI 常量一律抽离至 `consts.rs` / `*_consts.rs`。

5. **资产隔离与三轨实机门禁**：严禁暂存或提交 `macos15_base/`、`*.dmg`、`*.img`、`*.pem`、`*.key`；每个里程碑均须同时通过宿主机全量 `cargo test --tests`、4 核 QEMU `run_qemu_m30.sh`（`exit 33`）与 4 核 QEMU `run_qemu_v6_launchd.sh --verify`（`exit 33`）。